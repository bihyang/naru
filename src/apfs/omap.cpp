#include "apfs/omap.h"

#include <algorithm>
#include <cstring>
#include <limits>
#include <map>
#include <stdexcept>
#include <vector>

#include "apfs/btree.h"
#include "apfs/fletcher.h"
#include "apfs/types.h"

namespace apfs {

namespace {

template <typename Entry, typename KeyFn, typename ValidateFn, typename EmitFn>
OmapHistoryPlan PlanEntries(std::span<const Entry> entries,
                            std::span<const uint64_t> snapshot_xids,
                            KeyFn key_fn, ValidateFn validate_fn,
                            EmitFn emit_fn) {
  std::vector<uint64_t> sorted_snapshots(snapshot_xids.begin(),
                                         snapshot_xids.end());
  for (uint64_t xid : sorted_snapshots)
    if (!xid) throw std::runtime_error("active snapshot xid가 0임");
  std::sort(sorted_snapshots.begin(), sorted_snapshots.end());
  for (size_t i = 1; i < sorted_snapshots.size(); i++)
    if (sorted_snapshots[i - 1] == sorted_snapshots[i])
      throw std::runtime_error("중복 active snapshot xid가 있음");

  std::map<uint64_t, std::vector<Entry>> by_oid;
  for (const Entry& entry : entries) {
    const OmapKey& key = key_fn(entry);
    if (!key.oid || !key.xid)
      throw std::runtime_error("OMAP history에 0 oid/xid가 있음");
    validate_fn(entry);
    by_oid[key.oid].push_back(entry);
  }

  OmapHistoryPlan plan;
  for (auto& [oid, oid_entries] : by_oid) {
    (void)oid;
    std::sort(oid_entries.begin(), oid_entries.end(),
              [&key_fn](const Entry& a, const Entry& b) {
      return key_fn(a).xid < key_fn(b).xid;
    });
    for (size_t i = 1; i < oid_entries.size(); i++)
      if (key_fn(oid_entries[i - 1]).xid == key_fn(oid_entries[i]).xid)
        throw std::runtime_error("OMAP history에 중복 (oid,xid)가 있음");

    std::vector<bool> keep(oid_entries.size(), false);
    keep.back() = true;  // live는 언제나 oid별 최신 entry를 선택한다.
    for (uint64_t snapshot_xid : sorted_snapshots) {
      auto it = std::upper_bound(
          oid_entries.begin(), oid_entries.end(), snapshot_xid,
          [&key_fn](uint64_t xid, const Entry& entry) {
        return xid < key_fn(entry).xid;
      });
      if (it != oid_entries.begin())
        keep[static_cast<size_t>(it - oid_entries.begin() - 1)] = true;
    }
    for (size_t i = 0; i < oid_entries.size(); i++) {
      const Entry& entry = oid_entries[i];
      const OmapKey& key = key_fn(entry);
      if (keep[i]) {
        plan.retained.push_back(key);
        emit_fn(plan, entry, true);
      } else {
        plan.obsolete.push_back(key);
        emit_fn(plan, entry, false);
      }
    }
  }
  return plan;
}

}  // namespace

OmapHistoryPlan PlanOmapHistory(std::span<const OmapKey> entries,
                                std::span<const uint64_t> snapshot_xids) {
  return PlanEntries(
      entries, snapshot_xids,
      [](const OmapKey& entry) -> const OmapKey& { return entry; },
      [](const OmapKey&) {},
      [](OmapHistoryPlan&, const OmapKey&, bool) {});
}

OmapHistoryPlan PlanOmapHistory(
    std::span<const OmapIndex::Mapping> entries,
    std::span<const uint64_t> snapshot_xids) {
  return PlanEntries(
      entries, snapshot_xids,
      [](const OmapIndex::Mapping& entry) -> const OmapKey& {
        return entry.key;
      },
      [](const OmapIndex::Mapping& entry) {
        // A tombstone has no physical target, so paddr 0 is valid only for it.
        if (!(entry.val.flags & kOmapValDeleted) && entry.val.paddr == 0)
          throw std::runtime_error("OMAP mapping paddr가 0임");
      },
      [](OmapHistoryPlan& plan, const OmapIndex::Mapping& entry,
         bool retained) {
        (retained ? plan.retained_mappings : plan.obsolete_mappings)
            .push_back(entry);
      });
}

OmapIndex::OmapIndex(Container& c, int64_t omap_paddr) {
  std::vector<uint8_t> blk(c.block_size());
  c.ReadBlock(omap_paddr, blk.data());
  if (!VerifyBlockChecksum(blk.data(), blk.size()))
    throw std::runtime_error("omap 블록 체크섬 불일치");
  OmapPhys om;
  std::memcpy(&om, blk.data(), sizeof om);
  if ((om.o.type & kObjTypeMask) != kObjTypeOmap)
    throw std::runtime_error("omap 오브젝트가 아님");

  // omap 트리는 물리 트리 — 자식 oid가 곧 paddr
  BTree tree(c, static_cast<int64_t>(om.tree_oid),
             [](uint64_t oid) { return static_cast<int64_t>(oid); });
  tree.WalkLeaves([this](std::span<const uint8_t> k, std::span<const uint8_t> v) {
    if (k.size() < sizeof(OmapKey) || v.size() < sizeof(OmapVal)) return;
    OmapKey key;
    OmapVal val;
    std::memcpy(&key, k.data(), sizeof key);
    std::memcpy(&val, v.data(), sizeof val);
    m_[{key.oid, key.xid}] = Ent{val.flags, val.size, val.paddr};
  });
}

std::optional<int64_t> OmapIndex::Resolve(uint64_t oid, uint64_t max_xid) const {
  auto it = m_.upper_bound({oid, max_xid});
  if (it == m_.begin()) return std::nullopt;
  --it;
  if (it->first.first != oid) return std::nullopt;
  if (it->second.flags & kOmapValDeleted) return std::nullopt;
  if (it->second.paddr > static_cast<uint64_t>(std::numeric_limits<int64_t>::max()))
    throw std::runtime_error("OMAP paddr가 int64 범위를 넘음");
  return static_cast<int64_t>(it->second.paddr);
}

std::optional<OmapKey> OmapIndex::ResolveKey(uint64_t oid, uint64_t max_xid) const {
  auto it = m_.upper_bound({oid, max_xid});
  if (it == m_.begin()) return std::nullopt;
  --it;
  if (it->first.first != oid) return std::nullopt;
  if (it->second.flags & kOmapValDeleted) return std::nullopt;
  return OmapKey{it->first.first, it->first.second};
}

std::optional<int64_t> OmapIndex::ResolveExact(const OmapKey& key) const {
  auto it = m_.find({key.oid, key.xid});
  if (it == m_.end() || (it->second.flags & kOmapValDeleted)) return std::nullopt;
  if (it->second.paddr > static_cast<uint64_t>(std::numeric_limits<int64_t>::max()))
    throw std::runtime_error("OMAP paddr가 int64 범위를 넘음");
  return static_cast<int64_t>(it->second.paddr);
}

std::vector<OmapIndex::Mapping> OmapIndex::Mappings(bool include_deleted) const {
  std::vector<Mapping> out;
  out.reserve(m_.size());
  for (const auto& [key, ent] : m_) {
    if (!include_deleted && (ent.flags & kOmapValDeleted)) continue;
    out.push_back({{key.first, key.second},
                   {ent.flags, ent.size, ent.paddr}});
  }
  return out;
}

}  // namespace apfs
