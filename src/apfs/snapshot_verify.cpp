#include "apfs/snapshot_verify.h"

#include <algorithm>
#include <cstring>
#include <map>
#include <set>
#include <stdexcept>
#include <tuple>
#include <vector>

#include "apfs/btree.h"
#include "apfs/extentref_lifecycle.h"
#include "apfs/fletcher.h"
#include "apfs/keybag.h"
#include "apfs/omap_write.h"
#include "apfs/spaceman.h"
#include "apfs/volume.h"

namespace apfs {
namespace {

void Unlock(Container& c, const NxSuperblock& sb, Volume& v,
            const std::string& password) {
  if (!v.encrypted()) return;
  if (password.empty()) throw std::runtime_error("암호화 볼륨 검증에는 password 필요");
  KeyManager km(c, sb);
  std::string err;
  auto vek = km.UnlockVek(v.sb().vol_uuid, password, &err);
  if (!vek) throw std::runtime_error("검증용 잠금 해제 실패: " + err);
  v.SetVek(std::move(*vek));
}

void AddTree(std::set<uint64_t>& out, BTree& tree) {
  for (int64_t p : tree.CollectBlocks()) {
    if (p < 0) throw std::runtime_error("음수 B-tree paddr");
    out.insert(static_cast<uint64_t>(p));
  }
}

OmapPhys ReadOmapPhys(Container& c, uint64_t phys) {
  if (phys >= c.block_count() || phys > static_cast<uint64_t>(INT64_MAX))
    throw std::runtime_error("OMAP physical address outside container");
  std::vector<uint8_t> block(c.block_size());
  c.ReadBlock(static_cast<int64_t>(phys), block.data());
  if (!VerifyBlockChecksum(block.data(), block.size()))
    throw std::runtime_error("OMAP block checksum mismatch");
  OmapPhys out{};
  std::memcpy(&out, block.data(), sizeof out);
  if ((out.o.type & (kObjStorageMask | kObjTypeMask)) !=
          (kObjPhysical | kObjTypeOmap) ||
      out.o.oid != phys)
    throw std::runtime_error("OMAP physical block has wrong object type");
  if ((out.tree_type & (kObjStorageMask | kObjTypeMask)) !=
      (kObjPhysical | kObjTypeBtree))
    throw std::runtime_error("OMAP tree has wrong object type/storage");
  if (!out.tree_oid || out.tree_oid >= c.block_count() ||
      out.tree_oid > static_cast<uint64_t>(INT64_MAX))
    throw std::runtime_error("OMAP tree physical address outside container");
  if (out.snapshot_tree_oid &&
      (out.snapshot_tree_type & (kObjStorageMask | kObjTypeMask)) !=
          (kObjPhysical | kObjTypeBtree))
    throw std::runtime_error("OMAP snapshot tree has wrong object type/storage");
  return out;
}

struct ExpectedBlock {
  int64_t refcnt = 0;
  std::set<uint64_t> owners;
};

std::map<uint64_t, ExpectedBlock> ExpectedOwnership(const Volume& v,
                                                    uint64_t block_size) {
  std::map<uint64_t, ExpectedBlock> expected;
  for (const auto& [owner, extents] : v.extents()) {
    for (const auto& extent : extents) {
      if (extent.pbn <= 0) continue;
      const uint64_t blocks = (extent.len + block_size - 1) / block_size;
      if (!blocks || static_cast<uint64_t>(extent.pbn) > UINT64_MAX - blocks)
        throw std::runtime_error("file extent ownership 범위 오버플로");
      for (uint64_t block = static_cast<uint64_t>(extent.pbn);
           block < static_cast<uint64_t>(extent.pbn) + blocks; ++block) {
        ExpectedBlock& item = expected[block];
        // extentref refcnt는 이 물리 구간을 가리키는 file-extent record 수다.
        // hardlink/아직 끊지 않은 clone은 같은 private stream record를 공유하므로
        // dstream_id refcnt를 곱하지 않는다. clone-break 뒤 새 private stream에
        // 보존된 구간만 별도 file-extent record가 되어 여기서 자연스럽게 +1 된다.
        item.refcnt++;
        item.owners.insert(owner);
      }
    }
  }
  return expected;
}

void CompareOwnership(const std::vector<ExtentOwnership>& ownership,
                      const Volume& state, uint64_t block_size,
                      SnapshotVerifyReport& report) {
  auto expected = ExpectedOwnership(state, block_size);
  std::set<uint64_t> seen;
  for (const auto& run : ownership) {
    for (uint64_t block = run.start; block < run.start + run.len; ++block) {
      const auto it = expected.find(block);
      if (it == expected.end()) {
        report.extentref_chain_mismatches++;
        continue;
      }
      seen.insert(block);
      if (it->second.refcnt != run.refcnt)
        report.extentref_refcount_mismatches++;
      if (!it->second.owners.contains(run.owner))
        report.extentref_owner_mismatches++;
    }
  }
  for (const auto& [block, item] : expected) {
    (void)item;
    if (!seen.contains(block)) report.extentref_chain_mismatches++;
  }
}

std::vector<ExtentRefDeltaRecord> ReadExtentDelta(Volume& v) {
  std::vector<ExtentRefDeltaRecord> out;
  for (const auto& record : v.ExtentRefs())
    out.push_back({record.start, record.len, record.owner, record.refcnt,
                   record.kind});
  return out;
}

}  // namespace

SnapshotVerifyReport VerifySnapshotReachability(Container& c,
                                                const CheckpointInfo& cp,
                                                uint32_t fs_index,
                                                const std::string& password) {
  SnapshotVerifyReport report;
  Spaceman sm(c, cp.sb);
  const auto deep = sm.DeepVerify();
  report.bitmap_match = sm.reported_free() == sm.counted_free() &&
                        deep.counted_free == deep.chunk_sum &&
                        deep.mismatched_chunks == 0 && c.block_count() != 0;
  report.fq_main_queued = sm.fq_main_queued();
  const auto queues = sm.VerifyQueues();
  report.queue_match = queues.fq_main_count == report.fq_main_queued;

  std::set<uint64_t> omap, omap_targets, metadata, data;
  std::set<uint64_t> container_metadata, live_reachable;
  std::set<std::tuple<uint64_t, uint64_t, uint64_t>> omap_intervals;
  auto add_omap = [&](uint64_t phys, uint64_t state_xid,
                      std::set<uint64_t>* state_metadata,
                      std::set<uint64_t>* active_targets) {
    size_t active_mappings = 0;
    omap.insert(phys);
    const OmapPhys o = ReadOmapPhys(c, phys);
    BTree tree(c, static_cast<int64_t>(o.tree_oid),
               [](uint64_t oid) { return static_cast<int64_t>(oid); });
    AddTree(omap, tree);
    if (state_metadata) {
      state_metadata->insert(phys);
      AddTree(*state_metadata, tree);
    }
    if (o.snapshot_tree_oid) {
      if (o.snap_count == 0 || o.most_recent_snap == 0 ||
          o.snapshot_tree_oid >= c.block_count() ||
          o.snapshot_tree_oid > static_cast<uint64_t>(INT64_MAX))
        throw std::runtime_error("OMAP snapshot tree physical address invalid");
      const auto snapshot_tree = ReadOmapSnapshotTree(
          c, static_cast<int64_t>(o.snapshot_tree_oid));
      (void)snapshot_tree;
      BTree snapshots(c, static_cast<int64_t>(o.snapshot_tree_oid),
                      [](uint64_t oid) { return static_cast<int64_t>(oid); });
      for (int64_t paddr : snapshots.CollectBlocks()) {
        if (paddr < 0) throw std::runtime_error("negative snapshot-tree paddr");
        const uint64_t p = static_cast<uint64_t>(paddr);
        if (state_metadata && !state_metadata->insert(p).second)
          report.double_allocations++;
      }
    }
    OmapIndex index(c, static_cast<int64_t>(phys));
    std::vector<OmapIndex::Mapping> mappings;
    tree.WalkLeaves([&](std::span<const uint8_t> key,
                        std::span<const uint8_t> val) {
      if (key.size() != sizeof(OmapKey) || val.size() < sizeof(OmapVal))
        throw std::runtime_error("OMAP key/value 크기 오류");
      OmapIndex::Mapping mapping;
      std::memcpy(&mapping.key, key.data(), sizeof mapping.key);
      std::memcpy(&mapping.val, val.data(), sizeof mapping.val);
      mappings.push_back(mapping);
    });
    std::sort(mappings.begin(), mappings.end(), [](const auto& a,
                                                   const auto& b) {
      return a.key.oid != b.key.oid ? a.key.oid < b.key.oid
                                    : a.key.xid < b.key.xid;
    });
    for (size_t i = 1; i < mappings.size(); i++)
      if (mappings[i - 1].key.oid == mappings[i].key.oid &&
          mappings[i - 1].key.xid == mappings[i].key.xid)
        throw std::runtime_error("OMAP에 중복 (oid,xid) 키가 있음");
    for (const auto& mapping : mappings) {
      if (mapping.val.flags & kOmapValDeleted) continue;
      const auto resolved = index.Resolve(mapping.key.oid, mapping.key.xid);
      if (!resolved || static_cast<uint64_t>(*resolved) != mapping.val.paddr)
        throw std::runtime_error("OMAP mapping이 xid 상한으로 resolve되지 않음");
      report.omap_resolutions++;
      if (!mapping.val.size || mapping.val.size % c.block_size())
        throw std::runtime_error("OMAP mapping size가 block 정렬이 아님");
      const uint64_t blocks = mapping.val.size / c.block_size();
      if (mapping.val.paddr >= c.block_count() ||
          blocks > c.block_count() - mapping.val.paddr)
        throw std::runtime_error("OMAP mapping paddr 범위가 컨테이너 밖");
      for (uint64_t i = 0; i < blocks; i++)
        omap_targets.insert(mapping.val.paddr + i);
    }
    for (size_t i = 0; i < mappings.size();) {
      size_t end = i + 1;
      while (end < mappings.size() &&
             mappings[end].key.oid == mappings[i].key.oid)
        ++end;

      size_t candidate = end;
      while (candidate != i &&
             mappings[candidate - 1].key.xid > state_xid)
        --candidate;
      if (candidate == i ||
          (mappings[candidate - 1].val.flags & kOmapValDeleted)) {
        i = end;
        continue;
      }
      const auto& active_entry = mappings[candidate - 1];
      const auto active = index.Resolve(active_entry.key.oid, state_xid);
      if (!active || static_cast<uint64_t>(*active) != active_entry.val.paddr)
        throw std::runtime_error("OMAP active interval resolution 불일치");

      active_mappings++;
      const uint64_t paddr = active_entry.val.paddr;
      omap_intervals.insert({phys, active_entry.key.oid,
                             active_entry.key.xid});
      const uint64_t blocks = active_entry.val.size / c.block_size();
      for (uint64_t k = 0; k < blocks; k++) {
        const uint64_t p = paddr + k;
        if (sm.block_is_free(p)) report.omap_to_free++;
        if (active_targets && !active_targets->insert(p).second)
          report.double_allocations++;
        if (state_metadata) state_metadata->insert(p);
      }
      i = end;
    }
    return active_mappings;
  };
  std::set<uint64_t> container_active_targets;
  if (!add_omap(cp.sb.omap_oid, cp.sb.o.xid, &container_metadata,
                &container_active_targets))
    throw std::runtime_error("컨테이너 OMAP에 활성 매핑이 없음");

  Volume live(c, cp.sb, fs_index);
  Unlock(c, cp.sb, live, password);
  const auto snapshots = live.ListSnapshots();
  report.snapshots = snapshots.size();
  {
    const OmapPhys live_omap = ReadOmapPhys(c, live.sb().omap_oid);
    if ((live_omap.snap_count || live_omap.most_recent_snap) &&
        !live_omap.snapshot_tree_oid)
      throw std::runtime_error("OMAP snapshot counters exist without index tree");
    if (live_omap.snapshot_tree_oid > static_cast<uint64_t>(INT64_MAX))
      throw std::runtime_error("OMAP snapshot tree address overflow");
    const auto index = ReadOmapSnapshotTree(
        c, static_cast<int64_t>(live_omap.snapshot_tree_oid));
    const uint64_t most_recent = snapshots.empty() ? 0 : snapshots.back().xid;
    report.snapshot_index_mismatches +=
        live_omap.snap_count != snapshots.size() ||
        live_omap.most_recent_snap != most_recent ||
        index.entries.size() != snapshots.size();
    const size_t common = std::min(index.entries.size(), snapshots.size());
    for (size_t i = 0; i < common; ++i) {
      if (index.entries[i].first != snapshots[i].xid)
        report.snapshot_index_mismatches++;
    }
  }
  report.live_extentref_root = live.sb().extentref_tree_oid;
  for (const auto& snapshot : snapshots)
    report.snapshot_extentref_roots.push_back(snapshot.extentref_tree_oid);

  auto verify_state = [&](const Volume::SnapshotInfo* snapshot) {
    Volume v(c, cp.sb, fs_index);
    Unlock(c, cp.sb, v, password);
    if (snapshot) v.UseSnapshot(*snapshot);
    v.LoadTree();  // OMAP history and every fs-tree record must resolve.
    std::set<uint64_t> state_metadata, state_data;
    std::set<uint64_t> active_omap_targets;
    state_metadata.insert(static_cast<uint64_t>(v.apsb_paddr()));
    if (!add_omap(v.sb().omap_oid, v.mounted_xid(), &state_metadata,
                  &active_omap_targets))
      throw std::runtime_error("검증 상태에 활성 OMAP 매핑이 없음");

    // 봉인 볼륨의 fs-tree 는 NOHEADER 라 **앵커 없이는 열 수 없다** (체크섬이 없어
    // 해시 사슬이 유일한 검증이다). 스냅샷 시점마다 앵커가 다르므로 Volume 에서 받는다.
    const auto anchor = v.SealedAnchor();
    BTree fs(c, v.fstree_root_paddr(),
             [&](uint64_t oid) {
               auto p = v.ResolveVirtual(oid);
               if (!p) throw std::runtime_error("검증 중 fs-tree oid 해석 실패");
               return *p;
             },
             v.has_vek() ? BTree::Decrypt([&](int64_t p, uint8_t* b) {
               v.DecryptMetaBlock(p, b);
             }) : BTree::Decrypt{},
             anchor ? &*anchor : nullptr);
    AddTree(state_metadata, fs);

    if (v.sb().extentref_tree_oid) {
      BTree er(c, static_cast<int64_t>(v.sb().extentref_tree_oid),
               [](uint64_t oid) { return static_cast<int64_t>(oid); });
      AddTree(state_metadata, er);
    }
    if (v.sb().snap_meta_tree_oid) {
      const bool physical =
          (v.sb().snap_meta_tree_type & kObjStorageMask) == kObjPhysical;
      auto resolve = [&](uint64_t oid) -> int64_t {
        if (physical) return static_cast<int64_t>(oid);
        auto p = v.ResolveVirtual(oid);
        if (!p) throw std::runtime_error("검증 중 snap-meta oid 해석 실패");
        return *p;
      };
      BTree st(c, resolve(v.sb().snap_meta_tree_oid), resolve);
      AddTree(state_metadata, st);
    }

    const uint64_t bs = c.block_size();
    for (const auto& [stream, extents] : v.extents()) {
      (void)stream;
      for (const auto& e : extents) {
        if (e.pbn == 0) continue;
        const uint64_t blocks = (e.len + bs - 1) / bs;
        if (!blocks || e.pbn < 0 || static_cast<uint64_t>(e.pbn) >= c.block_count() ||
            blocks > c.block_count() - static_cast<uint64_t>(e.pbn))
          throw std::runtime_error("파일 extent 물리 범위가 컨테이너 밖");
        for (uint64_t i = 0; i < blocks; i++)
          state_data.insert(static_cast<uint64_t>(e.pbn) + i);
      }
    }
    for (uint64_t p : state_data)
      if (state_metadata.contains(p)) report.double_allocations++;
    if (!snapshot) {
      live_reachable = container_metadata;
      live_reachable.insert(state_metadata.begin(), state_metadata.end());
      live_reachable.insert(state_data.begin(), state_data.end());
      live_reachable.insert(queues.metadata_blocks.begin(),
                            queues.metadata_blocks.end());
    }
    metadata.insert(state_metadata.begin(), state_metadata.end());
    data.insert(state_data.begin(), state_data.end());
    report.states++;
  };

  verify_state(nullptr);
  for (const auto& snapshot : snapshots) verify_state(&snapshot);
  std::vector<ExtentOwnership> ownership;
  for (const auto& snapshot : snapshots) {
    metadata.insert(snapshot.sblock_oid);
    if (snapshot.extentref_tree_oid) metadata.insert(snapshot.extentref_tree_oid);
  }

  std::set<uint64_t> all = omap;
  all.insert(metadata.begin(), metadata.end());
  all.insert(data.begin(), data.end());
  all.insert(queues.metadata_blocks.begin(), queues.metadata_blocks.end());
  for (uint64_t p : all)
    if (sm.block_is_free(p)) report.reachable_free++;
  for (uint64_t p : omap_targets)
    if (sm.block_is_free(p)) report.omap_free_mappings++;
  uint64_t fq_total = 0;
  for (const auto& [start, count] : queues.fq_main_extents) {
    if (fq_total > UINT64_MAX - count || start >= c.block_count() ||
        count > c.block_count() - start)
      throw std::runtime_error("fq[MAIN] reachability 범위 오류");
    fq_total += count;
    for (uint64_t p = start; p < start + count; p++) {
      if (live_reachable.contains(p)) report.fq_main_reachable++;
      else report.fq_main_unreachable++;
    }
  }
  report.fq_reachability_match =
      fq_total == report.fq_main_queued && report.fq_main_reachable == 0 &&
      report.fq_main_unreachable == fq_total;
  report.omap_blocks = omap.size();
  report.omap_mapped_blocks = omap_targets.size();
  report.omap_intervals = omap_intervals.size();
  report.metadata_blocks = metadata.size();
  report.data_blocks = data.size();
  report.spaceman_blocks = queues.metadata_blocks.size();

  for (const auto& snapshot : snapshots) {
    Volume state(c, cp.sb, fs_index);
    Unlock(c, cp.sb, state, password);
    state.UseSnapshot(snapshot);
    state.LoadTree();
    const auto delta = ReadExtentDelta(state);
    report.extentref_records += delta.size();
    ownership = ApplyExtentRefDeltaTree(ownership, delta);
    CompareOwnership(ownership, state, c.block_size(), report);
  }
  live.LoadTree();
  const auto live_delta = ReadExtentDelta(live);
  report.live_extentref_records = live_delta.size();
  report.extentref_records += live_delta.size();
  ownership = ApplyExtentRefDeltaTree(ownership, live_delta);
  CompareOwnership(ownership, live, c.block_size(), report);
  report.extentref_mismatches += report.extentref_owner_mismatches +
                                 report.extentref_refcount_mismatches +
                                 report.extentref_chain_mismatches;
  return report;
}

}  // namespace apfs
