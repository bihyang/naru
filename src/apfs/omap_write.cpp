#include "apfs/omap_write.h"

#include <algorithm>
#include <cstring>
#include <map>
#include <stdexcept>
#include <system_error>

#include "apfs/fletcher.h"

namespace apfs {

namespace {

bool KeyLess(const OmapKey& a, const OmapKey& b) {
  if (a.oid != b.oid) return a.oid < b.oid;
  return a.xid < b.xid;
}
bool KeyEq(const OmapKey& a, const OmapKey& b) {
  return a.oid == b.oid && a.xid == b.xid;
}

}  // namespace

// 고정 KV 노드를 (키, 값바이트) 목록으로 연다. 값 길이는 리프=OmapVal, 내부=8B 자식 paddr.
static bool ParseFixed(const uint8_t* blk, uint32_t bs, BTNodePhys& h,
                       std::vector<std::pair<OmapKey, std::vector<uint8_t>>>& out) {
  std::memcpy(&h, blk, sizeof h);
  if (!(h.flags & kBtnodeFixedKvSize)) return false;
  const size_t toc = sizeof(BTNodePhys) + h.table_space.off;
  const size_t keybase = toc + h.table_space.len;
  const size_t val_end = bs - ((h.flags & kBtnodeRoot) ? sizeof(BTreeInfo) : 0);
  const size_t vlen = (h.flags & kBtnodeLeaf) ? sizeof(OmapVal) : sizeof(uint64_t);
  if (keybase > bs || toc + h.nkeys * sizeof(KVOff) > bs) return false;

  out.clear();
  for (uint32_t i = 0; i < h.nkeys; i++) {
    KVOff e;
    std::memcpy(&e, blk + toc + i * sizeof(KVOff), sizeof e);
    if (keybase + e.k + sizeof(OmapKey) > val_end) return false;
    if (e.v > val_end || e.v < vlen) return false;
    OmapKey k;
    std::memcpy(&k, blk + keybase + e.k, sizeof k);
    const uint8_t* vp = blk + val_end - e.v;
    out.push_back({k, std::vector<uint8_t>(vp, vp + vlen)});
  }
  return true;
}

// 고정 KV 노드의 TOC 크기. **현재 키 수가 아니라 노드 최대 용량 기준으로 잡고 8엔트리
// 단위로 올림한다** — macOS 실측이 그렇고(루트리프 448=112슬롯, 루트내부 576=144슬롯),
// 키 수에 딱 맞추면 fsck가 "invalid btn_table_space"로 거부한다(실제로 걸렸다).
// 고정 KV라 용량이 계산 가능하니 미리 다 잡아 두는 것. 8은 BTREE_TOC_ENTRY_INCREMENT.
// vlen 은 엔트리에서 직접 읽는다 (리프=OmapVal 16B, 내부=자식 paddr 8B) — 플래그와
// 어긋날 여지를 없앤다. Fits()는 플래그 없이 크기만 보므로 이쪽이 안전하다.
static size_t FixedTocLen(uint32_t bs, size_t klen, size_t vlen, bool root) {
  const size_t avail = bs - sizeof(BTNodePhys) - (root ? sizeof(BTreeInfo) : 0);
  const size_t cap = avail / (sizeof(KVOff) + klen + vlen);
  return ((cap + 7) / 8) * 8 * sizeof(KVOff);
}

// 고정 KV 노드를 처음부터 작성한다. 안 들어가면 false.
static bool BuildFixed(uint8_t* buf, uint32_t bs, uint16_t flags, uint16_t level,
                       uint64_t oid, uint64_t xid, uint32_t type, uint32_t subtype,
                       const std::vector<std::pair<OmapKey, std::vector<uint8_t>>>& e,
                       const BTreeInfo* root_info, uint64_t key_count,
                       uint64_t node_count) {
  const size_t n = e.size();
  const size_t vlen = e.empty() ? sizeof(uint64_t) : e.front().second.size();
  const size_t toc_len =
      FixedTocLen(bs, sizeof(OmapKey), vlen, root_info != nullptr);
  const size_t keybase = sizeof(BTNodePhys) + toc_len;
  const size_t val_end = bs - (root_info ? sizeof(BTreeInfo) : 0);
  size_t total_v = 0;
  for (const auto& x : e) total_v += x.second.size();
  if (n * sizeof(KVOff) > toc_len) return false;  // TOC 슬롯 부족
  if (keybase + n * sizeof(OmapKey) > val_end - total_v) return false;

  std::memset(buf, 0, bs);
  size_t voff = 0;
  for (size_t i = 0; i < n; i++) {
    const size_t koff = i * sizeof(OmapKey);
    voff += e[i].second.size();
    std::memcpy(buf + keybase + koff, &e[i].first, sizeof(OmapKey));
    std::memcpy(buf + val_end - voff, e[i].second.data(), e[i].second.size());
    KVOff t{static_cast<uint16_t>(koff), static_cast<uint16_t>(voff)};
    std::memcpy(buf + sizeof(BTNodePhys) + i * sizeof(KVOff), &t, sizeof t);
  }

  BTNodePhys h{};
  h.o.oid = oid;
  h.o.xid = xid;
  h.o.type = type;
  h.o.subtype = subtype;
  h.flags = flags;
  h.level = level;
  h.nkeys = static_cast<uint32_t>(n);
  h.table_space.off = 0;
  h.table_space.len = static_cast<uint16_t>(toc_len);
  h.free_space.off = static_cast<uint16_t>(n * sizeof(OmapKey));
  h.free_space.len = static_cast<uint16_t>((val_end - total_v) -
                                           (keybase + n * sizeof(OmapKey)));
  h.key_free_list.off = kBtoffInvalid;
  h.key_free_list.len = 0;
  h.val_free_list.off = kBtoffInvalid;
  h.val_free_list.len = 0;
  std::memcpy(buf, &h, sizeof h);

  if (root_info) {
    BTreeInfo bi = *root_info;
    bi.key_count = key_count;
    bi.node_count = node_count;
    std::memcpy(buf + val_end, &bi, sizeof bi);
  }
  uint64_t ck = ComputeBlockChecksum(buf, bs);
  std::memcpy(buf, &ck, 8);
  return true;
}

static void ScanNode(Container& c, int64_t paddr, OmapTreeStats& st, int depth) {
  if (depth > 16) throw std::runtime_error("omap 트리 깊이 초과");
  std::vector<uint8_t> blk(c.block_size());
  c.ReadBlock(paddr, blk.data());
  BTNodePhys h;
  std::vector<std::pair<OmapKey, std::vector<uint8_t>>> e;
  if (!ParseFixed(blk.data(), c.block_size(), h, e))
    throw std::runtime_error("omap 노드 파싱 실패");
  st.nodes++;
  st.levels = std::max<uint16_t>(st.levels, h.level + 1);
  if (h.flags & kBtnodeLeaf) {
    st.leaves++;
    st.entries += e.size();
    const bool root = h.flags & kBtnodeRoot;
    const size_t avail =
        c.block_size() - sizeof(BTNodePhys) - (root ? sizeof(BTreeInfo) : 0);
    const size_t cap =
        avail / (sizeof(KVOff) + sizeof(OmapKey) + sizeof(OmapVal));
    st.free_slots += cap > e.size() ? cap - e.size() : 0;
    return;
  }
  for (auto& x : e) {
    uint64_t cp;
    std::memcpy(&cp, x.second.data(), 8);
    ScanNode(c, static_cast<int64_t>(cp), st, depth + 1);
  }
}

OmapTreeStats OmapTreeScan(Container& c, int64_t root_paddr) {
  OmapTreeStats st;
  ScanNode(c, root_paddr, st, 0);
  return st;
}

OmapSnapshotTree ReadOmapSnapshotTree(Container& c, int64_t root_paddr) {
  OmapSnapshotTree out;
  out.root_paddr = root_paddr;
  if (!root_paddr) return out;

  const uint32_t bs = c.block_size();
  std::vector<uint8_t> blk(bs);
  c.ReadBlock(root_paddr, blk.data());
  if (!VerifyBlockChecksum(blk.data(), bs))
    throw std::runtime_error("omap snapshot tree checksum mismatch");
  BTNodePhys h{};
  std::memcpy(&h, blk.data(), sizeof h);
  if ((h.o.type & (kObjStorageMask | kObjTypeMask)) !=
          (kObjPhysical | kObjTypeBtree) ||
      h.o.subtype != kObjTypeOmapSnapshot ||
      h.o.oid != static_cast<uint64_t>(root_paddr) ||
      (h.flags & (kBtnodeRoot | kBtnodeLeaf | kBtnodeFixedKvSize)) !=
          (kBtnodeRoot | kBtnodeLeaf | kBtnodeFixedKvSize) ||
      h.level != 0)
    throw std::system_error(ENOTSUP, std::generic_category(),
                            "unsupported OMAP snapshot tree topology");

  const size_t toc = sizeof(BTNodePhys) + h.table_space.off;
  const size_t keybase = toc + h.table_space.len;
  const size_t val_end = bs - sizeof(BTreeInfo);
  if (toc > val_end || h.table_space.len > val_end - toc ||
      h.table_space.off != 0 ||
      h.nkeys > h.table_space.len / sizeof(KVOff) || keybase > val_end)
    throw std::runtime_error("OMAP snapshot tree layout out of range");
  std::memcpy(&out.info, blk.data() + val_end, sizeof out.info);
  if (out.info.fixed.flags != 0x12 || out.info.fixed.node_size != bs ||
      out.info.fixed.key_size != sizeof(uint64_t) ||
      out.info.fixed.val_size != sizeof(OmapSnapshot) ||
      out.info.longest_key != sizeof(uint64_t) ||
      out.info.longest_val != sizeof(OmapSnapshot) ||
      out.info.key_count != h.nkeys || out.info.node_count != 1)
    throw std::runtime_error("OMAP snapshot tree info mismatch");

  uint64_t previous = 0;
  for (uint32_t i = 0; i < h.nkeys; i++) {
    KVOff e{};
    std::memcpy(&e, blk.data() + toc + i * sizeof e, sizeof e);
    if (e.k == kBtoffInvalid || e.v == kBtoffInvalid ||
        e.k > val_end - keybase || 8 > val_end - keybase - e.k ||
        e.v > val_end || e.v < sizeof(OmapSnapshot))
      throw std::runtime_error("OMAP snapshot record out of range");
    if (e.k != i * sizeof(uint64_t) ||
        e.v != (i + 1) * sizeof(OmapSnapshot))
      throw std::runtime_error("OMAP snapshot record layout mismatch");
    uint64_t xid = 0;
    OmapSnapshot value{};
    std::memcpy(&xid, blk.data() + keybase + e.k, sizeof xid);
    std::memcpy(&value, blk.data() + val_end - e.v, sizeof value);
    if (!xid || (i && xid <= previous))
      throw std::runtime_error("OMAP snapshot keys are not strictly ordered");
    previous = xid;
    out.entries.push_back({xid, value});
  }
  return out;
}

void PreflightOmapSnapshotTreeWrite(uint32_t bs, size_t entry_count) {
  if (!entry_count) return;
  const size_t toc_len =
      FixedTocLen(bs, sizeof(uint64_t), sizeof(OmapSnapshot), true);
  const size_t keybase = sizeof(BTNodePhys) + toc_len;
  const size_t val_end = bs - sizeof(BTreeInfo);
  if (entry_count * sizeof(KVOff) > toc_len ||
      keybase + entry_count * sizeof(uint64_t) >
          val_end - entry_count * sizeof(OmapSnapshot))
    throw std::system_error(ENOTSUP, std::generic_category(),
                            "OMAP snapshot tree root leaf is full");
}

int64_t WriteOmapSnapshotTree(
    Container& c, const OmapSnapshotTree& old_tree,
    const std::vector<std::pair<uint64_t, OmapSnapshot>>& entries,
    uint64_t new_xid, const std::function<int64_t()>& alloc) {
  if (entries.empty()) return 0;
  for (size_t i = 0; i < entries.size(); i++)
    if (!entries[i].first ||
        (i && entries[i - 1].first >= entries[i].first))
      throw std::runtime_error("OMAP snapshot write order invalid");

  const uint32_t bs = c.block_size();
  PreflightOmapSnapshotTreeWrite(bs, entries.size());
  const size_t toc_len =
      FixedTocLen(bs, sizeof(uint64_t), sizeof(OmapSnapshot), true);
  const size_t keybase = sizeof(BTNodePhys) + toc_len;
  const size_t val_end = bs - sizeof(BTreeInfo);

  const int64_t paddr = alloc();
  std::vector<uint8_t> node(bs, 0);
  for (size_t i = 0; i < entries.size(); i++) {
    const uint16_t voff = static_cast<uint16_t>((i + 1) * sizeof(OmapSnapshot));
    const KVOff e{static_cast<uint16_t>(i * sizeof(uint64_t)), voff};
    std::memcpy(node.data() + sizeof(BTNodePhys) + i * sizeof e, &e, sizeof e);
    std::memcpy(node.data() + keybase + i * sizeof(uint64_t),
                &entries[i].first, sizeof(uint64_t));
    std::memcpy(node.data() + val_end - voff, &entries[i].second,
                sizeof(OmapSnapshot));
  }

  BTNodePhys h{};
  h.o.oid = static_cast<uint64_t>(paddr);
  h.o.xid = new_xid;
  h.o.type = kObjTypeBtree | kObjPhysical;
  h.o.subtype = kObjTypeOmapSnapshot;
  h.flags = kBtnodeRoot | kBtnodeLeaf | kBtnodeFixedKvSize;
  h.level = 0;
  h.nkeys = static_cast<uint32_t>(entries.size());
  h.table_space.off = 0;
  h.table_space.len = static_cast<uint16_t>(toc_len);
  h.free_space.off = static_cast<uint16_t>(entries.size() * sizeof(uint64_t));
  h.free_space.len = static_cast<uint16_t>(
      val_end - entries.size() * sizeof(OmapSnapshot) - keybase -
      entries.size() * sizeof(uint64_t));
  h.key_free_list.off = kBtoffInvalid;
  h.val_free_list.off = kBtoffInvalid;
  std::memcpy(node.data(), &h, sizeof h);

  BTreeInfo info = old_tree.info;
  if (!old_tree.root_paddr) {
    info.fixed.flags = 0x12;  // physical | sequential insert
    info.fixed.node_size = bs;
    info.fixed.key_size = sizeof(uint64_t);
    info.fixed.val_size = sizeof(OmapSnapshot);
    info.longest_key = sizeof(uint64_t);
    info.longest_val = sizeof(OmapSnapshot);
  }
  info.key_count = entries.size();
  info.node_count = 1;
  std::memcpy(node.data() + val_end, &info, sizeof info);
  const uint64_t checksum = ComputeBlockChecksum(node.data(), bs);
  std::memcpy(node.data(), &checksum, sizeof checksum);
  c.WriteBlock(paddr, node.data());
  return paddr;
}

bool OmapTreeWriter::Fits(const std::vector<Ent>& e, bool with_info) const {
  std::vector<std::pair<OmapKey, std::vector<uint8_t>>> tmp;
  tmp.reserve(e.size());
  for (const auto& x : e) tmp.push_back({x.k, x.v});
  std::vector<uint8_t> buf(bs_);
  return BuildFixed(buf.data(), bs_, 0, 0, 0, 0, 0, 0, tmp,
                    with_info ? &info_ : nullptr, 0, 0);
}

std::vector<std::vector<OmapTreeWriter::Ent>> OmapTreeWriter::SplitEnts(
    const std::vector<Ent>& e) const {
  for (size_t k = 2; k <= e.size(); k++) {
    const size_t per = (e.size() + k - 1) / k;
    std::vector<std::vector<Ent>> pieces;
    bool ok = true;
    for (size_t s = 0; s < e.size(); s += per) {
      std::vector<Ent> pc(e.begin() + s, e.begin() + std::min(e.size(), s + per));
      if (!Fits(pc, false)) {
        ok = false;
        break;
      }
      pieces.push_back(std::move(pc));
    }
    if (ok && pieces.size() >= 2) return pieces;
  }
  throw std::runtime_error("omap 노드 분할 실패");
}

int64_t OmapTreeWriter::WriteNew(uint16_t flags, uint16_t level, uint32_t type,
                                 const std::vector<Ent>& e, bool with_info) {
  std::vector<std::pair<OmapKey, std::vector<uint8_t>>> tmp;
  tmp.reserve(e.size());
  for (const auto& x : e) tmp.push_back({x.k, x.v});
  const int64_t p = (*alloc_)();
  res_.allocated.push_back(p);
  std::vector<uint8_t> buf(bs_);
  // 물리 오브젝트라 oid는 곧 자기 paddr이다 (fsck가 이걸 본다)
  if (!BuildFixed(buf.data(), bs_, flags, level, static_cast<uint64_t>(p), new_xid_,
                  type, subtype_, tmp, with_info ? &info_ : nullptr, res_.key_count,
                  res_.node_count))
    throw std::runtime_error("omap 노드 작성 실패 (분할 판정이 어긋남)");
  c_->WriteBlock(p, buf.data());
  return p;
}

void OmapTreeWriter::Validate(int64_t paddr, std::vector<Op> ops, int depth) {
  if (depth > 16) throw std::runtime_error("omap 트리 깊이 초과");
  std::vector<uint8_t> blk(bs_);
  c_->ReadBlock(paddr, blk.data());
  BTNodePhys h;
  std::vector<std::pair<OmapKey, std::vector<uint8_t>>> ents;
  if (!ParseFixed(blk.data(), bs_, h, ents))
    throw std::runtime_error("omap 노드 파싱 실패 (고정 KV가 아님)");

  if (h.flags & kBtnodeLeaf) {
    // 리프 안에서의 순서 효과까지 그대로 흉내낸다 (지우고 넣기가 섞일 수 있으므로)
    std::vector<OmapKey> keys;
    for (auto& e : ents) keys.push_back(e.first);
    for (const auto& op : ops) {
      size_t i = 0;
      while (i < keys.size() && KeyLess(keys[i], op.k)) i++;
      const bool hit = i < keys.size() && KeyEq(keys[i], op.k);
      if (op.erase) {
        if (!hit)
          throw std::runtime_error("omap 제거 대상 키 없음 (oid " +
                                   std::to_string(op.k.oid) + ", xid " +
                                   std::to_string(op.k.xid) + ")");
        keys.erase(keys.begin() + i);
      } else {
        if (hit)
          throw std::runtime_error("omap 중복 키 (oid " +
                                   std::to_string(op.k.oid) + ")");
        keys.insert(keys.begin() + i, op.k);
      }
    }
    if (keys.empty()) throw std::runtime_error("omap 리프가 비게 됨 — 병합 미구현");
    return;
  }
  std::map<size_t, std::vector<Op>> byslot;
  for (auto& op : ops) {
    size_t i = 0;
    while (i + 1 < ents.size() && !KeyLess(op.k, ents[i + 1].first)) i++;
    byslot[i].push_back(op);
  }
  for (auto& [i, sub] : byslot) {
    uint64_t cp;
    std::memcpy(&cp, ents[i].second.data(), 8);
    Validate(static_cast<int64_t>(cp), std::move(sub), depth + 1);
  }
}

OmapTreeWriter::SubRes OmapTreeWriter::Descend(int64_t paddr, std::vector<Op> ops,
                                               int depth) {
  if (depth > 16) throw std::runtime_error("omap 트리 깊이 초과");
  std::vector<uint8_t> blk(bs_);
  c_->ReadBlock(paddr, blk.data());
  BTNodePhys h;
  std::vector<std::pair<OmapKey, std::vector<uint8_t>>> raw;
  if (!ParseFixed(blk.data(), bs_, h, raw))
    throw std::runtime_error("omap 노드 파싱 실패 (고정 KV가 아님)");
  std::vector<Ent> ents;
  ents.reserve(raw.size());
  for (auto& r : raw) ents.push_back(Ent{r.first, std::move(r.second)});

  const bool leaf = h.flags & kBtnodeLeaf;
  const bool root = h.flags & kBtnodeRoot;
  res_.levels = std::max<uint16_t>(res_.levels, h.level + 1);
  res_.freed.push_back(paddr);  // 어차피 새 자리로 CoW 된다

  if (leaf) {
    for (const auto& op : ops) {
      size_t i = 0;
      while (i < ents.size() && KeyLess(ents[i].k, op.k)) i++;
      const bool hit = i < ents.size() && KeyEq(ents[i].k, op.k);
      if (op.erase) {
        if (!hit) throw std::runtime_error("omap 제거 대상 키가 없음");
        ents.erase(ents.begin() + i);
        res_.key_count--;
      } else {
        if (hit) throw std::runtime_error("omap 중복 키 추가");
        Ent e;
        e.k = op.k;
        e.v.resize(sizeof(OmapVal));
        std::memcpy(e.v.data(), &op.v, sizeof(OmapVal));
        ents.insert(ents.begin() + i, std::move(e));
        res_.key_count++;
      }
    }
    if (ents.empty())
      throw std::runtime_error("omap 리프가 비었음 — 노드 병합 미구현");
  } else {
    std::map<size_t, std::vector<Op>> byslot;
    for (auto& op : ops) {
      size_t i = 0;
      while (i + 1 < ents.size() && !KeyLess(op.k, ents[i + 1].k)) i++;
      byslot[i].push_back(op);
    }
    for (auto it = byslot.rbegin(); it != byslot.rend(); ++it) {
      const size_t i = it->first;
      uint64_t cp;
      std::memcpy(&cp, ents[i].v.data(), 8);  // 물리 트리: 자식 oid == paddr
      SubRes sr = Descend(static_cast<int64_t>(cp), std::move(it->second), depth + 1);
      ents[i].k = sr.first_key;
      // 물리 트리라 자식이 옮겨가면 부모의 포인터도 반드시 갈아끼워야 한다
      uint64_t ncp = static_cast<uint64_t>(sr.paddr);
      std::memcpy(ents[i].v.data(), &ncp, 8);
      size_t at = i + 1;
      for (auto& s : sr.siblings) {
        Ent e;
        e.k = s.first;
        e.v.assign(8, 0);
        uint64_t np = static_cast<uint64_t>(s.second);
        std::memcpy(e.v.data(), &np, 8);
        ents.insert(ents.begin() + at, std::move(e));
        at++;
      }
    }
  }

  const uint32_t this_type = h.o.type;
  const uint16_t child_flags =
      static_cast<uint16_t>(kBtnodeFixedKvSize | (leaf ? kBtnodeLeaf : 0));

  if (root) {
    if (Fits(ents, true)) {
      const int64_t np = WriteNew(h.flags, h.level, this_type, ents, true);
      return {np, ents.front().k, {}};
    }
    // 루트 분할: 내용을 새 자식 노드들로 내리고 루트는 레벨+1. 루트 paddr은 그대로 두어야
    // omap_phys.tree_oid 를 안 건드린다.
    auto pieces = SplitEnts(ents);
    res_.node_count += pieces.size();
    res_.splits += pieces.size();
    std::vector<Ent> rr;
    for (auto& pc : pieces) {
      const int64_t np = WriteNew(child_flags, h.level, node_type_, pc, false);
      Ent e;
      e.k = pc.front().k;
      e.v.assign(8, 0);
      uint64_t u = static_cast<uint64_t>(np);
      std::memcpy(e.v.data(), &u, 8);
      rr.push_back(std::move(e));
    }
    if (!Fits(rr, true)) throw std::runtime_error("새 omap 루트가 넘침");
    const int64_t nr = WriteNew(static_cast<uint16_t>(kBtnodeRoot | kBtnodeFixedKvSize),
                                static_cast<uint16_t>(h.level + 1), root_type_, rr, true);
    res_.levels = static_cast<uint16_t>(h.level + 2);
    return {nr, rr.front().k, {}};
  }

  if (Fits(ents, false)) {
    const int64_t np = WriteNew(h.flags, h.level, this_type, ents, false);
    return {np, ents.front().k, {}};
  }
  auto pieces = SplitEnts(ents);
  res_.node_count += pieces.size() - 1;
  res_.splits += pieces.size() - 1;
  SubRes out;
  out.paddr = WriteNew(h.flags, h.level, this_type, pieces[0], false);
  out.first_key = pieces[0].front().k;
  for (size_t i = 1; i < pieces.size(); i++) {
    const int64_t np = WriteNew(h.flags, h.level, this_type, pieces[i], false);
    out.siblings.push_back({pieces[i].front().k, np});
  }
  return out;
}

OmapTreeWriter::Result OmapTreeWriter::Apply(
    int64_t root_paddr, const std::vector<std::pair<OmapKey, OmapVal>>& add,
    const std::vector<OmapKey>& remove, const Alloc& alloc) {
  res_ = Result{};
  alloc_ = &alloc;

  std::vector<uint8_t> rb(bs_);
  c_->ReadBlock(root_paddr, rb.data());
  BTNodePhys rh;
  std::memcpy(&rh, rb.data(), sizeof rh);
  if (!(rh.flags & kBtnodeRoot)) throw std::runtime_error("omap 루트가 아님");
  std::memcpy(&info_, rb.data() + bs_ - sizeof(BTreeInfo), sizeof(BTreeInfo));
  root_type_ = rh.o.type;
  node_type_ = (root_type_ & 0xffff0000u) | kObjTypeBtreeNode;
  subtype_ = rh.o.subtype;
  res_.key_count = info_.key_count;
  res_.node_count = info_.node_count;

  // 제거를 먼저, 추가를 나중에 — 같은 자리에서 지우고 넣을 때 중간 넘침을 피한다.
  std::vector<Op> ops;
  for (const auto& k : remove) ops.push_back(Op{k, {}, true});
  for (const auto& a : add) ops.push_back(Op{a.first, a.second, false});

  Validate(root_paddr, ops, 0);  // 한 블록도 쓰기 전에 전부 검사
  res_.new_root_paddr = Descend(root_paddr, std::move(ops), 0).paddr;
  return res_;
}

}  // namespace apfs
