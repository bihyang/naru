#include "apfs/btree.h"

#include <cstring>
#include <stdexcept>

#include "apfs/crypto.h"
#include "apfs/fletcher.h"

namespace apfs {

BTree::BTree(Container& c, int64_t root_paddr, Resolver resolve, Decrypt decrypt,
             const HashedAnchor* anchor)
    : c_(&c), resolve_(std::move(resolve)), decrypt_(std::move(decrypt)),
      root_(root_paddr) {
  if (anchor) {
    hashed_ = true;
    base_oid_ = anchor->root_oid;
    std::memcpy(root_hash_, anchor->root_hash, 32);
  }
  Node root = Load(root_paddr, anchor ? anchor->root_hash : nullptr);
  if (!(root.h.flags & kBtnodeRoot))
    throw std::runtime_error("B-트리 루트에 ROOT 플래그가 없음");
  std::memcpy(&info_, root.buf.data() + root.buf.size() - sizeof(BTreeInfo),
              sizeof(BTreeInfo));
  if (info_.fixed.node_size != c.block_size() || info_.node_count == 0 ||
      info_.node_count > c.block_count() || info_.fixed.key_size > c.block_size() ||
      info_.fixed.val_size > c.block_size())
    throw std::runtime_error("B-트리 정보의 크기/노드 수가 이상함");
  ValidateNodeLayout(root);
}

BTree::Node BTree::Load(int64_t paddr, const uint8_t* want_hash) {
  Node n;
  n.buf.resize(c_->block_size());
  c_->ReadBlock(paddr, n.buf.data());
  if (decrypt_) decrypt_(paddr, n.buf.data());
  std::memcpy(&n.h, n.buf.data(), sizeof n.h);
  if (n.h.flags & kBtnodeNoheader) {
    // 봉인 트리의 노드: ObjPhys 가 0 이라 체크섬·타입 검사가 **불가능**하다. 무결성은
    // 해시 사슬이 대신하므로, 해시 없이 이런 노드를 받으면 아무 검증도 없는 셈이다 —
    // 그래서 앵커 없는 트리에서는 거부한다.
    if (!hashed_)
      throw std::runtime_error("NOHEADER B-트리 노드인데 해시 앵커가 없음 (paddr " +
                               std::to_string(paddr) + ")");
    if (!want_hash)
      throw std::runtime_error("해시드 B-트리 노드에 대조할 해시가 없음 (paddr " +
                               std::to_string(paddr) + ")");
    uint8_t got[32];
    crypto::Sha256(n.buf.data(), n.buf.size(), got);
    if (std::memcmp(got, want_hash, 32) != 0)
      throw std::runtime_error("봉인 트리 해시 불일치 — 노드가 변조/손상됨 (paddr " +
                               std::to_string(paddr) + ")");
    return n;
  }
  if (!VerifyBlockChecksum(n.buf.data(), n.buf.size()))
    throw std::runtime_error("B-트리 노드 체크섬 불일치 (paddr " +
                             std::to_string(paddr) + ")");
  uint32_t t = n.h.o.type & kObjTypeMask;
  if (t != kObjTypeBtree && t != kObjTypeBtreeNode)
    throw std::runtime_error("B-트리 노드가 아님 (paddr " +
                             std::to_string(paddr) + ")");
  if ((n.h.flags & kBtnodeHashed) && !hashed_)
    throw std::runtime_error("해시드 B-트리인데 앵커가 없음 — 봉인 볼륨 경로로 열 것");
  return n;
}

// 논리프 값 → 자식 물리 주소. 해시드 트리는 값이 {상대 oid 8B, SHA-256 32B} 이고
// 자식 oid 가 **루트 oid 기준 상대값**이다 (실측: root_oid 66491 + rel 3465 = 자식).
int64_t BTree::ChildPaddr(std::span<const uint8_t> val, const uint8_t** want_hash) {
  *want_hash = nullptr;
  if (val.size() < 8) throw std::runtime_error("논리프 값이 8바이트 미만");
  uint64_t child_oid;
  std::memcpy(&child_oid, val.data(), 8);
  if (hashed_) {
    if (val.size() < 40)
      throw std::runtime_error("해시드 논리프 값이 40바이트 미만");
    *want_hash = val.data() + 8;
    child_oid += base_oid_;
  }
  return resolve_(child_oid);
}

void BTree::ValidateNodeLayout(const Node& n) const {
  const size_t data_base = sizeof(BTNodePhys);
  const size_t footer = (n.h.flags & kBtnodeRoot) ? sizeof(BTreeInfo) : 0;
  const size_t ent = (n.h.flags & kBtnodeFixedKvSize) ? sizeof(KVOff)
                                                       : sizeof(KVLoc);
  if (footer > n.buf.size() || n.h.table_space.off > n.buf.size() - data_base)
    throw std::runtime_error("B-트리 TOC 오프셋이 범위 밖");
  const size_t toc_off = data_base + n.h.table_space.off;
  if (toc_off > n.buf.size() - footer ||
      n.h.table_space.len > n.buf.size() - footer - toc_off ||
      n.h.nkeys > n.h.table_space.len / ent)
    throw std::runtime_error("B-트리 레코드 수/TOC 길이가 범위 밖");
}

bool BTree::Slot(const Node& n, uint32_t i, std::span<const uint8_t>& key,
                 std::span<const uint8_t>& val) {
  if (i >= n.h.nkeys) throw std::runtime_error("B-트리 슬롯 인덱스 범위 밖");
  const size_t data_base = sizeof(BTNodePhys);  // 56
  const size_t toc_off = data_base + n.h.table_space.off;
  const size_t key_base = toc_off + n.h.table_space.len;
  const size_t val_end =
      n.buf.size() - ((n.h.flags & kBtnodeRoot) ? sizeof(BTreeInfo) : 0);
  const bool leaf = n.h.flags & kBtnodeLeaf;

  size_t koff, klen, voff, vlen;
  if (n.h.flags & kBtnodeFixedKvSize) {
    if (toc_off + (i + 1) * sizeof(KVOff) > n.buf.size())
      throw std::runtime_error("B-트리 TOC 범위 밖");
    KVOff e;
    std::memcpy(&e, n.buf.data() + toc_off + i * sizeof(KVOff), sizeof e);
    if (e.k == kBtoffInvalid || e.v == kBtoffInvalid) return false;
    koff = e.k;
    klen = info_.fixed.key_size;
    voff = e.v;
    vlen = leaf ? info_.fixed.val_size : sizeof(uint64_t);
  } else {
    if (toc_off + (i + 1) * sizeof(KVLoc) > n.buf.size())
      throw std::runtime_error("B-트리 TOC 범위 밖");
    KVLoc e;
    std::memcpy(&e, n.buf.data() + toc_off + i * sizeof(KVLoc), sizeof e);
    if (e.k.off == kBtoffInvalid || e.v.off == kBtoffInvalid) return false;
    koff = e.k.off;
    klen = e.k.len;
    voff = e.v.off;
    vlen = e.v.len;
  }

  if (key_base > val_end || koff > val_end - key_base ||
      klen > val_end - key_base - koff)
    throw std::runtime_error("B-트리 키 범위 밖");
  if (voff > val_end || vlen > voff)
    throw std::runtime_error("B-트리 값 범위 밖");
  key = std::span<const uint8_t>(n.buf.data() + key_base + koff, klen);
  val = std::span<const uint8_t>(n.buf.data() + val_end - voff, vlen);
  return true;
}

void BTree::WalkNode(int64_t paddr, int depth, const Visitor& v,
                     std::unordered_set<int64_t>& seen, const uint8_t* want) {
  if (depth > 32) throw std::runtime_error("B-트리 깊이 초과 (루프?)");
  if (!seen.insert(paddr).second) throw std::runtime_error("B-트리 노드 순환/중복 참조");
  if (seen.size() > info_.node_count) throw std::runtime_error("B-트리 선언 노드 수 초과");
  Node n = Load(paddr, want);
  ValidateNodeLayout(n);
  const bool leaf = n.h.flags & kBtnodeLeaf;
  for (uint32_t i = 0; i < n.h.nkeys; i++) {
    std::span<const uint8_t> key, val;
    if (!Slot(n, i, key, val)) continue;
    if (leaf) {
      v(key, val);
    } else {
      const uint8_t* want = nullptr;
      const int64_t child = ChildPaddr(val, &want);
      WalkNode(child, depth + 1, v, seen, want);
    }
  }
}

void BTree::WalkLeaves(const Visitor& v) {
  std::unordered_set<int64_t> seen;
  WalkNode(root_, 0, v, seen, hashed_ ? root_hash_ : nullptr);
}

bool BTree::WalkNodeLoc(int64_t paddr, int depth, const LocVisitor& v,
                        std::unordered_set<int64_t>& seen, const uint8_t* want) {
  if (depth > 32) throw std::runtime_error("B-트리 깊이 초과 (루프?)");
  if (!seen.insert(paddr).second) throw std::runtime_error("B-트리 노드 순환/중복 참조");
  if (seen.size() > info_.node_count) throw std::runtime_error("B-트리 선언 노드 수 초과");
  Node n = Load(paddr, want);
  ValidateNodeLayout(n);
  const bool leaf = n.h.flags & kBtnodeLeaf;
  for (uint32_t i = 0; i < n.h.nkeys; i++) {
    std::span<const uint8_t> key, val;
    if (!Slot(n, i, key, val)) continue;
    if (leaf) {
      size_t off = static_cast<size_t>(val.data() - n.buf.data());
      if (v(key, val, paddr, off)) return true;
    } else {
      const uint8_t* want = nullptr;
      const int64_t child = ChildPaddr(val, &want);
      if (WalkNodeLoc(child, depth + 1, v, seen, want)) return true;
    }
  }
  return false;
}

bool BTree::WalkLeavesLoc(const LocVisitor& v) {
  std::unordered_set<int64_t> seen;
  return WalkNodeLoc(root_, 0, v, seen, hashed_ ? root_hash_ : nullptr);
}

void BTree::CollectNodeBlocks(int64_t paddr, int depth,
                              std::unordered_set<int64_t>& seen,
                              std::vector<int64_t>& out, const uint8_t* want) {
  if (depth > 32) throw std::runtime_error("B-트리 깊이 초과 (루프?)");
  if (!seen.insert(paddr).second)
    throw std::runtime_error("B-트리 노드 순환/중복 참조");
  if (seen.size() > info_.node_count)
    throw std::runtime_error("B-트리 선언 노드 수 초과");
  Node n = Load(paddr, want);
  ValidateNodeLayout(n);
  out.push_back(paddr);
  if (n.h.flags & kBtnodeLeaf) return;
  for (uint32_t i = 0; i < n.h.nkeys; i++) {
    std::span<const uint8_t> key, val;
    if (!Slot(n, i, key, val)) continue;
    const uint8_t* w = nullptr;
    const int64_t child = ChildPaddr(val, &w);
    CollectNodeBlocks(child, depth + 1, seen, out, w);
  }
}

bool BTree::Find(std::span<const uint8_t> key, const KeyLess& less,
                 const Visitor& v) {
  int64_t paddr = root_;
  std::vector<uint8_t> want;  // 해시드 트리에서 다음 노드에 대조할 해시
  if (hashed_) want.assign(root_hash_, root_hash_ + 32);
  for (int depth = 0; depth <= 32; depth++) {
    Node n = Load(paddr, want.empty() ? nullptr : want.data());
    ValidateNodeLayout(n);
    std::span<const uint8_t> k, val;
    if (n.h.flags & kBtnodeLeaf) {
      for (uint32_t i = 0; i < n.h.nkeys; i++) {
        if (!Slot(n, i, k, val)) continue;
        if (less(key, k)) return false;   // 지나쳤다 — 없는 키다
        if (less(k, key)) continue;
        v(k, val);
        return true;
      }
      return false;
    }
    // 찾는 키보다 크지 않은 **마지막** 자식으로 내려간다.
    uint32_t pick = 0;
    bool picked = false;
    for (uint32_t i = 0; i < n.h.nkeys; i++) {
      if (!Slot(n, i, k, val)) continue;
      if (less(key, k)) break;
      pick = i;
      picked = true;
    }
    if (!picked) return false;  // 트리의 첫 키보다 작다
    if (!Slot(n, pick, k, val)) return false;
    const uint8_t* wh = nullptr;
    const int64_t next = ChildPaddr(val, &wh);
    want.assign(wh ? wh : nullptr, wh ? wh + 32 : nullptr);
    paddr = next;
  }
  throw std::runtime_error("B-트리 하강이 너무 깊다 (순환 의심)");
}

std::vector<int64_t> BTree::CollectBlocks() {
  std::unordered_set<int64_t> seen;
  std::vector<int64_t> out;
  CollectNodeBlocks(root_, 0, seen, out, hashed_ ? root_hash_ : nullptr);
  return out;
}

}  // namespace apfs
