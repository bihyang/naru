#include "apfs/btree_edit.h"

#include <cstring>

#include "apfs/fletcher.h"

namespace apfs {

bool ParseVarKvNode(const uint8_t* block, uint32_t bs, BTNodePhys& h,
                    std::vector<LeafEditor::KV>& out) {
  std::memcpy(&h, block, sizeof h);
  if (h.flags & kBtnodeFixedKvSize) return false;
  const size_t toc = sizeof(BTNodePhys) + h.table_space.off;
  const size_t keybase = toc + h.table_space.len;
  const size_t val_end = bs - ((h.flags & kBtnodeRoot) ? sizeof(BTreeInfo) : 0);
  if (keybase > bs || toc + h.nkeys * sizeof(KVLoc) > bs) return false;

  out.clear();
  for (uint32_t i = 0; i < h.nkeys; i++) {
    KVLoc e;
    std::memcpy(&e, block + toc + i * sizeof(KVLoc), sizeof e);
    if (e.k.off == kBtoffInvalid || e.v.off == kBtoffInvalid) continue;
    if (keybase + e.k.off + e.k.len > val_end) return false;
    if (e.v.off > val_end || e.v.len > e.v.off) return false;
    const uint8_t* kp = block + keybase + e.k.off;
    const uint8_t* vp = block + val_end - e.v.off;
    out.push_back(LeafEditor::KV{std::vector<uint8_t>(kp, kp + e.k.len),
                                 std::vector<uint8_t>(vp, vp + e.v.len)});
  }
  return true;
}

LeafEditor::LeafEditor(uint8_t* block, uint32_t block_size)
    : b_(block), bs_(block_size) {
  std::memcpy(&h_, b_, sizeof h_);
  const uint16_t kRootLeaf = kBtnodeRoot | kBtnodeLeaf;
  if ((h_.flags & kRootLeaf) != kRootLeaf) return;
  if (h_.flags & kBtnodeFixedKvSize) return;

  toc_ = sizeof(BTNodePhys) + h_.table_space.off;
  keybase_ = toc_ + h_.table_space.len;
  val_end_ = bs_ - sizeof(BTreeInfo);  // ROOT 노드
  BTNodePhys tmp;
  ok_ = ParseVarKvNode(b_, bs_, tmp, recs_);
}

bool LeafEditor::Rebuild() {
  if (!ok_) return false;
  const size_t n = recs_.size();
  if (n * sizeof(KVLoc) > h_.table_space.len) return false;  // TOC 초과 → 분할 필요

  size_t total_k = 0, total_v = 0;
  for (const auto& r : recs_) {
    total_k += r.key.size();
    total_v += r.val.size();
  }
  // 키는 keybase_ 부터 위로, 값은 val_end_ 부터 아래로. 겹치면 실패.
  // ⚠️ 뺄셈으로 쓰면 안 된다. total_v 가 val_end_ 를 넘는 순간 size_t 가 되감겨
  // 거대한 수가 되고 검사가 통과해 버린다 — 그러면 free_space.len 이 음수로 계산돼
  // uint16 으로 접힌 노드가 나온다(fsck: `invalid btn_free_space (138, 64997)`).
  // 3800바이트짜리 확장 속성을 넣다가 실제로 여기까지 갔다.
  if (keybase_ + total_k + total_v > val_end_) return false;

  // TOC 영역과 키/값 영역을 0으로 밀고 새로 배치
  std::memset(b_ + toc_, 0, keybase_ - toc_);
  std::memset(b_ + keybase_, 0, val_end_ - keybase_);

  size_t koff = 0, voff = 0;  // koff: keybase_ 기준, voff: val_end_ 기준(역방향 누적)
  for (size_t i = 0; i < n; i++) {
    const KV& r = recs_[i];
    std::memcpy(b_ + keybase_ + koff, r.key.data(), r.key.size());
    voff += r.val.size();
    std::memcpy(b_ + val_end_ - voff, r.val.data(), r.val.size());
    KVLoc e;
    e.k.off = static_cast<uint16_t>(koff);
    e.k.len = static_cast<uint16_t>(r.key.size());
    e.v.off = static_cast<uint16_t>(voff);
    e.v.len = static_cast<uint16_t>(r.val.size());
    std::memcpy(b_ + toc_ + i * sizeof(KVLoc), &e, sizeof e);
    koff += r.key.size();
  }

  h_.nkeys = static_cast<uint32_t>(n);
  h_.free_space.off = static_cast<uint16_t>(total_k);
  h_.free_space.len =
      static_cast<uint16_t>((val_end_ - total_v) - (keybase_ + total_k));
  h_.key_free_list.off = kBtoffInvalid;
  h_.key_free_list.len = 0;
  h_.val_free_list.off = kBtoffInvalid;
  h_.val_free_list.len = 0;
  std::memcpy(b_, &h_, sizeof h_);

  // 단일 노드 트리: btree_info.key_count == 노드 nkeys, node_count==1
  BTreeInfo bi;
  std::memcpy(&bi, b_ + val_end_, sizeof bi);
  bi.key_count = n;
  bi.node_count = 1;
  std::memcpy(b_ + val_end_, &bi, sizeof bi);

  uint64_t ck = ComputeBlockChecksum(b_, bs_);
  std::memcpy(b_, &ck, 8);
  return true;
}

bool BuildVarKvNode(uint8_t* buf, uint32_t bs, uint16_t flags, uint16_t level,
                    uint64_t oid, uint64_t xid, uint32_t type, uint32_t subtype,
                    const std::vector<LeafEditor::KV>& recs,
                    const BTreeInfo* root_info, uint64_t key_count,
                    uint64_t node_count) {
  std::memset(buf, 0, bs);
  const size_t n = recs.size();
  const size_t data_base = sizeof(BTNodePhys);          // 56
  // TOC 는 레코드 수에 딱 맞춰도 되지만 **0이면 안 된다** — fsck 가
  // "invalid btn_table_space.len (0)" 로 거부한다(빈 트리에서 실측).
  // 최소 한 증분(BTREE_TOC_ENTRY_INCREMENT=8 엔트리)은 잡아 준다.
  constexpr size_t kTocIncrement = 8;
  const size_t toc_len =
      (n ? n : kTocIncrement) * sizeof(KVLoc);
  const size_t keybase = data_base + toc_len;
  const size_t val_end = bs - (root_info ? sizeof(BTreeInfo) : 0);

  size_t total_k = 0, total_v = 0;
  for (const auto& r : recs) {
    total_k += r.key.size();
    total_v += r.val.size();
  }
  if (keybase + total_k + total_v > val_end) return false;  // 되감김 주의 (위 참고)

  size_t koff = 0, voff = 0;
  for (size_t i = 0; i < n; i++) {
    const auto& r = recs[i];
    std::memcpy(buf + keybase + koff, r.key.data(), r.key.size());
    voff += r.val.size();
    std::memcpy(buf + val_end - voff, r.val.data(), r.val.size());
    KVLoc e;
    e.k.off = static_cast<uint16_t>(koff);
    e.k.len = static_cast<uint16_t>(r.key.size());
    e.v.off = static_cast<uint16_t>(voff);
    e.v.len = static_cast<uint16_t>(r.val.size());
    std::memcpy(buf + data_base + i * sizeof(KVLoc), &e, sizeof e);
    koff += r.key.size();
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
  h.free_space.off = static_cast<uint16_t>(total_k);
  h.free_space.len =
      static_cast<uint16_t>((val_end - total_v) - (keybase + total_k));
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

}  // namespace apfs
