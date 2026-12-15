#include "apfs/spaceman.h"

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <system_error>
#include <utility>
#include <stdexcept>

#include "apfs/btree.h"
#include "apfs/fletcher.h"

namespace apfs {

namespace {

[[noreturn]] void ThrowMainFqReservationError() {
  throw std::system_error(ENOTSUP, std::generic_category(),
                           "fq[MAIN] exact pending reservation changed");
}

}  // namespace

// 청크 비트맵을 필요할 때만 올린다. 비트맵 블록이 없는 청크(bitmap_addr==0)는
// free_count 로 전부-여유/전부-사용중이 정해지므로 I/O 없이 합성한다.
const std::vector<uint8_t>& Spaceman::ChunkBitmap(uint32_t ci) {
  auto& bm = bm_[ci];
  if (!bm.empty()) return bm;
  const uint32_t bs = c_->block_size();
  const Chunk& ch = chunks_[ci];
  bm.assign(bs, 0);
  if (ch.bitmap_addr != 0) {
    c_->ReadBlock(ch.bitmap_addr, bm.data());
  } else if (ch.free_count == 0) {
    std::fill(bm.begin(), bm.end(), 0xFF);  // 비트맵 없이 전부 사용중
  }
  // 청크 범위를 넘는 꼬리 비트는 사용중으로 (할당 대상이 아니다)
  for (uint32_t b = ch.count; b < bs * 8; b++)
    bm[b >> 3] |= static_cast<uint8_t>(1u << (b & 7));
  if (!chunks_[ci].dirty) {
    clean_lru_.push_back(ci);
    while (clean_lru_.size() > kMaxCleanChunks) {
      const uint32_t old = clean_lru_.front();
      clean_lru_.erase(clean_lru_.begin());
      if (!chunks_[old].dirty) bm_[old].clear();  // 더러운 건 커밋에 필요하다
    }
  }
  return bm;
}

std::vector<uint8_t>& Spaceman::ChunkBitmapMut(uint32_t ci) {
  ChunkBitmap(ci);  // 적재 보장
  return bm_[ci];
}

bool Spaceman::Used(uint64_t blk) {
  const uint32_t ci = ChunkOf(blk);
  const uint64_t off = blk - chunks_[ci].start;
  const auto& bm = ChunkBitmap(ci);
  return bm[off >> 3] & (1u << (off & 7));
}

void Spaceman::SetUsed(uint64_t blk, bool used) {
  const uint32_t ci = ChunkOf(blk);
  const uint64_t off = blk - chunks_[ci].start;
  auto& bm = ChunkBitmapMut(ci);
  uint8_t& byte = bm[off >> 3];
  const uint8_t mask = static_cast<uint8_t>(1u << (off & 7));
  if (used)
    byte |= mask;
  else
    byte &= ~mask;
}

// 장치 하나(main 또는 tier2)의 cib/cab/청크를 읽는다. 둘의 형식은 같다 — 다른 것은
// **색인 공간**뿐이다. 청크 addr 은 그 장치 안의 색인이라 tier2 표시자를 달고 있지
// 않고, 비트맵 블록은 두 장치 것이 모두 main 에 산다(실측). 그래서 이 함수가 읽는
// 블록 주소는 언제나 main 주소다.
Spaceman::DeviceState Spaceman::LoadDevice(const SpacemanPhys& sm, int which) {
  const uint32_t bs = c_->block_size();
  DeviceState st;
  st.dev = sm.dev[which];
  const SpacemanDevice& dev = st.dev;
  // cib 주소 목록을 만든다. 작은 컨테이너는 spaceman 블록에 주소가 바로 있고,
  // 큰 컨테이너는 **CAB 한 겹**을 거친다 (20TB 실측: cab 3개 → cib 1301개).
  struct CibRef {
    int64_t paddr;
    int cab_index;
    size_t entry_off;
  };
  std::vector<CibRef> cib_refs;
  const uint64_t addr_count = dev.cab_count ? dev.cab_count : dev.cib_count;
  if (dev.addr_offset > bs || addr_count > (bs - dev.addr_offset) / sizeof(int64_t))
    throw std::runtime_error("spaceman cib/cab 주소 배열이 범위 밖");
  const uint8_t* addrs = sm_block_.data() + dev.addr_offset;
  if (dev.cab_count == 0) {
    for (uint32_t i = 0; i < dev.cib_count; i++) {
      int64_t a;
      std::memcpy(&a, addrs + i * sizeof(int64_t), sizeof a);
      cib_refs.push_back({a, -1, dev.addr_offset + i * sizeof(int64_t)});
    }
  } else {
    for (uint32_t i = 0; i < dev.cab_count; i++) {
      int64_t ca;
      std::memcpy(&ca, addrs + i * sizeof(int64_t), sizeof ca);
      Cab cab{ca, std::vector<uint8_t>(bs), false, 0};
      c_->ReadBlock(ca, cab.block.data());
      if (!VerifyBlockChecksum(cab.block.data(), bs))
        throw std::runtime_error("CAB 블록 체크섬 불일치");
      ChunkInfoBlock h;
      std::memcpy(&h, cab.block.data(), sizeof h);
      for (uint32_t j = 0; j < h.chunk_info_count; j++) {
        const size_t off = sizeof(ChunkInfoBlock) + j * sizeof(int64_t);
        if (off + sizeof(int64_t) > bs) break;
        int64_t a;
        std::memcpy(&a, cab.block.data() + off, sizeof a);
        cib_refs.push_back({a, static_cast<int>(i), off});
      }
      st.cabs.push_back(std::move(cab));
    }
  }
  if (cib_refs.size() != dev.cib_count)
    throw std::runtime_error("cib 수 불일치 (CAB 순회 누락?)");

  uint64_t chunks_seen = 0;
  for (uint32_t i = 0; i < dev.cib_count; i++) {
    const int64_t cib_addr = cib_refs[i].paddr;
    Cib cib{cib_addr, std::vector<uint8_t>(bs), false, 0,
            cib_refs[i].cab_index, cib_refs[i].entry_off};
    c_->ReadBlock(cib_addr, cib.block.data());
    if (!VerifyBlockChecksum(cib.block.data(), bs))
      throw std::runtime_error("chunk-info 블록 체크섬 불일치");
    ChunkInfoBlock cibh;
    std::memcpy(&cibh, cib.block.data(), sizeof cibh);
    size_t off = sizeof(ChunkInfoBlock);
    for (uint32_t j = 0; j < cibh.chunk_info_count; j++) {
      if (off + sizeof(ChunkInfo) > bs) break;
      ChunkInfo ci;
      std::memcpy(&ci, cib.block.data() + off, sizeof ci);
      if (!ci.block_count || ci.free_count > ci.block_count ||
          ci.addr >= dev.block_count || ci.block_count > dev.block_count - ci.addr)
        throw std::runtime_error("chunk-info 범위/회계 오류");
      Chunk ch{ci.bitmap_addr, ci.addr,      ci.block_count,
               ci.free_count,  static_cast<int>(i), off, false};
      // 청크는 blocks_per_chunk 간격으로 순서대로 놓인다 — 블록→청크를 나눗셈으로
      // 바로 구하기 위해 그 전제를 여기서 확인한다(예전엔 전 청크를 훑었다).
      if (ch.start != static_cast<uint64_t>(st.chunks.size()) * blocks_per_chunk_)
        throw std::runtime_error("청크 배치가 균일하지 않음 (미지원)");
      st.counted_free += ci.free_count;
      st.chunks.push_back(ch);
      off += sizeof(ChunkInfo);
      chunks_seen++;
    }
    st.cibs.push_back(std::move(cib));
  }
  if (chunks_seen != dev.chunk_count)
    throw std::runtime_error("청크 수 불일치 (cib 순회 누락?)");
  if (st.chunks.empty() || st.chunks.back().start > dev.block_count ||
      st.chunks.back().count != dev.block_count - st.chunks.back().start)
    throw std::runtime_error("청크가 장치 전체를 정확히 덮지 않음");
  return st;
}

Spaceman::Spaceman(Container& c, const NxSuperblock& nx) : c_(&c) {
  checkpoint_xid_ = nx.o.xid;
  auto sm_paddr = c_->ResolveEphemeral(nx, nx.spaceman_oid);
  if (!sm_paddr) throw std::runtime_error("spaceman 임페멀 오브젝트를 못 찾음");
  sm_paddr_ = *sm_paddr;

  const uint32_t bs = c_->block_size();
  sm_block_.resize(bs);
  c_->ReadBlock(sm_paddr_, sm_block_.data());
  if (!VerifyBlockChecksum(sm_block_.data(), bs))
    throw std::runtime_error("spaceman 블록 체크섬 불일치");
  SpacemanPhys sm;
  std::memcpy(&sm, sm_block_.data(), sizeof sm);
  if ((sm.o.type & kObjTypeMask) != kObjTypeSpaceman)
    throw std::runtime_error("spaceman 오브젝트가 아님");
  dev_ = sm.dev[kSdMain];
  nx_ = nx;  // 자식 oid 를 resolve 하려면 트리를 걸을 때도 필요하다
  next_oid_ = nx.next_oid;  // FQ 노드 oid 는 이 공간에서 발급한다
  if (sm.fq[kSfqIp].tree_oid) {
    fq_ip_oid_ = sm.fq[kSfqIp].tree_oid;
    auto fp = c_->ResolveEphemeral(nx, fq_ip_oid_);
    if (!fp) throw std::runtime_error("fq[IP] 트리 임페멀을 못 찾음");
    fq_ip_root_ = *fp;
  }
  fqm_.queued = sm.fq[kSfqMain].count;
  if (sm.fq[kSfqMain].tree_oid) {
    fqm_.oid = sm.fq[kSfqMain].tree_oid;
    auto fp = c_->ResolveEphemeral(nx, fqm_.oid);
    if (!fp) throw std::runtime_error("fq[MAIN] 트리 임페멀을 못 찾음");
    fqm_.root = *fp;
  }
  // Fusion tier2 프리큐. 형식이 같아 같은 기계가 돈다 — 담는 주소만 tier2 다.
  fqt_.index = kSfqTier2;
  fqt_.name = "fq[TIER2]";
  fqt_.tier2 = true;
  if (c_->fusion() && sm.fq[kSfqTier2].tree_oid) {
    fqt_.queued = sm.fq[kSfqTier2].count;
    fqt_.oid = sm.fq[kSfqTier2].tree_oid;
    auto fp = c_->ResolveEphemeral(nx, fqt_.oid);
    if (!fp) throw std::runtime_error("fq[TIER2] 트리 임페멀을 못 찾음");
    fqt_.root = *fp;
  }

  blocks_per_chunk_ = sm.blocks_per_chunk;
  if (!blocks_per_chunk_) throw std::runtime_error("blocks_per_chunk 가 0");

  {
    DeviceState st = LoadDevice(sm, kSdMain);
    cibs_ = std::move(st.cibs);
    cabs_ = std::move(st.cabs);
    chunks_ = std::move(st.chunks);
    counted_free_ = st.counted_free;
  }
  // Fusion: tier2 청크를 **같은 배열 뒤에** 잇는다. 청크의 start 에 tier2 표시자를
  // 달아 두면 Used/SetUsed/ReturnToBitmap 이 주소를 그대로 빼서 쓰므로 안 고쳐도 된다.
  // (실측: tier2 의 cib·비트맵 블록은 **main 에** 산다 — 커밋 경로도 그대로 돈다.)
  if (c_->fusion() && sm.dev[kSdTier2].block_count) {
    tier2_flag_ = FusionTier2Flag(c_->block_size());
    DeviceState st = LoadDevice(sm, kSdTier2);
    dev2_ = st.dev;
    tier2_counted_free_ = st.counted_free;
    tier2_chunk_base_ = static_cast<uint32_t>(chunks_.size());
    const size_t cib_base = cibs_.size();
    const size_t cab_base = cabs_.size();
    for (auto& ch : st.chunks) {
      ch.start |= tier2_flag_;
      ch.cib_index += static_cast<int>(cib_base);
      chunks_.push_back(ch);
    }
    for (auto& cib : st.cibs) {
      if (cib.cab_index >= 0) cib.cab_index += static_cast<int>(cab_base);
      cibs_.push_back(std::move(cib));
    }
    for (auto& cab : st.cabs) cabs_.push_back(std::move(cab));
    bm_.assign(chunks_.size(), {});
  }
  bm_.assign(chunks_.size(), {});
  // counted_free_ 는 청크 free_count 합으로 이미 채웠다 — 비트를 세지 않는다.
  // 비트까지 대조하려면 DeepVerify()(진단 도구 전용).
}

Spaceman::DeepResult Spaceman::DeepVerify() {
  DeepResult r;
  for (uint32_t ci = 0; ci < chunks_.size(); ci++) {
    const Chunk& ch = chunks_[ci];
    r.chunk_sum += ch.free_count;
    uint32_t free_bits = 0;
    const auto& bm = ChunkBitmap(ci);
    for (uint32_t b = 0; b < ch.count; b++)
      if (!(bm[b >> 3] & (1u << (b & 7)))) free_bits++;
    r.counted_free += free_bits;
    if (free_bits != ch.free_count) r.mismatched_chunks++;
  }
  return r;
}

// tier2 장치의 회계를 애플이 적어 둔 수와 대조한다. 우리는 아직 이 장치에 할당·해제를
// 하지 않으므로, 여기서 보는 것은 **우리 모델이 애플의 것과 같은가**뿐이다. 쓰기를 열기
// 전에 이 대조가 맞아야 한다 — 안 맞으면 tier2 를 잘못 세고 있다는 뜻이다.
// 중간 트리 루트를 읽어 항목을 꺼낸다. 실측 형태만 받는다: **단일 리프**(level 0,
// node_count 1) · 고정 KV(키 8B, 값 16B). 다단 트리는 빌더가 없으므로 거부한다 —
// 조용히 반쪽만 고치느니 멈춘다.
void Spaceman::LoadMiddleTree() {
  if (mt_tree_loaded_) return;
  mt_tree_loaded_ = true;
  if (!nx_.fusion_mt_oid) return;
  const uint32_t bs = c_->block_size();
  mt_node_.resize(bs);
  c_->ReadBlock(static_cast<int64_t>(nx_.fusion_mt_oid), mt_node_.data());
  if (!VerifyBlockChecksum(mt_node_.data(), bs))
    throw std::runtime_error("중간 트리 루트 체크섬 불일치 (손상?)");
  BTNodePhys h;
  std::memcpy(&h, mt_node_.data(), sizeof h);
  BTreeInfo bi;
  std::memcpy(&bi, mt_node_.data() + bs - sizeof bi, sizeof bi);
  if (h.level != 0 || bi.node_count != 1 || !(h.flags & kBtnodeFixedKvSize) ||
      bi.fixed.key_size != 8 || bi.fixed.val_size != 16)
    throw std::runtime_error(
        "다단/가변 중간 트리는 아직 미지원 (단일 리프 고정KV 만 다룬다)");
  const size_t toc = sizeof(BTNodePhys) + h.table_space.off;
  const size_t keybase = toc + h.table_space.len;
  const size_t val_end = bs - sizeof(BTreeInfo);
  if (keybase > val_end || toc + h.table_space.len > bs)
    throw std::runtime_error("중간 트리 노드 배치가 이상함");
  for (uint32_t i = 0; i < h.nkeys; i++) {
    KVOff kv;
    std::memcpy(&kv, mt_node_.data() + toc + i * sizeof(KVOff), sizeof kv);
    MtRec r;
    if (keybase + kv.k + 8 > val_end || kv.v < 16 || val_end - kv.v < keybase)
      throw std::runtime_error("중간 트리 항목이 노드 범위를 벗어남");
    std::memcpy(&r.key, mt_node_.data() + keybase + kv.k, 8);
    std::memcpy(&r.lba, mt_node_.data() + val_end - kv.v, 8);
    std::memcpy(&r.len, mt_node_.data() + val_end - kv.v + 8, 4);
    std::memcpy(&r.flags, mt_node_.data() + val_end - kv.v + 12, 4);
    if (!r.len) throw std::runtime_error("중간 트리 항목 길이가 0");
    mt_recs_.push_back(r);
  }
  std::sort(mt_recs_.begin(), mt_recs_.end(),
            [](const MtRec& a, const MtRec& b) { return a.key < b.key; });
}

// tier2 [start, start+count) 를 놓을 때 중간 트리를 함께 손본다. 겹치는 항목은 잘라
// 내고 앞/뒤가 남으면 조각으로 남긴다.
//
// ⚠️**항목이 가리키던 main 블록은 놓지 않는다.** 캐시 사본이니 같이 놓는 게 맞아 보여
// 그렇게 해 봤더니 애플 fsck 가 `underallocation detected on Main device` 로 공간
// 검증을 실패시켰다 — 그 블록들을 **fsck 는 여전히 참조된 것으로 센다**(파일 익스텐트는
// 하나도 거기 없는데도). 놓지 않으면 컨테이너·볼륨 다 통과한다. 누가 그 블록의 임자인지
// 아직 모르므로, 아는 만큼만 하고 남는 건 건드리지 않는다 (2026-08-18 A/B 로 확정).
void Spaceman::TrimMiddleTree(uint64_t start, uint64_t count) {
  if (!nx_.fusion_mt_oid) return;
  LoadMiddleTree();
  const uint64_t s = start, e = start + count;
  std::vector<MtRec> out;
  bool changed = false;
  for (const MtRec& r : mt_recs_) {
    const uint64_t rs = r.key, re = r.key + r.len;
    if (re <= s || e <= rs) {  // 안 겹친다
      out.push_back(r);
      continue;
    }
    changed = true;
    const uint64_t os = std::max(rs, s), oe = std::min(re, e);
    if (rs < os)  // 앞쪽이 남는다
      out.push_back({rs, r.lba, static_cast<uint32_t>(os - rs), r.flags});
    if (oe < re)  // 뒤쪽이 남는다
      out.push_back({oe, r.lba + (oe - rs), static_cast<uint32_t>(re - oe),
                     r.flags});
  }
  if (!changed) return;
  mt_recs_.swap(out);
  mt_dirty_ = true;
}

// 바뀐 트리를 **새 블록**에 다시 짓는다. 물리 오브젝트라 옮기면 oid 가 곧 새 자리다.
void Spaceman::CommitMiddleTree(uint64_t new_xid) {
  if (!mt_dirty_) return;
  const uint32_t bs = c_->block_size();
  BTNodePhys h;
  std::memcpy(&h, mt_node_.data(), sizeof h);
  const size_t toc = sizeof(BTNodePhys) + h.table_space.off;
  const size_t keybase = toc + h.table_space.len;
  const size_t val_end = bs - sizeof(BTreeInfo);
  const size_t n = mt_recs_.size();
  if (n * sizeof(KVOff) > h.table_space.len || keybase + n * 8 + n * 16 > val_end)
    throw std::runtime_error("중간 트리가 한 노드에 안 들어감 (분할 미지원)");

  // 항목을 촘촘히 다시 깐다 — 키는 앞에서, 값은 뒤에서. 프리큐 빌더와 같은 규약이다.
  std::fill(mt_node_.begin() + toc, mt_node_.begin() + val_end, 0);
  for (size_t i = 0; i < n; i++) {
    KVOff kv{static_cast<uint16_t>(i * 8), static_cast<uint16_t>((i + 1) * 16)};
    std::memcpy(mt_node_.data() + toc + i * sizeof(KVOff), &kv, sizeof kv);
    std::memcpy(mt_node_.data() + keybase + kv.k, &mt_recs_[i].key, 8);
    std::memcpy(mt_node_.data() + val_end - kv.v, &mt_recs_[i].lba, 8);
    std::memcpy(mt_node_.data() + val_end - kv.v + 8, &mt_recs_[i].len, 4);
    std::memcpy(mt_node_.data() + val_end - kv.v + 12, &mt_recs_[i].flags, 4);
  }
  h.nkeys = static_cast<uint32_t>(n);
  h.free_space.off = static_cast<uint16_t>(n * 8);
  h.free_space.len = static_cast<uint16_t>(val_end - keybase - n * 8 - n * 16);
  h.key_free_list.off = kBtoffInvalid;
  h.key_free_list.len = 0;
  h.val_free_list.off = kBtoffInvalid;
  h.val_free_list.len = 0;

  const int64_t np = AllocateRun(1);
  if (!np) throw std::runtime_error("중간 트리를 옮길 여유 블록이 없음");
  h.o.oid = static_cast<uint64_t>(np);  // 물리 오브젝트: oid == 자기 paddr
  h.o.xid = new_xid;
  std::memcpy(mt_node_.data(), &h, sizeof h);
  BTreeInfo bi;
  std::memcpy(&bi, mt_node_.data() + bs - sizeof bi, sizeof bi);
  bi.key_count = n;
  bi.node_count = 1;
  std::memcpy(mt_node_.data() + bs - sizeof bi, &bi, sizeof bi);
  const uint64_t ck = ComputeBlockChecksum(mt_node_.data(), bs);
  std::memcpy(mt_node_.data(), &ck, 8);
  c_->WriteBlock(np, mt_node_.data());
  Free(nx_.fusion_mt_oid, 1);  // 옛 자리는 놓는다
  mt_new_oid_ = np;
  mt_dirty_ = false;
}

Spaceman::Tier2FqResult Spaceman::VerifyTier2Fq() {
  Tier2FqResult r;
  if (!fqt_.oid) return r;
  LoadFq(fqt_);
  r.present = true;
  r.reported = fqt_.queued;
  r.records = fqt_.recs.size();
  r.multinode = fqt_.multinode;
  for (const FqRec& x : fqt_.recs) {
    r.walked += x.count;
    if (!r.oldest_xid || x.xid < r.oldest_xid) r.oldest_xid = x.xid;
  }
  return r;
}

Spaceman::Tier2Result Spaceman::VerifyTier2() {
  Tier2Result r;
  if (!c_->fusion()) return r;  // 비Fusion 은 dev[1] 이 전부 0이다
  SpacemanPhys sm;
  std::memcpy(&sm, sm_block_.data(), sizeof sm);
  if (!sm.dev[kSdTier2].block_count) return r;
  const DeviceState st = LoadDevice(sm, kSdTier2);
  r.present = true;
  r.block_count = st.dev.block_count;
  r.reported_free = st.dev.free_count;
  r.chunk_sum = st.counted_free;
  const uint32_t bs = c_->block_size();
  std::vector<uint8_t> bm(bs);
  for (const Chunk& ch : st.chunks) {
    uint32_t free_bits = 0;
    if (!ch.bitmap_addr) {
      // 비트맵이 없는 청크 = 통째로 여유 (main 도 같은 규약이다).
      free_bits = ch.count;
    } else {
      c_->ReadBlock(ch.bitmap_addr, bm.data());
      for (uint32_t b = 0; b < ch.count; b++)
        if (!(bm[b >> 3] & (1u << (b & 7)))) free_bits++;
    }
    r.counted_free += free_bits;
    if (free_bits != ch.free_count) r.mismatched_chunks++;
  }
  return r;
}

Spaceman::QueueVerifyResult Spaceman::VerifyQueues() {
  LoadInternalPool();
  LoadFq(fqm_);
  QueueVerifyResult out;
  auto add = [&](int64_t p) {
    if (p < 0 || static_cast<uint64_t>(p) >= c_->block_count())
      throw std::runtime_error("spaceman 메타 블록 주소가 컨테이너 밖");
    out.metadata_blocks.push_back(static_cast<uint64_t>(p));
  };
  add(sm_paddr_);
  if (fq_ip_oid_) add(fq_ip_root_);
  if (fqm_.oid) add(fqm_.root);
  for (const auto& cab : cabs_) add(cab.paddr);
  for (const auto& cib : cibs_) add(cib.paddr);
  for (const auto& ch : chunks_) if (ch.bitmap_addr) add(ch.bitmap_addr);
  for (uint16_t b : ip_.cur_blocks) add(ip_.bm_base + b);

  SpacemanPhys sm{};
  std::memcpy(&sm, sm_block_.data(), sizeof sm);
  auto verify = [&](const std::vector<FqRec>& recs, const SpacemanFreeQueue& q,
                    bool main) -> uint64_t {
    uint64_t sum = 0, oldest = 0, last_end = 0;
    std::vector<FqRec> by_addr = recs;
    std::sort(by_addr.begin(), by_addr.end(),
              [](const FqRec& a, const FqRec& b) { return a.paddr < b.paddr; });
    for (const FqRec& r : by_addr) {
      if (!r.xid || r.xid > checkpoint_xid_ || !r.count ||
          r.paddr > UINT64_MAX - r.count || (last_end && r.paddr < last_end) ||
          sum > UINT64_MAX - r.count)
        throw std::runtime_error("free-queue xid/범위/중복 오류");
      last_end = r.paddr + r.count;
      sum += r.count;
      if (!oldest || r.xid < oldest) oldest = r.xid;
      for (uint64_t k = 0; k < r.count; k++) {
        if (main) {
          if (r.paddr + k >= dev_.block_count || !Used(r.paddr + k))
            throw std::runtime_error("fq[MAIN] 블록이 bitmap에서 여유로 표시됨");
        } else {
          if (r.paddr + k < static_cast<uint64_t>(ip_.base) ||
              r.paddr + k >= static_cast<uint64_t>(ip_.base) + ip_.block_count)
            throw std::runtime_error("fq[IP] 블록이 internal pool 밖");
          const uint64_t ix = r.paddr + k - static_cast<uint64_t>(ip_.base);
          if (!(ip_.bitmap[ix >> 3] & (1u << (ix & 7))))
            throw std::runtime_error("fq[IP] 블록이 IP bitmap에서 여유로 표시됨");
        }
      }
    }
    if (sum != q.count || oldest != q.oldest_xid)
      throw std::runtime_error("free-queue summary count/oldest_xid 불일치");
    return sum;
  };
  out.fq_ip_count = verify(fq_ip_recs_, sm.fq[kSfqIp], false);
  out.fq_main_count = verify(fqm_.recs, sm.fq[kSfqMain], true);
  for (const FqRec& r : fqm_.recs)
    out.fq_main_extents.push_back({r.paddr, r.count});
  std::sort(out.metadata_blocks.begin(), out.metadata_blocks.end());
  out.metadata_blocks.erase(
      std::unique(out.metadata_blocks.begin(), out.metadata_blocks.end()),
      out.metadata_blocks.end());
  return out;
}

// [from, ...) 이후 첫 여유 구간. 꽉 찬 청크는 I/O 없이 건너뛴다.
bool Spaceman::NextFreeRun(uint64_t from, uint64_t cap, uint64_t* start,
                           uint64_t* len) {
  uint64_t b = from;
  while (b < dev_.block_count) {
    const uint32_t ci = ChunkOf(b);
    const Chunk& ch = chunks_[ci];
    if (ch.free_count == 0) {  // 통째로 사용중 — 읽지 않고 건너뛴다
      b = ch.start + ch.count;
      continue;
    }
    const auto& bm = ChunkBitmap(ci);
    uint64_t off = b - ch.start;
    while (off < ch.count) {
      const uint64_t abs = ch.start + off;
      if ((bm[off >> 3] & (1u << (off & 7))) || FreedThisTxn(abs)) {
        off++;
        continue;
      }
      // 여유 구간 시작 — 청크 경계를 넘어서까지 이어 본다
      *start = abs;
      uint64_t n = 0;
      uint64_t p = abs;
      while (p < dev_.block_count && n < cap) {
        const uint32_t pci = ChunkOf(p);
        const Chunk& pch = chunks_[pci];
        if (pch.free_count == 0) break;
        const auto& pbm = ChunkBitmap(pci);
        const uint64_t poff = p - pch.start;
        if ((pbm[poff >> 3] & (1u << (poff & 7))) || FreedThisTxn(p)) break;
        n++;
        p++;
      }
      *len = n;
      return true;
    }
    b = ch.start + ch.count;
  }
  return false;
}

bool Spaceman::block_is_free(uint64_t paddr) {
  if (paddr >= dev_.block_count) return false;
  return !Used(paddr);
}

std::vector<int64_t> Spaceman::FindFree(uint64_t n) {
  std::vector<int64_t> out;
  uint64_t pos = 0, s = 0, l = 0;
  while (out.size() < n && NextFreeRun(pos, n - out.size(), &s, &l)) {
    for (uint64_t i = 0; i < l && out.size() < n; i++)
      out.push_back(static_cast<int64_t>(s + i));
    pos = s + l;
    if (l == 0) break;
  }
  if (out.size() < n) out.clear();
  return out;
}

void Spaceman::SetOldestSnapshotXid(uint64_t xid) {
  if ((fqm_.preflighted || fqm_.pending_sealed) &&
      xid != oldest_snap_xid_)
    ThrowMainFqReservationError();
  oldest_snap_xid_ = xid;
}

bool Spaceman::UseMainFq() const {
  if (oldest_snap_xid_ != 0 || fqm_.queued != 0 || fqm_.lifecycle)
    return true;
  static const bool forced = [] {
    const char* e = std::getenv("NG_ALWAYS_FQ");
    return e && *e && std::string(e) != "0";
  }();
  return forced;
}

void Spaceman::ReturnToBitmap(uint64_t start, uint64_t count) {
  if (!count) return;
  {
    const uint64_t idx = start & ~tier2_flag_, cap = DevBlocks(start);
    if (idx >= cap || count > cap - idx)
      throw std::runtime_error("해제 범위가 디바이스 밖");
  }
  for (uint64_t b = start; b < start + count; b++) {
    if (!Used(b)) throw std::runtime_error("이미 여유인 블록 해제 시도");
    SetUsed(b, false);
    Chunk& ch = chunks_[ChunkOf(b)];
    ch.free_count++;
    ch.dirty = true;
    cibs_[ch.cib_index].dirty = true;
    if (IsTier2(b)) tier2_counted_free_++; else counted_free_++;
    DevOf(b).free_count++;
  }
}

void Spaceman::Free(uint64_t start, uint64_t count) {
  if (!count) return;
  if (fqm_.pending_sealed) ThrowMainFqReservationError();
  if (IsTier2(start)) {
    // tier2 블록 해제. 비트맵·chunk-info·dev[1].free_count 를 다 고칠 수 있다 —
    // 그것들이 **전부 main 에 살기 때문**이다(실측). 해제분은 fq[2] 에 담고, 다음
    // 트랜잭션에서 회수되어 비트맵으로 돌아간다 (main 큐와 같은 규칙).
    // 중간 트리가 이 구간을 캐시하고 있으면 그 항목을 잘라 내고 사본도 놓는다.
    TrimMiddleTree(start, count);
    const uint64_t idx = start & ~tier2_flag_;
    if (idx >= dev2_.block_count || count > dev2_.block_count - idx)
      throw std::runtime_error("해제 범위가 tier2 디바이스 밖");
    if (!fqt_.oid) {  // 큐가 없는 컨테이너면 예전 규칙대로 비트맵으로 곧장
      for (uint64_t b = start; b < start + count; b++) freed_txn_.insert(b);
      ReturnToBitmap(start, count);
      return;
    }
    LoadFq(fqt_);
    for (uint64_t b = start; b < start + count; b++)
      if (!Used(b)) throw std::runtime_error("이미 여유인 tier2 블록 해제 시도");
    for (const auto& [p, n] : fqt_.pending)
      if (start < p + n && p < start + count)
        throw std::runtime_error("같은 tier2 구간을 두 번 해제");
    for (uint64_t b = start; b < start + count; b++) freed_txn_.insert(b);
    fqt_.pending.push_back({start, count});
    return;
  }
  if (start >= dev_.block_count || count > dev_.block_count - start)
    throw std::runtime_error("해제 범위가 디바이스 밖");
  if (!UseMainFq()) {
    for (uint64_t b = start; b < start + count; b++) freed_txn_.insert(b);
    ReturnToBitmap(start, count);  // 스냅샷 없음 — 여태 검증된 경로 그대로
    return;
  }
  // 큐를 쓴다: 비트는 **사용중인 채로 두고** 레코드만 남긴다. 스냅샷이 아직 이
  // 블록을 보고 있을 수 있어서, 여유로 돌려주면 재할당돼 덮인다.
  LoadFq(fqm_);
  for (uint64_t b = start; b < start + count; b++) {
    if (b >= dev_.block_count) throw std::runtime_error("해제 범위가 디바이스 밖");
    if (!Used(b)) throw std::runtime_error("이미 여유인 블록 해제 시도");
  }
  for (const auto& [p, n] : fqm_.pending) {
    if (start < p + n && p < start + count)
      ThrowMainFqReservationError();
  }
  for (uint64_t b = start; b < start + count; b++) freed_txn_.insert(b);
  fqm_.pending.push_back({start, count});
}

void Spaceman::MarkAllocated(uint64_t b) {
  SetUsed(b, true);
  Chunk& ch = chunks_[ChunkOf(b)];
  ch.free_count--;
  ch.dirty = true;
  cibs_[ch.cib_index].dirty = true;
  if (IsTier2(b)) tier2_counted_free_--; else counted_free_--;
  DevOf(b).free_count--;
}

std::vector<int64_t> Spaceman::Allocate(uint64_t count) {
  std::vector<int64_t> out = FindFree(count);
  if (out.size() < count) return {};
  for (int64_t b : out) MarkAllocated(static_cast<uint64_t>(b));
  return out;
}

std::vector<std::pair<uint64_t, uint64_t>> Spaceman::AllocateRuns(uint64_t count) {
  if (count == 0) return {};
  // ① 연속 하나로 되면 그게 최선이다 (익스텐트 하나로 끝난다).
  if (int64_t s = AllocateRun(count)) return {{static_cast<uint64_t>(s), count}};

  // ② 조각내야 한다. **작은 부스러기부터 주우면 익스텐트가 폭발하므로**(extentref
  // 노드가 터졌다 — 실측) 어느 정도 큰 구간만 먼저 모으고, 그래도 모자라면 아무거나
  // 받는다. 디바이스 전체를 훑지 않고 필요한 만큼 모이면 멈춘다.
  auto gather = [&](uint64_t min_len) {
    std::vector<std::pair<uint64_t, uint64_t>> got;
    uint64_t total = 0, pos = 0, s2 = 0, l2 = 0;
    while (total < count &&
           NextFreeRun(pos, count, &s2, &l2)) {
      if (l2 == 0) break;
      if (l2 >= min_len) {
        got.push_back({s2, l2});
        total += l2;
      }
      pos = s2 + l2;
    }
    return std::make_pair(got, total);
  };
  auto [all, total] = gather(std::max<uint64_t>(1, count / 64));
  if (total < count) {
    auto [all2, total2] = gather(1);
    all = std::move(all2);
    total = total2;
  }
  if (total < count) return {};  // 부족 — 아직 아무것도 안 건드렸다

  std::sort(all.begin(), all.end(),
            [](const auto& x, const auto& y) { return x.second > y.second; });
  std::vector<std::pair<uint64_t, uint64_t>> runs;
  uint64_t got = 0;
  for (const auto& [st, len] : all) {
    if (got >= count) break;
    const uint64_t take = std::min(len, count - got);
    runs.push_back({st, take});
    got += take;
  }
  // 파일 안 순서를 디스크 순서와 맞춰 둔다 (읽기 지역성)
  std::sort(runs.begin(), runs.end());
  for (const auto& [st, len] : runs)
    for (uint64_t i = 0; i < len; i++) MarkAllocated(st + i);
  return runs;
}

int64_t Spaceman::AllocateRun(uint64_t count) {
  // **연속한** 여유 블록 count개. 없으면 0 (호출자가 조각내 담는다).
  if (count == 0) return 0;
  uint64_t pos = 0, s = 0, l = 0;
  while (NextFreeRun(pos, count, &s, &l)) {
    if (l == 0) break;
    if (l >= count) {
      for (uint64_t i = 0; i < count; i++) MarkAllocated(s + i);
      return static_cast<int64_t>(s);
    }
    pos = s + l;
  }
  return 0;  // 그만한 연속 공간 없음
}

void Spaceman::LoadInternalPool() {
  if (ip_.loaded) return;
  const uint32_t bs = c_->block_size();
  SpacemanPhys sm;
  std::memcpy(&sm, sm_block_.data(), sizeof sm);
  ip_.base = sm.ip_base;
  ip_.block_count = sm.ip_block_count;
  ip_.bm_base = sm.ip_bm_base;
  ip_.bm_block_count = sm.ip_bm_block_count;
  ip_.bm_size_in_blocks = sm.ip_bm_size_in_blocks ? sm.ip_bm_size_in_blocks : 1;
  ip_.xid_off = sm.ip_bm_xid_offset;
  ip_.bitmap_off = sm.ip_bitmap_offset;
  ip_.free_next_off = sm.ip_bm_free_next_offset;
  if (!ip_.base || !ip_.block_count || !ip_.bm_base)
    throw std::runtime_error("internal pool 정보가 없음");
  if (ip_.base < 0 || ip_.bm_base < 0 ||
      ip_.block_count > static_cast<uint64_t>(bs) * ip_.bm_size_in_blocks * 8 ||
      static_cast<uint64_t>(ip_.base) >= c_->block_count() ||
      ip_.block_count > c_->block_count() - static_cast<uint64_t>(ip_.base) ||
      static_cast<uint64_t>(ip_.bm_base) >= c_->block_count() ||
      ip_.bm_block_count >
          c_->block_count() - static_cast<uint64_t>(ip_.bm_base))
    throw std::runtime_error("internal pool 범위/bitmap 크기 오류");
  if (ip_.bitmap_off > bs ||
      ip_.bm_size_in_blocks > (bs - ip_.bitmap_off) / sizeof(uint16_t) ||
      ip_.xid_off > bs || sizeof(uint64_t) > bs - ip_.xid_off ||
      ip_.free_next_off > bs ||
      ip_.bm_block_count > (bs - ip_.free_next_off) / sizeof(uint16_t))
    throw std::runtime_error("internal pool spaceman offset 배열이 범위 밖");
  // 현재 비트맵이 올라가 있는 링 블록 목록 (연속이 아니다 — 낱개 배열)
  ip_.cur_blocks.resize(ip_.bm_size_in_blocks);
  for (uint32_t k = 0; k < ip_.bm_size_in_blocks; k++) {
    std::memcpy(&ip_.cur_blocks[k], sm_block_.data() + ip_.bitmap_off + k * 2, 2);
    if (ip_.cur_blocks[k] >= ip_.bm_block_count)
      throw std::runtime_error("IP 비트맵 링 블록 번호가 범위 밖");
  }
  ip_.bitmap.assign(static_cast<size_t>(bs) * ip_.bm_size_in_blocks, 0);
  for (uint32_t k = 0; k < ip_.bm_size_in_blocks; k++)
    c_->ReadBlock(ip_.bm_base + ip_.cur_blocks[k], ip_.bitmap.data() + k * bs);

  // fq[IP] 프리큐 레코드 — 비활성 세대들이 여기 담겨 있다 (비트는 사용중인 채로)
  // fq[MAIN] 과 같은 워커를 쓴다. 다만 여기 paddr 은 내부 풀 인덱스라 디바이스
  // 경계로 자르지 않고, 물리 겹침 검사도 하지 않는다 (단일 노드 시절과 같은 범위).
  if (fq_ip_oid_) {
    fq_ip_node_.resize(bs);
    c_->ReadBlock(fq_ip_root_, fq_ip_node_.data());
    WalkFqTree("fq[IP]", fq_ip_oid_, fq_ip_root_, /*device_bounds=*/false,
               fq_ip_recs_, &fq_ip_multinode_, nullptr);
    // 걸어 온 레코드가 **정말 내부 풀 안**인지 여기서 본다. WalkFqNode 는 fq[IP] 를
    // device_bounds=false 로 보므로 넘침만 걸러 낸다 — 풀 밖 주소도, 풀 크기를 넘는
    // count 도 통과한다. 그 구멍으로 손상된 큐가 그대로 다시 커밋돼 fsck 가
    // "Range in ip free queue tree does not lie in the internal pool" 로 거부하는
    // 볼륨을 만들었다(2026-08-20 실측). 겹침 검사는 fq[MAIN] 과 같은 것을 쓴다 —
    // 겹치면 같은 풀 블록을 두 번 반납하게 된다.
    const uint64_t lo = static_cast<uint64_t>(ip_.base);
    const uint64_t hi = lo + ip_.block_count;
    for (const FqRec& r : fq_ip_recs_)
      if (r.paddr < lo || r.paddr >= hi || r.count > hi - r.paddr)
        throw std::runtime_error(
            "fq[IP] 레코드가 internal pool 밖을 가리킴 (paddr " +
            std::to_string(r.paddr) + " count " + std::to_string(r.count) + ")");
    ValidateFqRecords("fq[IP]", fq_ip_recs_);  // 정렬까지 여기서 한다
  }
  ip_.loaded = true;
}

int64_t Spaceman::AllocFromIp() {
  LoadInternalPool();
  for (;;) {
    for (uint64_t i = 0; i < ip_.block_count; i++) {
      if (ip_.bitmap[i >> 3] & (1u << (i & 7))) continue;  // 1 = 사용중
      ip_.bitmap[i >> 3] |= static_cast<uint8_t>(1u << (i & 7));
      return ip_.base + static_cast<int64_t>(i);
    }
    // 여유 비트가 없다 → 최고령 큐 레코드를 reap 해 그 자리를 재사용한다.
    if (!ReapOldestIpRecord()) return 0;
  }
}

// fq[IP] 최고령 레코드를 회수한다 — 그 블록의 비트를 여유로 되돌리고 레코드를 지운다.
// 반환값은 회수했는가.
//
// **왜 안전한가**: 레코드 xid = 그 블록을 해제한 트랜잭션이다. 즉 그 xid 의 체크포인트는
// 이미 그 블록을 안 가리킨다. 우리가 크래시 뒤 돌아가는 곳은 **가장 최근 체크포인트**
// 하나뿐이고 그건 xid >= 레코드 xid 이므로, 덮어써도 되돌아갈 자리는 온전하다.
// (이번 트랜잭션 해제분은 아직 레코드가 아니라 애초에 후보가 아니다.)
bool Spaceman::ReapOldestIpRecord() {
  if (fq_ip_recs_.empty()) return false;
  const FqRec r = fq_ip_recs_.front();
  fq_ip_recs_.erase(fq_ip_recs_.begin());
  for (uint64_t k = 0; k < r.count; k++) {
    const int64_t p = static_cast<int64_t>(r.paddr) + static_cast<int64_t>(k);
    if (p < ip_.base || p >= ip_.base + static_cast<int64_t>(ip_.block_count))
      throw std::runtime_error("fq[IP] 레코드가 internal pool 밖을 가리킴");
    const uint64_t i = static_cast<uint64_t>(p - ip_.base);
    ip_.bitmap[i >> 3] &= static_cast<uint8_t>(~(1u << (i & 7)));
  }
  return true;
}

void Spaceman::FreeToIp(int64_t paddr) {
  LoadInternalPool();
  if (paddr < ip_.base ||
      paddr >= ip_.base + static_cast<int64_t>(ip_.block_count))
    throw std::runtime_error("spaceman 메타가 internal pool 밖에 있음 (paddr " +
                             std::to_string(paddr) + ")");
  ip_pending_.push_back({paddr, 1});  // 비트는 그대로 — reap 때까지 사용중 유지
}

// fq[IP] 레코드가 루트 노드 하나에 들어가는가.
//
// ⚠️ 칸(TOC) 수만 보면 모자란다. 키는 keybase 에서 위로, 값은 노드 끝에서 아래로 자라
// 가운데서 만난다 — 4K·table_space 576 이면 칸은 144개인데 payload 는 3424 바이트라
// **전부 non-ghost 인 144개는 32바이트가 겹친다.** 칸만 보던 옛 검사는 그 겹침을
// 못 봤다(고스트가 많아 여태 안 터졌을 뿐이다).
bool Spaceman::IpRecordsFitOneNode(const BTNodePhys& h) const {
  const uint32_t bs = c_->block_size();
  const size_t toc = sizeof(BTNodePhys) + h.table_space.off;
  const size_t keybase = toc + h.table_space.len;
  const size_t val_end = bs - ((h.flags & kBtnodeRoot) ? sizeof(BTreeInfo) : 0);
  if (keybase > val_end) return false;
  const size_t slots = h.table_space.len / sizeof(KVOff);
  size_t nonghost = 0;
  for (const FqRec& r : fq_ip_recs_)
    if (r.count != 1) nonghost++;
  return fq_ip_recs_.size() <= slots &&
         fq_ip_recs_.size() * 16 + nonghost * 8 <= val_end - keybase;
}

// fq[IP] 를 **노드 하나 안에 유지**한다 — 쪼개는 대신 회수한다.
//
// ⚠️2026-08-21 정정: 예전엔 "애플이 fq[IP] 예산을 늘 1로 잡는다" 고 적었는데 **틀렸다.**
// `sfq_tree_node_limit` 은 컨테이너 크기를 따라간다(ceil(ip_block_count/1136), 2→3):
// 48MB~32GB 는 1이지만 64GB 는 3, 512GB 는 11이다. 48MB 급 표본 둘로 일반화한 것이다.
//
// 그래도 **한 노드로 유지하는 것 자체는 옳다** — 상한은 상한이지 요구가 아니라서
// 1노드 트리는 어느 크기에서도 합법이다. 실측한 macOS 도 큐를 노드 용량 근처로
// 보내지 않고 34개 안팎에서 평형을 이룬다(16GB · 360 트랜잭션에서 count=99 · nkeys≈35).
// 애플이 허용하는 3칸을 다 쓰려면 fq[IP] 분할이 필요한데, 그건 별도 채점이 붙어야 하는
// 변경이고 아직 그게 필요한 경우(한 트랜잭션이 레코드 142개 초과)를 못 봤다.
//
// 옛 코드는 회수를 "IP 비트맵에 여유 비트가 하나도 없을 때"까지 미뤘다. 풀이 큰
// 디스크(119GB 카드에서 387블록 이상)에서는 그 전에 레코드가 144개를 넘겨 커밋이
// 거부됐고, **거부되면 xid 가 안 올라가 큐도 영영 안 빠져** 볼륨이 통째로 쓰기
// 불능이 됐다(윈도우 실기 2026-08-20). 넘치기 전에 최고령부터 빼면 그 교착이 없다.
void Spaceman::ReapIpToFit(uint64_t new_xid) {
  if (!fq_ip_oid_ || fq_ip_node_.empty()) return;
  BTNodePhys h;
  std::memcpy(&h, fq_ip_node_.data(), sizeof h);
  // 이번 트랜잭션 해제분(xid=new_xid)은 최신 체크포인트가 아직 가리키고 있어 회수
  // 대상이 아니다. 최고령부터, 들어갈 때까지만 뺀다.
  while (!IpRecordsFitOneNode(h) && !fq_ip_recs_.empty() &&
         fq_ip_recs_.front().xid < new_xid) {
    if (!ReapOldestIpRecord()) break;
  }
}

void Spaceman::CommitInternalPool(uint64_t new_xid) {
  if (!ip_.loaded) return;
  const uint32_t bs = c_->block_size();

  // 이번 트랜잭션 해제분을 (xid=new_xid) 레코드로 편입 — 인접 블록은 run 으로 합친다
  // (macOS 가 (cib,비트맵) 쌍을 count=2 한 레코드로 담는 형태와 동일).
  // **비트맵을 링에 쓰기 전에** 한다. 바로 아래 회수가 비트를 되돌리므로, 그 결과가
  // 이번 체크포인트의 비트맵에 실려야 한다.
  std::sort(ip_pending_.begin(), ip_pending_.end());
  for (const auto& [p, n] : ip_pending_) {
    if (!fq_ip_recs_.empty()) {
      FqRec& b = fq_ip_recs_.back();
      if (b.xid == new_xid && b.paddr + b.count == static_cast<uint64_t>(p)) {
        b.count += n;
        continue;
      }
    }
    fq_ip_recs_.push_back({new_xid, static_cast<uint64_t>(p), n});
  }
  ip_pending_.clear();
  ReapIpToFit(new_xid);

  // 자유 슬롯 링에서 새 슬롯을 꺼내고 옛 슬롯을 꼬리에 반납한다.
  uint16_t head, tail;
  std::memcpy(&head, sm_block_.data() + offsetof(SpacemanPhys, ip_bm_free_head), 2);
  std::memcpy(&tail, sm_block_.data() + offsetof(SpacemanPhys, ip_bm_free_tail), 2);
  uint8_t* nx = sm_block_.data() + ip_.free_next_off;
  auto next = [&](uint16_t i) {
    uint16_t v;
    std::memcpy(&v, nx + i * 2, 2);
    return v;
  };
  auto set_next = [&](uint16_t i, uint16_t v) { std::memcpy(nx + i * 2, &v, 2); };

  // 자유 링 블록을 bm_size_in_blocks 개 꺼낸다 (비트맵 한 벌이 그만큼 필요하다).
  std::vector<uint16_t> fresh;
  for (uint32_t k = 0; k < ip_.bm_size_in_blocks; k++) {
    if (head >= ip_.bm_block_count)
      throw std::runtime_error("IP 비트맵 링에 자유 블록이 모자람");
    const uint16_t b = head;
    head = next(b);
    set_next(b, 0xFFFF);  // 사용중 표시
    fresh.push_back(b);
  }
  // 옛 블록들을 꼬리에 잇는다 (다음 트랜잭션부터 재사용 가능)
  for (uint16_t old : ip_.cur_blocks) {
    set_next(tail, old);
    set_next(old, 0xFFFF);
    tail = old;
  }

  for (uint32_t k = 0; k < ip_.bm_size_in_blocks; k++)
    c_->WriteBlock(ip_.bm_base + fresh[k], ip_.bitmap.data() + k * bs);

  std::memcpy(sm_block_.data() + offsetof(SpacemanPhys, ip_bm_free_head), &head, 2);
  std::memcpy(sm_block_.data() + offsetof(SpacemanPhys, ip_bm_free_tail), &tail, 2);
  for (uint32_t k = 0; k < ip_.bm_size_in_blocks; k++)
    std::memcpy(sm_block_.data() + ip_.bitmap_off + k * 2, &fresh[k], 2);
  std::memcpy(sm_block_.data() + ip_.xid_off, &new_xid, 8);
  ip_.cur_blocks = fresh;

  // fq[IP] 트리 루트 재작성 (압축 재배치, 프리리스트 비움 — LeafEditor 와 같은 정석형).
  // ⚠️ table_space 는 최대 용량 기준이라 보존한다 (M3.7 함정).
  if (fq_ip_oid_) {
    BTNodePhys h;
    std::memcpy(&h, fq_ip_node_.data(), sizeof h);
    const size_t toc = sizeof(BTNodePhys) + h.table_space.off;
    const size_t keybase = toc + h.table_space.len;
    const size_t val_end =
        bs - ((h.flags & kBtnodeRoot) ? sizeof(BTreeInfo) : 0);
    // 여기 닿으면 ReapIpToFit 이 이미 회수를 다 해 본 뒤다 — 이번 트랜잭션 해제분
    // 하나만으로 노드가 넘친 경우뿐이라 남는 수가 없다. fail-closed 로 멈춘다.
    if (!IpRecordsFitOneNode(h))
      throw std::runtime_error("fq[IP] 레코드가 노드 용량 초과");
    std::memset(fq_ip_node_.data() + toc, 0, val_end - toc);
    uint16_t nvals = 0;
    for (size_t i = 0; i < fq_ip_recs_.size(); i++) {
      const FqRec& r = fq_ip_recs_[i];
      KVOff e;
      e.k = static_cast<uint16_t>(i * 16);
      std::memcpy(fq_ip_node_.data() + keybase + e.k, &r.xid, 8);
      std::memcpy(fq_ip_node_.data() + keybase + e.k + 8, &r.paddr, 8);
      if (r.count == 1) {
        e.v = kBtoffInvalid;  // 고스트 = count 1 (macOS 형태)
      } else {
        nvals++;
        e.v = static_cast<uint16_t>(nvals * 8);
        std::memcpy(fq_ip_node_.data() + val_end - e.v, &r.count, 8);
      }
      std::memcpy(fq_ip_node_.data() + toc + i * sizeof(KVOff), &e, sizeof e);
    }
    h.nkeys = static_cast<uint32_t>(fq_ip_recs_.size());
    h.free_space.off = static_cast<uint16_t>(fq_ip_recs_.size() * 16);
    h.free_space.len = static_cast<uint16_t>(val_end - keybase -
                                             fq_ip_recs_.size() * 16 - nvals * 8);
    h.key_free_list.off = kBtoffInvalid;
    h.key_free_list.len = 0;
    h.val_free_list.off = kBtoffInvalid;
    h.val_free_list.len = 0;
    std::memcpy(fq_ip_node_.data(), &h, sizeof h);
    if (h.flags & kBtnodeRoot) {
      BTreeInfo bi;
      std::memcpy(&bi, fq_ip_node_.data() + bs - sizeof bi, sizeof bi);
      bi.key_count = fq_ip_recs_.size();
      bi.node_count = 1;
      std::memcpy(fq_ip_node_.data() + bs - sizeof bi, &bi, sizeof bi);
    }
    // 봉인은 SealedFqIpTree 가 xid 와 함께 한다.

    // spaceman_phys 의 fq[IP] 요약 (총 블록 수·최고령 xid)
    SpacemanFreeQueue q;
    const size_t qoff = offsetof(SpacemanPhys, fq) + kSfqIp * sizeof(SpacemanFreeQueue);
    std::memcpy(&q, sm_block_.data() + qoff, sizeof q);
    q.count = 0;
    q.oldest_xid = 0;
    for (const auto& r : fq_ip_recs_) {
      q.count += r.count;
      if (!q.oldest_xid || r.xid < q.oldest_xid) q.oldest_xid = r.xid;
    }
    std::memcpy(sm_block_.data() + qoff, &q, sizeof q);
  }
}

// fq 노드 하나를 처리한다. 리프면 레코드를 모으고, 내부 노드면 자식으로 내려간다.
// 손상 입력 방어(범위·타입 검사)는 단일 노드 시절 것을 그대로 유지한다 — fuzz 가 본다.
void Spaceman::WalkFqNode(const char* who, uint64_t oid, int64_t paddr,
                          int depth, uint64_t& budget, bool device_bounds,
                          std::vector<FqRec>& out,
                          std::vector<uint64_t>* node_oids) {
  const std::string tag = who;
  if (depth > 16) throw std::runtime_error(tag + " 트리가 너무 깊다");
  if (!budget) throw std::runtime_error(tag + " 노드 수가 B-tree info 를 넘음");
  budget--;
  if (node_oids) node_oids->push_back(oid);
  const uint32_t bs = c_->block_size();
  std::vector<uint8_t> node(bs);
  c_->ReadBlock(paddr, node.data());
  if (!VerifyBlockChecksum(node.data(), bs))
    throw std::runtime_error(tag + " 노드 체크섬 불일치");
  BTNodePhys h;
  std::memcpy(&h, node.data(), sizeof h);
  const uint32_t type = h.o.type & kObjTypeMask;
  if ((type != kObjTypeBtree && type != kObjTypeBtreeNode) ||
      h.o.subtype != kObjTypeSpacemanFreeQueue ||
      !(h.flags & kBtnodeFixedKvSize))
    throw std::system_error(ENOTSUP, std::generic_category(),
                            tag + " 트리가 고정KV free-queue 노드가 아님");
  const bool leaf = (h.flags & kBtnodeLeaf) != 0;
  if (leaf != (h.level == 0))
    throw std::runtime_error(tag + " 노드의 leaf 플래그와 level 이 어긋남");
  const size_t toc = sizeof(BTNodePhys) + h.table_space.off;
  const size_t keybase = toc + h.table_space.len;
  const size_t val_end = bs - ((h.flags & kBtnodeRoot) ? sizeof(BTreeInfo) : 0);
  if (h.table_space.off > bs - sizeof(BTNodePhys) || toc > val_end ||
      h.table_space.len > val_end - toc ||
      h.nkeys > h.table_space.len / sizeof(KVOff))
    throw std::runtime_error(tag + " 노드 레이아웃 범위 오류");

  for (uint32_t i = 0; i < h.nkeys; i++) {
    KVOff e;
    std::memcpy(&e, node.data() + toc + i * sizeof(KVOff), sizeof e);
    if (e.k == kBtoffInvalid) continue;
    if (e.k > val_end - keybase || 16 > val_end - keybase - e.k)
      throw std::runtime_error(tag + " 키 범위 오류");
    if (leaf) {
      FqRec r{};
      std::memcpy(&r.xid, node.data() + keybase + e.k, 8);
      std::memcpy(&r.paddr, node.data() + keybase + e.k + 8, 8);
      r.count = 1;  // 고스트(값 없음) = 1 — 버리면 1블록 해제분이 사라진다
      if (e.v != kBtoffInvalid) {
        if (e.v > val_end - keybase || e.v < 8)
          throw std::runtime_error(tag + " 값 범위 오류");
        std::memcpy(&r.count, node.data() + val_end - e.v, 8);
      }
      if (!r.xid || r.xid > checkpoint_xid_ || !r.count)
        throw std::runtime_error(tag + " 레코드 xid/범위 오류");
      // fq[MAIN] 은 디바이스 블록이라 경계로 자르고, fq[IP] 는 내부 풀 인덱스라
      // 넘침만 본다 — 단일 노드 시절의 각자 검사를 그대로 옮겼다.
      // Fusion: tier2 큐의 레코드는 표시자를 달고 있다. 그 장치 크기로 봐야 한다 —
      // main 크기로 재면 멀쩡한 레코드를 손상으로 오해한다.
      const uint64_t idx = r.paddr & ~tier2_flag_;
      const uint64_t cap = DevBlocks(r.paddr);
      if (device_bounds ? (idx >= cap || r.count > cap - idx)
                        : (r.paddr > UINT64_MAX - r.count))
        throw std::runtime_error(tag + " 레코드 범위 오류");
      out.push_back(r);
      continue;
    }
    // 내부 노드: 값이 자식 **oid** 다 (ephemeral 트리라 paddr 이 아니다).
    if (e.v == kBtoffInvalid || e.v > val_end - keybase || e.v < 8)
      throw std::runtime_error(tag + " 내부 노드 자식 값 범위 오류");
    uint64_t child_oid = 0;
    std::memcpy(&child_oid, node.data() + val_end - e.v, 8);
    auto child = c_->ResolveEphemeral(nx_, child_oid);
    if (!child)
      throw std::runtime_error(tag + " 자식 노드 임페멀을 못 찾음");
    WalkFqNode(who, child_oid, *child, depth + 1, budget, device_bounds,
               out, node_oids);
  }
}

// 트리 전체를 걷는다. 루트의 BTreeInfo 로 형식과 노드 예산을 확정한 뒤 하강한다.
void Spaceman::WalkFqTree(const char* who, uint64_t root_oid,
                          int64_t root_paddr, bool device_bounds,
                          std::vector<FqRec>& out, bool* multinode,
                          std::vector<uint64_t>* node_oids) {
  const std::string tag = who;
  const uint32_t bs = c_->block_size();
  std::vector<uint8_t> rootblk(bs);
  c_->ReadBlock(root_paddr, rootblk.data());
  if (!VerifyBlockChecksum(rootblk.data(), bs))
    throw std::runtime_error(tag + " 트리 루트 체크섬 불일치");
  BTNodePhys h;
  std::memcpy(&h, rootblk.data(), sizeof h);
  if (!(h.flags & kBtnodeRoot))
    throw std::runtime_error(tag + " 트리 루트에 ROOT 플래그가 없음");
  BTreeInfo bi{};
  std::memcpy(&bi, rootblk.data() + bs - sizeof bi, sizeof bi);
  if (bi.fixed.node_size != bs || bi.fixed.key_size != 16 ||
      bi.fixed.val_size != 8 || !bi.node_count)
    throw std::runtime_error(tag + " B-tree info 불일치");
  if (multinode) *multinode = h.level > 0 || bi.node_count > 1;
  // 노드 예산으로 순환·과대 트리를 막는다 (손상 입력 방어).
  uint64_t budget = std::min<uint64_t>(bi.node_count, 1u << 20);
  WalkFqNode(who, root_oid, root_paddr, 0, budget, device_bounds, out,
             node_oids);
  if (out.size() != bi.key_count)
    throw std::runtime_error(tag + " 레코드 수가 B-tree info 와 다름: " +
                             std::to_string(out.size()) + " != " +
                             std::to_string(bi.key_count));
}

// 모아 온 레코드의 전역 불변식을 본다: xid 가 체크포인트를 안 넘고, 물리 범위가 안 겹친다.
void Spaceman::ValidateFqRecords(const char* who, std::vector<FqRec>& recs) {
  const std::string tag = who;
  std::sort(recs.begin(), recs.end(), [](const FqRec& a, const FqRec& b) {
    return a.xid != b.xid ? a.xid < b.xid : a.paddr < b.paddr;
  });
  auto by_addr = recs;
  std::sort(by_addr.begin(), by_addr.end(),
            [](const FqRec& a, const FqRec& b) { return a.paddr < b.paddr; });
  uint64_t last_end = 0;
  for (const FqRec& r : by_addr) {
    if (last_end && r.paddr < last_end)
      throw std::runtime_error(tag + " 물리 범위가 겹침");
    last_end = r.paddr + r.count;
  }
}

// 루트 노드 헤더만 읽어 트리 모양을 알려준다 — 단일 리프 검증에 걸리지 않는다.
// 지원 여부를 판정하려면 이걸 봐야 한다. fq_main_queued() 는 블록 수 요약일 뿐이다.
Spaceman::FqShape Spaceman::fq_shape(bool main) {
  FqShape out;
  const uint64_t oid = main ? fqm_.oid : fq_ip_oid_;
  const int64_t root = main ? fqm_.root : fq_ip_root_;
  if (!oid) return out;
  const uint32_t bs = c_->block_size();
  std::vector<uint8_t> blk(bs);
  c_->ReadBlock(root, blk.data());
  if (!VerifyBlockChecksum(blk.data(), bs)) return out;
  BTNodePhys h;
  std::memcpy(&h, blk.data(), sizeof h);
  BTreeInfo bi{};
  if (h.flags & kBtnodeRoot)
    std::memcpy(&bi, blk.data() + bs - sizeof bi, sizeof bi);
  out.present = true;
  out.level = h.level;
  out.nkeys = h.nkeys;
  out.node_count = bi.node_count;
  out.key_count = bi.key_count;
  return out;
}

// fq[MAIN] 은 fq[IP] 와 **노드 형식**이 같다 (임페멀 고정KV, 고스트=count 1).
// 다만 트리 모양의 규격은 다르다 — fq[MAIN] 은 넘치면 쪼개고(BuildFqTree), fq[IP] 는
// sfq_tree_node_limit 이 1이라 쪼개지 않고 회수로 줄인다(ReapIpToFit).
void Spaceman::LoadFq(FqState& q) {
  if (q.loaded || !q.oid) return;
  const uint32_t bs = c_->block_size();
  // 루트 블록은 그대로 들고 있는다 — 단일 노드 재작성(CommitMainFq)이 이 버퍼를 고친다.
  q.node.resize(bs);
  c_->ReadBlock(q.root, q.node.data());
  WalkFqTree(q.name, q.oid, q.root, /*device_bounds=*/true,
             q.recs, &q.multinode, &q.node_oids);
  ValidateFqRecords(q.name, q.recs);
  q.loaded = true;
}

// 체크포인트 맵의 임페멀 매핑 중 **fq[MAIN] 트리 노드가 아닌 것**을 센다.
// 새 맵도 이만큼은 그대로 실어야 하므로, fq[MAIN] 이 쓸 수 있는 칸은 나머지다.
size_t Spaceman::ForeignEphemeralMappings() const {
  if (foreign_eph_counted_) return foreign_eph_;
  const uint32_t bs = c_->block_size();
  const std::set<uint64_t> mine(fqm_.node_oids.begin(),
                                fqm_.node_oids.end());
  size_t n = 0;
  for (uint32_t k = 0; k < nx_.xp_desc_len; k++) {
    const uint32_t i = (nx_.xp_desc_index + k) % nx_.xp_desc_blocks;
    std::vector<uint8_t> b(bs);
    c_->ReadBlock(nx_.xp_desc_base + i, b.data());
    ObjPhys o;
    std::memcpy(&o, b.data(), sizeof o);
    if ((o.type & kObjTypeMask) != kObjTypeCheckpointMap) continue;
    CheckpointMapPhys h;
    std::memcpy(&h, b.data(), sizeof h);
    size_t off = sizeof(CheckpointMapPhys);
    for (uint32_t m = 0; m < h.count; m++) {
      if (off + sizeof(CheckpointMapping) > bs) break;
      CheckpointMapping cm;
      std::memcpy(&cm, b.data() + off, sizeof cm);
      off += sizeof cm;
      if (!mine.count(cm.oid)) n++;
    }
  }
  foreign_eph_ = n;
  foreign_eph_counted_ = true;
  return n;
}

// fq[MAIN] 이 담을 수 있는 최대 레코드 수. 트리 모양만이 아니라 **체크포인트 링 칸수와
// 맵 블록 한 개의 매핑 수**까지 걸린다 — 노드 하나가 매핑 하나를 먹기 때문이다.
// 이걸 안 세면 회수(reap)까지 해 놓고 CommitCheckpointFull 에서 늦게 터진다. 용량 검사가
// 비트맵을 건드리기 전에 fail-closed 하려면 여기서 같이 봐야 한다.
size_t Spaceman::FqCapacityRecords(FqState& q) {
  if (!q.oid) return 0;
  LoadFq(q);
  BTNodePhys h;
  std::memcpy(&h, q.node.data(), sizeof h);
  const uint32_t bs = c_->block_size();
  const size_t toc = sizeof(BTNodePhys) + h.table_space.off;
  const size_t keybase = toc + h.table_space.len;
  const size_t val_end = bs - sizeof(BTreeInfo);
  return MainFqMaxRecords(h.table_space.len / sizeof(KVOff), val_end - keybase);
}

size_t Spaceman::MainFqMaxRecords(size_t root_slots, size_t root_payload) const {
  const uint32_t bs = c_->block_size();
  const size_t single = std::min(root_slots, root_payload / 24);
  // 노드 하나가 임페멀 매핑 하나 = 데이터 링 칸 하나를 먹는다. 체크포인트 맵은 이제
  // 여러 블록으로 나뉘므로 더는 101개에 묶이지 않는다 — 대신 그 맵 블록들이
  // 디스크립터 링에 들어가야 한다 (맵 N장 + 슈퍼블록 1장 ≤ 링).
  const size_t map_capacity =
      (bs - sizeof(CheckpointMapPhys)) / sizeof(CheckpointMapping);
  const size_t desc_room =
      nx_.xp_desc_blocks > 1
          ? (static_cast<size_t>(nx_.xp_desc_blocks) - 1) * map_capacity
          : map_capacity;
  const size_t slots = std::min<size_t>(desc_room, nx_.xp_data_blocks);
  const size_t foreign = ForeignEphemeralMappings();
  if (slots <= foreign + 1) return single;  // 루트 하나가 최선
  const size_t node_budget = slots - foreign;          // 루트 + 리프들
  const size_t per_leaf = (bs - sizeof(BTNodePhys)) / 28;
  const size_t per_root = std::min(root_slots, root_payload / 24);
  if (per_root < 2 || per_leaf < 2) return single;
  // 빌더가 층을 쌓으므로 **트리 모양엔 상한이 없다.** 남은 건 노드 예산뿐이니,
  // 리프 수를 늘려 가며 필요한 총 노드 수가 예산에 들어가는 최대치를 찾는다.
  auto nodes_for = [&](size_t leaves) {
    size_t total = leaves, layer = leaves;
    while (layer > per_root) {
      layer = (layer + per_leaf - 1) / per_leaf;
      total += layer;
    }
    return total + 1;  // 루트
  };
  size_t lo = 1, hi = node_budget;   // 리프는 노드 예산을 못 넘는다
  while (lo < hi) {
    const size_t mid = lo + (hi - lo + 1) / 2;
    if (nodes_for(mid) <= node_budget) lo = mid; else hi = mid - 1;
  }
  return std::max(single, per_leaf * lo);
}

Spaceman::MainFqReservation Spaceman::BuildMainFqReservation(
    const FqState& q, uint64_t horizon) const {
  MainFqReservation out;
  out.pending = q.pending;
  out.horizon = horizon;
  std::sort(out.pending.begin(), out.pending.end());
  std::vector<std::pair<uint64_t, uint64_t>> normalized;
  uint64_t last_end = 0;
  for (const auto& [p, n] : out.pending) {
    // tier2 대기분은 표시자를 달고 있다 — 그 장치 크기로 재야 한다.
    const uint64_t idx = p & ~tier2_flag_, cap = DevBlocks(p);
    if (!n || idx >= cap || n > cap - idx ||
        (!normalized.empty() && p < last_end))
      ThrowMainFqReservationError();
    if (!normalized.empty() && p == last_end)
      normalized.back().second += n;
    else
      normalized.push_back({p, n});
    last_end = p + n;
  }
  out.pending = std::move(normalized);

  BTNodePhys h;
  std::memcpy(&h, fqm_.node.data(), sizeof h);
  const size_t toc = sizeof(BTNodePhys) + h.table_space.off;
  const size_t keybase = toc + h.table_space.len;
  const size_t val_end = fqm_.node.size() -
      ((h.flags & kBtnodeRoot) ? sizeof(BTreeInfo) : 0);
  out.toc_capacity = h.table_space.len / sizeof(KVOff);
  out.payload_capacity = val_end - keybase;
  out.max_records = MainFqMaxRecords(out.toc_capacity, out.payload_capacity);
  for (const FqRec& record : fqm_.recs) {
    if (record.xid <= horizon) continue;
    out.records++;
    out.bytes += 16 + (record.count == 1 ? 0 : 8);
  }
  for (const auto& [start, count] : out.pending) {
    (void)start;
    out.records++;
    out.bytes += 16 + (count == 1 ? 0 : 8);
  }
  return out;
}

void Spaceman::PreflightMainFq(size_t reserve_records, bool lifecycle) {
  if (fqm_.pending_sealed) ThrowMainFqReservationError();
  if (lifecycle) fqm_.lifecycle = true;
  if (!UseMainFq()) return;
  if (!fqm_.oid)
    throw std::system_error(ENOTSUP, std::generic_category(),
                            "fq[MAIN] 트리가 없는 snapshot 쓰기");
  LoadFq(fqm_);
  BTNodePhys h;
  std::memcpy(&h, fqm_.node.data(), sizeof h);
  const size_t toc = sizeof(BTNodePhys) + h.table_space.off;
  const size_t keybase = toc + h.table_space.len;
  const size_t val_end = fqm_.node.size() -
      ((h.flags & kBtnodeRoot) ? sizeof(BTreeInfo) : 0);
  const size_t toc_capacity = h.table_space.len / sizeof(KVOff);
  const uint64_t horizon = oldest_snap_xid_ ? oldest_snap_xid_ : checkpoint_xid_;
  size_t retained = 0, values = 0;
  for (const FqRec& r : fqm_.recs) {
    if (r.xid <= horizon) continue;
    retained++;
    if (r.count != 1) values++;
  }
  const size_t used_payload = retained * 16 + values * 8;
  const size_t payload_capacity = val_end - keybase;
  const size_t max_records = MainFqMaxRecords(toc_capacity, payload_capacity);
  (void)used_payload;
  if (reserve_records > max_records || retained > max_records - reserve_records)
    ThrowMainFqReservationError();
  fqm_.preflighted = true;
  fqm_.reserved_runs = reserve_records;
}

void Spaceman::PreflightPendingMainFq() {
  if (!UseMainFq()) return;
  if (fqm_.pending_sealed) {
    if (!(BuildMainFqReservation(fqm_, fqm_.reservation.horizon) ==
          fqm_.reservation))
      ThrowMainFqReservationError();
    return;
  }
  if (!fqm_.oid) ThrowMainFqReservationError();
  LoadFq(fqm_);
  const uint64_t horizon = oldest_snap_xid_ ? oldest_snap_xid_ : checkpoint_xid_;
  MainFqReservation reservation = BuildMainFqReservation(fqm_, horizon);
  if (reservation.records > reservation.max_records)
    ThrowMainFqReservationError();
  fqm_.pending = reservation.pending;
  fqm_.preflighted = true;
  fqm_.reserved_runs = reservation.pending.size();
  fqm_.reservation = std::move(reservation);
  fqm_.pending_sealed = true;
}

// fq[MAIN] 트리를 fqm_.recs 로 다시 짓는다.
//
// 레코드가 리프 하나에 들어가면 루트 하나(root+leaf)로 끝낸다 — 예전 경로 그대로다.
// 넘치면 **root(내부 노드) + 리프 여러 개**로 짓는다. 리프는 각자 임페멀 오브젝트라
// oid 를 발급하고(체크포인트 데이터 링에 실린다) 매핑을 새 체크포인트 맵에 추가한다.
// 옛 노드 oid 는 되도록 재사용해서 카운터가 불필요하게 안 올라가게 한다.
//
// 리프당 레코드 수는 **최악(전부 non-ghost = 키16+값8)에도 들어가는 수**로 고정한다.
// TOC 를 정확히 N칸으로 잡으면 keybase = 헤더+4N, 남는 payload = bs-56-4N 이고,
// 24N <= bs-56-4N → N <= (bs-56)/28. 4K 에서 144다. macOS 는 고스트를 이용해 더 빽빽하게
// 담지만(실측 리프가 72·159·189개) 우리는 구조만 맞으면 되고 fsck 도 밀도를 안 본다.
uint64_t Spaceman::BuildFqTree(FqState& q, uint64_t new_xid) {
  const uint32_t bs = c_->block_size();
  q.extra_nodes.clear();

  BTNodePhys rh;
  std::memcpy(&rh, q.node.data(), sizeof rh);
  const size_t rtoc = sizeof(BTNodePhys) + rh.table_space.off;
  const size_t rkeybase = rtoc + rh.table_space.len;
  const size_t rval_end = bs - sizeof(BTreeInfo);  // 루트는 항상 BTreeInfo 를 갖는다
  const size_t root_slots = rh.table_space.len / sizeof(KVOff);
  const size_t root_payload = rval_end - rkeybase;

  size_t nonghost = 0;
  for (const FqRec& r : q.recs)
    if (r.count != 1) nonghost++;
  const size_t recs = q.recs.size();

  // 고정KV 노드 하나를 채운다. leaf=true 면 값이 count(고스트 생략), false 면 자식 oid.
  auto fill = [&](std::vector<uint8_t>& blk, size_t toc, size_t keybase,
                  size_t val_end, bool leaf, size_t first, size_t n,
                  const std::vector<uint64_t>* children) {
    std::memset(blk.data() + toc, 0, val_end - toc);
    uint16_t nvals = 0;
    for (size_t i = 0; i < n; i++) {
      const FqRec& r = q.recs[first + i];
      KVOff e;
      e.k = static_cast<uint16_t>(i * 16);
      std::memcpy(blk.data() + keybase + e.k, &r.xid, 8);
      std::memcpy(blk.data() + keybase + e.k + 8, &r.paddr, 8);
      if (leaf && r.count == 1) {
        e.v = kBtoffInvalid;  // 고스트 = count 1 (macOS 형태)
      } else {
        nvals++;
        e.v = static_cast<uint16_t>(nvals * 8);
        const uint64_t v = leaf ? r.count : (*children)[i];
        std::memcpy(blk.data() + val_end - e.v, &v, 8);
      }
      std::memcpy(blk.data() + toc + i * sizeof(KVOff), &e, sizeof e);
    }
    return nvals;
  };

  auto finish_header = [&](std::vector<uint8_t>& blk, BTNodePhys& h, size_t keybase,
                           size_t val_end, size_t n, uint16_t nvals) {
    h.nkeys = static_cast<uint32_t>(n);
    h.free_space.off = static_cast<uint16_t>(n * 16);
    h.free_space.len =
        static_cast<uint16_t>(val_end - keybase - n * 16 - nvals * 8);
    h.key_free_list.off = kBtoffInvalid;
    h.key_free_list.len = 0;
    h.val_free_list.off = kBtoffInvalid;
    h.val_free_list.len = 0;
    std::memcpy(blk.data(), &h, sizeof h);
  };

  // ── 단일 리프로 되는가 ──────────────────────────────────────────────────────
  if (recs <= root_slots && recs * 16 + nonghost * 8 <= root_payload) {
    // 다중 노드였다면 루트는 내부 노드(flags=0x5, level=1)다. 리프(0x7, level=0)로
    // 접는다 — 실측한 두 모양의 차이가 이 둘뿐이고 table_space 는 같다.
    const uint16_t nvals =
        fill(q.node, rtoc, rkeybase, rval_end, true, 0, recs, nullptr);
    rh.flags |= kBtnodeLeaf;
    rh.level = 0;
    finish_header(q.node, rh, rkeybase, rval_end, recs, nvals);
    BTreeInfo bi;
    std::memcpy(&bi, q.node.data() + bs - sizeof bi, sizeof bi);
    bi.key_count = recs;
    bi.node_count = 1;
    std::memcpy(q.node.data() + bs - sizeof bi, &bi, sizeof bi);
    return 1;
  }

  // ── 분할: 바닥에서 위로 층을 쌓는다 ─────────────────────────────────────────
  // 리프를 만들고, 층이 루트 하나에 안 잡히면 그 위에 내부 노드 층을 얹기를 반복한다.
  // **깊이를 미리 정하지 않는다** — 몇 단이든 나온다.
  //
  // 실제로 깊어질 일은 없다. 노드 하나가 임페멀 매핑 하나를 먹고, 그 매핑들은 체크포인트
  // **디스크립터 링**에 맵 블록으로 실린다. `xp_desc_blocks` 는 컨테이너 크기와 무관하게
  // 8이라(48MB~48GB 실측 전부 8) 맵 7장 = 매핑 707개 = FQ 노드 약 704개가 한계다.
  // 4단이 필요해지려면 리프가 20,448개를 넘어야 하니 디스크립터 링이 204블록은 돼야 한다.
  const size_t per_leaf = (bs - sizeof(BTNodePhys)) / 28;  // 4K 에서 144
  // 루트는 BTreeInfo 를 물고 있어 payload 가 작다. 비-루트 내부 노드는 리프와 같다.
  const size_t per_root = std::min(root_slots, root_payload / 24);
  const size_t per_internal = per_leaf;
  if (per_root < 2 || per_internal < 2)
    throw std::runtime_error("fq[MAIN] 노드 용량이 너무 작다");

  size_t reuse = 1;  // q.node_oids[0] 은 루트다
  auto take_oid = [&]() {
    return (reuse < q.node_oids.size()) ? q.node_oids[reuse++]
                                               : next_oid_++;
  };
  // 비-루트 노드를 하나 만든다. leaf 면 레코드를, 아니면 자식 oid 를 담는다.
  // TOC 는 담은 개수가 아니라 **노드의 공칭 용량**이다 — 내용에 맞춰 줄이면 fsck 가
  // "invalid btn_table_space" 로 거부한다(부분 노드만 골라서).
  auto make_node = [&](uint16_t level, bool leaf, size_t first, size_t count,
                       const std::vector<uint64_t>* kids) {
    std::vector<uint8_t> blk(bs, 0);
    BTNodePhys h{};
    h.o.oid = take_oid();
    h.o.xid = new_xid;
    h.o.type = kObjEphemeral | kObjTypeBtreeNode;
    h.o.subtype = kObjTypeSpacemanFreeQueue;
    h.flags = static_cast<uint16_t>(kBtnodeFixedKvSize | (leaf ? kBtnodeLeaf : 0));
    h.level = level;
    h.table_space.off = 0;
    h.table_space.len = static_cast<uint16_t>(per_leaf * sizeof(KVOff));
    const size_t toc = sizeof(BTNodePhys);
    const size_t keybase = toc + h.table_space.len;
    const uint16_t nvals = fill(blk, toc, keybase, bs, leaf, first, count, kids);
    finish_header(blk, h, keybase, bs, count, nvals);
    const uint64_t oid = h.o.oid;
    q.extra_nodes.push_back({oid, std::move(blk)});
    return oid;
  };

  // ① 리프 층
  struct Child { uint64_t oid; size_t first; };  // first = 그 아래 첫 레코드 인덱스
  std::vector<Child> layer;
  for (size_t first = 0; first < recs; first += per_leaf) {
    const size_t n = std::min(per_leaf, recs - first);
    layer.push_back({make_node(0, true, first, n, nullptr), first});
  }
  size_t nodes = layer.size();

  // ② 루트 하나에 안 잡히면 내부 노드 층을 계속 얹는다
  uint16_t level = 0;
  while (layer.size() > per_root) {
    level++;
    std::vector<Child> next;
    for (size_t first = 0; first < layer.size(); first += per_internal) {
      const size_t cnt = std::min(per_internal, layer.size() - first);
      std::vector<FqRec> keys;
      std::vector<uint64_t> kids;
      for (size_t k = 0; k < cnt; k++) {
        keys.push_back(q.recs[layer[first + k].first]);
        kids.push_back(layer[first + k].oid);
      }
      std::vector<FqRec> saved;
      saved.swap(q.recs);
      q.recs = keys;
      const uint64_t oid = make_node(level, false, 0, cnt, &kids);
      q.recs.swap(saved);
      next.push_back({oid, layer[first].first});
    }
    nodes += next.size();
    layer.swap(next);
  }

  // ③ 루트: 남은 층을 가리킨다
  std::vector<FqRec> saved;
  saved.swap(q.recs);
  std::vector<uint64_t> kids;
  for (const auto& ch : layer) {
    q.recs.push_back(saved[ch.first]);
    kids.push_back(ch.oid);
  }
  const uint16_t rnvals = fill(q.node, rtoc, rkeybase, rval_end, false, 0,
                               layer.size(), &kids);
  const size_t nupper = layer.size();
  q.recs.swap(saved);
  rh.flags &= static_cast<uint16_t>(~kBtnodeLeaf);  // 내부 노드
  rh.level = static_cast<uint16_t>(level + 1);
  finish_header(q.node, rh, rkeybase, rval_end, nupper, rnvals);
  BTreeInfo bi;
  std::memcpy(&bi, q.node.data() + bs - sizeof bi, sizeof bi);
  bi.key_count = recs;
  bi.node_count = nodes + 1;
  std::memcpy(q.node.data() + bs - sizeof bi, &bi, sizeof bi);
  return nodes + 1;
}

void Spaceman::CommitFq(FqState& q, uint64_t new_xid) {
  if (!UseMainFq() && q.pending.empty()) return;
  if (!q.oid) {
    if (!q.pending.empty())
      throw std::runtime_error(std::string(q.name) +
                               " 트리가 없는 컨테이너 — 이 해제는 큐가 필요하다");
    return;
  }
  LoadFq(q);

  // bitmap을 되돌리는 reap보다 먼저 최종 레코드 수를 계산한다. 단일 리프 한계를
  // 넘으면 원본 bitmap/free-queue를 건드리지 않고 fail-closed 한다.
  const uint64_t pre_horizon = oldest_snap_xid_ ? oldest_snap_xid_ : new_xid - 1;
  const MainFqReservation reservation = BuildMainFqReservation(q, pre_horizon);
  const size_t pending_runs = reservation.pending.size();
  if (q.pending_sealed && !(reservation == q.reservation))
    ThrowMainFqReservationError();
  if ((oldest_snap_xid_ || q.lifecycle) &&
      (!q.preflighted || pending_runs > q.reserved_runs))
    ThrowMainFqReservationError();
  if (reservation.records > reservation.max_records)
    ThrowMainFqReservationError();

  // ① 이번 트랜잭션 해제분을 (xid=new_xid) 레코드로 편입 — 인접분은 run 으로 합친다
  std::sort(q.pending.begin(), q.pending.end());
  for (const auto& [p, n] : q.pending) {
    if (!q.recs.empty()) {
      FqRec& b = q.recs.back();
      if (b.xid == new_xid && b.paddr + b.count == p) {
        b.count += n;
        continue;
      }
    }
    q.recs.push_back({new_xid, p, n});
  }
  q.pending.clear();

  // ② 회수: xid <= 최고령 스냅샷 xid 인 레코드는 이제 아무도 안 본다.
  //    스냅샷이 없는 강제 모드(NG_ALWAYS_FQ)에서는 지난 트랜잭션 것을 회수한다 —
  //    큐 기계를 굴리면서도 공간이 무한정 묶이지 않게.
  const uint64_t horizon = oldest_snap_xid_ ? oldest_snap_xid_ : new_xid - 1;
  std::vector<FqRec> keep;
  for (const FqRec& r : q.recs) {
    if (r.xid <= horizon) {
      ReturnToBitmap(r.paddr, r.count);
      continue;
    }
    keep.push_back(r);
  }
  q.recs.swap(keep);
  std::sort(q.recs.begin(), q.recs.end(),
            [](const FqRec& a, const FqRec& b) {
              return a.xid != b.xid ? a.xid < b.xid : a.paddr < b.paddr;
            });

  // ③ 트리 재작성. 한 리프에 들어가면 루트 하나, 넘치면 root(내부)+리프 N개.
  const uint64_t node_count = BuildFqTree(q, new_xid);
  (void)node_count;

  // ④ spaceman_phys 요약 — **자기 자리**(fq[MAIN] 또는 fq[TIER2])에 적는다
  SpacemanFreeQueue sum;
  const size_t qoff = offsetof(SpacemanPhys, fq) + q.index * sizeof(SpacemanFreeQueue);
  std::memcpy(&sum, sm_block_.data() + qoff, sizeof sum);
  sum.count = 0;
  sum.oldest_xid = 0;
  for (const auto& r : q.recs) {
    sum.count += r.count;
    if (!sum.oldest_xid || r.xid < sum.oldest_xid) sum.oldest_xid = r.xid;
  }
  std::memcpy(sm_block_.data() + qoff, &sum, sizeof sum);
  // 접고 나면 루트 말고는 트리에 없다. 그 노드들의 임페멀 매핑을 새 체크포인트 맵에서
  // 빼야 한다 — 안 그러면 아무도 안 가리키는 옛 리프가 계속 따라다니고, 다음에 읽을 때
  // node_count 와 실제 노드 수가 어긋난다. 블록 자체는 체크포인트 데이터 링에 있어서
  // 비트맵 회계와 무관하다 — 매핑을 안 실으면 슬롯이 그냥 재사용된다.
  // 살아남은 노드는 루트 + 이번에 쓴 리프들이다. 옛 노드 중 재사용되지 않은 것은
  // 새 체크포인트 맵에서 빼야 한다 — 안 그러면 아무도 안 가리키는 노드가 따라다니고
  // node_count 와 실제 노드 수가 어긋난다.
  std::set<uint64_t> kept;
  for (const auto& n : q.extra_nodes) kept.insert(n.oid);
  q.dropped_oids.clear();
  for (size_t i = 1; i < q.node_oids.size(); i++)
    if (!kept.count(q.node_oids[i]))
      q.dropped_oids.push_back(q.node_oids[i]);
  q.node_oids.resize(q.node_oids.empty() ? 0 : 1);
  for (const auto& n : q.extra_nodes)
    q.node_oids.push_back(n.oid);
  q.multinode = !q.extra_nodes.empty();
  q.dirty = true;
}

std::vector<uint8_t> Spaceman::SealedFqTree(FqState& q, uint64_t xid) {
  if (!q.dirty || q.node.empty()) return {};
  std::vector<uint8_t> out = q.node;
  ObjPhys o;
  std::memcpy(&o, out.data(), sizeof o);
  o.xid = xid;
  std::memcpy(out.data(), &o, sizeof o);
  uint64_t ck = ComputeBlockChecksum(out.data(), out.size());
  std::memcpy(out.data(), &ck, 8);
  return out;
}

std::vector<uint8_t> Spaceman::SealedFqIpTree(uint64_t xid) {
  if (!ip_.loaded || fq_ip_node_.empty()) return {};
  std::vector<uint8_t> out = fq_ip_node_;
  ObjPhys o;
  std::memcpy(&o, out.data(), sizeof o);
  o.xid = xid;
  std::memcpy(out.data(), &o, sizeof o);
  uint64_t ck = ComputeBlockChecksum(out.data(), out.size());
  std::memcpy(out.data(), &ck, 8);
  return out;
}

// 두 프리큐를 한 자리에서 정리한다. tier2 큐는 Fusion 이고 트리가 있을 때만 돈다.
void Spaceman::CommitMainFq(uint64_t new_xid) {
  CommitFq(fqm_, new_xid);
  if (fqt_.oid || !fqt_.pending.empty()) CommitFq(fqt_, new_xid);
}

// 체크포인트 커밋은 큐가 몇 개인지 모른다 — oid 로 물어보면 임자를 찾아 준다.
std::vector<uint8_t> Spaceman::SealedFqTreeForOid(uint64_t oid, uint64_t xid) {
  if (oid && oid == fqm_.oid) return SealedFqTree(fqm_, xid);
  if (oid && oid == fqt_.oid) return SealedFqTree(fqt_, xid);
  return {};
}

std::vector<Spaceman::FqNodeImage> Spaceman::AllFqExtraNodes() const {
  std::vector<FqNodeImage> out = fqm_.extra_nodes;
  out.insert(out.end(), fqt_.extra_nodes.begin(), fqt_.extra_nodes.end());
  return out;
}

std::vector<uint64_t> Spaceman::AllFqDroppedOids() const {
  std::vector<uint64_t> out = fqm_.dropped_oids;
  out.insert(out.end(), fqt_.dropped_oids.begin(), fqt_.dropped_oids.end());
  return out;
}

Spaceman::CowResult Spaceman::CommitMetadataCoW(uint64_t new_xid) {
  const uint32_t bs = c_->block_size();
  CowResult r;

  // 중간 트리를 **프리큐보다 먼저** 옮긴다 — 트리 편집이 main 캐시 사본을 해제하고
  // 새 노드 자리를 할당하므로, 그게 큐·비트맵에 반영된 뒤에 큐를 정리해야 한다.
  CommitMiddleTree(new_xid);
  // 프리큐를 정리한다 — 회수(reap)가 비트맵과 청크 회계를 건드리므로 비트맵을
  // CoW 로 내려쓰기 전에 끝나 있어야 한다. Fusion 이면 tier2 큐도 같이.
  CommitMainFq(new_xid);

  // ── 1) 새 자리 배정 + 옛 자리 큐 반납. IP 할당·반납은 메인 비트맵을 안 건드리므로
  // 더러운 집합이 여기서 더 늘지 않는다 — 한 번의 순회로 끝난다.
  for (auto& ch : chunks_) {
    if (!ch.dirty) continue;
    const bool all_free = ch.free_count == ch.count;
    if (ch.bitmap_addr == 0 && all_free) continue;  // 전부-여유 유지 → 비트맵 없는 채로
    if (all_free) {
      // 부분 사용 → 전부-여유가 됐다: macOS(mkfs 상태)처럼 비트맵을 없앤다
      ch.drop_bitmap = true;
      FreeToIp(ch.bitmap_addr);
      r.freed++;
      continue;
    }
    // 이동(비트맵 있음) 또는 실체화(전부-여유였던 청크에 첫 할당이 생김)
    const int64_t nb = AllocFromIp();
    if (!nb) throw std::runtime_error("internal pool 에 비트맵용 여유 블록 없음");
    ch.new_bitmap = nb;
    r.allocated++;
    if (ch.bitmap_addr != 0) {
      FreeToIp(ch.bitmap_addr);
      r.freed++;
    }
  }
  for (auto& cib : cibs_) {
    if (!cib.dirty) continue;
    const int64_t nb = AllocFromIp();
    if (!nb) throw std::runtime_error("internal pool 에 cib용 여유 블록 없음");
    cib.new_paddr = nb;
    FreeToIp(cib.paddr);
    r.allocated++;
    r.freed++;
  }

  // ── 2) 비트맵을 **새 자리**에 쓰고 cib 의 항목을 갱신.
  //     더러운 청크의 비트맵은 이미 메모리에 올라와 있다 — 그대로 내보낸다.
  for (uint32_t cix = 0; cix < chunks_.size(); cix++) {
    Chunk& ch = chunks_[cix];
    if (!ch.dirty) continue;
    if (ch.new_bitmap)
      c_->WriteBlock(ch.new_bitmap, ChunkBitmap(cix).data());  // raw — 체크섬 없음
    auto& cib = cibs_[ch.cib_index];
    ChunkInfo ci;
    std::memcpy(&ci, cib.block.data() + ch.entry_off, sizeof ci);
    ci.free_count = ch.free_count;
    ci.xid = new_xid;
    if (ch.new_bitmap) ci.bitmap_addr = ch.new_bitmap;
    if (ch.drop_bitmap) ci.bitmap_addr = 0;
    std::memcpy(cib.block.data() + ch.entry_off, &ci, sizeof ci);
  }

  // ── 3) cib 를 새 자리에 쓴다. **물리 오브젝트라 oid == 자기 paddr** 이므로 헤더도 고친다.
  //      새 주소는 spaceman 블록의 배열(작은 컨테이너) 또는 그 cib 를 담은 CAB(큰
  //      컨테이너)에 반영한다. CAB 이 바뀌면 그 CAB 도 CoW 해야 한다.
  for (size_t i = 0; i < cibs_.size(); i++) {
    auto& cib = cibs_[i];
    if (!cib.dirty) continue;
    const int64_t dst = cib.new_paddr ? cib.new_paddr : cib.paddr;
    if (cib.new_paddr) {
      ObjPhys o;
      std::memcpy(&o, cib.block.data(), sizeof o);
      o.oid = static_cast<uint64_t>(cib.new_paddr);
      o.xid = new_xid;
      std::memcpy(cib.block.data(), &o, sizeof o);
      int64_t na = cib.new_paddr;
      if (cib.cab_index < 0) {
        std::memcpy(sm_block_.data() + cib.cab_entry_off, &na, sizeof na);
      } else {
        auto& cab = cabs_[static_cast<size_t>(cib.cab_index)];
        std::memcpy(cab.block.data() + cib.cab_entry_off, &na, sizeof na);
        cab.dirty = true;
      }
    }
    uint64_t ck = ComputeBlockChecksum(cib.block.data(), bs);
    std::memcpy(cib.block.data(), &ck, 8);
    c_->WriteBlock(dst, cib.block.data());
  }

  // ── 3b) 바뀐 CAB 도 CoW (물리 오브젝트라 옮기면 oid 가 바뀐다) → spaceman 의
  //        CAB 주소 배열까지 갱신한다. 여기까지 해야 사슬이 닫힌다.
  for (size_t i = 0; i < cabs_.size(); i++) {
    auto& cab = cabs_[i];
    if (!cab.dirty) continue;
    const int64_t nb = AllocFromIp();
    if (!nb) throw std::runtime_error("internal pool 에 CAB용 여유 블록 없음");
    FreeToIp(cab.paddr);
    r.allocated++;
    r.freed++;
    ObjPhys o;
    std::memcpy(&o, cab.block.data(), sizeof o);
    o.oid = static_cast<uint64_t>(nb);
    o.xid = new_xid;
    std::memcpy(cab.block.data(), &o, sizeof o);
    uint64_t ck = ComputeBlockChecksum(cab.block.data(), bs);
    std::memcpy(cab.block.data(), &ck, 8);
    c_->WriteBlock(nb, cab.block.data());
    int64_t na = nb;
    std::memcpy(sm_block_.data() + dev_.addr_offset + i * sizeof(int64_t), &na,
                sizeof na);
    cab.new_paddr = nb;
  }

  // ── 4) spaceman_phys 메모리에 여유 집계 반영 (디스크엔 커밋이 새 슬롯으로 쓴다)
  SpacemanPhys sm;
  std::memcpy(&sm, sm_block_.data(), sizeof sm);
  sm.dev[kSdMain].free_count = dev_.free_count;
  if (tier2_flag_) sm.dev[kSdTier2].free_count = dev2_.free_count;
  std::memcpy(sm_block_.data(), &sm, sizeof sm);
  CommitInternalPool(new_xid);  // 새 링 슬롯에 IP 비트맵 + 헤더 갱신
  return r;
}

void Spaceman::CommitMetadataInPlace() {
  const uint32_t bs = c_->block_size();
  // 1) 더러운 청크의 비트맵 블록 되쓰기 (raw, 체크섬 없음) + cib의 free_count 갱신
  for (uint32_t cix = 0; cix < chunks_.size(); cix++) {
    Chunk& ch = chunks_[cix];
    if (!ch.dirty) continue;
    if (ch.bitmap_addr != 0) c_->WriteBlock(ch.bitmap_addr, ChunkBitmap(cix).data());
    auto& cib = cibs_[ch.cib_index];
    ChunkInfo ci;
    std::memcpy(&ci, cib.block.data() + ch.entry_off, sizeof ci);
    ci.free_count = ch.free_count;
    std::memcpy(cib.block.data() + ch.entry_off, &ci, sizeof ci);
  }
  // 2) 더러운 cib 재봉인·되쓰기
  for (auto& cib : cibs_) {
    if (!cib.dirty) continue;
    uint64_t ck = ComputeBlockChecksum(cib.block.data(), bs);
    std::memcpy(cib.block.data(), &ck, 8);
    c_->WriteBlock(cib.paddr, cib.block.data());
  }
  // (제자리 경로는 주소가 안 바뀌므로 CAB 은 손댈 게 없다)
  // 3) sm_block_ 메모리에 dev.free_count 반영 (디스크엔 안 씀)
  SpacemanPhys sm;
  std::memcpy(&sm, sm_block_.data(), sizeof sm);
  sm.dev[kSdMain].free_count = dev_.free_count;
  if (tier2_flag_) sm.dev[kSdTier2].free_count = dev2_.free_count;
  std::memcpy(sm_block_.data(), &sm, sizeof sm);
}

std::vector<uint8_t> Spaceman::SealedPhys(uint64_t xid) {
  const uint32_t bs = c_->block_size();
  std::vector<uint8_t> out = sm_block_;
  ObjPhys o;
  std::memcpy(&o, out.data(), sizeof o);
  o.xid = xid;
  std::memcpy(out.data(), &o, sizeof o);
  uint64_t ck = ComputeBlockChecksum(out.data(), bs);
  std::memcpy(out.data(), &ck, 8);
  return out;
}

void Spaceman::Commit() {
  CommitMetadataInPlace();
  uint64_t ck = ComputeBlockChecksum(sm_block_.data(), c_->block_size());
  std::memcpy(sm_block_.data(), &ck, 8);
  c_->WriteBlock(sm_paddr_, sm_block_.data());
}

}  // namespace apfs
