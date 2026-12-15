#include "apfs/container.h"

#include <cstdio>
#include <cstring>
#include <functional>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include "apfs/fletcher.h"

namespace apfs {

namespace {
std::string Hex64(uint64_t v) {
  char b[17];
  std::snprintf(b, sizeof b, "%016llx", static_cast<unsigned long long>(v));
  return b;
}

bool ValidSuperblockShape(const NxSuperblock& sb, uint64_t available) {
  if (sb.block_size < 4096 || sb.block_size > 65536 ||
      (sb.block_size & (sb.block_size - 1)) || sb.block_count == 0 ||
      sb.block_count > available / sb.block_size)
    return false;
  const uint32_t ring = sb.xp_desc_blocks & 0x7fffffffu;
  if (ring > sb.block_count || sb.xp_desc_len > ring) return false;
  // 트리형이면 xp_desc_base 는 주소가 아니라 **익스텐트 목록 트리의 oid** 라
  // 여기서 주소로 재면 안 된다 (범위는 트리를 읽을 때 항목마다 확인한다).
  if (ring && !(sb.xp_desc_blocks & 0x80000000u) &&
      (sb.xp_desc_base < 0 ||
       static_cast<uint64_t>(sb.xp_desc_base) > sb.block_count - ring))
    return false;
  return true;
}

void ValidateCapabilities(const NxSuperblock& sb, bool fusion_device) {
  bool fusion = sb.fusion_mt_oid || sb.fusion_wbc_oid || sb.fusion_wbc.block_count ||
                (sb.incompat_features & kNxIncompatFusion);
  for (uint8_t b : sb.fusion_uuid) fusion = fusion || b != 0;
  // 한 장만으로는 아무것도 못 한다 — 컨테이너가 두 장에 걸쳐 있어서 주소의 절반이
  // 이 파일 안에 없다. 그러니 두 장을 함께 열지 않았으면 여기서 끝낸다.
  if (fusion && !fusion_device)
    throw std::runtime_error(
        "Fusion 컨테이너는 디스크 두 장이 한 벌이다 — fusion:<디스크A>,<디스크B> 로 "
        "함께 열 것");
  if (!fusion && fusion_device)
    throw std::runtime_error(
        "fusion: 으로 열었는데 컨테이너가 Fusion 이 아니다");
  uint64_t allowed = kNxSupportedIncompat;
  if (fusion_device) allowed |= kNxIncompatFusion;
  if (!(sb.incompat_features & kNxIncompatVersion2) ||
      (sb.incompat_features & ~allowed))
    throw std::runtime_error("지원하지 않는 APFS 컨테이너 incompat 기능");
}
}  // namespace

bool Container::LooksLikeContainer(FileDevice& dev, uint64_t base) {
  if (!dev.ContainsRange(base, 4096)) return false;
  uint8_t buf[4096];
  dev.ReadAt(base, buf, sizeof buf);
  uint32_t magic;
  std::memcpy(&magic, buf + offsetof(NxSuperblock, magic), 4);
  return magic == kNxMagic;
}

Container Container::Open(FileDevice& dev, uint64_t base) {
  Container c(dev, base);
  if (!dev.ContainsRange(base, 4096))
    throw std::runtime_error("APFS 슈퍼블록이 이미지 범위를 벗어남");
  uint8_t head[4096];
  dev.ReadAt(base, head, sizeof head);
  NxSuperblock sb;
  std::memcpy(&sb, head, sizeof sb);
  if (sb.magic != kNxMagic) throw std::runtime_error("NXSB 매직 불일치 — APFS 컨테이너가 아님");
  // 크기 검사보다 먼저 봐야 한다. Fusion 은 block_count 가 두 장을 합친 수라 한 장만
  // 열면 "크기가 이상함" 으로 걸리는데, 진짜 이유는 나머지 한 장이 없는 것이다.
  if ((sb.incompat_features & kNxIncompatFusion) && !dev.fusion_tier2_offset())
    throw std::runtime_error(
        "Fusion 컨테이너는 디스크 두 장이 한 벌이다 — fusion:<디스크A>,<디스크B> 로 "
        "함께 열 것");
  if (!ValidSuperblockShape(sb, dev.AvailableFrom(base)))
    throw std::runtime_error("APFS 컨테이너 크기/체크포인트 범위가 이상함");

  std::vector<uint8_t> block(sb.block_size);
  dev.ReadAt(base, block.data(), block.size());
  if (!VerifyBlockChecksum(block.data(), block.size()))
    throw std::runtime_error("블록 0 슈퍼블록 체크섬 불일치 (손상?)");
  std::memcpy(&c.sb0_, block.data(), sizeof c.sb0_);
  c.tier2_off_ = dev.fusion_tier2_offset();
  ValidateCapabilities(c.sb0_, c.fusion());
  c.LoadFragmentedDesc();
  return c;
}

// Fusion 의 주소는 **선형이 아니다.** 한 비트가 장치를 고르고 남은 비트가 그 장치
// 안의 블록 번호다 — 두 장치가 각자 0번 블록부터 센다. 그 비트는 블록 크기에 따라
// 달라진다(`FusionTier2Flag`; 4096 이면 1<<50). 변환이 필요한 자리는 결국 여기
// 하나뿐이라, 나머지 코드는 Fusion 을 몰라도 된다.
uint64_t Container::BlockByteOffset(int64_t paddr) const {
  const uint64_t p = static_cast<uint64_t>(paddr);
  const uint64_t bs = sb0_.block_size;
  auto out_of_range = [&](const char* which, uint64_t limit) {
    return std::runtime_error(std::string("APFS 블록 주소가 ") + which +
                              " 범위를 벗어남: 0x" + Hex64(p) + " (" +
                              std::to_string(p) + "), 한계 " +
                              std::to_string(limit));
  };
  if (!tier2_off_) {
    if (paddr < 0 || p >= sb0_.block_count)
      throw out_of_range("컨테이너", sb0_.block_count);
    return base_ + p * bs;
  }
  const uint64_t tier2_flag = FusionTier2Flag(sb0_.block_size);
  if (p & ~(tier2_flag | (tier2_flag - 1)))
    throw out_of_range("Fusion 주소(상위 비트)", tier2_flag);
  const uint64_t index = p & (tier2_flag - 1);
  if (p & tier2_flag) {
    const uint64_t limit = (dev_->size() - tier2_off_) / bs;
    if (index >= limit) throw out_of_range("tier2 장치", limit);
    return tier2_off_ + index * bs;
  }
  if (index >= tier2_off_ / bs) throw out_of_range("main 장치", tier2_off_ / bs);
  return base_ + index * bs;
}

void Container::ReadBlock(int64_t paddr, void* buf) {
  const uint64_t off = BlockByteOffset(paddr);
  if (write_batch_active_) {
    for (auto it = staged_writes_.rbegin(); it != staged_writes_.rend(); ++it) {
      if (it->paddr != paddr) continue;
      std::memcpy(buf, it->block.data(), it->block.size());
      return;
    }
  }
  dev_->ReadAt(off, buf, sb0_.block_size);
}

void Container::WriteBlock(int64_t paddr, const void* buf) {
  const uint64_t off = BlockByteOffset(paddr);
  if (write_batch_active_) {
    StagedWrite write{paddr, std::vector<uint8_t>(sb0_.block_size)};
    std::memcpy(write.block.data(), buf, write.block.size());
    staged_writes_.push_back(std::move(write));
    return;
  }
  dev_->WriteAt(off, buf, sb0_.block_size);
}

Container::WriteBatch Container::BeginWriteBatch() {
  if (write_batch_active_)
    throw std::runtime_error("APFS 쓰기 배치는 중첩할 수 없음");
  if (!dev_->writable())
    throw std::runtime_error("읽기 전용 디바이스에서 쓰기 배치를 시작할 수 없음");
  write_batch_active_ = true;
  staged_writes_.clear();
  return WriteBatch(*this);
}

void Container::FlushWriteBatch(bool keep_active) {
  const size_t flush_count = staged_writes_.size();
  size_t flushed = 0;
  try {
    for (; flushed < flush_count; ++flushed) {
      const auto& write = staged_writes_[flushed];
      dev_->WriteAt(BlockByteOffset(write.paddr), write.block.data(),
                    write.block.size());
    }
  } catch (...) {
    // Writes completed before the exception already reached the device; do not
    // replay them if the caller elects to discard or retry the batch.
    staged_writes_.erase(staged_writes_.begin(),
                         staged_writes_.begin() + flushed);
    throw;
  }
  staged_writes_.erase(staged_writes_.begin(),
                       staged_writes_.begin() + flush_count);
  if (!keep_active) write_batch_active_ = false;
}

void Container::DiscardWriteBatch() noexcept {
  staged_writes_.clear();
  write_batch_active_ = false;
}

void Container::WriteBatch::Flush() {
  if (!container_) return;
  container_->FlushWriteBatch(/*keep_active=*/false);
  container_ = nullptr;
}

void Container::WriteBatch::FlushPhase() {
  if (!container_) return;
  container_->FlushWriteBatch(/*keep_active=*/true);
}

void Container::WriteBatch::Discard() noexcept {
  if (!container_) return;
  container_->DiscardWriteBatch();
  container_ = nullptr;
}

std::optional<int64_t> Container::ResolveEphemeral(const NxSuperblock& sb,
                                                   uint64_t oid) {
  uint32_t ring = sb0_.xp_desc_blocks & 0x7fffffffu;
  if (ring == 0 || sb.xp_desc_len > ring) return std::nullopt;
  std::vector<uint8_t> blk(sb0_.block_size);
  for (uint32_t k = 0; k < sb.xp_desc_len; k++) {
    uint32_t i = (sb.xp_desc_index + k) % ring;
    ReadBlock(DescBlock(i), blk.data());
    ObjPhys o;
    std::memcpy(&o, blk.data(), sizeof o);
    if ((o.type & kObjTypeMask) != kObjTypeCheckpointMap) continue;
    if (!VerifyBlockChecksum(blk.data(), blk.size())) continue;
    CheckpointMapPhys hdr;
    std::memcpy(&hdr, blk.data(), sizeof hdr);
    size_t off = sizeof(CheckpointMapPhys);
    for (uint32_t m = 0; m < hdr.count; m++) {
      if (off + sizeof(CheckpointMapping) > blk.size()) break;
      CheckpointMapping cm;
      std::memcpy(&cm, blk.data() + off, sizeof cm);
      off += sizeof(CheckpointMapping);
      if (cm.oid == oid) return static_cast<int64_t>(cm.paddr);
    }
  }
  return std::nullopt;
}

std::optional<CheckpointInfo> Container::FindLatestCheckpoint() {
  uint32_t n = sb0_.xp_desc_blocks & 0x7fffffffu;
  if (n == 0 || n > 100000) return std::nullopt;

  std::vector<uint8_t> blk(sb0_.block_size);
  std::optional<CheckpointInfo> best;
  uint32_t valid = 0, maps = 0;
  for (uint32_t i = 0; i < n; i++) {
    ReadBlock(DescBlock(i), blk.data());
    ObjPhys o;
    std::memcpy(&o, blk.data(), sizeof o);
    uint32_t t = o.type & kObjTypeMask;
    if (t == kObjTypeCheckpointMap) {
      if (VerifyBlockChecksum(blk.data(), blk.size())) maps++;
      continue;
    }
    if (t != kObjTypeNxSuperblock) continue;
    if (!VerifyBlockChecksum(blk.data(), blk.size())) continue;
    NxSuperblock sb;
    std::memcpy(&sb, blk.data(), sizeof sb);
    if (sb.magic != kNxMagic || sb.block_size != sb0_.block_size ||
        !ValidSuperblockShape(sb, dev_->AvailableFrom(base_)))
      continue;
    ValidateCapabilities(sb, fusion());
    valid++;
    if (!best || sb.o.xid > best->sb.o.xid)
      best = CheckpointInfo{sb, i, 0, 0};
  }
  if (best) {
    best->valid_superblocks = valid;
    best->map_blocks = maps;
  }
  return best;
}


// ── 트리형(비연속) 체크포인트 디스크립터 영역 ────────────────────────────────
//
// `nx_xp_desc_blocks` 최상위 비트가 서면 `nx_xp_desc_base` 는 **주소가 아니라
// 익스텐트 목록 트리의 oid** 다. 애플은 이 구조를 "fragmented metadata physical
// extent list tree" 라 부른다(`OBJECT_TYPE_EXTENT_LIST_TREE` = 0x0a).
//
// **형식은 애플 검증기에서 읽어 확정했다** (2026-08-19, `newfs_apfs` 의
// `nx_metadata_fragmented_sanity_check` 역어셈블):
//   · 키 8바이트 = 영역 안 **논리 블록 번호**. 첫 키가 0이고, 다음 키는 앞 항목들의
//     길이 합과 정확히 같아야 한다 (틈도 겹침도 없이 영역을 덮는다).
//   · 값 16바이트 = `prange` {물리 주소 8, 블록 수 8}.
//   · 길이 합이 `xp_desc_blocks & 0x7fffffff` 와 **정확히 같아야** 한다.
//   · oid 의 최상위 비트(1<<63)가 서면 **임페멀** 오브젝트다(비트를 떼고 조회).
//     디스크립터 영역을 찾기 전에는 임페멀을 못 푸므로 그 형태는 거부한다.
void Container::LoadFragmentedDesc() {
  desc_map_.clear();
  if (!(sb0_.xp_desc_blocks & 0x80000000u)) return;
  const uint64_t want = sb0_.xp_desc_blocks & 0x7fffffffu;
  const uint64_t oid = static_cast<uint64_t>(sb0_.xp_desc_base);
  if (oid & (1ull << 63))
    throw std::runtime_error(
        "임페멀 오브젝트에 담긴 체크포인트 디스크립터 익스텐트 목록은 미지원 — "
        "임페멀은 체크포인트 데이터 영역에 있고, 그걸 찾으려면 디스크립터 영역이 "
        "먼저 필요하다");
  if (!oid || oid >= sb0_.block_count)
    throw std::runtime_error("체크포인트 디스크립터 익스텐트 목록 트리 oid 가 범위 밖");
  // **여기서는 BTree 를 안 쓴다.** 컨테이너 계층이 B-트리·해시 계층에 의존하면
  // 최소 링크 단위(container+device+fletcher)를 쓰는 검사들이 통째로 끌려온다.
  // 이 트리는 고정 KV(키 8 · 값 16)에 물리 오브젝트라 여기서 직접 걷는 게 싸다.
  uint64_t covered = 0;
  const uint32_t bs = sb0_.block_size;
  std::vector<uint8_t> blk(bs);
  // 물리 오브젝트라 oid 가 곧 주소다. 깊이가 있어도 자식 값의 앞 8바이트가 자식 주소다.
  const std::function<void(int64_t, int)> walk = [&](int64_t paddr, int depth) {
    if (depth > 8)
      throw std::runtime_error("체크포인트 디스크립터 익스텐트 트리가 너무 깊다");
    std::vector<uint8_t> node(bs);
    ReadBlock(paddr, node.data());
    if (!VerifyBlockChecksum(node.data(), node.size()))
      throw std::runtime_error("체크포인트 디스크립터 익스텐트 노드 체크섬 불일치");
    BTNodePhys h;
    std::memcpy(&h, node.data(), sizeof h);
    if (!(h.flags & kBtnodeFixedKvSize))
      throw std::runtime_error("체크포인트 디스크립터 익스텐트 트리가 고정 KV 가 아님");
    const size_t toc_off = sizeof(BTNodePhys) + h.table_space.off;
    const size_t key_base = toc_off + h.table_space.len;
    const size_t val_end =
        node.size() - ((h.flags & kBtnodeRoot) ? sizeof(BTreeInfo) : 0);
    if (toc_off > val_end || h.table_space.len > val_end - toc_off ||
        h.nkeys > h.table_space.len / sizeof(KVOff))
      throw std::runtime_error("체크포인트 디스크립터 익스텐트 노드 TOC 가 범위 밖");
    const bool leaf = h.flags & kBtnodeLeaf;
    for (uint32_t i = 0; i < h.nkeys; i++) {
      KVOff off;
      std::memcpy(&off, node.data() + toc_off + i * sizeof(KVOff), sizeof off);
      if (off.k == kBtoffInvalid || off.v == kBtoffInvalid) continue;
      const size_t ko = key_base + off.k, vo = val_end - off.v;
      if (ko + 8 > val_end || off.v > val_end || vo + 8 > val_end)
        throw std::runtime_error("체크포인트 디스크립터 익스텐트 항목이 범위 밖");
      if (!leaf) {
        uint64_t child;
        std::memcpy(&child, node.data() + vo, 8);
        if (!child || child >= sb0_.block_count)
          throw std::runtime_error("체크포인트 디스크립터 익스텐트 자식이 범위 밖");
        walk(static_cast<int64_t>(child), depth + 1);
        continue;
      }
      if (vo + 16 > val_end)
        throw std::runtime_error("체크포인트 디스크립터 익스텐트 값이 짧음");
      DescExtent e;
      std::memcpy(&e.logical, node.data() + ko, 8);
      std::memcpy(&e.paddr, node.data() + vo, 8);
      std::memcpy(&e.blocks, node.data() + vo + 8, 8);
      if (e.logical != covered)
        throw std::runtime_error(
            "체크포인트 디스크립터 익스텐트에 틈/겹침 (논리 " +
            std::to_string(e.logical) + ", 기대 " + std::to_string(covered) + ")");
      if (!e.blocks || e.blocks > want - covered)
        throw std::runtime_error("체크포인트 디스크립터 익스텐트 길이가 이상함");
      if (!e.paddr || e.paddr > sb0_.block_count - e.blocks)
        throw std::runtime_error("체크포인트 디스크립터 익스텐트가 컨테이너 밖");
      covered += e.blocks;
      desc_map_.push_back(e);
    }
  };
  walk(static_cast<int64_t>(oid), 0);
  if (covered != want)
    throw std::runtime_error("체크포인트 디스크립터 익스텐트 합이 영역 크기와 다름 (" +
                             std::to_string(covered) + " ≠ " +
                             std::to_string(want) + ")");
}

int64_t Container::DescBlock(uint32_t i) const {
  if (desc_map_.empty()) return sb0_.xp_desc_base + i;
  for (const DescExtent& e : desc_map_)
    if (i >= e.logical && i - e.logical < e.blocks)
      return static_cast<int64_t>(e.paddr + (i - e.logical));
  throw std::runtime_error("체크포인트 디스크립터 논리 블록 " + std::to_string(i) +
                           " 이 익스텐트 목록에 없음");
}

}  // namespace apfs
