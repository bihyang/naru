#pragma once
#include <cstdint>
#include <optional>
#include <vector>

#include "apfs/device.h"
#include "apfs/types.h"

namespace apfs {

struct CheckpointInfo {
  NxSuperblock sb;             // 최신 XID의 유효한 슈퍼블록
  uint32_t desc_index;         // 디스크립터 링 안에서의 위치
  uint32_t valid_superblocks;  // 링에서 체크섬 통과한 슈퍼블록 수
  uint32_t map_blocks;         // 체크섬 통과한 체크포인트 맵 블록 수
};

class Container {
 public:
  class WriteBatch {
   public:
    ~WriteBatch() { Discard(); }
    WriteBatch(const WriteBatch&) = delete;
    WriteBatch& operator=(const WriteBatch&) = delete;
    WriteBatch(WriteBatch&& other) noexcept : container_(other.container_) {
      other.container_ = nullptr;
    }
    WriteBatch& operator=(WriteBatch&&) = delete;

    void Flush();       // 현재 쓰기를 내보내고 배치를 닫음
    void FlushPhase();  // 현재 쓰기만 내보내고 배치를 유지함; 호출자가 Sync()
    void Discard() noexcept;

   private:
    friend class Container;
    explicit WriteBatch(Container& container) : container_(&container) {}
    Container* container_;
  };

  // base 오프셋에 NXSB 매직이 보이는지 (체크섬 검증은 Open에서)
  static bool LooksLikeContainer(FileDevice& dev, uint64_t base);
  // 블록 0 슈퍼블록을 읽고 매직·체크섬 검증. 실패 시 throw.
  static Container Open(FileDevice& dev, uint64_t base);

  const NxSuperblock& block0() const { return sb0_; }
  uint32_t block_size() const { return sb0_.block_size; }
  uint64_t block_count() const { return sb0_.block_count; }
  uint64_t base() const { return base_; }
  // Fusion 컨테이너인가 — 두 장이 한 주소 공간으로 열려 있는가.
  bool fusion() const { return tier2_off_ != 0; }
  FileDevice& device() { return *dev_; }
  void ReadBlock(int64_t paddr, void* buf);   // 컨테이너 기준 블록 읽기
  void WriteBlock(int64_t paddr, const void* buf);  // 쓰기(쓰기 가능 디바이스만)
  WriteBatch BeginWriteBatch();  // FlushPhase/Flush 전까지 블록 쓰기를 메모리에 보류

  // 임페멀 오브젝트(spaceman·reaper 등) oid → paddr. 체크포인트 맵 링을 훑는다.
  std::optional<int64_t> ResolveEphemeral(const NxSuperblock& sb, uint64_t oid);

  // 체크포인트 디스크립터 링을 훑어 체크섬 유효한 최신 XID 슈퍼블록을 고른다.
  // 마운트의 출발점 — 블록 0 사본은 낡았을 수 있다.
  std::optional<CheckpointInfo> FindLatestCheckpoint();

 // 체크포인트 디스크립터 영역의 논리 블록 i → 물리 주소.
  // 연속형이면 `xp_desc_base + i`, **트리형(비연속)이면 익스텐트 목록에서 찾는다.**
  int64_t DescBlock(uint32_t i) const;
  // 트리형인가 (nx_xp_desc_blocks 최상위 비트).
  bool fragmented_desc() const { return !desc_map_.empty(); }

 private:
  Container(FileDevice& dev, uint64_t base) : dev_(&dev), base_(base) {}
  // "fragmented metadata physical extent list tree" 한 줄: 논리 시작 블록 → 물리 구간.
  struct DescExtent {
    uint64_t logical = 0;  // 영역 안 논리 블록 번호
    uint64_t paddr = 0;
    uint64_t blocks = 0;
  };
  // 트리를 읽어 desc_map_ 을 채운다 (연속형이면 비워 둔다).
  void LoadFragmentedDesc();
  struct StagedWrite {
    int64_t paddr;
    std::vector<uint8_t> block;
  };

  void FlushWriteBatch(bool keep_active);
  void DiscardWriteBatch() noexcept;
  // 블록 주소 → 디바이스 바이트 오프셋. Fusion 의 tier2 비트를 푸는 **단 한 곳**이다.
  uint64_t BlockByteOffset(int64_t paddr) const;

  FileDevice* dev_;
  uint64_t base_;
  uint64_t tier2_off_ = 0;  // Fusion 조립본에서 tier2 가 시작하는 바이트 (0=아님)
  NxSuperblock sb0_{};
  std::vector<DescExtent> desc_map_;  // 비었으면 연속형
  bool write_batch_active_ = false;
  std::vector<StagedWrite> staged_writes_;
};

}  // namespace apfs
