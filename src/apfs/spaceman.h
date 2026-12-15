#pragma once
#include <cstdint>
#include <set>
#include <utility>
#include <vector>

#include "apfs/container.h"
#include "apfs/types.h"

namespace apfs {

// 공간 관리자: 메인 디바이스의 할당 비트맵을 다루며 여유 블록을 찾고 해제한다.
//
// **비트맵은 청크(보통 32768블록=128MB) 단위로 필요할 때만 올린다.** 예전엔 디바이스
// 전체를 메모리에 펼쳤는데, 20TB 컨테이너에서 671MB 상주 + 54억 회 비트 루프라
// 생성만 7초였다. 지금은 건드리는 청크의 4KB 블록만 읽는다 (같은 조건에서 0.06초,
// 상주 35MB). 여유 총량은 청크 free_count 의 합으로 얻고, 비트까지 대조하는
// DeepVerify() 는 진단 도구 전용이다.
//
// 할당 비트맵 관례(실측 확정): 비트=1 이면 사용중, 0이면 여유.
// spaceman·chunk-info 블록은 물리 오브젝트(Fletcher 있음), 비트맵 블록은 raw(체크섬 없음).
class Spaceman {
 public:
  Spaceman(Container& c, const NxSuperblock& nx);

  uint64_t total_blocks() const { return dev_.block_count; }
  uint64_t reported_free() const { return dev_.free_count; }
  // 청크별 free_count 의 합 (비트를 세지 않는다 — O(청크수), I/O 없음).
  uint64_t counted_free() const { return counted_free_; }
  bool block_is_free(uint64_t paddr);
  std::vector<int64_t> FindFree(uint64_t n);

  // 비트맵을 전부 읽어 비트 수와 청크 free_count·총합이 맞는지 확인한다.
  // **느리다**(디스크 전체 I/O) — 진단 도구 전용이고 일반 경로는 안 쓴다.
  struct DeepResult {
    uint64_t counted_free = 0;   // 비트로 실제로 센 여유
    uint64_t chunk_sum = 0;      // 청크 free_count 합
    size_t mismatched_chunks = 0;
  };
  DeepResult DeepVerify();
  // Fusion tier2 장치의 회계. 이 장치는 **아직 할당·해제를 안 한다** — 애플이 적어 둔
  // free_count 와 비트를 대조해 우리 모델이 맞는지 확인하는 것까지가 지금 범위다.
  // (실측: 청크 addr 은 tier2 표시자 없는 **장치 안 색인**이고, 비트맵 블록은
  //  두 장치 것이 **모두 main 에** 산다 — 그래서 tier2 회계도 main 만 건드린다.)
  struct Tier2Result {
    bool present = false;
    uint64_t block_count = 0;
    uint64_t reported_free = 0;  // 애플이 spaceman 에 적어 둔 수
    uint64_t chunk_sum = 0;      // 청크 free_count 합
    uint64_t counted_free = 0;   // 비트를 실제로 세어 본 수
    size_t mismatched_chunks = 0;
  };
  Tier2Result VerifyTier2();
  // 중간 트리가 옮겨 갔으면 새 루트 paddr (0 = 그대로). 체크포인트 커밋이 이 값을
  // NXSB 의 `fusion_mt_oid` 에 적는다 — 물리 오브젝트라 oid 가 곧 자리다.
  int64_t new_fusion_mt_oid() const { return mt_new_oid_; }

  // 진단기용: spaceman 메타 블록 도달성과 fq[IP]/fq[MAIN] 요약·범위·bitmap
  // 불변식을 엄격히 검사한다. 손상은 예외로 fail-closed 한다.
  struct QueueVerifyResult {
    uint64_t fq_ip_count = 0;
    uint64_t fq_main_count = 0;
    std::vector<uint64_t> metadata_blocks;
    std::vector<std::pair<uint64_t, uint64_t>> fq_main_extents;
  };
  QueueVerifyResult VerifyQueues();

  // [start, start+count) 블록을 여유로 표시한다 (Commit 전까지 메모리만).
  void Free(uint64_t start, uint64_t count);
  // 여유 블록 count개를 사용중으로 표시하고 paddr 목록 반환. 부족하면 빈 목록(무변경).
  std::vector<int64_t> Allocate(uint64_t count);
  // **연속한** 여유 블록 count개를 잡고 시작 블록 반환. 없으면 0 (무변경).
  int64_t AllocateRun(uint64_t count);
  // 여유 블록 count개를 **연속 구간들의 목록** (시작, 길이) 으로 잡는다.
  // 연속 하나로 되면 그걸 쓰고(익스텐트 1개), 안 되면 조각을 모은다 —
  // **부스러기부터 주우면 익스텐트가 폭발하므로** 큰 구간을 먼저 본다.
  // 조각난 디스크에서도 실패하지 않는다. 부족하면 빈 목록(무변경).
  std::vector<std::pair<uint64_t, uint64_t>> AllocateRuns(uint64_t count);
  // 변경된 비트맵·chunk-info·spaceman 블록을 디스크에 되쓴다 (Fletcher 재봉인).
  void Commit();

  int64_t phys_paddr() const { return sm_paddr_; }
  // 물리 메타(비트맵·chunk-info)만 제자리 되쓰고, spaceman_phys 블록은 안 쓴다.
  // (구조 변화 없는 옛 경로 전용 — 크래시 때 옛 체크포인트의 할당 상태가 함께 바뀐다)
  void CommitMetadataInPlace();

  // 비트맵·cib 를 **CoW** 로 쓴다 (크래시 안전). 새 자리는 **internal pool** 에서만
  // 잡는다(아무 여유 블록이나 쓰면 fsck 가 "spaceman cib address is not in the internal
  // pool" 로 거부한다 — 실측). 사슬:
  //   비트맵 → chunk_info.bitmap_addr → cib → spaceman_phys 의 cib 주소 배열
  // spaceman_phys 자체는 임페멀이라 커밋이 새 슬롯에 새로 쓴다 → 사슬이 닫힌다.
  // IP 할당은 메인 비트맵을 안 더럽히므로 한 번의 순회로 끝난다(고정점 불필요).
  struct CowResult {
    size_t allocated = 0;  // 새로 잡은 메타 블록
    size_t freed = 0;      // 버린 옛 메타 블록
  };
  CowResult CommitMetadataCoW(uint64_t new_xid);
  // 갱신된 dev.free_count를 반영하고 o_xid=xid로 봉인한 spaceman_phys 블록 바이트.
  std::vector<uint8_t> SealedPhys(uint64_t xid);
  // 갱신된 fq[IP] 트리 루트(o_xid=xid, 봉인 완료). internal pool 을 안 건드린
  // 트랜잭션이면 빈 벡터 — 호출자(CommitCheckpointFull)가 옛 블록 복사로 폴백한다.
  uint64_t fq_ip_tree_oid() const { return fq_ip_oid_; }
  std::vector<uint8_t> SealedFqIpTree(uint64_t xid);

  // ── 메인 프리큐 fq[MAIN] ───────────────────────────────────────────────────
  // **스냅샷을 살려 두려면 해제 블록을 바로 비트맵에 돌려주면 안 된다.** 스냅샷은
  // 그 시점의 fs-tree·omap·데이터 블록을 그대로 보고 있어서, 재할당돼 덮이면 깨진다.
  // APFS 가 쓰는 방법이 이 큐다: 해제분을 (xid, paddr, count) 로 담아 두고 **가장
  // 오래된 스냅샷이 지나간 뒤에** 비트맵으로 돌려준다.
  //   레코드 xid=X 는 "X 트랜잭션이 이 블록을 놓았다" = xid<X 에선 살아 있었다.
  //   그러니 xid<X 인 스냅샷이 하나라도 있으면 아직 필요하다.
  //   → **회수 조건: X <= 최고령 스냅샷 xid** (스냅샷이 없으면 전부 회수).
  // 스냅샷이 없으면 기존 동작(즉시 비트맵 반납) 그대로다 — 검증된 경로를 안 건드린다.
  //
  // oldest_snap_xid=0 이면 스냅샷 없음. 쓰기 트랜잭션 시작 전에 세팅한다.
  void SetOldestSnapshotXid(uint64_t xid);
  // 쓰기 전, fq[MAIN]이 지원하는 단일 리프인지와 최악의 non-ghost 레코드
  // reserve_records개를 더 담을 수 있는지 확인한다. 0은 shape/layout 검사만 한다.
  void PreflightMainFq(size_t reserve_records, bool lifecycle = false);
  // 모든 Free가 끝난 뒤 실제 pending 범위를 합쳐 정확한 레코드 수로 다시 검사하고
  // 큐를 봉인한다. 이후 Free는 거부되어 Flush 전 검사값이 바뀌지 않는다.
  void PreflightPendingMainFq();
  uint64_t fq_main_tree_oid() const { return fqm_.oid; }
  // 이번 커밋에서 없어진 fq[MAIN] 노드들의 oid. CommitCheckpointFull 이 이 매핑을
  // 새 체크포인트 맵에 싣지 않는다 — 그래야 접힌 트리의 옛 노드가 안 따라온다.
  const std::vector<uint64_t>& MainFqDroppedOids() const {
    return fqm_.dropped_oids;
  }
  // 루트 말고 이번에 새로 쓴 fq[MAIN] 노드들 (레코드가 리프 하나를 넘어 분할한 경우).
  // CommitCheckpointFull 이 각각을 링 슬롯에 쓰고 매핑을 새 맵에 추가한다.
  struct FqNodeImage {
    uint64_t oid = 0;
    std::vector<uint8_t> block;  // 봉인 전 (xid 는 CommitCheckpointFull 이 넣는다)
  };
  const std::vector<FqNodeImage>& MainFqExtraNodes() const {
    return fqm_.extra_nodes;
  }
  // 임페멀 노드 oid 를 발급하며 올라간 카운터. NX 슈퍼블록의 next_oid 가 이 값 이상이어야
  // 다음 트랜잭션이 같은 oid 를 두 번 쓰지 않는다 (FQ 노드 oid 는 nx.next_oid 와 같은
  // 공간에서 나온다 — 픽스처에서 next_oid=1560, 최대 리프 oid=1559 로 확인했다).
  uint64_t next_oid() const { return next_oid_; }
  // 진단용 트리 모양. **`fq_main_queued()` 만 보고 큐가 작다고 판단하면 안 된다** —
  // 그 값은 spaceman_phys 의 요약이라 트리를 파싱조차 하지 않는다. 실제로 그 착시
  // 때문에 다중 노드 이미지를 "단일 리프"로 오판한 적이 있다(2026-08-15).
  // level>0 이거나 node_count>1 이면 지금 쓰기 경로가 거부하는 그 모양이다.
  struct FqShape {
    bool present = false;
    uint16_t level = 0;
    uint32_t nkeys = 0;
    uint64_t node_count = 0;
    uint64_t key_count = 0;
  };
  FqShape fq_shape(bool main);
  // Fusion tier2 프리큐를 걸어서 센 결과. spaceman_phys 의 요약(fq[2].count)과 맞아야
  // 한다 — 애플이 적어 둔 수가 채점자다.
  struct Tier2FqResult {
    bool present = false;
    uint64_t reported = 0;   // spaceman_phys fq[2].count
    uint64_t walked = 0;     // 트리를 걸어 센 블록 수
    uint64_t records = 0;
    uint64_t oldest_xid = 0;
    bool multinode = false;
  };
  Tier2FqResult VerifyTier2Fq();
  // 큐가 붙잡고 있는 블록 수 (비트맵엔 사용중이지만 아무도 참조 안 하는 것).
  // 공간 회계를 검사할 땐 counted_free 와 **더해서** 봐야 한다.
  uint64_t fq_main_queued() const { return fqm_.queued; }
  // fq[MAIN] 이 담을 수 있는 최대 레코드 수. 트리 모양뿐 아니라 **체크포인트 링 칸수와
  // 맵 블록 한 개의 매핑 수**까지 걸린다 — 노드 하나가 매핑 하나를 먹기 때문이다.
  size_t MainFqCapacityRecords() { return FqCapacityRecords(fqm_); }
  // 대기 해제분을 레코드로 편입하고, 회수 가능한 레코드는 비트맵으로 돌려준다.
  // CommitInternalPool 과 같은 자리에서 불린다. Fusion 이면 tier2 큐도 같이 정리한다.
  void CommitMainFq(uint64_t new_xid);
  // 그 임페멀 oid 가 **어느 프리큐의 루트**든 갱신된 트리를 준다 (아니면 빈 벡터).
  // 호출자(체크포인트 커밋)가 큐가 몇 개인지 몰라도 되게 한다.
  std::vector<uint8_t> SealedFqTreeForOid(uint64_t oid, uint64_t xid);
  // 두 큐가 이번에 새로 쓴 노드 / 트리에서 빠진 노드를 합쳐서 준다.
  std::vector<FqNodeImage> AllFqExtraNodes() const;
  std::vector<uint64_t> AllFqDroppedOids() const;

 private:
  struct Chunk {
    int64_t bitmap_addr;  // raw 비트맵 블록 (0 = 없음)
    uint64_t start;
    uint32_t count;
    uint32_t free_count;
    int cib_index;        // 이 청크가 든 cib
    size_t entry_off;     // cib 블록 내 ChunkInfo 오프셋
    bool dirty = false;
    int64_t new_bitmap = 0;   // CoW 로 옮겨갈 새 자리 (0 = 아직 미배정)
    bool drop_bitmap = false; // 전부-여유가 되어 비트맵을 없앤다 (addr=0 으로)
  };
  struct Cib {
    int64_t paddr;
    std::vector<uint8_t> block;
    bool dirty = false;
    int64_t new_paddr = 0;  // CoW 로 옮겨갈 새 자리
    int cab_index = -1;     // 이 cib 주소를 담고 있는 CAB (-1 = spaceman 블록에 직접)
    size_t cab_entry_off = 0;  // 그 CAB 블록 안에서의 주소 위치
  };
  // 큰 컨테이너는 cib 주소가 spaceman 한 블록에 안 들어가서 **CAB(chunk-info address
  // block)** 한 겹이 더 있다. 그때 dev.addr_offset 배열은 cib 가 아니라 CAB 주소들이고,
  // 각 CAB 이 cib 주소를 담는다 (20TB 실측: cab 3개 × 507·507·287 = cib 1301개).
  struct Cab {
    int64_t paddr;
    std::vector<uint8_t> block;
    bool dirty = false;
    int64_t new_paddr = 0;
  };

  // 한 물리 장치의 청크 회계 한 벌. Fusion 이면 이런 게 둘이다.
  struct DeviceState {
    SpacemanDevice dev{};
    std::vector<Cib> cibs;
    std::vector<Cab> cabs;
    std::vector<Chunk> chunks;
    uint64_t counted_free = 0;
  };
  // spaceman 블록에서 장치 하나의 cib/cab/청크를 읽어 온다. main 과 tier2 가 같은
  // 파서를 쓴다 — 형식이 같기 때문이다(장치가 다르면 색인 공간만 다르다).
  DeviceState LoadDevice(const SpacemanPhys& sm, int which);

  Container* c_;
  SpacemanDevice dev_{};
  SpacemanDevice dev2_{};          // Fusion tier2 (비Fusion 이면 전부 0)
  uint64_t tier2_flag_ = 0;        // 0 이면 Fusion 아님
  uint32_t tier2_chunk_base_ = 0;  // chunks_ 안에서 tier2 청크가 시작하는 색인
  uint64_t tier2_counted_free_ = 0;
  // 중간 트리 항목: tier2 [key, key+len) → main [lba, lba+len).
  // 항목 하나가 수십만 블록을 덮을 수 있어 len 필드까지 봐야 한다.
  struct MtRec {
    uint64_t key = 0;   // tier2 주소 (표시자 포함, 디스크에 적힌 그대로)
    uint64_t lba = 0;   // main 캐시 사본 시작
    uint32_t len = 0;
    uint32_t flags = 0;
  };
  std::vector<uint8_t> mt_node_;   // 루트 노드 버퍼 (단일 리프)
  std::vector<MtRec> mt_recs_;
  bool mt_tree_loaded_ = false;
  bool mt_dirty_ = false;
  int64_t mt_new_oid_ = 0;         // 옮겨 간 새 자리 (0 = 안 바뀜)
  int64_t sm_paddr_ = 0;
  std::vector<uint8_t> sm_block_;
  std::vector<Cib> cibs_;
  std::vector<Cab> cabs_;
  std::vector<Chunk> chunks_;
  uint64_t counted_free_ = 0;
  uint32_t blocks_per_chunk_ = 0;
  uint64_t checkpoint_xid_ = 0;

  // ── 할당 비트맵은 **청크 단위로 필요할 때만** 올린다 ─────────────────────────
  // 예전엔 디바이스 전체 비트맵을 메모리에 펼쳤다: 20TB 컨테이너에서 671MB 상주 +
  // 54억 회 비트 루프(생성만 7초). 지금은 건드리는 청크의 4KB 블록만 읽는다.
  // 깨끗한 청크는 한도를 넘으면 버린다(더러운 것은 커밋에 필요하므로 남긴다).
  std::vector<std::vector<uint8_t>> bm_;   // 청크별 비트맵 (비어 있으면 미적재)
  std::vector<uint32_t> clean_lru_;        // 적재된 깨끗한 청크 (오래된 것부터)
  static constexpr size_t kMaxCleanChunks = 256;  // ≈1MB
  const std::vector<uint8_t>& ChunkBitmap(uint32_t ci);
  std::vector<uint8_t>& ChunkBitmapMut(uint32_t ci);
  // Fusion 이면 tier2 청크가 main 청크 **뒤에 이어 붙어** 있다. 두 장치를 배열 둘로
  // 가르지 않고 이렇게 둔 이유: 비트 조작·커밋이 전부 이 함수 하나를 지나므로,
  // 여기서만 갈라 주면 나머지 코드가 Fusion 을 몰라도 된다.
  uint32_t ChunkOf(uint64_t blk) const {
    if (tier2_flag_ && (blk & tier2_flag_))
      return tier2_chunk_base_ +
             static_cast<uint32_t>((blk & ~tier2_flag_) / blocks_per_chunk_);
    return static_cast<uint32_t>(blk / blocks_per_chunk_);
  }
  bool IsTier2(uint64_t blk) const { return tier2_flag_ && (blk & tier2_flag_); }
  // 그 블록이 속한 장치의 회계 (main 이면 dev_, tier2 면 dev2_)
  SpacemanDevice& DevOf(uint64_t blk) { return IsTier2(blk) ? dev2_ : dev_; }
  // 그 장치의 블록 수 (범위 검사용 — 주소는 표시자를 뗀 색인으로 본다)
  uint64_t DevBlocks(uint64_t blk) const {
    return (tier2_flag_ && (blk & tier2_flag_)) ? dev2_.block_count
                                                : dev_.block_count;
  }
  // ── Fusion 중간 트리 (tier2 구간 → main 캐시 사본) ────────────────────────
  // 항목 하나가 tier2 [key, key+len) 을 main [lba, lba+len) 에 맵핑한다. tier2 블록을
  // 놓으면 그 사본도 놓고 항목을 잘라 내야 한다 — 안 그러면 애플 fsck 가
  // `MT mapping ... is not completely referenced` 로 잡는다(실제로 잡혔다).
  void LoadMiddleTree();
  // [start, start+count) 를 덮는 항목을 잘라 낸다. main 사본 블록은 **놓지 않는다**
  // — fsck 가 여전히 참조로 세서 underallocation 이 난다 (구현부 주석, A/B 확정).
  void TrimMiddleTree(uint64_t start, uint64_t count);
  // 바뀐 트리를 새 블록에 다시 짓는다(물리 오브젝트라 옮기면 oid 가 바뀐다).
  void CommitMiddleTree(uint64_t new_xid);

  void SetUsed(uint64_t blk, bool used);
  void MarkAllocated(uint64_t blk);  // 비트 + 청크 회계 + 카운터 일괄
  // [from, ...) 이후 첫 여유 구간. cap 보다 길면 cap 에서 끊는다. 없으면 false.
  // 꽉 찬 청크(free_count==0)는 I/O 없이 건너뛰고, 통째로 빈 청크도 안 읽는다.
  bool NextFreeRun(uint64_t from, uint64_t cap, uint64_t* start, uint64_t* len);
  // 이번 트랜잭션에서 반납된 블록. 옛 체크포인트가 아직 참조하므로 커밋 전엔
  // 재할당 금지 — 모든 할당 스캔이 이걸 피해 간다. (한 트랜잭션에 몇 개뿐이라 집합)
  std::set<uint64_t> freed_txn_;

  // ── internal pool ───────────────────────────────────────────────────────
  // spaceman 메타(비트맵·cib)는 **일반 여유 공간이 아니라** 이 전용 구역에서만 할당한다
  // (fsck: "not in the internal pool"). 구조와 규칙은 macOS 트랜잭션을 떠서 확정했다:
  //   · 풀 = 블록 [ip_base, ip_base+ip_block_count). 크기 = 3세대 × (cib 수 + 청크 수)
  //     — 비트맵 없는 청크 몫까지 미리 잡혀 있어 실체화해도 모자라지 않는다 (400MB 실측:
  //     청크 4(비트맵 1)·cib 1 → ip_block_count=15).
  //   · 풀의 할당 비트맵은 **링 블록 ip_bm_base + i (i < ip_bm_block_count)** 위에 산다.
  //     ⚠️ 비트맵 한 벌은 ip_bm_size_in_blocks 개 블록이 필요한데 **연속이 아니라
  //     낱개로 잡힌다** — 현재 어느 링 블록에 올라가 있는지는 spaceman_phys 의
  //     ip_bitmap_offset 위치에 있는 **uint16 배열(길이 = bm_size_in_blocks)** 이 알려 준다.
  //     (20TB 실측: bm_size=16 이고 배열이 [16,1,2,3,…]. 작은 컨테이너는 bm_size=1 이라
  //     배열 원소가 하나뿐이어서 "슬롯 번호 하나"로 착각하기 쉽다 — 실제로 그랬다.)
  //     자유 링 블록은 ip_bm_free_next_offset 의 uint16 연결 리스트(head→…→tail,
  //     사용중이면 0xFFFF).
  //   · 트랜잭션마다 head 에서 bm_size_in_blocks 개를 꺼내 새 비트맵을 쓰고 옛 것을 tail 로.
  //   · **할당 = 비트맵에서 여유 비트 스캔, 없으면 fq[IP] 프리큐의 최고령 레코드를
  //     reap**(비트 클리어 후 재사용). **해제 = 비트를 지우는 게 아니라 프리큐에
  //     (xid, paddr, count) 레코드로 등록** — 그래서 정상 상태의 IP 비트맵이 꽉 차
  //     보인다(비활성 2세대가 큐에 담긴 채 비트는 사용중). pop.dmg 실측: 활성 (151,152)·
  //     큐 (xid4,153,2)(xid5,149,2) → macOS 2트랜잭션 후 활성 (149,150)·큐
  //     (xid6,151,2)(xid7,153,2). 이전에 관측한 "세대 순환"은 이 reap 규칙의 결과다.
  struct IpState {
    int64_t base = 0;
    uint64_t block_count = 0;
    int64_t bm_base = 0;
    uint32_t bm_block_count = 0;
    uint32_t bm_size_in_blocks = 1;
    uint32_t xid_off = 0, bitmap_off = 0, free_next_off = 0;
    std::vector<uint16_t> cur_blocks;  // 현재 비트맵이 올라가 있는 링 블록 번호들
    std::vector<uint8_t> bitmap;       // 풀 안 블록당 1비트, 1 = 사용중
    bool loaded = false;
  } ip_;
  // fq[IP] 프리큐: 임페멀 B-트리 (고정 KV: 키 16B=(xid,paddr), 값 8B=count, 고스트=count 1).
  struct FqRec {
    uint64_t xid, paddr, count;
  };
  uint64_t fq_ip_oid_ = 0;           // 트리 루트의 임페멀 oid
  int64_t fq_ip_root_ = 0;           // 현 체크포인트에서의 루트 paddr
  std::vector<uint8_t> fq_ip_node_;  // 루트 노드 버퍼 (LoadInternalPool 이 채움)
  std::vector<FqRec> fq_ip_recs_;    // xid ASC → paddr ASC
  std::vector<std::pair<int64_t, uint64_t>> ip_pending_;  // 이번 트랜잭션 해제 (paddr, 블록수)

  // fq[MAIN] — 노드 형식은 fq[IP] 와 같다 (임페멀 고정KV, 고스트=count 1). 넘칠 때가
  // 다르다: 여기는 트리를 쪼개고, fq[IP] 는 쪼개는 대신 회수해 한 노드로 유지한다.
  uint64_t oldest_snap_xid_ = 0;       // 0 = 스냅샷 없음 → 큐를 안 쓴다
  struct MainFqReservation {
    std::vector<std::pair<uint64_t, uint64_t>> pending;
    size_t records = 0;
    size_t bytes = 0;
    size_t toc_capacity = 0;
    size_t payload_capacity = 0;
    // 2단 트리(내부 루트 + 리프들)로 담을 수 있는 최대 레코드 수. 분할이 생기기
    // 전에는 단일 리프 용량이 곧 상한이었다.
    size_t max_records = 0;
    uint64_t horizon = 0;
    bool operator==(const MainFqReservation&) const = default;
  };
  // 프리큐 하나의 상태 한 벌. fq[MAIN] 과 fq[TIER2] 는 **형식이 같다** — 담는 주소가
  // 어느 장치 것이냐만 다르다. 그래서 상태를 이렇게 묶어 두고 인스턴스를 둘 둔다.
  // (fq[IP] 는 내부 풀 전용이라 규칙이 달라 따로 있다.)
  struct FqState {
    int index = kSfqMain;             // spaceman_phys.fq[] 안에서의 자리
    const char* name = "fq[MAIN]";    // 오류 메시지용
    bool tier2 = false;               // 담는 주소가 tier2 인가
    uint64_t oid = 0;
    uint64_t queued = 0;
    int64_t root = 0;
    std::vector<uint8_t> node;
    std::vector<FqRec> recs;
    std::vector<std::pair<uint64_t, uint64_t>> pending;  // (start, count)
    bool multinode = false;
    std::vector<uint64_t> node_oids;
    std::vector<uint64_t> dropped_oids;
    std::vector<FqNodeImage> extra_nodes;
    bool loaded = false;
    bool dirty = false;
    bool lifecycle = false;
    bool preflighted = false;
    size_t reserved_runs = 0;
    MainFqReservation reservation;
    bool pending_sealed = false;
  };
  FqState fqm_;
  // Fusion tier2 프리큐. 형식이 같아 같은 기계가 돈다 — 담는 주소만 tier2 다.
  // (집합 초기화로 앞의 셋만 채우면 -Wmissing-field-initializers 가 막는다.
  //  나머지 필드는 기본값이 맞으므로 생성자에서 이 셋만 지정한다.)
  FqState fqt_;

  // fq[IP] 와 fq[MAIN] 은 노드 형식이 같다 — 다중 노드 트리를 걸어 레코드를 모은다.
  // 이 트리들은 **ephemeral** 이라 내부 노드의 값이 paddr 이 아니라 자식 oid 이고,
  // 체크포인트 맵으로 resolve 해야 한다. **ghost(값 없음)는 count=1 로 살려야 한다** —
  // 버리면 1블록짜리 해제 구간이 통째로 사라져 free-space 회계가 깨진다.
  // fq[IP] 는 넘치기 전에 최고령부터 회수해 **한 노드**에 맞춘다(쪼개지 않는다).
  // ⚠️node_limit 이 늘 1인 것은 아니다 — 크기를 따라간다. 근거는 ReapIpToFit 주석.
  bool ReapOldestIpRecord();
  bool IpRecordsFitOneNode(const BTNodePhys& h) const;
  void ReapIpToFit(uint64_t new_xid);
  void WalkFqTree(const char* who, uint64_t root_oid, int64_t root_paddr,
                  bool device_bounds, std::vector<FqRec>& out, bool* multinode,
                  std::vector<uint64_t>* node_oids);
  void WalkFqNode(const char* who, uint64_t oid, int64_t paddr, int depth,
                  uint64_t& budget, bool device_bounds, std::vector<FqRec>& out,
                  std::vector<uint64_t>* node_oids);
  void ValidateFqRecords(const char* who, std::vector<FqRec>& recs);
  NxSuperblock nx_{};
  bool fq_ip_multinode_ = false;
  // fq[MAIN] 트리를 이루는 임페멀 노드 oid (루트가 첫 원소). 다중 노드를 단일 리프로
  // 접으면 루트만 남고 나머지는 체크포인트 맵에서 빠져야 한다 — 그 목록이 여기서 나온다.
  uint64_t next_oid_ = 0;
  // fq[MAIN] 노드가 아닌 임페멀 매핑 수 (spaceman·reaper·fq[IP] 등). 새 체크포인트 맵도
  // 이만큼은 그대로 실어야 하므로 fq[MAIN] 이 쓸 수 있는 칸은 나머지다. 트랜잭션 중에는
  // 안 변하므로 한 번만 센다.
  mutable size_t foreign_eph_ = 0;
  mutable bool foreign_eph_counted_ = false;
  size_t ForeignEphemeralMappings() const;
  // 체크포인트 링과 맵 블록까지 반영한 fq[MAIN] 최대 레코드 수.
  size_t MainFqMaxRecords(size_t root_slots, size_t root_payload) const;
  // 레코드를 리프에 나눠 담고, 넘치면 root(내부)+리프로 짓는다. 단일 리프로 되면
  // 예전처럼 루트 하나만 고친다. 반환값은 트리 전체 노드 수.
  uint64_t BuildFqTree(FqState& q, uint64_t new_xid);
  size_t FqCapacityRecords(FqState& q);
  std::vector<uint8_t> SealedFqTree(FqState& q, uint64_t xid);
  void CommitFq(FqState& q, uint64_t new_xid);
  void LoadFq(FqState& q);
  MainFqReservation BuildMainFqReservation(const FqState& q,
                                           uint64_t horizon) const;
  // 큐를 쓰는가. 스냅샷이 있거나 NG_ALWAYS_FQ=1 이면 쓴다(후자는 스냅샷 없는
  // 볼륨에서도 큐 기계를 굴려 fsck 가 채점하게 하려는 검증용 손잡이).
  bool UseMainFq() const;
  // 비트맵으로 실제 반납 (Free 가 큐를 안 쓸 때, 그리고 reap 할 때 쓰는 공통부)
  void ReturnToBitmap(uint64_t start, uint64_t count);

  void LoadInternalPool();
  // 풀에서 한 블록: 여유 비트 먼저, 없으면 최고령 큐 레코드를 reap 해 재사용. 없으면 0.
  int64_t AllocFromIp();
  // 풀 블록 반납 — 큐 등록 대기로만 기록 (비트는 reap 될 때까지 사용중 유지). 풀 밖이면 예외.
  void FreeToIp(int64_t paddr);
  // 새 링 슬롯에 IP 비트맵 + 헤더 갱신, 대기 해제분을 fq[IP] 레코드로 편입해 트리 재작성.
  void CommitInternalPool(uint64_t new_xid);
  bool FreedThisTxn(uint64_t b) const { return freed_txn_.count(b) != 0; }
  bool Used(uint64_t blk);
};

}  // namespace apfs
