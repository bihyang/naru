#pragma once
#include <cstdint>
#include <map>
#include <optional>
#include <span>
#include <utility>
#include <vector>

#include "apfs/container.h"

namespace apfs {

// 오브젝트맵 전체를 메모리에 적재해 두고 (oid, xid) → paddr 조회.
// 볼륨 하나의 omap은 살아있는 가상 오브젝트 수만큼이라 통째로 올려도 작다.
// (수백만 파일 디스크에서도 수만 엔트리 수준 — M2에서 필요하면 지연 조회로 교체)
class OmapIndex {
 public:
  struct Mapping {
    OmapKey key{};
    OmapVal val{};
  };

  OmapIndex(Container& c, int64_t omap_paddr);  // omap_phys 블록의 paddr

  // oid가 같고 xid ≤ max_xid 중 가장 큰 xid의 매핑
  std::optional<int64_t> Resolve(uint64_t oid, uint64_t max_xid) const;
  std::optional<int64_t> ResolveExact(const OmapKey& key) const;
  // Resolve 와 같은 규칙으로 고른 매핑의 **키**. 봉인 볼륨의 fs-tree 노드는 헤더가
  // 통째로 0이라 노드에서 옛 xid 를 읽을 수 없다 — omap 이 유일한 출처다.
  std::optional<OmapKey> ResolveKey(uint64_t oid, uint64_t max_xid) const;
  std::vector<Mapping> Mappings(bool include_deleted = false) const;
  size_t size() const { return m_.size(); }

 private:
  struct Ent {
    uint32_t flags;
    uint32_t size;
    uint64_t paddr;
  };
  std::map<std::pair<uint64_t, uint64_t>, Ent> m_;  // (oid, xid) 오름차순
};

struct OmapHistoryPlan {
  // 현재 live 상태와 각 active snapshot XID가 실제로 선택하는 mapping/tombstone의 key.
  std::vector<OmapKey> retained;
  // OMAP key 제거 후보일 뿐이다. 이 결과만으로 물리 블록을 반납하면 안 된다.
  std::vector<OmapKey> obsolete;
  // 값까지 입력한 caller를 위한 동일한 계획. paddr는 관찰 결과일 뿐 GC 허가가 아니다.
  std::vector<OmapIndex::Mapping> retained_mappings;
  std::vector<OmapIndex::Mapping> obsolete_mappings;
};

// mapping/tombstone interval을 계산한다. oid별 최신 entry는 live 상태용으로 남기고, 각 snapshot은
// xid 이하에서 가장 최신인 entry 하나를 남긴다. tombstone도 그 시점의 "mapping 없음"을
// 보존하는 역사다. snapshot 삭제로 horizon이 바뀌면 obsolete가 늘지만, block
// reachability/extentref/free-queue 회수는 호출자가 별도로 증명해야 한다.
OmapHistoryPlan PlanOmapHistory(std::span<const OmapKey> entries,
                                std::span<const uint64_t> snapshot_xids);
OmapHistoryPlan PlanOmapHistory(
    std::span<const OmapIndex::Mapping> entries,
    std::span<const uint64_t> snapshot_xids);

}  // namespace apfs
