#pragma once
#include <cstdint>
#include <functional>
#include <utility>
#include <vector>

#include "apfs/container.h"
#include "apfs/types.h"

namespace apfs {

// 오브젝트맵 트리(고정 KV) 다중 노드 편집 — M3.7.
//
// **fs-tree와 정반대인 점**: omap 트리 노드는 물리 오브젝트라 `oid == paddr`다. 노드를 새
// 자리로 옮기면 정체성 자체가 바뀌므로 **부모의 자식 포인터를 반드시 고쳐야 한다** — 경로
// 전체가 뿌리까지 다시 쓰인다. fs-tree처럼 oid만 유지하는 요령이 통하지 않는다.
//
// 그래도 **CoW로 쓴다**(M4). 제자리로 고치면 쓰다가 죽었을 때 옛 체크포인트의 omap이 함께
// 깨져 볼륨을 통째로 잃는다 — 크래시 주입 시험에서 실제로 재현됐다(쓰기 4회째에서 사망하면
// 리더도 fsck도 못 살림). CoW면 새 NX 슈퍼블록이 쓰이기 전까지 옛 상태가 온전하다.
// 새 루트 paddr은 호출자가 omap_phys.tree_oid 에 반영하고, omap_phys 자신도 CoW해서
// APSB.omap_oid(또는 NX.omap_oid)를 갱신해야 연결이 끝난다.
// omap 트리 실측 통계 (진단용). 루트만 보면 다중 노드 트리를 오해하므로 전부 훑는다.
struct OmapTreeStats {
  size_t nodes = 0, leaves = 0, entries = 0;
  uint16_t levels = 0;
  size_t free_slots = 0;  // 리프들의 남은 엔트리 자리 합
};
OmapTreeStats OmapTreeScan(Container& c, int64_t root_paddr);

struct OmapSnapshotTree {
  int64_t root_paddr = 0;
  std::vector<std::pair<uint64_t, OmapSnapshot>> entries;
  BTreeInfo info{};
};
// The proven topology is a fixed-KV physical root leaf. Unsupported trees are
// rejected while this function is still read-only.
OmapSnapshotTree ReadOmapSnapshotTree(Container& c, int64_t root_paddr);
void PreflightOmapSnapshotTreeWrite(uint32_t block_size, size_t entry_count);
int64_t WriteOmapSnapshotTree(
    Container& c, const OmapSnapshotTree& old_tree,
    const std::vector<std::pair<uint64_t, OmapSnapshot>>& entries,
    uint64_t new_xid, const std::function<int64_t()>& alloc);

class OmapTreeWriter {
 public:
  using Alloc = std::function<int64_t()>;  // 분할용 새 블록

  struct Result {
    int64_t new_root_paddr = 0;      // 새 트리 루트 — omap_phys.tree_oid 에 넣을 값
    uint64_t new_nx_omap_oid = 0;    // 컨테이너 omap_phys의 새 자리(NX에 반영)
    std::vector<int64_t> allocated;  // 새로 잡은 블록 (APSB 회계용)
    std::vector<int64_t> freed;      // CoW로 버려진 옛 노드 자리
    size_t splits = 0;
    uint64_t key_count = 0;   // 갱신된 btree_info
    uint64_t node_count = 0;
    uint16_t levels = 0;      // 트리 높이 (1 = 단일 노드)
    size_t spaceman_cow_alloc = 0, spaceman_cow_free = 0;  // 비트맵·cib CoW 회계
  };

  OmapTreeWriter(Container& c, uint64_t new_xid)
      : c_(&c), new_xid_(new_xid), bs_(c.block_size()) {}

  // tree_root_paddr 의 omap 트리에 add/remove 를 적용한다.
  // remove 는 (oid,xid)가 정확히 일치하는 엔트리만 뺀다.
  Result Apply(int64_t root_paddr,
               const std::vector<std::pair<OmapKey, OmapVal>>& add,
               const std::vector<OmapKey>& remove, const Alloc& alloc);

 private:
  struct Ent {
    OmapKey k;
    std::vector<uint8_t> v;  // 리프=OmapVal(16B), 내부=자식 paddr(8B)
  };
  struct Op {
    OmapKey k;
    OmapVal v{};
    bool erase = false;
  };
  struct SubRes {
    int64_t paddr = 0;       // 이 노드의 **새** 자리 (부모가 자식 포인터를 갈아끼운다)
    OmapKey first_key{};
    std::vector<std::pair<OmapKey, int64_t>> siblings;  // (첫키, 새 노드 paddr)
  };

  // 쓰기 전에 전 연산이 성립하는지만 확인한다. CoW라 디스크가 반쯤 바뀌는 일은 없지만,
  // 실패가 블록 할당 전에 나야 spaceman 상태(메모리)도 깨끗하게 남는다.
  void Validate(int64_t paddr, std::vector<Op> ops, int depth);
  SubRes Descend(int64_t paddr, std::vector<Op> ops, int depth);
  bool Fits(const std::vector<Ent>& e, bool with_info) const;
  std::vector<std::vector<Ent>> SplitEnts(const std::vector<Ent>& e) const;
  // 새 블록을 잡아 노드를 쓰고 그 paddr을 돌려준다 (물리 오브젝트라 oid=paddr).
  int64_t WriteNew(uint16_t flags, uint16_t level, uint32_t type,
                   const std::vector<Ent>& e, bool with_info);

  Container* c_;
  uint64_t new_xid_;
  uint32_t bs_;
  const Alloc* alloc_ = nullptr;
  BTreeInfo info_{};
  uint32_t root_type_ = 0, node_type_ = 0, subtype_ = 0;
  Result res_;
};

}  // namespace apfs
