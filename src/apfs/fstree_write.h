#pragma once
#include <array>
#include <cstdint>
#include <functional>
#include <vector>

#include "apfs/btree_edit.h"
#include "apfs/container.h"
#include "apfs/types.h"

namespace apfs {

// fs-tree(가변 KV) 다중 레벨 편집 — 삽입(M3.6) · 값 수정 · 제거(M3.8).
//
// **왜 부모를 대개 안 고쳐도 되는가**: fs-tree 노드는 omap으로 해석되는 가상 오브젝트라
// 부모가 들고 있는 건 자식의 paddr이 아니라 **oid**다. 그래서 내용이 바뀐 노드는 oid를
// 유지한 채 새 paddr로 CoW하고 omap 매핑만 갈아끼우면 부모는 그대로 맞다. 부모를 정말
// 고쳐야 하는 경우는 셋뿐이다:
//   ① 자식의 첫 키가 바뀜 → 부모의 라우팅 키 갱신
//   ② 자식이 분할돼 형제가 생김 → 부모에 라우팅 엔트리 삽입
//   ③ 자식이 비어 사라짐 → 부모에서 라우팅 엔트리 제거
// 그 부모도 같은 규칙으로 CoW되며 위로 전파된다. 루트가 넘치면 내용을 새 자식 노드들로
// 내리고 루트는 레벨이 하나 오른다 — 루트 oid는 APSB가 가리키므로 유지한다.
//
// 제거는 빈 노드를 걷어내고, **붙어 있는 자식 둘이 한 노드에 들어가면 합친다**.
// 자식이 하나만 남은 내부 루트는 층을 내린다(루트 oid 는 APSB 가 가리키므로 유지).
// 회전 재균형은 하지 않는다 — 합쳐지지 않는 짝은 그대로 둔다.
//
// ⚠️ **병합은 같은 oid 를 한 트랜잭션에서 두 번 쓰는 일이다.** 지킬 것 둘:
//   ① 형제를 읽을 때 `resolve_`(이 트랜잭션 **이전** 매핑) 대신 그 판에서 쓴 새 paddr 을
//      쓴다 — 아니면 방금 지운 레코드가 되살아난 낡은 내용을 합치게 된다.
//   ② 앞서 등록한 omap 매핑과 그때 잡은 자리를 걷어내고 다시 등록한다 — 아니면 같은
//      키가 둘이 되어 노드를 못 찾는다.
// 채점은 tests/fstree_plan_invariants_test.cpp 가 연산마다 한다.
//
// 이 클래스는 트리 모양만 책임진다. 블록 할당은 alloc 콜백, omap 등록·해제와 옛 블록
// 반납·APSB 회계·체크포인트 커밋은 호출자(트랜잭션)가 Plan을 보고 한다.
struct FsTreeInsertPlan {
  // 새로 쓴 노드들: (oid, 새 paddr) — omap에 새 xid로 등록해야 한다
  std::vector<std::pair<uint64_t, int64_t>> mapped;
  // 옛 매핑을 지워야 하는 (oid, 옛 xid) — 노드 헤더의 o_xid에서 읽은 값.
  // 사라진 노드도 여기 들어간다(mapped에는 없다).
  std::vector<OmapKey> remapped;
  std::vector<int64_t> freed;   // 반납할 옛 paddr (CoW로 버려진 것 + 사라진 노드)
  uint64_t next_oid = 0;        // 새 노드에 쓰고 남은 next_oid
  uint64_t key_count = 0;       // 새 btree_info.key_count (리프 레코드 총수)
  uint64_t node_count = 0;      // 새 btree_info.node_count
  size_t splits = 0;            // 분할로 새로 생긴 노드 수 (진단용)
  size_t erased = 0;            // 실제로 지운 레코드 수
  int64_t new_root_paddr = 0;   // 물리 트리일 때 새 루트 자리
  size_t dropped_nodes = 0;     // 사라진 노드 수 (빈 노드 · 병합 · 루트 접기)
  // 실제로 새 paddr 에 쓴 노드 수. **되감아도 줄이지 않는다** — 병합이 물린 자리는
  // 잡았다가 반납한 것이라 할당·반납 양쪽에 한 번씩 들어가야 APSB 회계가 맞는다.
  size_t allocated_nodes = 0;
  bool grew_level = false;      // 루트 분할로 트리 높이가 늘었나
  // 봉인 볼륨: 새 루트 블록의 SHA-256. 커밋이 무결성 메타의 앵커를 이걸로 간다.
  bool sealed = false;
  uint8_t root_hash[32] = {};
};

class FsTreeEditor {
 public:
  using KV = LeafEditor::KV;
  using Resolver = std::function<int64_t(uint64_t oid)>;  // 가상 oid → paddr
  using Less = std::function<bool(const std::vector<uint8_t>&,
                                  const std::vector<uint8_t>&)>;
  using Alloc = std::function<int64_t()>;  // 새 블록 하나
  // 암호화 볼륨의 fs-tree 노드용 훅. 비어 있으면 평문 볼륨.
  // **XTS 는 암/복호가 대칭이 아니다** — 반드시 둘 다 줘야 한다. 트윅이 paddr 이라
  // 암호화는 자리가 정해진 뒤(쓰기 직전), 복호는 읽은 직후에 부른다.
  using Crypt = std::function<void(int64_t paddr, uint8_t* block)>;

  enum class Kind { Insert, Mutate, EraseByOid };

  // 트리에 가할 연산 하나. 전부 같은 하강 경로로 라우팅된다.
  struct Op {
    Kind kind = Kind::Insert;
    std::vector<uint8_t> key;                        // Insert/Mutate 의 키
    std::vector<uint8_t> val;                        // Insert 의 값
    std::function<void(std::vector<uint8_t>&)> mut;  // Mutate: 기존 값 수정
    // EraseByOid: 이 obj_id 에 달린 레코드를 지운다. fs-tree 키는 obj_id 가 1차 정렬
    // 기준이라 한 obj_id 의 레코드(inode·xattr·dstream·익스텐트)는 연속이다.
    uint64_t oid = 0;
    // 있으면 그 obj_id 범위 안에서 이 조건인 레코드만 지운다. drec 은 부모 obj_id 밑에
    // 있어서 값의 file_id 로 골라내야 하는데, 이름 해시를 되짚지 않고 이걸로 해결한다.
    std::function<bool(const std::vector<uint8_t>& key,
                       const std::vector<uint8_t>& val)> pred;
  };
  static Op InsertOp(KV kv) {
    Op o;
    o.kind = Kind::Insert;
    o.key = std::move(kv.key);
    o.val = std::move(kv.val);
    return o;
  }
  static Op MutateOp(std::vector<uint8_t> key,
                     std::function<void(std::vector<uint8_t>&)> f) {
    Op o;
    o.kind = Kind::Mutate;
    o.key = std::move(key);
    o.mut = std::move(f);
    return o;
  }
  static Op EraseOp(uint64_t obj_id,
                    std::function<bool(const std::vector<uint8_t>&,
                                       const std::vector<uint8_t>&)> pred = {}) {
    Op o;
    o.kind = Kind::EraseByOid;
    o.oid = obj_id;
    o.pred = std::move(pred);
    return o;
  }

  // physical=true 면 **물리 트리**(extentref 등)로 다룬다: 노드 oid == 자기 paddr 이라
  // 자식이 옮겨가면 부모의 포인터도 갈아끼워야 하고, omap 에는 아무것도 안 넣는다.
  // (기본값 false = fs-tree 처럼 가상 오브젝트. 부모는 oid 만 들고 있어 안 건드려도 된다)
  FsTreeEditor(Container& c, Resolver resolve, Less less, uint64_t new_xid,
               bool physical = false, Crypt encrypt = {}, Crypt decrypt = {})
      : c_(&c), resolve_(std::move(resolve)), less_(std::move(less)),
        new_xid_(new_xid), bs_(c.block_size()), physical_(physical),
        encrypt_(std::move(encrypt)), decrypt_(std::move(decrypt)) {}

  // root_oid/root_paddr의 트리에 ops를 적용하고 바뀐 노드를 전부 써낸다.
  // ops는 키 오름차순일 필요 없다 (내부에서 자식별로 배분).
  FsTreeInsertPlan Apply(uint64_t root_oid, int64_t root_paddr,
                         std::vector<Op> ops, uint64_t next_oid,
                         const Alloc& alloc);

  // 봉인 볼륨의 해시드 fs-tree 로 다룬다. base_oid 는 상대 자식 oid 의 기준(루트 oid),
  // xid_of 는 oid 의 **현재 omap 매핑 xid**를 돌려준다(노드 헤더가 0이라 필요하다).
  void SetSealed(uint64_t base_oid, std::function<uint64_t(uint64_t)> xid_of) {
    sealed_ = true;
    base_oid_ = base_oid;
    sealed_xid_ = std::move(xid_of);
  }

 private:
  struct SubResult {
    int64_t paddr = 0;  // 물리 트리에서 이 노드의 새 자리 (부모가 갈아끼운다)
    std::vector<uint8_t> first_key;  // 이 서브트리의 새 첫 키 (부모 라우팅용)
    // 분할로 생긴 형제들 (첫 키, 새 oid) — 부모가 자기 슬롯 뒤에 끼워 넣는다
    std::vector<std::pair<std::vector<uint8_t>, uint64_t>> siblings;
    bool dead = false;  // 비어서 사라짐 — 부모가 라우팅 엔트리를 지운다
    // 봉인 트리: 이 노드 블록의 SHA-256. **부모가 자기 라우팅 값에 박아야** 한다.
    std::array<uint8_t, 32> hash{};
    // 분할 형제들의 해시 (siblings 와 같은 순서)
    std::vector<std::array<uint8_t, 32>> sibling_hashes;
  };
  SubResult Descend(uint64_t oid, int64_t paddr, std::vector<Op> incoming,
                    int depth);
  bool Fits(const std::vector<KV>& rr, bool with_info) const;
  // rr을 한 노드에 들어가는 조각들로 나눈다 (2조각부터 늘려가며).
  std::vector<std::vector<KV>> SplitRecords(const std::vector<KV>& rr) const;
  int64_t WriteNode(uint64_t oid, uint16_t flags, uint16_t level, uint32_t type,
                    const std::vector<KV>& rr, bool with_info,
                    uint8_t* out_hash = nullptr);
  // 봉인 트리 전용 도우미 (아래 SetSealed 참고)
  uint64_t ChildOidOf(const KV& r) const;
  uint64_t OldXid(uint64_t oid, uint64_t header_xid) const;
  KV MakeRoutingOf(const std::vector<uint8_t>& key, uint64_t oid,
                   const uint8_t* hash) const;

  Container* c_;
  Resolver resolve_;
  Less less_;
  uint64_t new_xid_;
  uint32_t bs_;
  bool physical_ = false;
  Crypt encrypt_, decrypt_;
  const Alloc* alloc_ = nullptr;

  // ── 봉인(sealed) 볼륨의 해시드 fs-tree ────────────────────────────────────
  // 노드에 obj_phys 가 없고(NOHEADER) 무결성은 해시 사슬이 대신한다:
  // 논리프 값 = {자식 oid의 **루트 기준 상대값** 8B, 자식 블록 4096 의 SHA-256 32B}.
  // 그래서 **자식이 바뀌면 부모도 반드시 다시 써야** 한다 — 다행히 이 편집기는
  // 하강 경로의 노드를 어차피 전부 CoW 한다.
  bool sealed_ = false;
  uint64_t base_oid_ = 0;   // 상대 oid 의 기준 (= 루트 oid)
  // 옛 매핑을 지우려면 옛 xid 가 필요한데 봉인 노드의 헤더는 0이다 — omap 에 묻는다.
  std::function<uint64_t(uint64_t oid)> sealed_xid_;

  BTreeInfo info_{};        // 루트에서 읽어 갱신해 나가는 트리 요약
  uint32_t root_type_ = 0;  // 루트 오브젝트 타입 (BTREE)
  uint32_t node_type_ = 0;  // 비루트 노드 타입 (BTREE_NODE)
  uint32_t subtype_ = 0;
  uint64_t next_oid_ = 0;
  FsTreeInsertPlan plan_;
};

}  // namespace apfs
