#pragma once
#include <cstdint>
#include <functional>
#include <span>
#include <unordered_set>
#include <vector>

#include "apfs/container.h"
#include "apfs/types.h"

namespace apfs {

// APFS B-트리 전체 순회. 논리프 노드의 값(자식 oid)을 paddr로 바꾸는 일은
// resolver가 한다 — 물리 트리(omap)는 항등, fs-tree는 볼륨 omap 조회.
class BTree {
 public:
  using Resolver = std::function<int64_t(uint64_t oid)>;
  using Visitor  = std::function<void(std::span<const uint8_t> key,
                                      std::span<const uint8_t> val)>;
  // 노드 블록을 읽은 직후(체크섬 검증 전) 제자리 복호화. 암호화 볼륨 fs-tree용.
  using Decrypt  = std::function<void(int64_t paddr, uint8_t* block)>;

  // 봉인(sealed) 볼륨의 해시드 fs-tree 용 앵커. 실측(2026-08-19, 게스트 15.6.1 의
  // 봉인 System 볼륨)으로 확정한 계약:
  //   - 노드는 NOHEADER — ObjPhys 가 0 이라 **Fletcher 체크섬이 없다.** 무결성은
  //     해시 사슬이 대신한다: 논리프 값 = {자식oid 8B, SHA-256 32B}.
  //   - 자식 해시는 **자식 블록 4096 전체**의 SHA-256.
  //   - 자식 oid 는 **루트의 가상 oid 기준 상대값**이다 (root_oid + rel 을 omap 으로).
  //   - 루트 자신의 해시는 integrity metadata 가 앵커한다.
  struct HashedAnchor {
    uint64_t root_oid = 0;      // 트리 루트의 가상 oid (상대 oid 의 기준)
    uint8_t root_hash[32] = {}; // integrity meta 에 적힌 SHA-256
  };
  BTree(Container& c, int64_t root_paddr, Resolver resolve, Decrypt decrypt = {},
        const HashedAnchor* anchor = nullptr);
  const BTreeInfo& info() const { return info_; }

  // 리프 레코드를 키 순서대로 방문한다
  void WalkLeaves(const Visitor& v);

  // 물리 위치까지 넘기는 방문 (쓰기용). 방문자가 true를 반환하면 멈춘다.
  // val_off_in_block = 리프 블록 내 값의 바이트 오프셋. 조기 종료 시 true 반환.
  using LocVisitor = std::function<bool(std::span<const uint8_t> key,
                                        std::span<const uint8_t> val,
                                        int64_t leaf_paddr, size_t val_off)>;
  bool WalkLeavesLoc(const LocVisitor& v);
  // 검증기용: 루트부터 도달 가능한 모든 B-tree 노드 물리 블록.
  std::vector<int64_t> CollectBlocks();

  // 키 하나를 **하강으로** 찾는다 (전체 순회 없이 O(높이)). 읽을 때마다 트리를 통째로
  // 훑을 수 없는 자리(봉인 볼륨의 파일 데이터 해시 조회)를 위한 것이다.
  // 정렬 규칙은 트리마다 달라 호출자가 준다 — 다만 **찾는 키와 노드 키를 비교하는
  // 데만** 쓰이므로, 그 키 종류의 순서만 정확하면 된다.
  // 해시드 트리면 내려가는 길의 노드를 사슬로 검증한다(Load 가 한다).
  using KeyLess = std::function<bool(std::span<const uint8_t>,
                                     std::span<const uint8_t>)>;
  bool Find(std::span<const uint8_t> key, const KeyLess& less, const Visitor& v);

 private:
  struct Node {
    std::vector<uint8_t> buf;
    BTNodePhys h;
  };
  // want_hash 가 있으면(해시드 트리의 자식) 블록 전체 SHA-256 을 대조한다 —
  // NOHEADER 노드는 체크섬이 없어 이게 유일한 무결성 검사다.
  Node Load(int64_t paddr, const uint8_t* want_hash = nullptr);
  // 논리프 값에서 자식의 물리 주소를 얻는다 (해시드면 상대 oid 해석 + 해시 대조 준비)
  int64_t ChildPaddr(std::span<const uint8_t> val, const uint8_t** want_hash);
  void WalkNode(int64_t paddr, int depth, const Visitor& v,
                std::unordered_set<int64_t>& seen, const uint8_t* want = nullptr);
  bool WalkNodeLoc(int64_t paddr, int depth, const LocVisitor& v,
                   std::unordered_set<int64_t>& seen, const uint8_t* want = nullptr);
  void CollectNodeBlocks(int64_t paddr, int depth,
                         std::unordered_set<int64_t>& seen,
                         std::vector<int64_t>& out, const uint8_t* want = nullptr);
  // i번째 슬롯의 키/값. 값은 리프면 레코드 값, 논리프면 8바이트 자식 oid.
  // 슬롯이 무효(kBtoffInvalid)면 false.
  bool Slot(const Node& n, uint32_t i, std::span<const uint8_t>& key,
            std::span<const uint8_t>& val);
  void ValidateNodeLayout(const Node& n) const;

  Container* c_;
  Resolver resolve_;
  Decrypt decrypt_;
  int64_t root_;
  bool hashed_ = false;
  uint64_t base_oid_ = 0;      // 해시드 트리: 상대 자식 oid 의 기준
  uint8_t root_hash_[32] = {}; // 순회가 루트를 다시 적재할 때 대조할 앵커
  BTreeInfo info_{};
};

}  // namespace apfs
