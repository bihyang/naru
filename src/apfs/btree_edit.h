#pragma once
#include <cstddef>
#include <cstdint>
#include <vector>

#include "apfs/types.h"

namespace apfs {

// 단일 노드(ROOT|LEAF, 가변 KV) B-트리 리프 편집기.
// 레코드를 전부 꺼내(records) 호출자가 삽입/삭제한 뒤 Rebuild()로 압축 재배치한다.
// 프리리스트 부기를 피하는 지연-정답 방식 (mkfs가 만드는 깨끗한 형태로 되쓴다).
// 노드 분할·병합은 안 한다 — 넘치면 Rebuild가 false.
class LeafEditor {
 public:
  struct KV {
    std::vector<uint8_t> key;
    std::vector<uint8_t> val;
  };

  // block: 노드 블록 버퍼(block_size 바이트). 파싱만 하고 소유하지 않는다.
  LeafEditor(uint8_t* block, uint32_t block_size);

  bool ok() const { return ok_; }             // ROOT|LEAF·가변KV 인가
  std::vector<KV>& records() { return recs_; } // 정렬 유지 책임은 호출자

  // recs_ 를 노드에 압축 재배치. 넘치면 false(변경 없음). 성공 시 Fletcher까지 봉인.
  bool Rebuild();

  const BTNodePhys& header() const { return h_; }

 private:
  uint8_t* b_;
  uint32_t bs_;
  BTNodePhys h_{};
  size_t toc_ = 0, keybase_ = 0, val_end_ = 0;
  bool ok_ = false;
  std::vector<KV> recs_;
};

// 가변 KV 노드(ROOT/내부/리프 무관)를 레코드 목록으로 연다. 고정 KV면 false.
// 내부 노드의 값은 8바이트 자식 oid. ROOT면 끝의 BTreeInfo를 값 영역에서 제외한다.
bool ParseVarKvNode(const uint8_t* block, uint32_t bs, BTNodePhys& h,
                    std::vector<LeafEditor::KV>& out);

// 가변 KV 노드를 처음부터 작성한다 (분할로 만든 새 노드용).
// is_root면 끝에 BTreeInfo(root_info 복사 + key_count/node_count 지정)를 붙인다.
// obj_phys(oid/xid/type/subtype)도 채우고 Fletcher까지 봉인. 안 맞으면 false.
bool BuildVarKvNode(uint8_t* buf, uint32_t bs, uint16_t flags, uint16_t level,
                    uint64_t oid, uint64_t xid, uint32_t type, uint32_t subtype,
                    const std::vector<LeafEditor::KV>& recs,
                    const BTreeInfo* root_info, uint64_t key_count,
                    uint64_t node_count);

}  // namespace apfs
