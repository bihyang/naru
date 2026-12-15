#pragma once

#include <cstdint>
#include <span>
#include <vector>

namespace apfs {

struct ExtentRefDeltaRecord {
  uint64_t start = 0;
  uint64_t len = 0;
  uint64_t owner = 0;
  int32_t refcnt = 0;
  uint64_t kind = 0;
};

struct ExtentOwnership {
  uint64_t start = 0;
  uint64_t len = 0;
  uint64_t owner = 0;
  int64_t refcnt = 0;
  bool operator==(const ExtentOwnership&) const = default;
};

struct ExtentRefMutationDelta {
  uint64_t start = 0;
  uint64_t len = 0;
  int32_t refcnt_delta = 0;
};

ExtentRefDeltaRecord DecodeExtentRefValue(uint64_t start,
                                           std::span<const uint8_t> value);
std::vector<uint8_t> EncodeExtentRefValue(uint64_t len, uint64_t owner,
                                          int32_t refcnt, uint64_t kind);

// 각 active snapshot의 extentref tree를 오래된 것부터 적용하고 마지막에 live tree를
// 적용하면 해당 시점의 물리 extent ownership이 된다. NEW는 새 ownership, UPDATE는
// 직전 snapshot 상태에 대한 signed refcount delta다. APFS가 디스크에 쓰는 UPDATE의
// owner UINT64_MAX는 직전 ownership을 그대로 쓴다는 뜻이다.
std::vector<ExtentOwnership> ApplyExtentRefDeltaTree(
    const std::vector<ExtentOwnership>& base,
    const std::vector<ExtentRefDeltaRecord>& delta);

// 현재 ownership과 mutation 뒤 목표 ownership의 최소 NEW/UPDATE record를 계산한다.
// owner 불일치나 비정상 refcount는 첫 디스크 mutation 전에 예외로 닫힌다.
std::vector<ExtentRefDeltaRecord> PlanExtentRefDelta(
    const std::vector<ExtentOwnership>& current,
    const std::vector<ExtentOwnership>& target);

// 한 mutation의 기존 extent 참조수 변화와 새 allocation을 순수 적용한다.
// delta 범위는 current ownership이 빈틈없이 덮어야 하고 delta끼리는 겹칠 수 없다.
// additions는 mutation 전 ownership 또는 서로 겹칠 수 없다. 반환값은 인접한
// 동일 ownership을 합친 정규형이다.
std::vector<ExtentOwnership> ApplyExtentRefMutation(
    const std::vector<ExtentOwnership>& current,
    const std::vector<ExtentRefMutationDelta>& deltas,
    const std::vector<ExtentOwnership>& additions);

}  // namespace apfs
