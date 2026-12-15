#pragma once
#include <cstdint>
#include <optional>
#include <vector>

#include "apfs/device.h"

namespace apfs {

// GPT에서 APFS 파티션(타입 7C3457EF-0000-11AA-AA11-00306543ECAC)의 바이트
// 오프셋을 찾는다. 섹터 512/4096 둘 다 시도한다.
std::optional<uint64_t> FindApfsPartitionOffset(FileDevice& dev);
// GPT 의 모든 파티션 시작 오프셋 (타입 무관) — HFS+ 등 다른 시그니처 탐색용.
std::vector<uint64_t> ListPartitionOffsets(FileDevice& dev);

// 파티션의 시작·끝(반열림) 바이트 범위. 끝이 필요한 쪽(AppleRAID 헤더는 파티션
// **마지막** 4096 바이트에 있다)이 직접 세지 않게 한다.
struct PartitionExtent {
  uint64_t start = 0;
  uint64_t end = 0;  // 반열림
};
std::vector<PartitionExtent> ListPartitionExtents(FileDevice& dev);

// APFS 를 못 찾았을 때, 이유를 말해 줄 수 있으면 말해 준다.
// AppleRAID 멤버는 **세트 전체가 있어야** 읽힌다: 컨테이너가 멤버들에 걸쳐 있어서
// 디스크 하나만 보면 슈퍼블록이 아예 안 보인다. 그냥 "컨테이너 없음"이라고만 하면
// 디스크가 깨진 줄 알게 되므로 구분해서 알린다.
enum class PartitionHint { kNone, kAppleRaidMember };
PartitionHint HintForMissingApfs(FileDevice& dev);
// 사람이 읽을 설명 (kNone 이면 빈 문자열).
const char* PartitionHintMessage(PartitionHint hint);

}  // namespace apfs
