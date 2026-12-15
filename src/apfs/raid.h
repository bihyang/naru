#pragma once
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "apfs/device.h"

namespace apfs {

// AppleRAID 세트 조립.
//
// 맥에서 RAID 세트로 쓰던 디스크를 윈도우에 꽂으면 조립해 줄 macOS 가 없다. 컨테이너는
// 멤버 여러 장에 걸쳐 있어서 한 장만으로는 슈퍼블록조차 안 보인다. 그래서 멤버들을
// 직접 이어 붙여 하나의 주소 공간으로 만든다.
//
// 형식은 실측으로 확정했다 (`diskutil appleRAID create` 로 만든 세트를 뜯었다):
//   파티션 **마지막 4096 바이트**에 헤더가 있다.
//     0x00  "AppleRAIDHeader\0"
//     0x10  세트 UUID (ASCII, NUL 패딩, 64바이트 칸)
//     0x50  멤버 UUID (ASCII, NUL 패딩, 64바이트 칸)
//     0x98  `<dict>` 로 시작하는 애플식 XML plist (<?xml 선언이 없다).
//           ID=/IDREF= 역참조를 쓴다 — Members 배열의 자기 자신은 IDREF 로 나온다.
//   데이터 영역은 **파티션 시작부터 ChunkCount×ChunkSize 바이트**다.
//   (실측: 419364864 = diskutil 이 보고한 멤버 크기와 정확히 일치)
struct RaidMember {
  std::string path;
  std::string set_uuid;
  std::string member_uuid;
  std::string set_name;
  std::string level;          // "Concat" / "Stripe" / "Mirror"
  uint64_t data_start = 0;    // 이미지 안에서 데이터가 시작하는 바이트 오프셋
  uint64_t data_length = 0;   // ChunkCount × ChunkSize
  uint64_t chunk_size = 0;
  uint64_t chunk_count = 0;
  uint32_t index = 0;                 // 세트 안에서의 순서
  std::vector<std::string> order;     // Members 배열 (UUID, 조립 순서)
};

// 경로 하나에서 AppleRAID 멤버 헤더를 읽는다. 멤버가 아니면 nullopt.
std::optional<RaidMember> ReadRaidMember(const std::string& path);

struct RaidSet {
  std::string set_uuid;
  std::string set_name;
  std::string level;
  std::vector<RaidMember> members;  // 조립 순서대로
  uint64_t total = 0;               // 조립된 전체 크기
};

// 여러 경로에서 **같은 세트**의 멤버를 모아 조립 순서를 정한다.
// 멤버가 모자라거나 세트가 섞여 있으면 무엇이 문제인지 말하고 throw 한다.
RaidSet AssembleRaidSet(const std::vector<std::string>& paths);

// 도구들이 이미지 인자로 세트를 받을 수 있게 한다.
//   raid:멤버1,멤버2[,...]
// 접두사가 없으면 nullptr — 호출한 쪽이 평소대로 파일 하나로 연다.
// (경로에 쉼표가 있으면 이 표기를 못 쓴다. 그때는 멤버를 심볼릭 링크로 걸 것.)
// writable=true 면 조립본에 쓸 수 있다. mirror 는 **모든 멤버**에 쓴다.
std::unique_ptr<FileDevice> OpenRaidSpec(const std::string& spec,
                                         bool writable = false);

}  // namespace apfs
