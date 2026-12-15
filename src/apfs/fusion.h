#pragma once
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "apfs/device.h"
#include "apfs/types.h"

namespace apfs {

// Fusion 컨테이너 — 애플이 SSD 한 장과 HDD 한 장을 **하나의 컨테이너**로 묶던 것.
//
// 왜 따로 다뤄야 하나: 두 장이 각자 0번 블록부터 시작하는 **별개의 주소 공간**이다.
// AppleRAID concat 처럼 이어 붙인 선형 주소가 아니다. 블록 주소의 한 비트가 어느
// 장치인지를 말하고(`FusionTier2Flag`), 남은 비트가 그 장치 안의 블록 번호다.
//
// 실측으로 확정한 것 (2026-08-18, 인텔 맥 macOS 14.6.1 이 만든 픽스처 +
// 애플 실리콘 게스트가 만든 빈 픽스처, 두 벌에서 같이 확인):
//   - `nx_incompatible_features` 에 FUSION(0x100)이 얹힌다
//   - `nx_block_count` 는 **두 장을 합친 수**다 (8GiB+16GiB → 6,291,456)
//   - **두 장 다 블록 0 에 NXSB 사본**을 갖는다. 컨테이너 UUID·체크포인트 포인터까지
//     전부 같고 **다른 건 `nx_fusion_uuid` 의 마지막 바이트 하위 비트 하나**다 —
//     main 이 0, tier2 가 1. 그래서 순서를 사람이 안 알려 줘도 알아낼 수 있다.
//   - WBC(쓰기 되돌림 캐시)가 main 앞머리를 차지해 체크포인트 영역을 뒤로 민다.
//     일반 컨테이너의 배치를 가정하면 안 되는 지점이지만, 읽기는 슈퍼블록이 말하는
//     `xp_desc_base` 를 그대로 따르므로 따로 할 일은 없다.
struct FusionMember {
  std::string path;
  uint64_t container_offset = 0;  // 그 파일 안에서 컨테이너가 시작하는 바이트
  uint64_t length = 0;            // 거기서부터 파일 끝까지
  bool tier2 = false;             // fusion_uuid 마지막 바이트의 하위 비트
  NxSuperblock sb{};              // 블록 0 사본 (체크섬 검증을 통과한 것)
};

struct FusionPair {
  FusionMember main;
  FusionMember tier2;
};

// 경로 둘에서 Fusion 한 벌을 읽어 순서를 정한다. 순서는 아무래도 좋다 —
// `nx_fusion_uuid` 로 누가 main 인지 가린다. 짝이 안 맞으면 무엇이 어긋났는지
// 말하고 throw 한다. **한 장만으로는 아무것도 못 한다** (두 장이 한 벌이다).
FusionPair ReadFusionPair(const std::string& path_a, const std::string& path_b);

// 도구들이 이미지 인자로 Fusion 한 벌을 받을 수 있게 한다.
//   fusion:<디스크A>,<디스크B>
// 접두사가 없으면 nullptr — 호출한 쪽이 평소대로 연다.
// (경로에 쉼표가 있으면 이 표기를 못 쓴다. 그때는 심볼릭 링크로 걸 것.)
//
// 쓰기로도 연다. 다만 **새 블록은 main 에서만 잡고**, tier2 블록을 해제해야 하는
// 연산은 spaceman 이 이유를 말하며 거부한다(아직 tier2 할당 회계가 없다).
std::unique_ptr<FileDevice> OpenFusionSpec(const std::string& spec,
                                           bool writable = false);

}  // namespace apfs
