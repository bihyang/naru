#pragma once
#include <cstdint>
#include <string>
#include <vector>

#include "apfs/device.h"

namespace apfs {

// 빈 볼륨 하나가 차지하는 블록 여섯의 자리. 포맷과 "볼륨 추가"가 같은 코드를 쓴다.
struct EmptyVolumeLayout {
  uint64_t fstree = 0, vom_tree = 0, vom_phys = 0, extref = 0, snapmeta = 0;
  uint64_t fstree_oid = 0;  // 가상 oid (볼륨 omap 이 푼다)
  uint64_t apsb_oid = 0;    // 가상 oid (컨테이너 omap 이 푼다)
};
// 반환 순서: fs-tree · omap 트리 · omap_phys · extentref · snap_meta · APSB.
std::vector<std::vector<uint8_t>> BuildEmptyVolumeBlocks(
    const EmptyVolumeLayout& layout, uint32_t block_size, uint64_t xid,
    uint64_t timestamp, const std::string& volname, bool case_sensitive,
    uint32_t owner, uint32_t group, const uint8_t vol_uuid[16],
    uint32_t fs_index);

// 빈 APFS 컨테이너 + 볼륨 하나를 만든다 (newfs_apfs 상당).
//
// 온디스크 모양은 macOS 가 만든 flat.dmg·small.dmg 를 떠서 확정했다 — 근거와 숫자는
// FORMAT-PLAN.md 에 있다. 여기 구현은 그 문서 그대로다.
//
// **안전핀**: 포맷은 되돌릴 수 없다. 그래서 호출자가 명시적으로 허용하지 않는 한
// raw 디바이스는 거부한다(초판은 이미지 파일 전용). 판정 오라클인 fsck_apfs 는 맥에만
// 있으므로, 실디스크 개방은 fsck 통과를 확인한 뒤에 한다.
struct FormatOptions {
  std::string volname = "untitled";
  uint64_t blocks = 0;        // 0 = 디바이스 크기에서 계산
  uint32_t block_size = 4096;
  bool case_sensitive = false;  // 기본은 macOS 기본값(대소문자 무시 + 정규화 무시)
  bool allow_device = false;    // raw 디바이스 허용 (기본 거부 — 안전핀)
  uint32_t owner = 501, group = 20;  // 루트 디렉터리 소유자
  // 체크포인트 링 크기. 0 = 컨테이너 크기에서 자동. 진단·실험용 수동 지정.
  uint32_t xp_desc_blocks = 0, xp_data_blocks = 0;
  uint32_t fq_main_limit = 0;  // 0 = 자동. 진단용
  // 컨테이너가 시작할 **절대 바이트 오프셋**. 파티션 안에 쓸 때 쓴다 (0 = 파일 처음).
  // 읽기 쪽 `Container::Open(dev, base)` 와 같은 규약이다 — 디바이스 주소는 절대값이고
  // base 를 따로 받는다. base 를 주면 blocks 도 같이 줘야 한다(범위를 코드가 알 수 없다).
  uint64_t base = 0;
  // **봉인 볼륨(SSV)으로 만든다.** fs-tree 를 해시드/NOHEADER 로 쓰고, 무결성 메타에
  // 루트 해시를 앵커하고, 빈 fext 트리를 둔다. 채점은 `apfs_checkseal` + `fsck_apfs`.
  // 이 볼륨은 봉인 쓰기를 키울 **스냅샷 없는 픽스처**이기도 하다 — 실물 봉인 볼륨은
  // 부팅 스냅샷을 달고 있어 스냅샷 컨테이너 가드에 먼저 걸린다.
  bool sealed = false;
};

struct FormatResult {
  uint64_t blocks = 0;
  uint64_t ip_base = 0, ip_block_count = 0;
  uint64_t first_free = 0;  // 구조체가 끝나는 지점 (일반 영역 시작)
};

// path 가 raw 디바이스처럼 보이는가 (POSIX 블록/캐릭터 디바이스, Windows \\.\ 경로).
bool PathLooksLikeDevice(const std::string& path);

// dev 는 쓰기 가능으로 열려 있어야 한다. path 는 안전핀 판정에만 쓴다.
// 성공하면 FormatResult, 실패하면 예외.
FormatResult FormatContainer(FileDevice& dev, const std::string& path,
                             const FormatOptions& opt);

}  // namespace apfs
