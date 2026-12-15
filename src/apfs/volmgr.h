#pragma once
#include <cstdint>
#include <string>

#include "apfs/device.h"

namespace apfs {

// 컨테이너의 볼륨 목록을 바꾼다 — 추가·삭제·한도.
//
// APFS 볼륨은 자기 크기를 갖지 않는다(컨테이너 공간을 다 같이 나눠 쓴다). 그래서
// "크기 조절"에 해당하는 것은 APSB 의 예약·상한 두 필드뿐이고 그게 SetVolumeLimits 다.
//
// 새 볼륨의 온디스크 모양은 **포맷과 같은 코드**로 짓는다(`BuildEmptyVolumeBlocks`) —
// 포맷은 fsck_apfs 와 네이티브 마운트로 검증된 모양이라 여기서 새로 만들지 않는다.
//
// **커밋 절차가 이 파일의 핵심이다** (처음에 여기서 두 번 틀렸다):
//   ① 블록을 다 잡고 쓴 **뒤에** 옛 블록을 반납한다. 순서를 뒤집으면 방금 쓴 블록을
//      다시 내주게 된다.
//   ② `Spaceman::CommitMetadataCoW` 를 반드시 부른다. 비트맵·cib 자체도 CoW 대상이라
//      이걸 빼면 fsck 가 `underallocation`/`overallocation` 으로 잡는다.
//   ③ NX 의 `fs_oid` 는 `CommitCheckpointFull` 의 nx_patch 훅으로 고친다. 그 함수는
//      슈퍼블록을 디스크에서 다시 읽으므로 호출자가 사본을 고쳐 봐야 반영되지 않는다
//      (그렇게 했다가 fsck 가 `orphan omap mapping` 으로 잡았다).
//
// 스냅샷이 있는 컨테이너에서는 전부 거부한다 — 허용된 mutation 집합에 없다.
struct VolumeChange {
  uint64_t xid = 0;        // 커밋된 체크포인트
  uint32_t fs_index = 0;   // 건드린 슬롯
  uint64_t fs_oid = 0;     // 그 볼륨의 oid
};

// 빈 볼륨을 하나 더한다. 빈 슬롯이 없으면 거부한다 — `max_file_systems` 는 포맷 때
// 컨테이너 크기로 정해지고(512MiB 당 하나, 실측) 여기서 늘리지 않는다.
VolumeChange AddVolume(FileDevice& dev, uint64_t base, const std::string& name,
                       bool case_sensitive = false, uint32_t owner = 501,
                       uint32_t group = 20);

// 볼륨 하나를 없앤다. **빈 볼륨만** — 파일이 남아 있으면 거부한다(익스텐트·extentref
// 를 푸는 건 파일 삭제 경로가 할 일이다). 마지막 볼륨도 남긴다.
VolumeChange RemoveVolume(FileDevice& dev, uint64_t base, uint32_t fs_index);

// 볼륨 역할(APSB.role)을 정한다. macOS 는 이 값으로 System/Data 를 가른다 —
// `diskutil apfs list` 가 그대로 보고하므로 우리가 쓴 값을 네이티브로 채점할 수 있다.
VolumeChange SetVolumeRole(FileDevice& dev, uint64_t base, uint32_t fs_index,
                           uint16_t role);

// 예약(reserve)·상한(quota) 블록 수. 둘 다 0 이면 "제한 없음"이다.
VolumeChange SetVolumeLimits(FileDevice& dev, uint64_t base, uint32_t fs_index,
                             uint64_t reserve_blocks, uint64_t quota_blocks);

}  // namespace apfs
