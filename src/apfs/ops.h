#pragma once
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <vector>

#include "apfs/container.h"
#include "apfs/crypto.h"
#include "apfs/device.h"
#include "apfs/types.h"
#include "apfs/volume.h"

namespace apfs {

// 파일시스템 쓰기 연산 — **호출 하나가 완전한 트랜잭션 하나**다.
// 매번 컨테이너를 열어 최신 체크포인트를 잡고, 바꾸고, 새 체크포인트로 커밋한다.
// 그래서 라이브 마운트(nrmount)가 연산마다 이걸 그대로 부를 수 있다. 느리지만
// fsck·네이티브 마운트로 검증된 경로를 CLI와 마운트가 공유한다는 게 핵심이다.
//
// 실패하면 예외를 던지며, 그 시점까지 디스크는 **옛 체크포인트 그대로**다(전부 CoW).
class WriteOps {
 public:
  // dev 는 쓰기 가능으로 열려 있어야 한다. base 는 컨테이너 시작 오프셋(GPT면 파티션 위치).
  // password 를 주면 암호화(FileVault) 볼륨에도 쓴다. 평문 볼륨이면 무시된다.
  WriteOps(FileDevice& dev, uint64_t base, std::string password = {},
           uint32_t fs_index = 0)
      : dev_(&dev), base_(base), password_(std::move(password)), fs_index_(fs_index) {}
  ~WriteOps() { crypto::SecureErase(password_); }

  // 마운트가 상주 볼륨을 넘겨 주면 **LoadTree 를 건너뛴다**. 쓰기 비용의 95%가
  // 이 전체 재로드였다(30k 파일에서 14ms). 넘겨받은 볼륨은 호출자가 커밋 뒤
  // RefreshMetadata + ApplyDelta 로 최신 상태를 유지할 책임이 있다.
  void UseResident(Container* c, const CheckpointInfo* cp, Volume* v) {
    res_c_ = c;
    res_cp_ = cp;
    res_v_ = v;
  }

  struct Result {
    FsDelta delta;              // 메모리 상태 갱신용 변화 기록
    uint64_t new_id = 0;        // 만들어진 오브젝트 id (생성 계열)
    uint64_t xid = 0;           // 커밋된 체크포인트 xid
    size_t nodes_written = 0;   // CoW로 다시 쓴 fs-tree 노드 수
    size_t splits = 0;          // 노드 분할 수
    size_t dropped_nodes = 0;   // 걷어낸 노드 수 (빈 노드 · 병합 · 루트 접기)
    size_t erased = 0;          // 지운 레코드 수
    size_t omap_splits = 0;
    unsigned omap_levels = 0;
    uint64_t blocks = 0;        // 할당/해제한 데이터 블록 수
    int64_t start_block = 0;    // 데이터가 놓인 시작 블록
    bool grew_level = false;    // 트리 높이가 늘었나
    bool reload = false;        // 복합 델타라 상주 트리를 다시 읽어야 하나
  };

  // 루트 아래에 빈 파일(is_dir=false) 또는 빈 디렉터리(is_dir=true). path = "/이름"(ASCII).
  // snapshot-bearing plain APFS에서도 OMAP history와 checkpoint barriers를 보존한다.
  Result Create(const std::string& path, bool is_dir,
                const std::string* symlink_target = nullptr);
  // 심볼릭 링크. 대상은 `com.apple.fs.symlink` 확장 속성에 **NUL 까지 포함해** 들어가고
  // (flags=0x6 = EMBEDDED|FILE_SYSTEM_OWNED, 실측), inode 는 S_IFLNK|0755 · drec 는
  // DT_LNK(10) · APSB 는 num_symlinks 를 올린다. 전부 macOS 가 만든 것을 떠서 확정했다.
  // 데이터 스트림은 없다 — 크기는 대상 문자열 길이로 보인다.
  Result CreateSymlink(const std::string& path, const std::string& target);
  // 하드링크 — 같은 inode 에 이름 하나를 더 단다.
  //
  // **형식은 macOS 가 만든 것을 떠서 확정했다**: 이름마다 sibling id 하나를 쓰고,
  // 그 id 로 세 곳이 엮인다 — ①drec 값 뒤에 SIBLING_ID 확장필드(type 1) ②inode 밑의
  // SIBLING_LINK 레코드(키 = inode|type5 + sibling_id, 값 = 부모 + 이름) ③sibling_id 를
  // obj_id 로 갖는 SIBLING_MAP 레코드(값 = file_id).
  //
  // **첫 링크를 걸 때는 기존 이름도 같이 sibling 으로 바꾼다** — macOS 볼륨을 떠 보면
  // 원래 이름에도 sibling link·map 이 생기고 그 drec 에 확장필드가 붙어 있다.
  // sibling id 는 inode 와 같은 oid 공간(APSB next_obj_id)에서 발급한다.
  // APSB 의 객체 수 카운터는 **안 올린다**(이름만 느는 것이라 실측도 그대로였다).
  Result CreateHardlink(const std::string& existing, const std::string& newpath);
  // 파일(is_dir=false) 또는 빈 디렉터리(is_dir=true) 삭제. 빈 디렉터리 삭제도
  // snapshot-bearing plain APFS에서 파일 삭제와 같은 보존 경로를 탄다.
  // Dokan Cleanup처럼 실패를 돌려줄 수 없는 경로는 이 검사를 먼저 호출해야 한다.
  static void ValidateRemove(const Volume& volume, const std::string& path,
                             bool is_dir);
  Result Remove(const std::string& path, bool is_dir);
  // 개명 + 다른 디렉터리로 이동.
  Result Rename(const std::string& from, const std::string& to);
  // **내용 있는** 파일을 만든다. 이미 있으면 inode/drec는 보존하고
  // 데이터 스트림만 하나의 체크포인트 트랜잭션으로 교체한다.
  Result WriteNewFile(const std::string& path, const std::vector<uint8_t>& data);
  // 존재하는 정규 파일의 내용 전체를 원자적으로 교체한다. 하드링크는 같은
  // inode를 보니 모든 이름에 반영되고, 클론과 (내용 속성이 아닌) 스트리밍 xattr은
  // 거부한다. **압축(decmpfs) 파일은 풀어서 평범한 파일로 만든다** — macOS 커널이
  // 하는 것과 같다(다시 압축하지는 않는다). **클론은 끊는다**: 이 inode 에 새 스트림
  // id 를 주고 옛 dstream_id 참조수를 줄인다(상대 클론은 그대로 남는다).
  // 자세한 규약은 ops.cpp 의 그 자리 주석.
  Result ReplaceFile(const std::string& path, const std::vector<uint8_t>& data);

  // 새 내용을 **통째로 안 받는** 형태. 압축·클론 파일을 펴서 다시 쓸 때 파일을
  // 메모리에 올리지 않으려는 것이다 — 옛 내용은 블록을 쓰는 그 자리에서 조금씩
  // 읽어 온다(압축이면 청크 단위로 풀린다).
  //   새 내용의 i 번째 바이트 =
  //     overlay 범위 안이면 overlay[i - overlay_off]
  //     아니면 keep_old 이고 i < 옛 크기이면 옛 내용의 i 번째
  //     아니면 0
  struct ReplaceContent {
    uint64_t size = 0;                            // 새 내용 전체 길이
    bool keep_old = false;                        // 옛 내용을 밑바탕으로 깐다
    uint64_t overlay_off = 0;                     // 그 위에 덮을 조각의 위치
    const std::vector<uint8_t>* overlay = nullptr;  // 덮을 조각 (없으면 nullptr)
  };
  Result ReplaceFile(const std::string& path, const ReplaceContent& content);

  // 기존 정규 파일 축소. 보존할 prefix를 읽은 뒤 ReplaceFile의 같은 단일
  // 체크포인트 경로로 보낸다. 스트리밍 xattr은 거부한다. 압축 파일과 클론은 펴서
  // 자른다(늘리기는 거부) — **크기 상한은 없다**(옛 내용을 흘려 읽는다).
  Result TruncateFile(const std::string& path, uint64_t new_size);
  // 이미 있는 파일 **끝에 이어 붙인다**. 큰 파일을 조각내 쓰기 위한 것 —
  // 마운트가 이걸로 청크마다 확정하므로 파일 크기가 메모리에 매이지 않는다.
  // **현재 크기가 블록 정렬돼 있어야 한다**(익스텐트는 블록 경계에서 시작한다).
  // 즉 마지막 조각만 부분 블록일 수 있다 — 호출자가 그 순서를 지켜야 한다.
  Result AppendData(const std::string& path, const std::vector<uint8_t>& data);
  // 파일 **중간을 고친다** — [offset, offset+data.size()) 만 바꾸고 나머지는 둔다.
  //
  // 제자리로 덮지 않고 **건드리는 블록만 CoW** 한다. APFS 에서 제자리 덮어쓰기는
  // 틀린 답이다: 스냅샷·클론이 그 블록을 같이 볼 수 있고, 옛 체크포인트도 아직
  // 그 내용을 참조한다. 제자리로 덮으면 남의 데이터를 망치고, 도중에 죽으면
  // 되돌아갈 곳도 없어진다.
  //
  // 그래서 겹치는 익스텐트를 앞/가운데/뒤로 쪼개고 가운데만 새 블록으로 갈아 끼운다.
  // 스트리밍 xattr 파일은 쓰기 전에 거부한다. 압축 파일과 클론은 일부만 고칠 수가
  // 없으므로 **펴서 통째로 다시 쓴다**(ReplaceFile 경로로 넘긴다) — 다만 메모리에
  // 통째로 올리지는 않는다. 옛 내용은 블록을 쓰는 자리에서 조금씩 읽으므로
  // **크기 상한이 없다**.
  // 옛 블록은 트랜잭션이 커밋된 뒤에 반납한다(지연 해제).
  // 파일 크기는 안 바뀐다 — 끝을 넘겨 쓰려면 AppendData 를 쓸 것.
  Result WriteRange(const std::string& path, uint64_t offset,
                    const std::vector<uint8_t>& data);

  // 속성 변경 (chmod/chown/utimens). **주지 않은 항목은 안 건드린다.**
  // 이걸 만들기 전에는 마운트가 이 콜백들에 아무것도 안 하고 0(성공)을 돌려줬는데,
  // 부른 쪽은 반영됐다고 믿고 디스크는 그대로라 조용히 어긋났다.
  struct AttrChange {
    bool set_mode = false;   uint16_t mode = 0;
    bool set_owner = false;  uint32_t owner = 0;
    bool set_group = false;  uint32_t group = 0;
    bool set_mtime = false;  uint64_t mtime_ns = 0;
    bool set_atime = false;  uint64_t atime_ns = 0;
    // chflags(2) 의 그 필드. UF_COMPRESSED(0x20) 를 켜고 끄는 데 쓴다 — 압축 파일
    // 픽스처를 맥에서 만들 수 없어서(ditto 는 리소스 포크로만 압축한다) 필요하다.
    bool set_bsd_flags = false;  uint32_t bsd_flags = 0;
  };
  Result SetAttrs(const std::string& path, const AttrChange& c);

  // 확장 속성 쓰기 — 인라인(embedded) 레코드만. 있으면 값을 갈고 없으면 만든다.
  //
  // **형식은 macOS 가 만든 이미지를 떠서 확정했다** (2026-08-16):
  //   키 = obj_id|type<<60 · name_len(uint16, NUL 포함) · 이름+NUL
  //   값 = flags(uint16) · xdata_len(uint16) · 내용
  // 인라인은 flags=0x2(EMBEDDED). 이름은 최대 127바이트(그 이상은 macOS 가 ENAMETOOLONG).
  //
  // **인라인 상한도 실측이다**: 내용 ≤ min(3800, 3936 − 키길이 − 4). 넘으면 macOS 는
  // 데이터스트림(flags=0x11)으로 돌리는데 그건 블록 할당·해제가 붙으므로 여기서는
  // 거부한다. 이미 스트림으로 저장된 속성을 덮어쓰는 것도 거부한다 — 옛 스트림을
  // 반납하지 않으면 조용히 새기 때문이다.
  //
  // inode 는 **change_time 만** 올린다. 그것이 macOS 가 하는 전부였다(전후 레코드를
  // 바이트로 대조해 확인).
  Result SetXattr(const std::string& path, const std::string& name,
                  const std::vector<uint8_t>& data);
  // 확장 속성 하나를 지운다. 스트림 저장 속성은 같은 이유로 거부한다.
  Result RemoveXattr(const std::string& path, const std::string& name);
  // 인라인으로 담을 수 있는 최대 내용 크기 (위 실측식). 넘으면 거부한다.
  static size_t MaxInlineXattr(const std::string& name);
  // 위 둘의 공통 트랜잭션. data 가 null 이면 삭제다.
  Result XattrTxn(const std::string& path, const std::string& name,
                  const std::vector<uint8_t>* data);

  // 스냅샷을 만든다 — 지금 상태를 그대로 얼린다.
  //
  // 원리: APFS omap 은 (oid, xid)→paddr 이라 **옛 매핑이 살아 있는 한** 그 시점
  // 트리를 그대로 풀 수 있다. 그래서 스냅샷은 ①지금 APSB 사본 한 블록 ②snap_meta
  // 트리의 레코드 둘(SNAP_METADATA·SNAP_NAME) 이면 된다. 이후 쓰기는 옛 매핑을
  // 남기고(omap 보존) 해제 블록을 메인 프리큐에 붙잡아 스냅샷을 지킨다.
  //
  // 이걸 만든 이유는 검증이다: 이 환경에선 fs_snapshot_create 가 root 로도 EPERM
  // 이라 스냅샷 있는 볼륨을 얻을 방법이 없었다. 채점은 fsck_apfs +
  // `diskutil apfs listSnapshots` 가 한다.
  Result CreateSnapshot(const std::string& name);
  // 이름, 10진 xid, name:<name>, xid:<decimal> selector로 snapshot을 제거한다.
  // Ordinary live RW guard remains unchanged; this is lifecycle metadata only.
  Result DeleteSnapshot(const std::string& selector);

 private:
  // 트랜잭션 문맥. 상주 볼륨이 주어지면 빌려 쓰고, 아니면 여기서 새로 연다.
  // 소유분을 unique_ptr 로 두는 이유: Volume 이 Container 주소를 들고 있어서
  // 값으로 옮기면 대상 포인터가 흔들린다.
  struct Ctx {
    std::unique_ptr<Container> own_c;
    std::unique_ptr<CheckpointInfo> own_cp;
    std::unique_ptr<Volume> own_v;
    Container* c = nullptr;
    const CheckpointInfo* cp = nullptr;
    Volume* v = nullptr;
  };
  // allow_snapshots: 스냅샷 있는 볼륨에도 연다 (스냅샷 생성 자신 등)
  // allow_sealed: 봉인 볼륨에서도 여는 연산인가. **기본은 거부**다 — 해시드가 아닌
  // 노드를 쓰면 봉인이 조용히 깨진다. 지금은 메타데이터만 건드리는 생성만 연다.
  Ctx Open(bool allow_snapshots = false, bool allow_sealed = false);
  FileDevice* dev_;
  uint64_t base_;
  std::string password_;
  uint32_t fs_index_ = 0;
  Container* res_c_ = nullptr;
  const CheckpointInfo* res_cp_ = nullptr;
  Volume* res_v_ = nullptr;
};

class Spaceman;

// 모든 볼륨의 active snapshot을 읽고 snapshot-bearing container mutation을 첫
// WriteBlock 전에 fail-closed 한다. nxwrite의 직접/in-place 경로도 이 계약을 쓴다.
bool ContainerHasSnapshots(Container& c, const CheckpointInfo& cp);
void RefuseSnapshotBearingContainer(Container& c, const CheckpointInfo& cp);

// Snapshot-bearing mutations must name an admitted operation. The main free
// queue is checked for shape before mutation and reserved from its actual
// staged pending runs after all frees have been collected.
struct SnapshotMutationPreflight {
  enum class Operation {
    kCreate,
    kWrite,
    kReplace,
    kTruncate,
    kAttrs,
    kRename,
    kRemove,
    kCloneBreak,
    kEncrypted,
  } operation;
};
struct CheckpointSlotPreflight {
  uint32_t data_slots = 0;
  uint32_t descriptor_slots = 0;
};

CheckpointSlotPreflight PreflightCheckpointFull(Container& c,
                                                 const CheckpointInfo& cp);
void PreflightSnapshotMutation(Container& c, const CheckpointInfo& cp,
                               Spaceman& sm,
                               const SnapshotMutationPreflight* request);

// --- nxwrite 의 나머지 명령(putdata·extend·truncate·touch)이 함께 쓰는 것들 ---
void SealBlock(uint8_t* blk, uint32_t bs);  // Fletcher64를 첫 8바이트에
// 임페멀을 재사용하며 xid만 올린 새 체크포인트 (구조 변화 없는 제자리 편집 전용).
uint64_t CommitReuseCheckpoint(Container& c, const CheckpointInfo& cp,
                               uint64_t new_next_oid = 0);
// 임페멀 전체 재작성 + 링 전진 커밋 (WriteOps 가 쓰는 진짜 커밋 경로).
// 진단용으로도 노출 — 볼륨을 안 건드리는 컨테이너 전용 트랜잭션을 만들 수 있다.
// nx_patch: 새 NX 슈퍼블록을 쓰기 **직전에** 부른다. 슈퍼블록은 디스크에서 다시 읽어
// 필요한 필드만 고치므로, 호출자가 넘긴 사본을 고쳐 봐야 반영되지 않는다 — 볼륨 목록
// (fs_oid)처럼 이 함수가 모르는 필드를 바꾸려면 이 훅을 써야 한다.
uint64_t CommitCheckpointFull(Container& c, const CheckpointInfo& cp,
                              Spaceman& sm, uint64_t new_next_oid,
                              uint64_t new_nx_omap_oid = 0,
                              Container::WriteBatch* snapshot_batch = nullptr,
                              const std::function<void(NxSuperblock&)>* nx_patch =
                                  nullptr);
std::vector<uint8_t> ReadLocalFile(const std::string& path);
// APFS 파일명 해시 — 정규형(NFD, 대소문자 무시면 소문자 접기) 코드포인트를 UTF-32 LE 로
// 늘어놓고 crc32c. drec 키의 상위 22비트. 포맷(빈 볼륨의 root/private-dir)도 쓴다.
uint32_t NameHash(const std::string& raw, bool fold_case);

}  // namespace apfs
