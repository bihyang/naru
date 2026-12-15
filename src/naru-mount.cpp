// naru-mount — APFS 볼륨을 Windows 드라이브로 마운트한다 (WinFsp FUSE 호환 계층).
//   Linux/macOS 에서는 libfuse/macFUSE 로도 빌드된다.
//
// Copyright (C) 2026 전지훈
// SPDX-License-Identifier: GPL-3.0-or-later
//
// 사용법: naru-mount <이미지|디바이스> <마운트지점> [옵션]   (자세한 건 인자 없이 실행)
//
// 멀티스레드로 돈다: 읽기 콜백은 직전 커밋의 불변 스냅샷(Snap)을 락 없이 읽고,
// 쓰기는 뮤텍스로 직렬화한다. 디바이스 읽기는 위치 지정 I/O라 스레드 안전하다.
#include <cstdint>
#include "apple/fsevents.h"
#if !defined(FUSE_USE_VERSION)
#define FUSE_USE_VERSION 28
#endif
#if defined(_WIN32)
// Windows FUSE 헤더가 windows.h를 끌어온다. NOMINMAX 없이는 windows.h가 min/max를
// 매크로로 정의해 std::min 같은 호출이 `std::(((a)<(b))?...)`로 전개돼 깨진다.
#if !defined(NOMINMAX)
#define NOMINMAX
#endif
#if !defined(WIN32_LEAN_AND_MEAN)
#define WIN32_LEAN_AND_MEAN
#endif
#endif
#include <fuse.h>

#if defined(_WIN32)
#include "windows/disk_offline.h"
#include "windows/launcher_guard.h"
#include <fcntl.h>  // O_RDONLY·O_TRUNC — MSVC는 oldnames 매크로로만 제공
#if !defined(UTIME_OMIT)
#define UTIME_OMIT ((1L << 30) - 2L)  // glibc·macOS와 같은 값 — MSVC에는 없다
#endif
#else
// libfuse(맥·리눅스)는 POSIX 타입을 그대로 쓴다. Windows 브리지는 자체 타입을 쓰므로
// POSIX 쪽에 같은 이름의 별칭을 만들어 콜백 서명을 한 벌로 유지한다.
#include <sys/stat.h>
#include <sys/statvfs.h>
using fuse_stat = struct stat;
using fuse_statvfs = struct statvfs;
using fuse_timespec = struct timespec;
using fuse_off_t = off_t;
using fuse_mode_t = mode_t;
using fuse_uid_t = uid_t;
using fuse_gid_t = gid_t;
#endif

#include <algorithm>
#include <atomic>
#include <charconv>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <vector>
#include <stdexcept>

#include "apfs/container.h"
#include "apfs/crypto.h"
#include "apfs/device.h"
#include "apfs/gpt.h"
#include "apfs/keybag.h"
#include "apfs/ops.h"
#include "apfs/spaceman.h"
#include "apfs/volume.h"


using namespace apfs;

namespace {

// 마운트 세션 상태.
//
// **쓰기 모델**: 쓰기 연산 하나 = WriteOps 트랜잭션 하나(= 새 체크포인트 하나). CLI가
// 검증한 경로를 그대로 쓴다. 트랜잭션이 끝나면 체크포인트가 바뀌므로 캐시해 둔 Volume은
// 낡는다 — Invalidate()로 표시하고 다음 읽기에서 다시 연다.
//
// 파일 내용은 **청크 단위로 흘려 쓴다**: write()가 모은 버퍼가 kChunkBytes 를 넘으면
// 블록 배수만큼 AppendData 로 확정하고 버퍼를 비운다. 그래서 메모리에 머무는 양은
// 청크 크기로 고정이고 **파일 크기엔 상한이 없다**(옛 모델은 통째로 들고 있어서
// 256MB 제한이 있었다). 탐색기의 복사는 순차 쓰기 후 닫기라 이 모델에 맞는다.
// 한 번에 디스크로 흘려보내는 크기. 이만큼만 메모리에 머문다 —
// **파일 크기 자체엔 상한이 없다**(옛 모델의 256MB 제한은 없어졌다).
constexpr size_t kChunkBytes = 32u << 20;  // 32MB
// 기존 파일을 **쓰기로 다시 열 때** 현재 내용을 버퍼로 끌어오는 상한.
// 우리 쓰기 모델은 "확정분 뒤에 이어 쓰기"라, 중간을 고치려면 현재 내용이 손에 있어야
// 한다(flush 에서 통째로 교체). 새로 만들어 순차로 쓰는 복사 경로엔 상한이 없다.
constexpr uint64_t kMaxReopenBytes = 256ull << 20;  // 256MB

struct Mount {
  std::unique_ptr<FileDevice> dev;
  // shared_ptr: 읽기 스냅샷이 이 컨테이너를 같이 잡는다 — Reopen 으로 갈아 끼워도
  // 옛 스냅샷을 쓰던 스레드가 놓을 때까지 옛 것이 산다.
  std::shared_ptr<Container> container;
  std::unique_ptr<Volume> vol;
  uint64_t base = 0;
  bool writable = false;
  uint32_t vol_index = 0;
  std::optional<Volume::SnapshotInfo> snapshot;
  CheckpointInfo cp{};  // 지금 열려 있는 체크포인트 (상주 쓰기 경로가 쓴다)
  bool stale = false;  // 쓰기 후 캐시 무효 (오류 시 폴백)

  // 열려 있는 쓰기: 경로 → 아직 확정 안 된 꼬리 조각.
  // committed 까지는 이미 디스크에 있고, buf 는 그 뒤를 잇는 미확정분이다.
  struct Pending {
    std::string path;
    uint64_t committed = 0;      // 디스크에 확정된 바이트 수 (항상 블록 배수)
    std::vector<uint8_t> buf;    // 그 뒤 미확정분
    size_t filled = 0;           // buf 안에서 실제로 채워진 최대 끝 위치
    // **제자리 편집 모드.** 있는 파일을 쓰기로 열었을 때 켜진다. 내용을 메모리로
    // 끌어오지 않고 WriteRange 로 건드리는 블록만 바꾼다 — 그래서 파일 크기와
    // 무관하고, 앞뒤 아무 데나 고칠 수 있다.
    bool edit_mode = false;
    uint64_t esize = 0;          // 열 때의 파일 크기 (이 안쪽은 제자리로 고친다)
    // CopyFile 이 쓰기 전에 SetEndOfFile 로 알려 온 최종 크기. 0버퍼를 미리 잡으면
    // 첫 flush 가 안 쓴 0들을 확정해 버리므로, 크기만 기억하고 내용은 순차 쓰기로 받는다.
    uint64_t announced = 0;
    // 내용 있는 기존 파일을 비우고 다시 쓰는 중 (O_TRUNC 덮어쓰기). flush 가
    // 삭제+생성 경로를 탄다. 갓 만든 파일은 false — 이어붙여서 이름이 빈 순간이 없다.
    bool replace = false;
    // flush 가 트랜잭션을 돌리는 중. 항목은 남겨 둬서 getattr 오버레이가 최종
    // 크기를 답하게 하고, 중복 flush(flush+release 가 연달아 온다)를 거른다.
    bool flushing = false;
    int error = 0;              // 교체 실패 뒤 부분 내용을 커밋하지 않는다
  };
  std::map<uint64_t, Pending> pending;
  uint64_t next_fh = 1;

  void Invalidate() { stale = true; }
  void Reopen();  // 아래 정의
};
std::string MountLabel(const Mount& mount);
Mount* g = nullptr;
bool g_writable = false;  // 마운트 의도 + 안전 판정 결과

// 쓰기 모드를 막는 이유. 빈 문자열이면 읽기/쓰기로 열어도 된다.
// 엔진이 안전하게 다루지 못하는 경우만 막는다: 봉인(시스템) 볼륨, 엔진이 읽기 전용으로
// 판정한 볼륨, 스냅샷이 있는 컨테이너(스냅샷이 공유하는 블록을 건드릴 수 있음),
// 암호화 볼륨(쓰기 경로는 아직 평문만 지원), 범위를 모르는 raw 디스크.
std::string WriteBlocker(const Mount& m, bool unbounded_raw_device) {
  if (unbounded_raw_device)
    return "디스크에서 APFS 파티션 범위를 찾지 못함 (--base/--length 지정 필요)";
  if (m.vol->sealed()) return "봉인된 시스템 볼륨";
  if (!m.vol->read_only_reason().empty()) return m.vol->read_only_reason();
  if (m.vol->encrypted()) return "암호화 볼륨 쓰기는 아직 지원하지 않음";
  if (ContainerHasSnapshots(*m.container, m.cp))
    return "스냅샷(Time Machine 로컬 스냅샷 등)이 있는 컨테이너";
  if (const auto id = m.vol->LookupPath("/.fseventsd/no_log")) {
    const auto& inode = m.vol->inodes().at(*id);
    if ((inode.mode & 0xf000) != 0x8000 || inode.nlink_or_children != 1 || inode.size != 0)
      return ".fseventsd/no_log가 빈 일반 파일이 아님";
  }
  return {};
}

// macOS는 볼륨 변경을 .fseventsd 로그로 추적하는데, 그 형식은 비공개라 외부에서
// 정확히 갱신할 수 없다. Apple이 문서화한 유일한 방법인 빈 .fseventsd/no_log 파일을
// 만들어 이 볼륨의 로그 기록을 끈다. 맥은 다음 연결 때 볼륨을 다시 색인한다.
// 새로 만들었으면 true (호출자가 볼륨을 다시 읽어야 한다).
bool EnsureFseventsNoLog(Mount& m) {
  if (m.vol->LookupPath("/.fseventsd/no_log")) return false;
  // 트랜잭션마다 새 WriteOps: 각각 그 시점의 최신 체크포인트에서 시작한다.
  if (!m.vol->LookupPath("/.fseventsd")) {
    WriteOps ops(*m.dev, m.base, {}, m.vol_index);
    ops.Create("/.fseventsd", true);
  }
  {
    WriteOps ops(*m.dev, m.base, {}, m.vol_index);
    ops.Create("/.fseventsd/no_log", false);
  }
  fprintf(stderr, "naru-mount: 쓰기 준비로 /.fseventsd/no_log 를 만들었습니다 "
                  "(맥에서 이 볼륨의 변경 기록을 끔)\n");
  return true;
}
// ── 읽기 스냅샷 (RCU) ───────────────────────────────────────────────────────
// 탐색기의 stat/목록/읽기가 쓰기 트랜잭션 뒤에 줄서지 않도록, 읽기 콜백은
// **직전 커밋 시점의 불변 스냅샷**을 락 없이 쓴다. 커밋마다 새 스냅샷을 지어
// 갈아 끼우고, 옛 것은 쓰던 스레드가 놓으면 소멸한다. APFS가 CoW라 옛
// 체크포인트의 블록은 트랜잭션 중에도 온전하다 — 정확히 체크포인트 의미론이다.
// 단, 콜백 하나 동안만 잡을 것: 오래 들고 있으면 그 블록이 뒷 트랜잭션에서
// 재사용될 수 있다.
struct Snap {
  std::shared_ptr<Container> container;
  std::unique_ptr<Volume> vol;
  // statfs 용 공간 수치 — 발행 시점에 미리 계산해 둔다. statfs 가 쓰기 락을 타면
  // 트랜잭션(느린 매체에서 수 초) 동안 탐색기·셸이 걸린다.
  uint64_t sp_blocks = 0;
  uint64_t sp_free = 0;
  bool sp_valid = false;
};
std::shared_ptr<const Snap> g_snap;
std::mutex g_snap_mtx;     // g_snap 포인터 교체/복사만 지킨다 (내용은 불변)
std::mutex g_write_mtx;    // 쓰기 트랜잭션·상주 상태(g->container/vol/cp) 직렬화
std::mutex g_pending_mtx;  // g->pending 버퍼. 잠금 순서: pending → write
// 예전 스냅샷이 참조하는 데이터 블록을 후속 트랜잭션이 재사용하지
// 못하게 한다. 읽기 콜백 하나가 세대를 pin하고, 커밋은 독점한다.
std::shared_mutex g_generation_mtx;

struct SnapView {
  std::shared_lock<std::shared_mutex> generation;
  std::shared_ptr<const Snap> snap;
  const Snap* operator->() const { return snap.get(); }
};

SnapView SnapGet() {
  SnapView view{std::shared_lock<std::shared_mutex>(g_generation_mtx), {}};
  std::lock_guard<std::mutex> lk(g_snap_mtx);
  view.snap = g_snap;
  return view;
}

template <typename T>
uint64_t FuseHandle(const T* fi) {
  if (!fi) return 0;
  if constexpr (requires(const T& x) { x.fh; }) return fi->fh;
  return static_cast<uint64_t>(reinterpret_cast<uintptr_t>(fi));
}

template <typename T>
void SetFuseHandle(T* fi, uint64_t fh) {
  if constexpr (requires(T& x) { x.fh; }) fi->fh = fh;
  (void)fi;
  (void)fh;
}

uint64_t NewHandle(struct fuse_file_info* fi) {
  uint64_t fh = g->next_fh++;
  if (!fi) return fh;
  SetFuseHandle(fi, fh);
  const uint64_t visible = FuseHandle(fi);
  return visible ? visible : fh;
}

Mount::Pending* PendingForPath(const std::string& path) {
  Mount::Pending* found = nullptr;
  uint64_t newest = 0;
  auto snap = SnapGet();
  const auto wanted = snap->vol->LookupPath(path);
  for (auto& [fh, p] : g->pending) {
    const auto id = wanted ? snap->vol->LookupPath(p.path) : std::nullopt;
    if ((p.path == path || (id && *id == *wanted)) &&
        (!found || fh > newest)) {
      found = &p;
      newest = fh;
    }
  }
  return found;
}

// 발행 직전에 공간 수치를 채운다 — 컨테이너 접근이 배타적인 자리에서만 부를 것
// (SnapRebuild 는 제 소유 컨테이너, SnapPublish 는 쓰기 락 안).
void FillSnapSpace(Snap& s) {
  const auto& sb = s.vol->sb();
  s.sp_blocks = sb.fs_alloc_count + sb.fs_reserve_block_count;
  s.sp_free = 0;
  s.sp_valid = false;
  try {
    auto cp = s.container->FindLatestCheckpoint();
    if (!cp) throw std::runtime_error("statfs 체크포인트 없음");
    Spaceman sm(*s.container, cp->sb);
    s.sp_blocks = sm.total_blocks();
    s.sp_free = sm.reported_free();
    s.sp_valid = true;
  } catch (const std::exception& e) {
    fprintf(stderr, "naru-mount: statfs 공간 조회 실패: %s\n", e.what());
  }
}

// 같은 경로의 이전 flush 가 끝날 때까지 기다린다 (pending 락을 잡은 채 드나든다).
// flush 는 끝나면 항목을 지우므로, 새 쓰기 스트림은 깨끗한 항목에서 시작한다 —
// flush 중 항목에 얹으면 flush 의 erase 가 새 데이터를 지워 버린다.
void WaitNotFlushing(std::unique_lock<std::mutex>& plk, const std::string& path) {
  for (;;) {
    bool flushing = false;
    for (const auto& [fh, p] : g->pending) {
      (void)fh;
      if (p.path == path && p.flushing) { flushing = true; break; }
    }
    if (!flushing) return;
    plk.unlock();
    std::this_thread::sleep_for(std::chrono::milliseconds(2));
    plk.lock();
  }
}

// 디바이스의 최신 커밋 상태로 읽기 스냅샷을 새로 짓는다. 쓰기 락 안에서 부른다.
// 비용은 LoadTree — 파일 수에 비례한다(30k 파일에서 ~36ms). 커밋당 한 번이라
// 체크포인트 동기화 비용에 비하면 작다.
void SnapRebuild() {
  auto s = std::make_shared<Snap>();
  s->container = std::make_shared<Container>(Container::Open(*g->dev, g->base));
  auto cp = s->container->FindLatestCheckpoint();
  if (!cp) throw std::runtime_error("유효한 체크포인트가 없음");
  s->vol = std::make_unique<Volume>(*s->container, cp->sb, g->vol_index);
  if (g->snapshot) s->vol->UseSnapshot(*g->snapshot);
  if (s->vol->encrypted()) s->vol->CopyVekFrom(*g->vol);
  s->vol->LoadTree();
  FillSnapSpace(*s);
  std::lock_guard<std::mutex> lk(g_snap_mtx);
  g_snap = std::move(s);
}

// 커밋 직후의 싼 발행 — 작성자 상주 볼륨의 맵을 복사하고(LoadTree 없음) 컨테이너를
// 공유한다. 닫기(CLEANUP)가 트랜잭션마다 전체 재적재를 하면 공유 해제가 늦어져
// "닫은 직후 다시 열기"가 공유 위반을 맞는 창이 길어진다. 쓰기 락 안에서 부른다.
void SnapPublish() {
  auto s = std::make_shared<Snap>();
  s->container = g->container;
  s->vol = g->vol->Clone(g->cp.sb);
  FillSnapSpace(*s);
  std::lock_guard<std::mutex> lk(g_snap_mtx);
  g_snap = std::move(s);
}

// 최신 체크포인트로 Volume을 다시 연다 (쓰기 트랜잭션 뒤).
void Mount::Reopen() {
  auto next_container = std::make_shared<Container>(Container::Open(*dev, base));
  auto cpv = next_container->FindLatestCheckpoint();
  if (!cpv) throw std::runtime_error("유효한 체크포인트가 없음");
  auto next_volume = std::make_unique<Volume>(*next_container, cpv->sb, vol_index);
  if (next_volume->encrypted()) next_volume->CopyVekFrom(*vol);
  next_volume->LoadTree();
  container = std::move(next_container);
  cp = *cpv;
  vol = std::move(next_volume);
  stale = false;
}

// NG_VERIFY_CACHE=1 이면 쓰기마다 전체를 다시 읽어 상주 상태와 대조한다.
// (느리지만 델타 반영이 맞는지 확인하는 안전망 — 테스트 스위트를 이걸 켜고 돌린다)
bool VerifyCacheEnabled() {
  static const bool on = [] {
    const char* e = std::getenv("NG_VERIFY_CACHE");
    return e && *e && std::string(e) != "0";
  }();
  return on;
}

// 쓰기 연산 공통 마무리.
//
// **상주 모델**: 연산마다 파일시스템 전체를 다시 읽지 않는다. WriteOps 에 지금 열려
// 있는 볼륨을 넘겨 LoadTree 를 건너뛰고(쓰기 비용의 95%였다), 커밋 뒤에는
//   ① RefreshMetadata — APSB 위치와 omap 색인만 다시 (30k 파일에서 0.18ms)
//   ② ApplyDelta      — 트랜잭션이 바꾼 만큼만 메모리 상태에 반영
// 만 한다. 실패하면 상주 상태를 믿을 수 없으므로 통째로 다시 읽는다.
template <typename F>
int do_write(F&& f) {
  if (!g->writable) return -EROFS;
  std::unique_lock<std::shared_mutex> generation(g_generation_mtx);
  std::lock_guard<std::mutex> wlk(g_write_mtx);
  uint64_t committed_xid = 0;
  auto recover_committed = [&]() {
    if (!committed_xid) return false;
    // Result.xid is assigned only after WriteOps' final Sync returned. A newer
    // checkpoint merely visible through the OS cache is not durability proof:
    // FlushFileBuffers may have failed before f() could return its Result.
    // Also do not acknowledge the durable write until its read snapshot is
    // published; otherwise Explorer can observe the old contents indefinitely.
    try {
      if (std::getenv("NG_TEST_FAIL_RECOVERY_PUBLICATION"))
        throw std::runtime_error("test-only recovery publication failure");
      g->Reopen();
      SnapPublish();
      return true;
    } catch (...) {
      g->Invalidate();
      return false;
    }
  };
  try {
    if (g->stale) g->Reopen();
    // The resident Volume already owns the unlocked VEK. Do not retain the
    // user's password merely to select a non-zero APFS volume for writes.
    WriteOps ops(*g->dev, g->base, {}, g->vol_index);
    ops.UseResident(g->container.get(), &g->cp, g->vol.get());
    WriteOps::Result r = f(ops);
    committed_xid = r.xid;
    if (committed_xid && std::getenv("NG_TEST_FAIL_AFTER_COMMIT"))
      throw std::runtime_error("test-only post-commit failure");

    // 커밋된 새 체크포인트를 잡고 메타데이터만 갱신한다.
    auto cp = g->container->FindLatestCheckpoint();
    if (!cp) throw std::runtime_error("커밋 뒤 체크포인트를 못 찾음");
    g->cp = *cp;
    if (r.reload) {
      g->Reopen();
    } else {
      g->vol->RefreshMetadata(g->cp.sb);
      g->vol->ApplyDelta(r.delta);
    }

    if (VerifyCacheEnabled()) {
      // 갓 읽은 볼륨과 대조 — 어긋나면 조용히 틀리느니 멈춘다.
      Container fresh_c = Container::Open(*g->dev, g->base);
      auto fcp = fresh_c.FindLatestCheckpoint();
      Volume fresh(fresh_c, fcp->sb, g->vol_index);
      if (fresh.encrypted()) fresh.CopyVekFrom(*g->vol);
      fresh.LoadTree();
      const std::string diff = g->vol->DiffAgainst(fresh);
      if (!diff.empty()) {
        fprintf(stderr, "naru-mount: [캐시 검증 실패] %s\n", diff.c_str());
        throw std::runtime_error("커밋 뒤 상주 캐시 불일치");
      }
    }
    SnapPublish();  // 읽기 쪽에 새 커밋을 공개 (맵 복사 — LoadTree 없음)
    return 0;
  } catch (const std::system_error& e) {
    fprintf(stderr, "naru-mount: 쓰기 실패: %s\n", e.what());
    g->Invalidate();
    if (recover_committed()) return 0;
    return -e.code().value();
  } catch (const std::exception& e) {
    fprintf(stderr, "naru-mount: 쓰기 실패: %s\n", e.what());
    g->Invalidate();  // 상주 상태를 믿을 수 없다 — 다시 읽게 한다
    if (recover_committed()) return 0;
    // 공간 부족은 탐색기에 "디스크 꽉 참"으로 보여야 한다 (EIO 는 장치 고장으로 읽힌다)
    if (std::strstr(e.what(), "여유 블록") != nullptr) return -ENOSPC;
    return -EIO;
  }
}

// APFS ns 타임스탬프 → time_t 초
time_t ns_to_sec(uint64_t ns) { return static_cast<time_t>(ns / 1000000000ull); }

template <typename T>
void set_birth_time(T* st, uint64_t ns) {
  if constexpr (requires(T& s) { s.st_birthtim.tv_sec; }) {
    st->st_birthtim.tv_sec = ns_to_sec(ns);
    st->st_birthtim.tv_nsec = static_cast<long>(ns % 1000000000ull);
  } else if constexpr (requires(T& s) { s.st_birthtimespec.tv_sec; }) {
    st->st_birthtimespec.tv_sec = ns_to_sec(ns);
    st->st_birthtimespec.tv_nsec = static_cast<long>(ns % 1000000000ull);
  }
}

int fill_stat(const Volume& v, uint64_t id, fuse_stat* st) {
  auto it = v.inodes().find(id);
  if (it == v.inodes().end()) return -ENOENT;
  const InodeInfo& in = it->second;
  std::memset(st, 0, sizeof *st);
#if defined(_WIN32)
  // Windows 브리지는 유닉스 uid/mode를 윈도우 ACL로 사영한다. 맥 uid(501·0) 소유는 윈도우
  // 사용자와 매핑이 안 돼 탐색기가 전부 거부당한다 — 접근 통제는 콜백이 하므로
  // (읽기 전용이면 -EROFS) 표시 권한은 전부 연다.
  st->st_mode = (in.mode & S_IFMT) | 0777;
#else
  st->st_mode = in.mode;  // S_IFxxx | perms (APFS가 Unix mode 그대로 저장)
#endif
  st->st_uid = in.owner;
  st->st_gid = in.group;
  st->st_size = static_cast<fuse_off_t>(in.size);  // MSVC의 off_t는 32비트다
  // 디렉터리 nlink 는 볼륨 종류마다 세는 법이 다르다(POSIX 규격 볼륨은 하위디렉터리만
  // 센다). 예전엔 무조건 2 를 줬는데 macOS 와 안 맞았다 — 볼륨이 세게 한다.
  st->st_nlink = v.LinkCount(id);
  set_birth_time(st, in.create_time);
#if defined(_WIN32)
  // Windows fuse_stat 엔 st_mtime 매크로가 없다 — timespec 필드에 직접 넣는다
  st->st_mtim.tv_sec = ns_to_sec(in.mod_time);
  st->st_mtim.tv_nsec = static_cast<long>(in.mod_time % 1000000000ull);
  st->st_ctim.tv_sec = ns_to_sec(in.change_time);
  st->st_ctim.tv_nsec = static_cast<long>(in.change_time % 1000000000ull);
  st->st_atim.tv_sec = ns_to_sec(in.access_time);
  st->st_atim.tv_nsec = static_cast<long>(in.access_time % 1000000000ull);
#else
  st->st_mtime = ns_to_sec(in.mod_time);
  st->st_ctime = ns_to_sec(in.change_time);
  st->st_atime = ns_to_sec(in.access_time);
#if defined(__APPLE__)
  st->st_mtimespec.tv_nsec = static_cast<long>(in.mod_time % 1000000000ull);
  st->st_ctimespec.tv_nsec = static_cast<long>(in.change_time % 1000000000ull);
  st->st_atimespec.tv_nsec = static_cast<long>(in.access_time % 1000000000ull);
#else
  st->st_mtim.tv_nsec = static_cast<long>(in.mod_time % 1000000000ull);
  st->st_ctim.tv_nsec = static_cast<long>(in.change_time % 1000000000ull);
  st->st_atim.tv_nsec = static_cast<long>(in.access_time % 1000000000ull);
#endif
#endif
  return 0;
}

int ng_getattr(const char* path, fuse_stat* st) {
  int rc;
  {
    auto snap = SnapGet();
    auto id = snap->vol->LookupPath(path);
    if (!id) return -ENOENT;
    rc = fill_stat(*snap->vol, *id, st);
  }
  if (rc != 0 || !g_writable) return rc;
  // 흘려 쓰는 중인 파일은 커밋 전이라 스냅샷 크기가 낡다 — 미확정분을 얹는다.
  // flush 는 pending 락을 트랜잭션 내내 쥐므로 try_lock: 바쁘면 스냅샷 값으로 답한다.
  std::unique_lock<std::mutex> plk(g_pending_mtx, std::try_to_lock);
  if (plk.owns_lock()) {
    if (const auto* pp = PendingForPath(path)) {
      const auto& p = *pp;
      uint64_t sz = p.edit_mode ? p.esize : (p.committed + p.filled);
      if (p.announced > sz) sz = p.announced;
      // 스냅샷과 다르면 **pending 이 이긴다** — max 가 아니다. truncate(0) 뒤에는
      // pending(0)이 스냅샷(옛 크기)보다 작고, 그걸 보고해야 다음 열기가 옛 EOF
      // 기준으로 이어 쓰는 사고가 없다.
      st->st_size = static_cast<fuse_off_t>(sz);
    }
  }
  return rc;
}

// 열린 핸들 기준 getattr (fuse2 별도 콜백). 덮어쓰기 열기(overwrite 처분)와
// 열린 파일의 크기 조회가 이 경로로 온다.
int ng_fgetattr(const char* path, fuse_stat* st, struct fuse_file_info* fi) {
  const int rc = ng_getattr(path, st);
  if (rc != 0 || !fi) return rc;
  std::lock_guard<std::mutex> plk(g_pending_mtx);
  auto it = g->pending.find(FuseHandle(fi));
  if (it != g->pending.end()) {
    const auto& p = it->second;
    uint64_t sz = p.edit_mode ? p.esize : p.committed + p.filled;
    if (p.announced > sz) sz = p.announced;
    st->st_size = static_cast<fuse_off_t>(sz);
  }
  return 0;
}

int ng_readdir(const char* path, void* buf, fuse_fill_dir_t filler, fuse_off_t,
               struct fuse_file_info*) {
  auto snap = SnapGet();
  const Volume& v = *snap->vol;
  auto id = v.LookupPath(path);
  if (!id) return -ENOENT;
  filler(buf, ".", nullptr, 0);
  filler(buf, "..", nullptr, 0);
  auto it = v.children().find(*id);
  if (it == v.children().end()) return 0;  // 빈 디렉터리
  for (const DirEntry& e : it->second) {
    fuse_stat st;
    fuse_stat* pst = (fill_stat(v, e.file_id, &st) == 0) ? &st : nullptr;
    if (filler(buf, e.name.c_str(), pst, 0)) break;
  }
  return 0;
}

int ng_open(const char* path, struct fuse_file_info* fi) {
  const bool wants_write = (fi->flags & 3) != O_RDONLY;
  if (wants_write && !g->writable) return -EROFS;
  InodeInfo info;
  {
    auto snap = SnapGet();
    auto id = snap->vol->LookupPath(path);
    if (!id) return -ENOENT;
    auto it = snap->vol->inodes().find(*id);
    if (it == snap->vol->inodes().end()) return -ENOENT;
    if ((it->second.mode & S_IFMT) == S_IFDIR) return -EISDIR;
    info = it->second;
  }

  if (wants_write) {
    std::unique_lock<std::mutex> plk(g_pending_mtx);
    WaitNotFlushing(plk, path);
    // **기존 파일을 쓰기로 여는 경우.** 내용을 메모리로 끌어오지 않는다 —
    // 파일 크기 안쪽 쓰기는 WriteRange 가 건드리는 블록만 CoW 로 갈아 끼운다.
    // (옛 모델은 통째로 읽어와 교체했고 그래서 256MB 상한이 있었다.)
    // O_TRUNC 면 비우고 시작하므로 순차 생성 경로 그대로 간다.
    const uint64_t fh = NewHandle(fi);
    auto& p = g->pending[fh];
    p.path = path;
    const uint64_t sz = (fi->flags & O_TRUNC) ? 0 : info.size;
    if ((fi->flags & O_TRUNC) && info.size > 0)
      p.replace = true;
    if (sz > 0) {
      p.edit_mode = true;
      p.esize = sz;
    }
  }
  return 0;
}

int ng_read(const char* path, char* buf, size_t size, fuse_off_t offset,
            struct fuse_file_info* fi) {
  if (offset < 0) return -EINVAL;
  uint64_t committed = 0, filled = 0, announced = 0;
  bool have_pending = false, edit_mode = false;
  std::vector<uint8_t> pending_slice;
  {
    std::lock_guard<std::mutex> plk(g_pending_mtx);
    if (fi) {
      auto it = g->pending.find(FuseHandle(fi));
      if (it != g->pending.end()) {
        have_pending = true;
        edit_mode = it->second.edit_mode;
        committed = it->second.committed;
        filled = it->second.filled;
        announced = it->second.announced;
        const uint64_t off = static_cast<uint64_t>(offset);
        const uint64_t slice_off = (off < committed) ? committed : off;
        const uint64_t buffered = it->second.buf.size();
        if (!edit_mode && slice_off - committed < buffered) {
          const size_t begin = static_cast<size_t>(slice_off - committed);
          const size_t disk_prefix = static_cast<size_t>(slice_off - off);
          const size_t remaining = (disk_prefix < size) ? size - disk_prefix : 0;
          const size_t n = ((buffered - begin) < remaining) ? buffered - begin : remaining;
          pending_slice.assign(it->second.buf.begin() + begin,
                               it->second.buf.begin() + begin + n);
        }
      }
    }
  }
  if (have_pending && !edit_mode) {
    if (filled > UINT64_MAX - committed) return -EOVERFLOW;
    uint64_t end = committed + filled;
    if (announced > end) end = announced;
    const uint64_t off = static_cast<uint64_t>(offset);
    if (off >= end) return 0;
    const size_t want = static_cast<size_t>((end - off < size) ? end - off : size);
    size_t done = 0;
    if (off < committed) {
      const size_t disk = static_cast<size_t>(
          (committed - off < want) ? committed - off : want);
      auto snap = SnapGet();
      auto id = snap->vol->LookupPath(path);
      if (!id) return -ENOENT;
      try {
        done = snap->vol->ReadRange(*id, off, disk,
                                    reinterpret_cast<uint8_t*>(buf));
      } catch (const std::exception&) {
        return -EIO;
      }
      // ⚠️ 확정 구간을 다 못 읽었으면 **오류로 내야 한다.** 아래 이어붙이기는
      // `pos >= committed` 를 요구하는데 짧은 읽기는 그 조건을 깨서 버퍼된 꼬리까지
      // 건너뛰고, 남은 자리를 0 으로 채운 뒤 요청 전량을 성공으로 보고한다 —
      // 조용히 틀린 바이트가 나간다.
      if (done < disk) return -EIO;
    }
    if (done < want) {
      const uint64_t pos = off + done;
      if (pos >= committed && pos - committed < filled) {
        const size_t n = (pending_slice.size() < want - done)
                             ? pending_slice.size()
                             : want - done;
        std::memcpy(buf + done, pending_slice.data(), n);
        done += n;
      }
      if (done < want) std::memset(buf + done, 0, want - done);
    }
    return static_cast<int>(want);
  }
  auto snap = SnapGet();
  auto id = snap->vol->LookupPath(path);
  if (!id) return -ENOENT;
  try {
    return static_cast<int>(snap->vol->ReadRange(
        *id, static_cast<uint64_t>(offset), size,
        reinterpret_cast<uint8_t*>(buf)));
  } catch (const std::exception&) {
    return -EIO;
  }
}

int ng_readlink(const char* path, char* buf, size_t size) {
  auto snap = SnapGet();
  auto id = snap->vol->LookupPath(path);
  if (!id) return -ENOENT;
  std::string tgt = snap->vol->SymlinkTarget(*id);
  if (tgt.empty()) return -EINVAL;
  // std::min 을 쓰지 않는다 — windows.h의 min 매크로와 충돌하는 자리다(NOMINMAX로도
  // 막지만, 헤더 순서에 기대지 않는 편이 안전하다).
  if (size == 0) return -EINVAL;
  size_t n = (size - 1 < tgt.size()) ? size - 1 : tgt.size();
  std::memcpy(buf, tgt.data(), n);
  buf[n] = '\0';
  return 0;
}


// ---- 쓰기 콜백 (M4) --------------------------------------------------------
// 전부 "연산 하나 = 트랜잭션 하나". 지금 엔진의 제약을 그대로 물려받는다:
// 생성/삭제/이름변경은 **루트 바로 아래**만, 이름은 ASCII만.

int ng_create(const char* path, fuse_mode_t, struct fuse_file_info* fi) {
  std::lock_guard<std::mutex> plk(g_pending_mtx);
  int rc = do_write([&](WriteOps& ops) { return ops.Create(path, false); });
  if (rc == 0) {
    const uint64_t fh = NewHandle(fi);
    g->pending[fh].path = path;
  }
  return rc;
}

int ng_mkdir(const char* path, fuse_mode_t) {
  return do_write([&](WriteOps& ops) { return ops.Create(path, true); });
}

int ng_unlink(const char* path) {
  std::lock_guard<std::mutex> plk(g_pending_mtx);
  for (auto it = g->pending.begin(); it != g->pending.end(); )
    if (it->second.path == path) it = g->pending.erase(it); else ++it;
  return do_write([&](WriteOps& ops) { return ops.Remove(path, false); });
}

int ng_rmdir(const char* path) {
  return do_write([&](WriteOps& ops) { return ops.Remove(path, true); });
}

int flush_pending(const char* path, struct fuse_file_info* fi);

int ng_rename(const char* from, const char* to) {
  std::lock_guard<std::mutex> plk(g_pending_mtx);
  if (PendingForPath(from) || PendingForPath(to)) return -EBUSY;
  return do_write([&](WriteOps& ops) { return ops.Rename(from, to); });
}


// FUSE 는 symlink(target, linkpath) 순서로 준다 — ln -s 와 같은 순서다.
int ng_symlink(const char* target, const char* path) {
  if (!g->writable) return -EROFS;
  if (!target || !path) return -EINVAL;
  return do_write([&](WriteOps& ops) { return ops.CreateSymlink(path, target); });
}

int ng_link(const char* existing, const char* path) {
  if (!g->writable) return -EROFS;
  if (!existing || !path) return -EINVAL;
  return do_write([&](WriteOps& ops) { return ops.CreateHardlink(existing, path); });
}

// 확장 속성. 읽기는 상주 스냅샷에서 바로 답하고, 쓰기는 다른 mutation 과 같은
// do_write 경로를 탄다 (인라인 속성만 — 자세한 규약은 apfs/ops.h).
//
// 리눅스엔 ENOATTR 이 없다 — 거기선 ENODATA 가 같은 뜻이다.
#if !defined(ENOATTR)
#define ENOATTR ENODATA
#endif
//
// `position` 은 리소스 포크 전용 인자다. APFS 는 리소스 포크도 그냥 확장 속성으로
// 두므로 0 이 아닌 요청은 받지 않는다 — 부분 쓰기를 지어내느니 거절하는 편이 낫다.
#if defined(__APPLE__)
int ng_setxattr(const char* path, const char* name, const char* value,
                size_t size, int flags, uint32_t position) {
#else
int ng_setxattr(const char* path, const char* name, const char* value,
                size_t size, int flags) {
  const uint32_t position = 0;
#endif
  if (!g->writable) return -EROFS;
  if (position != 0) return -ENOTSUP;
  if (!path || !name) return -EINVAL;
  // XATTR_CREATE(0x2)/XATTR_REPLACE(0x4) — 있고 없고를 미리 보고 규약대로 답한다.
  bool exists = false;
  {
    auto snap = SnapGet();
    if (auto id = snap->vol->LookupPath(path))
      exists = snap->vol->XattrInfo(*id, name).has_value();
    else
      return -ENOENT;
  }
  if ((flags & 0x2) && exists) return -EEXIST;
  if ((flags & 0x4) && !exists) return -ENOATTR;
  const std::vector<uint8_t> data(
      reinterpret_cast<const uint8_t*>(value),
      reinterpret_cast<const uint8_t*>(value) + size);
  return do_write([&](WriteOps& ops) { return ops.SetXattr(path, name, data); });
}

int ng_getxattr(const char* path, const char* name, char* buf, size_t size
#if defined(__APPLE__)
                , uint32_t position
#endif
) {
#if !defined(__APPLE__)
  const uint32_t position = 0;
#endif
  if (position != 0) return -ENOTSUP;
  if (!path || !name) return -EINVAL;
  auto snap = SnapGet();
  auto id = snap->vol->LookupPath(path);
  if (!id) return -ENOENT;
  // 값을 통째로 올리는 경로라 큰 스트림 xattr 은 상한에 걸려 던진다 — FUSE 콜백
  // 밖으로 예외를 내보내면 안 되므로 ng_read 와 같은 결로 막는다. (압축 파일의
  // 리소스 포크가 GB 급일 수 있다. 파일 **내용** 읽기는 청크 경로라 영향 없다.)
  try {
    auto data = snap->vol->ReadXattrData(*id, name);
    if (!data) return -ENOATTR;
    // size 0 은 "얼마나 필요한지만 알려 달라"다 (getxattr(2) 규약).
    if (size == 0) return static_cast<int>(data->size());
    if (size < data->size()) return -ERANGE;
    if (!buf) return -EINVAL;
    std::memcpy(buf, data->data(), data->size());
    return static_cast<int>(data->size());
  } catch (const std::exception&) {
    return -EIO;
  }
}

int ng_listxattr(const char* path, char* buf, size_t size) {
  if (!path) return -EINVAL;
  auto snap = SnapGet();
  auto id = snap->vol->LookupPath(path);
  if (!id) return -ENOENT;
  size_t need = 0;
  for (const auto& [name, xsize] : snap->vol->XattrList(*id)) {
    (void)xsize;
    need += name.size() + 1;  // NUL 로 끊어 이어 붙인다
  }
  if (size == 0) return static_cast<int>(need);
  if (size < need) return -ERANGE;
  if (!buf) return -EINVAL;
  size_t off = 0;
  for (const auto& [name, xsize] : snap->vol->XattrList(*id)) {
    (void)xsize;
    std::memcpy(buf + off, name.data(), name.size());
    off += name.size();
    buf[off++] = '\0';
  }
  return static_cast<int>(need);
}

int ng_removexattr(const char* path, const char* name) {
  if (!g->writable) return -EROFS;
  if (!path || !name) return -EINVAL;
  return do_write([&](WriteOps& ops) { return ops.RemoveXattr(path, name); });
}

// 내용은 **청크 단위**로 흘려 쓴다. 버퍼가 kChunkBytes 를 넘으면 그만큼을 디스크에
// 확정(AppendData)하고 비운다 — 그래서 **파일 크기가 메모리에 매이지 않는다**.
// (옛 모델은 파일 하나를 통째로 들고 있어서 256MB 상한이 있었다.)
// 익스텐트는 블록 경계에서 시작해야 하므로 **블록 배수만 흘려보내고** 나머지는
// 마지막 조각으로 남긴다. 탐색기의 복사는 순차 쓰기라 이 모델에 맞는다.
// 제자리 편집 모드를 끝내고 이어쓰기/통째교체 모드로 넘긴다. 파일 끝을 넘겨 쓸 때
// 필요하다 — 이어붙이려면 현재 크기가 블록 배수여야 하고, 아니면 통째로 다시 쓴다.
int promote_from_edit(Mount::Pending& p, const char* path) {
  const uint32_t bs = g->container->block_size();
  const uint64_t es = p.esize;
  if (es % bs == 0) {           // 딱 떨어지면 그냥 이어 쓰면 된다
    p.edit_mode = false;
    p.committed = es;
    p.buf.clear();
    p.filled = 0;
    return 0;
  }
  // 꼬리가 부분 블록이라 이어붙일 수 없다 → 통째로 읽어와 교체한다.
  if (es > kMaxReopenBytes) {
    fprintf(stderr,
            "naru-mount: %s 끝을 넘겨 쓰려면 통째로 다시 써야 하는데 너무 큼 "
            "(%llu바이트, 한도 %llu)\n",
            path, static_cast<unsigned long long>(es),
            static_cast<unsigned long long>(kMaxReopenBytes));
    return -ENOTSUP;
  }
  auto snap = SnapGet();
  auto id = snap->vol->LookupPath(path);
  if (!id) return -ENOENT;
  try {
    p.buf.resize(static_cast<size_t>(es));
    // ⚠️ ReadRange 는 **짧게 돌려줄 수 있다**(봉인 볼륨의 해시 조각 경계, decmpfs
    // 청크가 선언보다 짧을 때, dstream 이 없을 때는 0). 못 채운 자리는 resize 가
    // 넣어 둔 0 그대로인데, 이 버퍼는 곧 WriteNewFile 로 **파일의 새 내용이 된다** —
    // 원본 바이트가 0 으로 덮여 영구히 사라진다. 짧으면 커밋 경로로 보내지 않는다.
    if (snap->vol->ReadRange(*id, 0, p.buf.size(), p.buf.data()) != p.buf.size()) {
      p.buf.clear();
      p.error = EIO;
      return -EIO;
    }
  } catch (const std::bad_alloc&) {
    p.buf.clear();
    p.error = ENOMEM;
    return -ENOMEM;
  } catch (const std::exception&) {
    p.buf.clear();
    p.error = EIO;
    return -EIO;
  }
  p.filled = p.buf.size();
  p.committed = 0;
  p.replace = true;
  p.edit_mode = false;
  return 0;
}

int ng_write(const char* path, const char* data, size_t nbytes, fuse_off_t offset,
             struct fuse_file_info* fi) {
  if (!g->writable) return -EROFS;
  if (offset < 0 || (nbytes != 0 && !data)) return -EINVAL;
  std::unique_lock<std::mutex> plk(g_pending_mtx);
  WaitNotFlushing(plk, path);
  uint64_t fh = FuseHandle(fi);
  if (!fh) fh = NewHandle(fi);
  auto& p = g->pending[fh];
  if (p.path.empty()) p.path = path;
  if (p.error) return -p.error;
  const char* buf = data;
  size_t size = nbytes;
  uint64_t off = static_cast<uint64_t>(offset);
  if (p.replace &&
      (off > kMaxReopenBytes || nbytes > kMaxReopenBytes - off)) {
    p.buf.clear();
    p.filled = 0;
    p.error = ENOTSUP;
    return -ENOTSUP;
  }

  // 파일 크기 안쪽은 제자리로 고친다 (익스텐트를 쪼개 그 블록만 CoW).
  if (p.edit_mode) {
    if (off < p.esize) {
      const size_t inpart =
          static_cast<size_t>((p.esize - off < size) ? p.esize - off : size);
      std::vector<uint8_t> chunk;
      try {
        chunk.assign(buf, buf + inpart);
      } catch (const std::bad_alloc&) {
        return -ENOMEM;
      }
      const int rc =
          do_write([&](WriteOps& ops) { return ops.WriteRange(path, off, chunk); });
      if (rc != 0) return rc;
      if (inpart == size) return static_cast<int>(nbytes);
      buf += inpart;
      size -= inpart;
      off = p.esize;
    }
    const int rc = promote_from_edit(p, path);
    if (rc != 0) return rc;
  }

  if (off < p.committed) {
    // 이미 확정한 구간을 되돌려 고치는 건 이 모델로 안 된다(순차 복사엔 안 생긴다).
    fprintf(stderr, "naru-mount: 확정된 구간(%llu)보다 앞선 오프셋 %llu 쓰기는 미지원\n",
            static_cast<unsigned long long>(p.committed),
            static_cast<unsigned long long>(off));
    return -ENOTSUP;
  }
  const size_t rel = static_cast<size_t>(off - p.committed);
  if (size > SIZE_MAX - rel) return -EFBIG;
  const size_t end = rel + size;
  try {
    if (p.buf.size() < end) p.buf.resize(end, 0);
  } catch (const std::bad_alloc&) {
    if (p.replace) {
      p.buf.clear();
      p.filled = 0;
      p.error = ENOMEM;
    }
    return -ENOMEM;
  }
  std::memcpy(p.buf.data() + rel, buf, size);
  if (p.filled < end) p.filled = end;

  // 버퍼가 충분히 찼고 앞이 빈틈없이 채워졌으면 블록 배수만큼 흘려보낸다.
  // O_TRUNC replacement must stay one WriteNewFile transaction. Flushing
  // chunks through AppendData would append them to the old inode.
  const uint32_t bs = g->container->block_size();
  if (!p.replace && p.filled >= kChunkBytes && p.filled == p.buf.size()) {
    const size_t send = (p.filled / bs) * bs;
    if (send > 0) {
      std::vector<uint8_t> chunk;
      try {
        chunk.assign(p.buf.begin(), p.buf.begin() + send);
      } catch (const std::bad_alloc&) {
        // 받은 바이트는 pending에 있으므로 다음 write/flush가 다시 확정한다.
        return static_cast<int>(nbytes);
      }
      const int rc = do_write([&](WriteOps& ops) { return ops.AppendData(path, chunk); });
      if (rc != 0) return rc;
      p.buf.erase(p.buf.begin(), p.buf.begin() + send);
      p.filled -= send;
      p.committed += send;
    }
  }
  return static_cast<int>(nbytes);  // 받은 만큼 다 처리했다
}

// 남은 조각을 확정한다. 청크를 이미 흘려보냈으면 이어붙이고, 아니면 통째로 만든다.
int flush_pending(const char* path, struct fuse_file_info* fi) {
  std::unique_lock<std::mutex> plk(g_pending_mtx);
  const uint64_t requested_fh = FuseHandle(fi);
  auto it = g->pending.find(requested_fh);
  if (it == g->pending.end() && requested_fh != 0) return 0;
  if (it == g->pending.end()) {
    Mount::Pending* p = PendingForPath(path);
    if (!p) return 0;
    it = g->pending.begin();
    while (it != g->pending.end() && &it->second != p) ++it;
  }
  if (it == g->pending.end()) return 0;
  const uint64_t pending_fh = it->first;
  Mount::Pending& p = it->second;
  if (p.flushing) return 0;  // flush 와 release 가 연달아 온다 — 한 번만
  if (p.error) {
    const int rc = -p.error;
    g->pending.erase(it);
    return rc;
  }
  p.flushing = true;
  if (p.announced > p.committed + p.filled) {
    // truncate 로 늘려 놓고 끝까지 안 쓴 꼬리 — 0으로 채워 약속한 크기를 지킨다.
    // (CopyFile 은 전부 쓰고 닫으므로 실제로는 안 생기는 경로다.)
    const uint64_t tail = p.announced - p.committed;
    if (tail > kMaxReopenBytes) {
      p.flushing = false;
      p.error = ENOTSUP;
      return -ENOTSUP;
    }
    try {
      p.buf.resize(static_cast<size_t>(tail), 0);
    } catch (const std::bad_alloc&) {
      p.flushing = false;
      p.error = ENOMEM;
      return -ENOMEM;
    }
    p.filled = p.buf.size();
  }
  // 트랜잭션 동안 pending 락을 놓는다 — 닫기와 비동기로 도는 CLEANUP 이 오래
  // 걸려도, getattr 오버레이(이 항목의 committed+filled)와 다른 파일의 쓰기가
  // 막히지 않는다. 항목은 flushing 표시로 남아 있고 우리만 지운다.
  const bool fresh_or_replace = (p.committed == 0) && (p.replace || !p.buf.empty());
  const bool tail_append = (p.committed > 0) && !p.buf.empty();
  std::vector<uint8_t> buf = p.buf;  // flush 중 read-your-writes와 실패 재시도용 원본 유지
  plk.unlock();

  int rc = 0;
  if (fresh_or_replace) {
    // WriteNewFile이 존재 여부를 보고 생성/교체를 둘 다 하나의 커밋으로 처리한다.
    // 빈 데이터도 ReplaceFile에서 dstream·extentref를 같은 트랜잭션으로 정리한다.
    rc = do_write([&](WriteOps& ops) { return ops.WriteNewFile(path, buf); });
  } else if (tail_append) {
    rc = do_write([&](WriteOps& ops) { return ops.AppendData(path, buf); });
  }

  plk.lock();
  if (rc == 0)
    g->pending.erase(pending_fh);
  else
    g->pending[pending_fh].flushing = false;
  return rc;
}

int ng_flush(const char* path, struct fuse_file_info* fi) { return flush_pending(path, fi); }
int ng_release(const char* path, struct fuse_file_info* fi) { return flush_pending(path, fi); }
int ng_fsync(const char* path, int, struct fuse_file_info* fi) {
  return flush_pending(path, fi);
}

int ng_ftruncate(const char* path, fuse_off_t size, struct fuse_file_info*);

int PreserveTruncatePrefix(const char* path, uint64_t want, Mount::Pending& p) {
  if (want == 0 || p.replace) return 0;
  auto snap = SnapGet();
  auto id = snap->vol->LookupPath(path);
  if (!id) return -ENOENT;
  auto it = snap->vol->inodes().find(*id);
  if (it == snap->vol->inodes().end()) return -ENOENT;
  const uint64_t old_size = it->second.size;
  if (old_size == 0) return 0;
  if (want == old_size) return 1;
  if (want > kMaxReopenBytes) return -ENOTSUP;
  try {
    std::vector<uint8_t> data(static_cast<size_t>(want));
    // 옛 내용을 앞에 깔고 그 너머는 0(늘리는 truncate)이 맞다. 다만 **깔아야 할
    // 만큼 못 읽었으면** 그 자리가 0 인 채로 WriteNewFile 에 실려 원본이 사라진다.
    const size_t keep = static_cast<size_t>(std::min(want, old_size));
    if (snap->vol->ReadRange(*id, 0, keep, data.data()) != keep) return -EIO;
    p.buf = std::move(data);
  } catch (const std::bad_alloc&) {
    return -ENOMEM;
  } catch (const std::exception&) {
    return -EIO;
  }
  p.replace = true;
  p.edit_mode = false;
  p.committed = 0;
  p.filled = p.buf.size();
  p.announced = 0;
  return 1;
}

int ng_truncate(const char* path, fuse_off_t size) {
  if (!g->writable) return -EROFS;
  if (size < 0) return -EINVAL;
  std::unique_lock<std::mutex> plk(g_pending_mtx);
  WaitNotFlushing(plk, path);
  Mount::Pending* pp = PendingForPath(path);
  uint64_t synthetic = 0;
  if (!pp) {
    synthetic = g->next_fh++;
    pp = &g->pending[synthetic];
    pp->path = path;
  }
  auto& p = *pp;
  const uint64_t want = static_cast<uint64_t>(size);
  if (p.replace && want > kMaxReopenBytes) {
    p.buf.clear();
    p.filled = 0;
    p.error = ENOTSUP;
    return -ENOTSUP;
  }
  const int preserve = PreserveTruncatePrefix(path, want, p);
  if (preserve < 0) return preserve;
  if (preserve > 0) {
    plk.unlock();
    return flush_pending(path, nullptr);
  }
  if (want == 0 && p.committed == 0 && !p.replace) {
    // 내용 있는 파일을 0으로 자르는 경우 — 닫힐 때 교체로 반영해야 한다.
    auto snap = SnapGet();
    auto id = snap->vol->LookupPath(path);
    if (id) {
      auto iit = snap->vol->inodes().find(*id);
      if (iit != snap->vol->inodes().end() && iit->second.size > 0) p.replace = true;
    }
    p.edit_mode = false;  // 비우고 다시 쓰므로 제자리 편집은 무효
  }
  if (want < p.committed) {
    // 이미 흘려보낸 구간을 잘라내는 건 이 모델로 안 된다. 복사 흐름에서는
    // truncate 가 쓰기 전에(확정분 0일 때) 오므로 실제로 걸리지 않는다.
    fprintf(stderr, "naru-mount: 확정된 %llu바이트보다 작게 자르기는 미지원\n",
            static_cast<unsigned long long>(p.committed));
    return -ENOTSUP;
  }
  if (want >= p.committed + kChunkBytes) {  // 딱 32MB도 첫 flush 가 통째로 나간다
    // 청크보다 큰 확장 = CopyFile 의 사전확장이다. 0버퍼를 잡으면 첫 flush 가
    // 안 쓴 0들을 확정해 이후 순차 쓰기가 "확정 구간 앞"이 된다 — 크기만 기억한다.
    p.announced = want;
    return 0;
  }
  try {
    p.buf.assign(static_cast<size_t>(want - p.committed), 0);
  } catch (const std::bad_alloc&) {
    return -ENOMEM;
  }
  p.filled = p.buf.size();
  plk.unlock();
  return flush_pending(path, nullptr);
}

// 열린 핸들 기준 truncate (fuse2 별도 콜백). 덮어쓰기 열기(CREATE의 overwrite
// 처분)가 이 경로로 온다 — 없으면 Windows 브리지가 덮어쓰기를 거부한다.
int ng_ftruncate(const char* path, fuse_off_t size, struct fuse_file_info* fi) {
  if (!g->writable) return -EROFS;
  if (size < 0) return -EINVAL;
  std::unique_lock<std::mutex> plk(g_pending_mtx);
  WaitNotFlushing(plk, path);
  uint64_t fh = FuseHandle(fi);
  if (!fh) fh = NewHandle(fi);
  auto& p = g->pending[fh];
  if (p.path.empty()) p.path = path;
  const uint64_t want = static_cast<uint64_t>(size);
  if (p.replace && want > kMaxReopenBytes) {
    p.buf.clear();
    p.filled = 0;
    p.error = ENOTSUP;
    return -ENOTSUP;
  }
  const int preserve = PreserveTruncatePrefix(path, want, p);
  if (preserve < 0) return preserve;
  if (preserve > 0) return 0;
  if (want == 0 && p.committed == 0 && !p.replace) {
    auto snap = SnapGet();
    auto id = snap->vol->LookupPath(path);
    if (id) {
      auto iit = snap->vol->inodes().find(*id);
      if (iit != snap->vol->inodes().end() && iit->second.size > 0) p.replace = true;
    }
    p.edit_mode = false;
  }
  if (want < p.committed) return -ENOTSUP;
  if (want >= p.committed + kChunkBytes) { p.announced = want; return 0; }
  try {
    p.buf.assign(static_cast<size_t>(want - p.committed), 0);
  } catch (const std::bad_alloc&) {
    return -ENOMEM;
  }
  p.filled = p.buf.size();
  return 0;
}

// 속성 변경. 예전에는 성공만 돌려주고 디스크는 안 바꿨는데, 부른 쪽은 반영됐다고
// 믿으니 조용한 거짓말이었다. 실제로 inode 를 고친다.
int ng_chmod(const char* path, fuse_mode_t mode) {
  if (!g->writable) return -EROFS;
  WriteOps::AttrChange ch;
  ch.set_mode = true;
  ch.mode = static_cast<uint16_t>(mode);
  return do_write([&](WriteOps& ops) { return ops.SetAttrs(path, ch); });
}

int ng_chown(const char* path, fuse_uid_t uid, fuse_gid_t gid) {
  if (!g->writable) return -EROFS;
  WriteOps::AttrChange ch;
  // -1 은 "안 바꿈"이다 (chown(2) 규약).
  if (uid != static_cast<fuse_uid_t>(-1)) { ch.set_owner = true; ch.owner = uid; }
  if (gid != static_cast<fuse_gid_t>(-1)) { ch.set_group = true; ch.group = gid; }
  if (!ch.set_owner && !ch.set_group) return 0;
  return do_write([&](WriteOps& ops) { return ops.SetAttrs(path, ch); });
}

int ng_utimens(const char* path, const fuse_timespec tv[2]) {
  if (!g->writable) return -EROFS;
  WriteOps::AttrChange ch;
  auto to_ns = [](const fuse_timespec& t) -> uint64_t {
    return static_cast<uint64_t>(t.tv_sec) * 1000000000ull +
           static_cast<uint64_t>(t.tv_nsec);
  };
  if (tv) {
    if (tv[0].tv_nsec != UTIME_OMIT) { ch.set_atime = true; ch.atime_ns = to_ns(tv[0]); }
    if (tv[1].tv_nsec != UTIME_OMIT) { ch.set_mtime = true; ch.mtime_ns = to_ns(tv[1]); }
  } else {  // NULL = 지금 시각 (clock_gettime 은 MSVC에 없다 — chrono 로)
    const auto now = std::chrono::system_clock::now().time_since_epoch();
    ch.set_atime = ch.set_mtime = true;
    ch.atime_ns = ch.mtime_ns = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(now).count());
  }
  if (!ch.set_atime && !ch.set_mtime) return 0;
  return do_write([&](WriteOps& ops) { return ops.SetAttrs(path, ch); });
}

int ng_statfs(const char*, fuse_statvfs* st) {
  // 발행 시점에 계산해 둔 수치를 락 없이 답한다. 쓰기 락을 타면 트랜잭션(느린
  // 매체에서 수 초) 동안 걸리는데, 셸이 이 호출을 생각보다 자주 한다.
  auto snap = SnapGet();
  if (!snap->sp_valid) return -EIO;
  std::memset(st, 0, sizeof *st);
  const auto& sb = snap->vol->sb();
  st->f_bsize = st->f_frsize = snap->container->block_size();
  st->f_blocks = snap->sp_blocks;
  st->f_bfree = st->f_bavail = snap->sp_free;
  st->f_files = sb.num_files + sb.num_directories;
  return 0;
}

// naru-service 가 넘겨 준 이벤트가 켜지면 정상 해제한다(열린 파일을 닫아 확정한 뒤 종료).
void* ng_init(fuse_conn_info*) {
#if defined(_WIN32)
  if (const char* name = std::getenv("NARU_STOP_EVENT")) {
    if (HANDLE ev = OpenEventA(SYNCHRONIZE, FALSE, name)) {
      fuse* f = fuse_get_context()->fuse;
      std::thread([ev, f] {
        WaitForSingleObject(ev, INFINITE);
        fuse_exit(f);
      }).detach();
    }
  }
#endif
  return nullptr;
}

fuse_operations make_ops() {
  fuse_operations o{};
  o.init = ng_init;
  o.getattr = ng_getattr;
  o.fgetattr = ng_fgetattr;
  o.readdir = ng_readdir;
  o.open = ng_open;
  o.read = ng_read;
  o.readlink = ng_readlink;
  o.statfs = ng_statfs;
  o.symlink = ng_symlink;
  o.link = ng_link;
  o.setxattr = ng_setxattr;
  o.getxattr = ng_getxattr;
  o.listxattr = ng_listxattr;
  o.removexattr = ng_removexattr;
  if (g_writable) {
    o.create = ng_create;
    o.mkdir = ng_mkdir;
    o.unlink = ng_unlink;
    o.rmdir = ng_rmdir;
    o.rename = ng_rename;
    o.write = ng_write;
    o.truncate = ng_truncate;
    o.ftruncate = ng_ftruncate;
    o.flush = ng_flush;
    o.release = ng_release;
    o.fsync = ng_fsync;
    o.chmod = ng_chmod;
    o.chown = ng_chown;
    o.utimens = ng_utimens;
  }
  return o;
}

std::string ReadPasswordLine() {
  // 1024-byte password + CRLF + NUL. fgets는 선을 넘지 않아 다음
  // 입력까지 같이 읽지 않는다.
  char input[1027]{};
  struct Wipe {
    char* p;
    size_t n;
    ~Wipe() {
      volatile char* v = p;
      for (size_t i = 0; i < n; ++i) v[i] = 0;
    }
  } wipe{input, sizeof input};
  if (!std::fgets(input, sizeof input, stdin))
    throw std::runtime_error("--password-stdin: stdin에서 암호를 읽지 못함");

  size_t n = std::strlen(input);
  while (n > 0 && (input[n - 1] == '\n' || input[n - 1] == '\r')) --n;
  if (n > 1024)
    throw std::runtime_error("--password-stdin: 암호는 최대 1024바이트");
  return std::string(input, n);
}

std::optional<uint64_t> ParseSnapshotXid(std::string_view text) {
  if (text.empty() || (text.size() > 1 && text.front() == '0'))
    return std::nullopt;
  uint64_t xid = 0;
  const auto parsed = std::from_chars(text.data(), text.data() + text.size(), xid, 10);
  if (parsed.ec != std::errc{} || parsed.ptr != text.data() + text.size())
    return std::nullopt;
  return xid;
}

Volume::SnapshotInfo SelectSnapshot(const Volume& volume,
                                    const std::string& selector) {
  const auto requested_xid = ParseSnapshotXid(selector);
  std::optional<Volume::SnapshotInfo> found;
  const auto snapshots = volume.ListSnapshots();
  for (const auto& snapshot : snapshots) {
    if (snapshot.name != selector &&
        (!requested_xid || snapshot.xid != *requested_xid))
      continue;
    if (found)
      throw std::runtime_error("중복된 스냅샷 selector: " + selector);
    found = snapshot;
  }
  if (!found) throw std::runtime_error("스냅샷을 찾을 수 없음: " + selector);
  return *found;
}

std::string MountLabel(const Mount& mount) {
  if (!mount.snapshot) return mount.vol->name();
  return "snap-" + std::to_string(mount.snapshot->xid) + " " + mount.vol->name();
}

}  // namespace

int main(int argc, char** argv) {
  std::string image, mountpoint, password, unc, snapshot_selector;
  struct PasswordWipe {
    std::string& value;
    ~PasswordWipe() { crypto::SecureErase(value); }
  } password_wipe{password};
  uint64_t requested_base = 0;
  uint64_t requested_length = 0;
  uint32_t vol = 0;
  bool have_base = false, have_length = false, have_pw = false;
  bool password_stdin = false, foreground = false, rw = false;
  bool explicit_readonly = false;
  std::vector<std::string> positional;
  for (int i = 1; i < argc; i++) {
    if (!std::strncmp(argv[i], "--password=", 11)) {
      fprintf(stderr,
              "naru-mount: plaintext --password is unsupported; use --password-stdin\n");
      return 1;
    }
    std::string a = argv[i];
    if (a == "--password") {
      fprintf(stderr,
              "naru-mount: plaintext --password is unsupported; use --password-stdin\n");
      return 1;
    } else if (a == "--password-stdin") {
      if (password_stdin) {
        fprintf(stderr, "naru-mount: --password-stdin may be specified only once\n");
        return 1;
      }
      password_stdin = true;
    } else if (a == "--vol" && i + 1 < argc) {
      const char* text = argv[++i];
      char* end = nullptr;
      errno = 0;
      const unsigned long parsed = std::strtoul(text, &end, 10);
      if (!*text || end == text || *end || errno == ERANGE ||
          parsed >= static_cast<unsigned long>(kNxMaxFileSystems)) {
        fprintf(stderr, "naru-mount: --vol must be 0..%d\n", kNxMaxFileSystems - 1);
        return 1;
      }
      vol = static_cast<uint32_t>(parsed);
    } else if (a == "--base" && i + 1 < argc) {
      const char* text = argv[++i];
      char* end = nullptr;
      errno = 0;
      requested_base = std::strtoull(text, &end, 16);
      if (!*text || end == text || *end || errno == ERANGE) {
        fprintf(stderr, "naru-mount: --base must be a hexadecimal byte offset\n");
        return 1;
      }
      have_base = true;
    } else if (a == "--length" && i + 1 < argc) {
      const char* text = argv[++i];
      char* end = nullptr;
      errno = 0;
      requested_length = std::strtoull(text, &end, 16);
      if (!*text || end == text || *end || errno == ERANGE || !requested_length) {
        fprintf(stderr, "naru-mount: --length must be a nonzero hexadecimal byte length\n");
        return 1;
      }
      have_length = true;
    } else if (a == "-f") {
      foreground = true;
    } else if (a == "--rw") {
      rw = true;  // 반드시 쓰기 모드 (불가하면 실패)
    } else if (a == "--readonly") {
      explicit_readonly = true;
    } else if (a == "--access" && i + 1 < argc) {  // 런처 등록용: ro | auto
      const std::string mode = argv[++i];
      if (mode == "ro") explicit_readonly = true;
      else if (mode != "auto") {
        fprintf(stderr, "naru-mount: --access 는 ro 또는 auto\n");
        return 1;
      }
    } else if (a == "--snapshot") {
      if (i + 1 >= argc || !argv[i + 1][0] || argv[i + 1][0] == '-') {
        fprintf(stderr, "naru-mount: --snapshot requires a name or xid\n");
        return 1;
      }
      if (!snapshot_selector.empty()) {
        fprintf(stderr, "naru-mount: --snapshot may be specified only once\n");
        return 1;
      }
      snapshot_selector = argv[++i];
    } else if (a == "--unc" && i + 1 < argc) {
      unc = argv[++i];
    } else if (!a.empty() && a[0] == '-') {
      fprintf(stderr, "naru-mount: unknown option: %s\n", a.c_str());
      return 1;
    } else {
      positional.push_back(a);
    }
  }
  if (positional.size() != 2) {
    fprintf(stderr,
            "사용법: naru-mount <디바이스|이미지> <드라이브:> [옵션]\n"
            "  예: naru-mount \\\\.\\PhysicalDrive2 N:     (관리자 권한 필요)\n"
            "      naru-mount disk.img N:\n"
            "  기본은 읽기/쓰기. 안전하게 쓸 수 없는 볼륨은 자동으로 읽기 전용으로 엽니다.\n"
            "  --readonly         읽기 전용으로 열기\n"
            "  --rw               반드시 읽기/쓰기로 (안 되면 실패)\n"
            "  --vol N            컨테이너 안의 N번째 볼륨 (기본 0)\n"
            "  --password-stdin   암호화 볼륨 암호를 표준입력 한 줄로 받기\n"
            "  --snapshot <이름|xid>  스냅샷을 읽기 전용으로 열기\n"
            "  --base hex [--length hex]  APFS 컨테이너 위치를 직접 지정\n"
            "  --unc \\\\서버\\공유  네트워크 드라이브로도 등록 (관리자 마운트를 일반 탐색기에서 보기)\n"
            "  -f                 전경 실행 (Ctrl+C로 해제)\n");
    return 1;
  }
  if (rw && explicit_readonly) {
    fprintf(stderr,"naru-mount: --rw conflicts with --readonly\n"); return 1;
  }
  if (rw && !snapshot_selector.empty()) {
    fprintf(stderr, "naru-mount: --snapshot cannot be combined with --rw\n");
    return 1;
  }
  if (password_stdin) {
    try {
      password = ReadPasswordLine();
      have_pw = true;
    } catch (const std::exception& e) {
      fprintf(stderr, "naru-mount: %s\n", e.what());
      return 1;
    }
  }
  image = positional[0];
  mountpoint = positional[1];
  if (have_length && !have_base) {
    fprintf(stderr, "naru-mount: --length requires --base\n");
    return 1;
  }
  const bool raw_device = image.rfind("/dev/", 0) == 0 ||
                          image.rfind("\\\\.\\", 0) == 0;
#if defined(_WIN32)
  // WinFsp 런처는 LocalSystem 으로 띄운다. 그때 아무 경로나 받으면 일반 사용자가
  // SYSTEM 권한으로 임의 파일·부팅 디스크를 열 수 있으므로 외부 물리 디스크만 허용한다.
  if (RunningAsLocalSystem()) {
    if (const char* why = RejectForLauncher(image)) {
      fprintf(stderr, "naru-mount: 런처 실행 거부 — %s\n", why);
      return 1;
    }
  }
#endif
  if (!unc.empty()) {
    // \Server\Share 두 토막이어야 한다. 앞의 \\ 는 붙여 줘도 받는다.
    if (unc.compare(0, 2, "\\\\") == 0) unc.erase(0, 1);
    const size_t sep = unc.find('\\', 1);
    if (unc.empty() || unc[0] != '\\' || sep == std::string::npos ||
        sep + 1 >= unc.size() || unc.find('\\', sep + 1) != std::string::npos) {
      fprintf(stderr,
              "naru-mount: --unc 는 \\서버\\공유 두 토막이어야 합니다 (예: \\nrmount\\sd)\n");
      return 1;
    }
  }

#if defined(_WIN32)
  TemporaryOffline offline;  // 마운트가 끝날 때(이 함수가 돌아갈 때) 온라인으로 되돌린다
#endif
  Mount m;
  try {
    uint64_t base = requested_base;
    m.dev = std::make_unique<FileDevice>(
        image, false, have_length ? requested_base : 0,
        have_length ? requested_length : 0);
    if (have_base) {
      if (!Container::LooksLikeContainer(*m.dev, base))
        throw std::runtime_error("지정한 --base에 APFS 컨테이너가 없음");
    } else if (!Container::LooksLikeContainer(*m.dev, 0)) {
      auto p = FindApfsPartitionOffset(*m.dev);
      if (!p) throw std::runtime_error("APFS 컨테이너를 못 찾음");
      base = *p;
      have_base = true;
      requested_base = base;
    }
    // 디스크 전체(\\.\PhysicalDriveN)를 열었으면 GPT에서 파티션 길이를 찾아
    // 장치를 그 파티션 범위로 묶는다. 쓰기가 파티션 밖으로 나가지 못하게 하는 경계다.
    if (raw_device && have_base && !have_length) {
      for (const auto& e : ListPartitionExtents(*m.dev))
        if (e.start == base && e.end > e.start) {
          requested_length = e.end - e.start;
          have_length = true;
        }
      if (have_length) {
        m.dev = std::make_unique<FileDevice>(image, false, requested_base, requested_length);
      }
    }
    m.base = base;  // 절대 오프셋. 장치 범위는 오프셋을 옮기지 않고 경계만 검사한다.
    m.vol_index = vol;
    auto load_volume = [&] {
      m.container = std::make_shared<Container>(Container::Open(*m.dev, base));
      auto cp = m.container->FindLatestCheckpoint();
      if (!cp) throw std::runtime_error("유효한 체크포인트가 없음");
      m.cp = *cp;
      m.vol = std::make_unique<Volume>(*m.container, cp->sb, vol);
      if (!snapshot_selector.empty()) {
        m.snapshot = SelectSnapshot(*m.vol, snapshot_selector);
        m.vol->UseSnapshot(*m.snapshot);
      }
      if (m.vol->encrypted()) {
        if (!have_pw) throw std::runtime_error("암호화 볼륨 — --password-stdin 필요");
        KeyManager km(*m.container, cp->sb); std::string error;
        auto vek=km.UnlockVek(m.vol->sb().vol_uuid,password,&error);
        if(!vek) throw std::runtime_error("잠금 해제 실패: "+error);
        m.vol->SetVek(std::move(*vek));
      }
      m.vol->LoadTree(); // parse/validate while the backing image is still read-only
    };
    load_volume();
    // 기본은 읽기/쓰기. 안전하게 쓸 수 없는 볼륨이면 이유를 알리고 읽기 전용으로 연다.
    // --rw 를 명시했으면 읽기 전용으로 물러서지 않고 실패한다.
    const bool force_rw = rw;
    std::string rw_blocker = WriteBlocker(m, raw_device && !have_length);
    if (explicit_readonly || !snapshot_selector.empty()) {
      rw = false;
    } else if (!rw_blocker.empty()) {
      if (force_rw) throw std::runtime_error("쓰기 모드 불가: " + rw_blocker);
      fprintf(stderr, "naru-mount: 읽기 전용으로 엽니다 — %s\n", rw_blocker.c_str());
      rw = false;
    } else {
      rw = true;
    }
    if (rw) {
      m.vol.reset(); m.container.reset(); m.dev.reset();
#if defined(_WIN32)
      // 물리 디스크에 쓰려면 Windows 가 그 디스크를 붙들고 있지 않아야 한다.
      // 이동식 매체는 오프라인이 안 되므로 실패해도 넘어가고, 엔진이 직접 확인한다.
      if (raw_device) offline.Take(image);
#endif
      try {
        m.dev = std::make_unique<FileDevice>(image,true,have_length?requested_base:0,have_length?requested_length:0);
      } catch (const std::exception& e) {
        if (force_rw) throw;
        fprintf(stderr, "naru-mount: 읽기 전용으로 엽니다 — %s\n", e.what());
#if defined(_WIN32)
        offline.Restore();
#endif
        rw = false;
        m.dev = std::make_unique<FileDevice>(image,false,have_length?requested_base:0,have_length?requested_length:0);
      }
      load_volume();
    }
    if (rw) {
      if (!WriteBlocker(m, false).empty())
        throw std::runtime_error("쓰기 핸들로 다시 연 뒤 볼륨 상태가 바뀜");
      if (EnsureFseventsNoLog(m)) load_volume();
    }
    m.writable = rw; g_writable = rw;
    crypto::SecureErase(password); password.clear();
    fprintf(stderr, "마운트: %s (%s, %s) → %s\n", m.vol->name().c_str(),
            m.vol->encrypted() ? "암호화" : "평문", rw ? "읽기/쓰기" : "읽기 전용",
            mountpoint.c_str());
    g = &m;
    SnapRebuild();  // 읽기 콜백이 쓸 첫 스냅샷
  } catch (const std::exception& e) {
    fprintf(stderr, "naru-mount: %s\n", e.what());
    return 2;
  }

  // FUSE 인자 구성: 마운트지점 + 읽기전용 (-f면 전경 실행). 멀티스레드 디스패치 —
  // 읽기는 스냅샷이라 락이 없고, 쓰기는 g_write_mtx 로 직렬화된다.
  // 커널 메타데이터 캐시는 **끈다**(기본 ~1초): 캐시가 있으면 "쓰기 직후 읽기"가
  // 열기 시점 크기를 보고, FSD가 낡은 EOF 로 읽기를 자르고, 방금 만든 파일이
  // 목록에서 안 보인다. getattr 가 스냅샷으로 1ms에 답하므로 캐시는 필요 없다.
  std::vector<char*> fa;
  fa.push_back(argv[0]);
  fa.push_back(const_cast<char*>(mountpoint.c_str()));
  // UNC 접두사를 주면 네트워크 파일시스템으로 등록된다 — 그 이름은 세션을 가리지
  // 않으므로, 관리자로 올린 것을 일반 세션에서 net use 로 붙일 수 있다.
  const std::string vp =
      "--VolumePrefix=" + unc;
  if (!unc.empty()) fa.push_back(const_cast<char*>(vp.c_str()));
  // 탐색기에 APFS 볼륨 이름과 파일시스템 종류를 그대로 보여 준다 (기본값은 "FUSE").
  // -o 목록은 쉼표로 갈리므로 이름 안의 쉼표·등호는 접는다.
  std::string label = MountLabel(m);
  for (char& c : label)
    if (c == ',' || c == '=') c = '_';
  const std::string volopt = "volname=" + label +
                             ",FileSystemName=APFS";
  fa.push_back(const_cast<char*>("-o"));
  fa.push_back(const_cast<char*>(volopt.c_str()));
  if (!rw) {
    fa.push_back(const_cast<char*>("-o"));
    fa.push_back(const_cast<char*>("ro"));
  }
  fa.push_back(const_cast<char*>("-o"));
  fa.push_back(const_cast<char*>("FileInfoTimeout=0,DirInfoTimeout=0"));
#if defined(_WIN32)
  // 모든 항목을 **현재 사용자 소유**로 사영한다(uid=-1). 맥 uid(501 등)를 그대로
  // 두면 이질 SID 가 소유자가 되어 덮어쓰기 열기 같은 접근 검사가 커널에서 거부된다.
  fa.push_back(const_cast<char*>("-o"));
  fa.push_back(const_cast<char*>("uid=-1,gid=-1"));
#endif
  if (std::getenv("NG_FUSE_DEBUG")) {  // FUSE 브리지 연산 로그 (stderr)
    fa.push_back(const_cast<char*>("-o"));
    fa.push_back(const_cast<char*>("debug"));
  }
  if (foreground) fa.push_back(const_cast<char*>("-f"));

  fuse_operations ops = make_ops();
  return fuse_main(static_cast<int>(fa.size()), fa.data(), &ops, nullptr);
}
