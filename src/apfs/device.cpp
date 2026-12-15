#include "apfs/device.h"

#include <algorithm>

#include <cctype>
#include <cstdlib>
#include <cstring>
#include <stdexcept>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <winioctl.h>   // FSCTL_LOCK_VOLUME·IOCTL_DISK_GET_LENGTH_INFO — LEAN_AND_MEAN이 빼놓는다
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <cerrno>
#ifdef __APPLE__
#include <sys/disk.h>   // DKIOCGETBLOCKCOUNT/BLOCKSIZE — 블록 디바이스 크기
#include <sys/ioctl.h>
#include <sys/mount.h>  // getmntinfo — 마운트 중 쓰기 인터록
#endif
#endif

namespace apfs {
void FileDevice::Disconnect() {
  disconnected_ = true;
  for (auto& part : parts_) part.dev->Disconnect();
  if (handle_ != -1) {
#ifdef _WIN32
    CloseHandle(reinterpret_cast<HANDLE>(handle_));
#else
    close(static_cast<int>(handle_));
#endif
    handle_ = -1;
  }
}


namespace {
#ifdef _WIN32
bool IsPhysicalDrivePath(const std::string& path) {
  constexpr char prefix[] = "\\\\.\\PhysicalDrive";
  if (path.size() < sizeof prefix) return false;
  for (size_t i = 0; i + 1 < sizeof prefix; ++i)
    if (std::tolower(static_cast<unsigned char>(path[i])) !=
        std::tolower(static_cast<unsigned char>(prefix[i]))) return false;
  for (size_t i = sizeof prefix - 1; i < path.size(); ++i)
    if (!std::isdigit(static_cast<unsigned char>(path[i]))) return false;
  return true;
}

bool IsRawDevicePath(const std::string& path) {
  return IsPhysicalDrivePath(path) ||
         (path.size() >= 6 && path.compare(0, 4, "\\\\.\\") == 0 &&
          path.find(':') != std::string::npos);
}

uint32_t LogicalSectorSize(HANDLE h) {
  STORAGE_PROPERTY_QUERY query{};
  query.PropertyId = StorageAccessAlignmentProperty;
  query.QueryType = PropertyStandardQuery;
  STORAGE_ACCESS_ALIGNMENT_DESCRIPTOR alignment{};
  DWORD ret = 0;
  if (DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, &query, sizeof query,
                      &alignment, sizeof alignment, &ret, nullptr) &&
      ret >= sizeof alignment &&
      device_detail::ValidIoSector(alignment.BytesPerLogicalSector))
    return alignment.BytesPerLogicalSector;

  DISK_GEOMETRY geometry{};
  if (DeviceIoControl(h, IOCTL_DISK_GET_DRIVE_GEOMETRY, nullptr, 0, &geometry,
                      sizeof geometry, &ret, nullptr) &&
      device_detail::ValidIoSector(geometry.BytesPerSector))
    return geometry.BytesPerSector;
  return 0;
}
#endif

void CheckRange(uint64_t off, size_t len, uint64_t begin, uint64_t end,
                const char* op) {
  if (off < begin || off > end || static_cast<uint64_t>(len) > end - off)
    throw std::runtime_error(std::string(op) + ": 디바이스 범위를 벗어남");
}

void SetRange(uint64_t size, uint64_t begin, uint64_t length,
              uint64_t* range_begin, uint64_t* range_end) {
  if (begin > size || (length && length > size - begin))
    throw std::runtime_error("파티션 범위가 디바이스 크기를 벗어남");
  *range_begin = begin;
  *range_end = length ? begin + length : size;
}

// 크래시 내성 시험용 주입점 (테스트 하네스 전용, 평소엔 비활성).
// NG_CRASH_AFTER=<n> 이면 n번째 쓰기까지만 디스크에 닿고 그 다음 쓰기에서 예외를 던져
// "쓰다가 죽은" 상태를 만든다. 실제 크래시 모델과 맞추려면 쓰기 순서가 지켜져야 하는데,
// 커밋 직전에 Sync() 장벽이 있으므로 이 모델이 성립한다.
long g_crash_after = -2;  // -2 = 환경변수 아직 안 읽음
long g_write_count = 0;
long g_sync_count = 0;

void CrashPointCheck() {
  if (g_crash_after == -2) {
    const char* e = std::getenv("NG_CRASH_AFTER");
    g_crash_after = e ? std::atol(e) : -1;
  }
  if (g_crash_after < 0) return;
  if (++g_write_count > g_crash_after)
    throw std::runtime_error("NG_CRASH_AFTER: 쓰기 중단 (크래시 모의)");
}

// 테스트 전용: 실제 장벽을 수행한 직후 API가 실패했다고 모의한다. 새 체크포인트는
// 같은 프로세스의 캐시에서 읽힐 수 있지만 호출자는 내구성을 확인하지 못한 상태다.
// 마운트 계층이 그 가시성만으로 성공을 만들어 내지 않는지 검증한다.
void SyncFailureCheck() {
  const char* e = std::getenv("NG_TEST_FAIL_SYNC_AT");
  if (!e || !*e) {
    g_sync_count = 0;
    return;
  }
  const long fail_at = std::atol(e);
  if (fail_at > 0 && ++g_sync_count == fail_at)
    throw std::runtime_error("NG_TEST_FAIL_SYNC_AT: 동기화 실패 모의");
}
}  // namespace

// ── 다중 세그먼트 (AppleRAID 조립) ──────────────────────────────────────────
// 조각마다 FileDevice 를 하나씩 열고, 요청을 조각 경계에서 쪼개 넘긴다. 단일 파일
// 경로는 이 생성자를 안 지나가므로 동작이 바뀌지 않는다.
FileDevice::FileDevice(const SegmentSet& set) {
  const auto& segments = set.segments;
  if (segments.empty()) throw std::runtime_error("조각이 없는 디바이스");
  stripe_chunk_ = set.stripe_chunk;
  mirror_ = set.mirror;
  if (mirror_ && stripe_chunk_)
    throw std::runtime_error("mirror 와 stripe 를 같이 쓸 수 없다");
  if (set.fusion && (mirror_ || stripe_chunk_))
    throw std::runtime_error("fusion 은 mirror/stripe 와 같이 쓸 수 없다");
  if (set.fusion && segments.size() != 2)
    throw std::runtime_error("fusion 은 조각이 정확히 둘이어야 한다 (main, tier2)");
  if (stripe_chunk_ || mirror_) {
    for (const auto& s : segments)
      if (s.length != segments.front().length ||
          (stripe_chunk_ && s.length % stripe_chunk_))
        throw std::runtime_error("조각 길이가 맞지 않는다");
  }
  uint64_t base = 0;
  for (const auto& s : segments) {
    if (!s.length) throw std::runtime_error("길이가 0인 조각");
    if (base > UINT64_MAX - s.length) throw std::runtime_error("조립 크기가 넘침");
    auto d = std::make_unique<FileDevice>(s.path, set.writable);
    if (!d->ContainsRange(s.offset, s.length))
      throw std::runtime_error("조각이 파일 범위를 벗어남: " + s.path);
    parts_.push_back(Part{std::move(d), s.offset, s.length, base});
    // mirror 는 모든 조각이 같은 논리 범위를 덮는다 — base 를 안 올린다.
    if (!mirror_) base += s.length;
  }
  size_ = mirror_ ? segments.front().length : base;
  // 두 번째 조각이 tier2 다. 0 은 "Fusion 아님" 을 뜻하므로 첫 조각 길이가 0 일
  // 수 없다는 위의 검사가 이 표현을 안전하게 만든다.
  if (set.fusion) fusion_tier2_off_ = parts_[1].base;
  range_begin_ = 0;
  range_end_ = size_;
  writable_ = set.writable;
}

void FileDevice::ReadParts(uint64_t off, void* buf, size_t len) {
  uint8_t* p = static_cast<uint8_t*>(buf);
  if (mirror_) {  // 모든 조각이 같은 내용 — 첫 조각에서 읽는다
    const Part& part = parts_.front();
    if (off > part.length || len > part.length - off)
      throw std::runtime_error("조립본 범위 밖 읽기");
    part.dev->ReadAt(part.offset + off, p, len);
    return;
  }
  if (stripe_chunk_) {
    const uint64_t c = stripe_chunk_;
    const uint64_t n = parts_.size();
    while (len) {
      const uint64_t ci = off / c;
      const Part& part = parts_[static_cast<size_t>(ci % n)];
      const uint64_t within = off % c;
      const size_t take = static_cast<size_t>(std::min<uint64_t>(len, c - within));
      part.dev->ReadAt(part.offset + (ci / n) * c + within, p, take);
      p += take;
      off += take;
      len -= take;
    }
    return;
  }
  while (len) {
    const Part* hit = nullptr;
    for (const auto& part : parts_)
      if (off >= part.base && off < part.base + part.length) { hit = &part; break; }
    if (!hit) throw std::runtime_error("조립본 범위 밖 읽기");
    const uint64_t within = off - hit->base;
    const size_t n = static_cast<size_t>(
        std::min<uint64_t>(len, hit->length - within));
    hit->dev->ReadAt(hit->offset + within, p, n);
    p += n;
    off += n;
    len -= n;
  }
}

// 쓰기도 같은 매핑을 탄다. **mirror 는 모든 조각에 쓴다** — 한 조각만 쓰면 세트가
// 조용히 어긋나고, 나중에 macOS 가 어느 쪽을 믿을지 알 수 없다.
void FileDevice::WriteParts(uint64_t off, const void* buf, size_t len) {
  const uint8_t* p = static_cast<const uint8_t*>(buf);
  if (mirror_) {
    for (const auto& part : parts_) {
      if (off > part.length || len > part.length - off)
        throw std::runtime_error("조립본 범위 밖 쓰기");
      part.dev->WriteAt(part.offset + off, p, len);
    }
    return;
  }
  if (stripe_chunk_) {
    const uint64_t c = stripe_chunk_;
    const uint64_t n = parts_.size();
    while (len) {
      const uint64_t ci = off / c;
      const Part& part = parts_[static_cast<size_t>(ci % n)];
      const uint64_t within = off % c;
      const size_t take = static_cast<size_t>(std::min<uint64_t>(len, c - within));
      part.dev->WriteAt(part.offset + (ci / n) * c + within, p, take);
      p += take;
      off += take;
      len -= take;
    }
    return;
  }
  while (len) {
    const Part* hit = nullptr;
    for (const auto& part : parts_)
      if (off >= part.base && off < part.base + part.length) { hit = &part; break; }
    if (!hit) throw std::runtime_error("조립본 범위 밖 쓰기");
    const uint64_t within = off - hit->base;
    const size_t n = static_cast<size_t>(
        std::min<uint64_t>(len, hit->length - within));
    hit->dev->WriteAt(hit->offset + within, p, n);
    p += n;
    off += n;
    len -= n;
  }
}

#ifdef _WIN32

// Windows: 이미지 파일과 raw 디바이스(\\.\PhysicalDriveN) 모두 지원.
// raw 디바이스는 섹터 정렬 I/O가 필수라 실제 논리 섹터 경계로 정렬해 읽고
// read-modify-write로 쓴다. 조회 실패는 raw에서 거부하고 일반 이미지만 512로 폴백한다.

namespace {

bool DiskIsRemovableMedia(HANDLE disk) {
  STORAGE_PROPERTY_QUERY query{};
  query.PropertyId = StorageDeviceProperty;
  query.QueryType = PropertyStandardQuery;
  std::vector<unsigned char> buffer(1024, 0);
  DWORD returned = 0;
  if (!DeviceIoControl(disk, IOCTL_STORAGE_QUERY_PROPERTY, &query, sizeof query,
                       buffer.data(), static_cast<DWORD>(buffer.size()), &returned,
                       nullptr) ||
      returned < sizeof(STORAGE_DEVICE_DESCRIPTOR))
    return false;
  const auto* descriptor =
      reinterpret_cast<const STORAGE_DEVICE_DESCRIPTOR*>(buffer.data());
  return descriptor->RemovableMedia != FALSE;
}

bool DiskNumberOf(HANDLE disk, DWORD* number) {
  STORAGE_DEVICE_NUMBER device{};
  DWORD returned = 0;
  if (!DeviceIoControl(disk, IOCTL_STORAGE_GET_DEVICE_NUMBER, nullptr, 0, &device,
                       sizeof device, &returned, nullptr))
    return false;
  *number = device.DeviceNumber;
  return true;
}

// 볼륨이 네임스페이스에 붙어 있는가(드라이브 문자나 마운트 경로를 갖는가).
// 조회에 실패하면 붙어 있다고 본다 — 모르면 위험한 쪽으로 센다.
bool VolumeIsMounted(const std::wstring& volume_with_slash) {
  DWORD needed = 0;
  std::vector<wchar_t> paths(512, 0);
  BOOL ok = GetVolumePathNamesForVolumeNameW(volume_with_slash.c_str(), paths.data(),
                                             static_cast<DWORD>(paths.size()), &needed);
  if (!ok && GetLastError() == ERROR_MORE_DATA) {
    paths.assign(needed + 1, 0);
    ok = GetVolumePathNamesForVolumeNameW(volume_with_slash.c_str(), paths.data(),
                                          static_cast<DWORD>(paths.size()), &needed);
  }
  if (!ok) return true;
  return paths[0] != L'\0';
}

// 이 디스크 위에 윈도우가 **마운트한** 볼륨이 하나도 없는가.
// 확인에 실패하면 "없다"고 답하지 않는다 — 모르면 거부하는 쪽이다.
//
// 마운트 여부로 세는 이유: 맥이 포맷한 디스크는 언제나 200 MB FAT32 EFI System
// Partition 을 달고 있고 윈도우는 그것을 드라이브 문자 없이도 볼륨으로 열거한다.
// 존재만으로 세면 모든 맥 디스크가 거부된다(2026-08-15 실측). 실제 위험은 윈도우가
// 그 볼륨을 마운트해 캐시를 들고 있을 때다.
bool WindowsMountsNothingOnDisk(DWORD disk_number) {
  wchar_t name[MAX_PATH];
  HANDLE find = FindFirstVolumeW(name, MAX_PATH);
  if (find == INVALID_HANDLE_VALUE) return false;
  bool clean = true;
  do {
    std::wstring volume(name);
    if (!VolumeIsMounted(volume)) continue;
    while (!volume.empty() && volume.back() == L'\\') volume.pop_back();
    HANDLE handle = CreateFileW(volume.c_str(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                nullptr, OPEN_EXISTING, 0, nullptr);
    if (handle == INVALID_HANDLE_VALUE) continue;
    std::vector<unsigned char> extents(sizeof(VOLUME_DISK_EXTENTS) +
                                       32 * sizeof(DISK_EXTENT));
    DWORD returned = 0;
    if (DeviceIoControl(handle, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, nullptr, 0,
                        extents.data(), static_cast<DWORD>(extents.size()), &returned,
                        nullptr)) {
      const auto* layout =
          reinterpret_cast<const VOLUME_DISK_EXTENTS*>(extents.data());
      for (DWORD i = 0; i < layout->NumberOfDiskExtents; ++i)
        if (layout->Extents[i].DiskNumber == disk_number) clean = false;
    }
    CloseHandle(handle);
  } while (clean && FindNextVolumeW(find, name, MAX_PATH));
  FindVolumeClose(find);
  return clean;
}

}  // namespace

FileDevice::FileDevice(const std::string& path, bool writable,
                       uint64_t range_begin, uint64_t range_length)
    : writable_(writable) {
  raw_path_ = IsRawDevicePath(path);
  physical_path_ = IsPhysicalDrivePath(path);
  // UTF-8 → UTF-16
  int wlen = MultiByteToWideChar(CP_UTF8, 0, path.c_str(), -1, nullptr, 0);
  std::wstring wpath(wlen, 0);
  MultiByteToWideChar(CP_UTF8, 0, path.c_str(), -1, wpath.data(), wlen);

  DWORD access = GENERIC_READ | (writable ? GENERIC_WRITE : 0);
  // ⚠️**쓰기로 열 때는 쓰기 공유를 주지 않는다.**
  // 이걸 주면 윈도우가 그 디스크의 다른 볼륨(exFAT·NTFS 등)을 마운트한 채로도
  // raw 쓰기가 통과해 버려서, OS 캐시와 우리 쓰기가 서로 덮어쓴다 = 실제 손상.
  // 공유를 빼면 누가 잡고 있을 때 open 자체가 ERROR_SHARING_VIOLATION 으로 실패한다
  // (맥에서 마운트된 디스크가 EBUSY 로 막히는 것과 같은 자리).
  const DWORD share = writable ? FILE_SHARE_READ
                               : (FILE_SHARE_READ | FILE_SHARE_WRITE);
  HANDLE h = CreateFileW(wpath.c_str(), access, share, nullptr, OPEN_EXISTING, 0,
                         nullptr);
  if (h == INVALID_HANDLE_VALUE) {
    const DWORD err = GetLastError();
    std::string msg = path + ": CreateFileW 실패 (err " + std::to_string(err) + ")";
    if (err == ERROR_SHARING_VIOLATION || err == ERROR_ACCESS_DENIED)
      msg +=
          " — 다른 볼륨이 마운트돼 있거나 다른 프로그램이 잡고 있습니다. "
          "디스크관리자에서 오프라인으로 돌리거나(diskpart: select disk N / offline disk) "
          "관리자 콘솔에서 실행하세요";
    throw std::runtime_error(msg);
  }
  handle_ = reinterpret_cast<intptr_t>(h);
  io_sector_ = LogicalSectorSize(h);
  if (io_sector_ == 0) {
    if (IsRawDevicePath(path)) {
      CloseHandle(h);
      handle_ = -1;
      throw std::runtime_error(path + ": 논리 섹터 크기를 확인할 수 없음");
    }
    io_sector_ = 512;  // 일반 이미지 파일은 기존 buffered-I/O 기본값을 유지한다.
  }

  if (writable && IsPhysicalDrivePath(path)) {
    GET_DISK_ATTRIBUTES attributes{};
    attributes.Version = sizeof attributes;
    DWORD ret = 0;
    const bool offline =
        DeviceIoControl(h, IOCTL_DISK_GET_DISK_ATTRIBUTES, nullptr, 0, &attributes,
                        sizeof attributes, &ret, nullptr) &&
        (attributes.Attributes & DISK_ATTRIBUTE_OFFLINE) != 0;
    // 오프라인이 보장하려는 것은 "윈도우가 이 디스크의 파일시스템을 붙들고 있지
    // 않다"이다. 그런데 **이동식 매체는 오프라인으로 만들 수 없다** — Set-Disk 는
    // "Removable media cannot be set to offline", diskpart 는 "이동식 미디어는 이
    // 작업을 지원하지 않습니다"로 거부한다(2026-08-15 실측). 그래서 오프라인만
    // 조건으로 두면 SD카드·USB 플래시에는 영원히 쓸 수 없고, 오류 메시지는 윈도우가
    // 거부하는 해결책을 안내하게 된다. 이동식일 때는 같은 보장을 직접 확인한다.
    bool allowed = offline;
    bool removable = false;
    if (!allowed) {
      removable = DiskIsRemovableMedia(h);
      DWORD number = 0;
      allowed = removable && DiskNumberOf(h, &number) && WindowsMountsNothingOnDisk(number);
    }
    if (!allowed) {
      CloseHandle(h);
      handle_ = -1;
      throw std::runtime_error(
          path + (removable
                      ? ": 이동식 디스크에 윈도우가 마운트한 볼륨이 있어 raw 쓰기를 "
                        "거부합니다 (그 볼륨을 꺼낸 뒤 다시 시도하세요. 이동식 매체는 "
                        "오프라인으로 만들 수 없습니다)"
                      : ": 실제 디스크 쓰기는 오프라인 상태에서만 허용합니다 "
                        "(diskpart: select disk N / offline disk)"));
    }
  }

  // 볼륨 경로(\\.\X:)로 열었고 쓰기라면 배타 잠금을 시도한다. 잠기지 않으면
  // 파일시스템이 살아 있다는 뜻이라 raw 쓰기는 위험하다 — 거부한다.
  if (writable && !IsPhysicalDrivePath(path) && IsRawDevicePath(path)) {
    DWORD ret = 0;
    if (!DeviceIoControl(h, FSCTL_LOCK_VOLUME, nullptr, 0, nullptr, 0, &ret,
                         nullptr)) {
      const DWORD err = GetLastError();
      CloseHandle(h);
      handle_ = -1;
      throw std::runtime_error(
          path + ": 볼륨 잠금 실패 (err " + std::to_string(err) +
          ") — 사용 중인 볼륨에는 raw 쓰기를 하지 않습니다");
    }
  }

  LARGE_INTEGER sz{};
  if (GetFileSizeEx(h, &sz) && sz.QuadPart > 0) {
    size_ = static_cast<uint64_t>(sz.QuadPart);
  } else {
    // raw 디바이스는 GetFileSizeEx가 0 → IOCTL_DISK_GET_LENGTH_INFO
    GET_LENGTH_INFORMATION li{};
    DWORD ret = 0;
    if (DeviceIoControl(h, IOCTL_DISK_GET_LENGTH_INFO, nullptr, 0, &li,
                        sizeof li, &ret, nullptr))
      size_ = static_cast<uint64_t>(li.Length.QuadPart);
  }
  try {
    SetRange(size_, range_begin, range_length, &range_begin_, &range_end_);
    if ((range_begin || range_length) &&
        ((range_begin_ | range_end_) & (io_sector_ - 1)))
      throw std::runtime_error("Windows 파티션 범위는 섹터 경계에 맞아야 함");
  } catch (...) {
    CloseHandle(h);
    handle_ = -1;
    throw;
  }
}

bool FileDevice::WritablePreflight() const {
  if (disconnected_ || handle_ == -1 || !parts_.empty()) return false;
  HANDLE h = reinterpret_cast<HANDLE>(handle_);
  BY_HANDLE_FILE_INFORMATION info{};
  if (!raw_path_ && GetFileInformationByHandle(h,&info))
    return (info.dwFileAttributes & (FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_DIRECTORY)) == 0;
  if (!physical_path_) return false; // raw volume paths need a different exclusive lock path
  // Raw device: no optimistic writable fallback when attributes/identity are unknown.
  GET_DISK_ATTRIBUTES attributes{}; attributes.Version=sizeof attributes;
  DWORD returned=0;
  if (!DeviceIoControl(h,IOCTL_DISK_GET_DISK_ATTRIBUTES,nullptr,0,&attributes,sizeof attributes,&returned,nullptr)) return false;
  if (attributes.Attributes & DISK_ATTRIBUTE_READ_ONLY) return false;
  if (attributes.Attributes & DISK_ATTRIBUTE_OFFLINE) return true;
  DWORD number=0;
  return DiskIsRemovableMedia(h) && DiskNumberOf(h,&number) && WindowsMountsNothingOnDisk(number);
}

FileDevice::~FileDevice() {
  if (handle_ != -1) CloseHandle(reinterpret_cast<HANDLE>(handle_));
}

// 위치 지정 읽기 — 파일 포인터(seek 상태)를 안 쓰므로 여러 스레드가 같은 핸들로
// 동시에 읽어도 안전하다 (마운트가 멀티스레드로 읽는다).
static void RawRead(HANDLE h, uint64_t off, void* buf, size_t len) {
  uint8_t* p = static_cast<uint8_t*>(buf);
  while (len > 0) {
    DWORD got = 0;
    DWORD want = static_cast<DWORD>(len > 0x7fffffff ? 0x7fffffff : len);
    OVERLAPPED ov{};
    ov.Offset = static_cast<DWORD>(off & 0xffffffffull);
    ov.OffsetHigh = static_cast<DWORD>(off >> 32);
    if (!ReadFile(h, p, want, &got, &ov)) {
      if (GetLastError() == ERROR_HANDLE_EOF)
        throw std::runtime_error("ReadFile: 끝을 넘어 읽음");
      throw std::runtime_error("ReadFile 실패 (err " +
                               std::to_string(GetLastError()) + ")");
    }
    if (got == 0) throw std::runtime_error("ReadFile: 끝을 넘어 읽음");
    p += got;
    off += got;
    len -= got;
  }
}

static void RawWrite(HANDLE h, uint64_t off, const void* buf, size_t len) {
  const uint8_t* p = static_cast<const uint8_t*>(buf);
  while (len > 0) {
    DWORD wrote = 0;
    DWORD want = static_cast<DWORD>(len > 0x7fffffff ? 0x7fffffff : len);
    OVERLAPPED ov{};
    ov.Offset = static_cast<DWORD>(off & 0xffffffffull);
    ov.OffsetHigh = static_cast<DWORD>(off >> 32);
    if (!WriteFile(h, p, want, &wrote, &ov))
      throw std::runtime_error("WriteFile 실패 (err " +
                               std::to_string(GetLastError()) + ")");
    p += wrote;
    off += wrote;
    len -= wrote;
  }
}

void FileDevice::ReadAt(uint64_t off, void* buf, size_t len) {
  CheckAccess(false);
  CheckRange(off, len, range_begin_, range_end_, "읽기");
  if (!parts_.empty()) return ReadParts(off, buf, len);
  HANDLE h = reinterpret_cast<HANDLE>(handle_);
  const uint64_t a_off = device_detail::AlignDown(off, io_sector_);
  const uint64_t end = off + len;
  const uint64_t a_end =
      device_detail::AlignUpClamped(end, io_sector_, range_end_);
  if (a_off == off && a_end == end) {
    RawRead(h, off, buf, len);  // 이미 정렬
    return;
  }
  std::vector<uint8_t> tmp(static_cast<size_t>(a_end - a_off));
  RawRead(h, a_off, tmp.data(), tmp.size());
  std::memcpy(buf, tmp.data() + (off - a_off), len);
}

void FileDevice::WriteAt(uint64_t off, const void* buf, size_t len) {
  CheckAccess(true);
  if (!writable_) throw std::runtime_error("읽기 전용 디바이스에 쓰기 시도");
  CheckRange(off, len, range_begin_, range_end_, "쓰기");
  CrashPointCheck();
  HANDLE h = reinterpret_cast<HANDLE>(handle_);
  const uint64_t a_off = device_detail::AlignDown(off, io_sector_);
  const uint64_t end = off + len;
  const uint64_t a_end =
      device_detail::AlignUpClamped(end, io_sector_, range_end_);
  std::vector<uint8_t> tmp(static_cast<size_t>(a_end - a_off));
  RawRead(h, a_off, tmp.data(), tmp.size());          // read
  std::memcpy(tmp.data() + (off - a_off), buf, len);  // modify
  RawWrite(h, a_off, tmp.data(), tmp.size());         // write
}

void FileDevice::Sync() {
  CheckAccess(writable_);
  if (writable_ && !FlushFileBuffers(reinterpret_cast<HANDLE>(handle_)))
    throw std::runtime_error("FlushFileBuffers 실패 (err " +
                             std::to_string(GetLastError()) + ")");
  if (writable_) SyncFailureCheck();
}

#else  // POSIX

#ifdef __APPLE__
// 이 디바이스(또는 그 파티션)가 마운트돼 있으면 마운트 지점을 돌려준다.
// /dev/rdiskN 로 열어도 마운트 테이블은 /dev/diskNsM 이므로 r 을 떼고 비교하고,
// disk1 vs disk10 오인을 막기 위해 뒤따르는 글자가 없거나 's' 일 때만 일치로 본다.
static std::string MountedFrom(const std::string& path) {
  std::string dev = path;
  if (dev.rfind("/dev/rdisk", 0) == 0) dev = "/dev/" + dev.substr(6);
  if (dev.rfind("/dev/disk", 0) != 0) return {};
  struct statfs* mnts = nullptr;
  int n = getmntinfo(&mnts, MNT_NOWAIT);
  for (int i = 0; i < n; i++) {
    const std::string from = mnts[i].f_mntfromname;
    if (from.rfind(dev, 0) != 0) continue;
    const char next = from.size() > dev.size() ? from[dev.size()] : '\0';
    if (next == '\0' || next == 's')
      return mnts[i].f_mntonname;
  }
  return {};
}
#endif

FileDevice::FileDevice(const std::string& path, bool writable,
                       uint64_t range_begin, uint64_t range_length)
    : writable_(writable) {
#ifdef __APPLE__
  // 마운트 중인 실디스크에 쓰면 커널 캐시와 어긋나 실제 손상이 난다. 커널도 대개
  // EBUSY 로 막지만(첫 open 에서), 명시적으로 먼저 걸러 원인을 말해 준다.
  if (writable) {
    const std::string mp = MountedFrom(path);
    if (!mp.empty())
      throw std::runtime_error(path + ": 마운트 중인 디스크에는 쓰기로 열 수 없음 (" +
                               mp + " 에 마운트됨 — diskutil unmountDisk 후 다시)");
  }
#endif
  int fd = ::open(path.c_str(), writable ? O_RDWR : O_RDONLY);
  if (fd < 0) {
    const int e = errno;
    std::string msg = path + ": " + strerror(e);
    if (e == EBUSY)
      msg += " (다른 프로세스가 쓰는 중이거나 마운트된 디스크 — diskutil unmountDisk 후 다시)";
    throw std::runtime_error(msg);
  }
  handle_ = fd;
  struct stat st {};
  if (fstat(fd, &st) != 0) {
    int e = errno;
    ::close(fd);
    throw std::runtime_error(path + ": fstat: " + strerror(e));
  }
  size_ = static_cast<uint64_t>(st.st_size);
#ifdef __APPLE__
  if (size_ == 0 && (S_ISBLK(st.st_mode) || S_ISCHR(st.st_mode))) {
    // 맥 블록/문자 디바이스는 st_size=0, lseek(SEEK_END)도 0 — ioctl 이 정답
    uint64_t blocks = 0;
    uint32_t bsz = 0;
    if (ioctl(fd, DKIOCGETBLOCKCOUNT, &blocks) == 0 &&
        ioctl(fd, DKIOCGETBLOCKSIZE, &bsz) == 0)
      size_ = blocks * bsz;
  }
#endif
  if (size_ == 0) {
    off_t end = lseek(fd, 0, SEEK_END);  // 리눅스 블록 디바이스는 이걸로 잡힌다
    if (end > 0) size_ = static_cast<uint64_t>(end);
  }
  try {
    SetRange(size_, range_begin, range_length, &range_begin_, &range_end_);
  } catch (...) {
    ::close(fd);
    handle_ = -1;
    throw;
  }
}

bool FileDevice::WritablePreflight() const {
  struct stat st{};
  return !disconnected_ && handle_ >= 0 && parts_.empty() &&
      fstat(static_cast<int>(handle_),&st)==0 && S_ISREG(st.st_mode) && (st.st_mode & 0222);
}

FileDevice::~FileDevice() {
  if (handle_ >= 0) ::close(static_cast<int>(handle_));
}

void FileDevice::ReadAt(uint64_t off, void* buf, size_t len) {
  CheckAccess(false);
  CheckRange(off, len, range_begin_, range_end_, "읽기");
  if (!parts_.empty()) return ReadParts(off, buf, len);
  int fd = static_cast<int>(handle_);
  uint8_t* p = static_cast<uint8_t*>(buf);
  while (len > 0) {
    ssize_t r = pread(fd, p, len, static_cast<off_t>(off));
    if (r < 0) {
      if (errno == EINTR) continue;
      throw std::runtime_error(std::string("pread: ") + strerror(errno));
    }
    if (r == 0) throw std::runtime_error("pread: 이미지 끝을 넘어 읽음");
    p += r;
    off += static_cast<uint64_t>(r);
    len -= static_cast<size_t>(r);
  }
}

void FileDevice::WriteAt(uint64_t off, const void* buf, size_t len) {
  CheckAccess(true);
  if (!writable_) throw std::runtime_error("읽기 전용으로 열린 디바이스에 쓰기 시도");
  if (!parts_.empty()) {
    CheckRange(off, len, range_begin_, range_end_, "쓰기");
    return WriteParts(off, buf, len);
  }
  CheckRange(off, len, range_begin_, range_end_, "쓰기");
  CrashPointCheck();
  int fd = static_cast<int>(handle_);
  const uint8_t* p = static_cast<const uint8_t*>(buf);
  while (len > 0) {
    ssize_t w = pwrite(fd, p, len, static_cast<off_t>(off));
    if (w < 0) {
      if (errno == EINTR) continue;
      throw std::runtime_error(std::string("pwrite: ") + strerror(errno));
    }
    p += w;
    off += static_cast<uint64_t>(w);
    len -= static_cast<size_t>(w);
  }
}

void FileDevice::Sync() {
  CheckAccess(writable_);
  if (!writable_) return;
  if (!parts_.empty()) {  // 조립본은 조각 **전부**를 내려야 한다
    for (const auto& part : parts_) part.dev->Sync();
    return;
  }
#ifdef __APPLE__
  // fsync() alone does not force volatile drive caches on macOS. Regular
  // image files use F_FULLFSYNC; raw/block devices require the disk ioctl.
  const int fd = static_cast<int>(handle_);
  struct stat st {};
  if (fstat(fd, &st) != 0)
    throw std::runtime_error(std::string("fstat: ") + strerror(errno));
  if (S_ISBLK(st.st_mode) || S_ISCHR(st.st_mode)) {
    if (ioctl(fd, DKIOCSYNCHRONIZECACHE) != 0)
      throw std::runtime_error(std::string("DKIOCSYNCHRONIZECACHE: ") +
                               strerror(errno));
  } else if (fcntl(fd, F_FULLFSYNC) != 0) {
    throw std::runtime_error(std::string("F_FULLFSYNC: ") + strerror(errno));
  }
#else
  if (fsync(static_cast<int>(handle_)) != 0)
    throw std::runtime_error(std::string("fsync: ") + strerror(errno));
#endif
  SyncFailureCheck();
}

#endif

}  // namespace apfs
