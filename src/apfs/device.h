#pragma once
#include <cstddef>
#include <functional>
#include <cstdint>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

namespace apfs {

namespace device_detail {
constexpr bool ValidIoSector(uint32_t size) {
  return size >= 512 && size <= 65536 && (size & (size - 1)) == 0;
}

constexpr uint64_t AlignDown(uint64_t value, uint32_t alignment) {
  return value & ~(static_cast<uint64_t>(alignment) - 1);
}

constexpr uint64_t AlignUpClamped(uint64_t value, uint32_t alignment,
                                  uint64_t limit) {
  const uint64_t mask = static_cast<uint64_t>(alignment) - 1;
  if (value > UINT64_MAX - mask) return limit;
  const uint64_t aligned = (value + mask) & ~mask;
  return aligned > limit ? limit : aligned;
}
}  // namespace device_detail

// 파일/블록 디바이스 접근 계층. POSIX(pread/pwrite)와 Windows(CreateFile/ReadFile)를
// 둘 다 지원한다. Windows에서는 이미지 파일과 raw 디바이스(\\.\PhysicalDriveN) 모두
// 장치의 논리 섹터 경계에 맞춘 read-modify-write로 읽고 쓴다.
class FileDevice {
 public:
  // writable=true면 읽기/쓰기로 연다 (쓰기 엔진용).
  explicit FileDevice(const std::string& path, bool writable = false,
                      uint64_t range_begin = 0, uint64_t range_length = 0);

  // 여러 조각을 이어 붙여 **하나의 주소 공간**으로 보여준다 (AppleRAID concat 조립).
  // 읽기 전용이다: 조립본에 쓰는 건 멤버 경계·RAID 메타데이터까지 걸린 문제라
  // 검증 없이 열지 않는다.
  struct Segment {
    std::string path;
    uint64_t offset = 0;  // 그 파일 안에서의 시작
    uint64_t length = 0;
  };
  // 조각 묶음. concat/stripe/mirror 를 한 타입으로 다룬다.
  //   stripe_chunk 0  → 조각을 순서대로 이어 붙인다 (concat)
  //   stripe_chunk >0 → 같은 길이 조각을 그 크기로 번갈아 (stripe):
  //                     조립 오프셋 X 는 멤버 (X/C)%N 의 ((X/C)/N)*C + X%C
  //   mirror          → 모든 조각이 같은 내용. **읽기는 첫 조각, 쓰기는 전부.**
  //                     한 조각만 쓰면 세트가 조용히 어긋난다.
  //   fusion          → 조각 **정확히 둘**(main, tier2). 이어 붙이기는 concat 과
  //                     같지만, 주소를 선형으로 쓰지 않는다는 것이 다르다. 어느
  //                     조각인지는 블록 주소에 달린 표시자 비트가 정하고
  //                     (`FusionTier2Flag`), 그 변환은 Container 가 한다 — 여기서는
  //                     tier2 가 조립본 어디서 시작하는지만 알려 준다.
  struct SegmentSet {
    std::vector<Segment> segments;
    uint64_t stripe_chunk = 0;
    bool mirror = false;
    bool fusion = false;
    bool writable = false;
  };
  explicit FileDevice(const SegmentSet& set);
  ~FileDevice();
  FileDevice(const FileDevice&) = delete;
  FileDevice& operator=(const FileDevice&) = delete;

  void ReadAt(uint64_t off, void* buf, size_t len);
  void WriteAt(uint64_t off, const void* buf, size_t len);  // writable로 열었을 때만
  void Sync();
  // Set once before publishing a product device. Empty for unpackaged developer tools.
  void SetAccessGuard(std::function<void(bool)> guard) { access_guard_ = std::move(guard); }
  bool WritablePreflight() const; // inspect existing RO handle; never requests write access
  void Disconnect(); // Retire this handle permanently; reconnect requires a new FileDevice.
  uint64_t size() const { return size_; }
  bool ContainsRange(uint64_t off, uint64_t len) const {
    return off >= range_begin_ && off <= range_end_ && len <= range_end_ - off;
  }
  uint64_t AvailableFrom(uint64_t off) const {
    return off >= range_begin_ && off <= range_end_ ? range_end_ - off : 0;
  }
  bool writable() const { return writable_; }
  // Fusion 조립본에서 tier2 조각이 시작하는 바이트 오프셋. 0 이면 Fusion 이 아니다.
  uint64_t fusion_tier2_offset() const { return fusion_tier2_off_; }

 private:
  // 조각이 여럿이면 각 조각을 자기 FileDevice 로 열고 요청을 쪼개 넘긴다.
  // 비어 있으면 단일 파일 — 아래 handle_ 을 쓰는 기존 경로가 그대로 돈다.
  struct Part {
    std::unique_ptr<FileDevice> dev;
    uint64_t offset = 0;  // 그 파일 안에서의 시작
    uint64_t length = 0;
    uint64_t base = 0;    // 조립본에서의 시작
  };
  std::vector<Part> parts_;
  uint64_t stripe_chunk_ = 0;
  uint64_t fusion_tier2_off_ = 0;
  bool mirror_ = false;
  void ReadParts(uint64_t off, void* buf, size_t len);
  void WriteParts(uint64_t off, const void* buf, size_t len);

  std::function<void(bool)> access_guard_;
  bool disconnected_ = false;
  void CheckAccess(bool write) {
    if (disconnected_) throw std::runtime_error("device-disconnected");
    if (access_guard_) access_guard_(write);
    if (disconnected_) throw std::runtime_error("device-disconnected");
  }
  intptr_t handle_ = -1;  // POSIX: fd, Windows: HANDLE
  uint64_t size_ = 0;
  uint64_t range_begin_ = 0;
  uint64_t range_end_ = 0;
#ifdef _WIN32
  uint32_t io_sector_ = 512;
  bool raw_path_ = false;
  bool physical_path_ = false;
#endif
  bool writable_ = false;
};

}  // namespace apfs
