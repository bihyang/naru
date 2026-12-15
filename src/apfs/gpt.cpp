#include "apfs/gpt.h"

#include <cstring>
#include <vector>

namespace apfs {

// 7C3457EF-0000-11AA-AA11-00306543ECAC — 앞 세 필드는 LE로 뒤집혀 저장된다
static const uint8_t kApfsPartGuid[16] = {0xEF, 0x57, 0x34, 0x7C, 0x00, 0x00,
                                          0xAA, 0x11, 0xAA, 0x11, 0x00, 0x30,
                                          0x65, 0x43, 0xEC, 0xAC};

static bool LbaRangeFits(uint64_t lba, uint64_t bytes, uint64_t ss,
                         uint64_t size) {
  return lba <= size / ss && lba * ss <= size && bytes <= size - lba * ss;
}

static std::optional<uint64_t> TrySectorSize(FileDevice& dev, uint64_t ss) {
  if (dev.size() < ss * 2) return std::nullopt;
  std::vector<uint8_t> hdr(ss);
  dev.ReadAt(ss, hdr.data(), hdr.size());
  if (std::memcmp(hdr.data(), "EFI PART", 8) != 0) return std::nullopt;

  uint64_t entry_lba;
  uint32_t num, esz;
  std::memcpy(&entry_lba, hdr.data() + 72, 8);
  std::memcpy(&num, hdr.data() + 80, 4);
  std::memcpy(&esz, hdr.data() + 84, 4);
  if (esz < 128 || esz > 4096 || num == 0 || num > 1024) return std::nullopt;

  std::vector<uint8_t> ents(static_cast<size_t>(num) * esz);
  if (!LbaRangeFits(entry_lba, ents.size(), ss, dev.size())) return std::nullopt;
  dev.ReadAt(entry_lba * ss, ents.data(), ents.size());
  for (uint32_t i = 0; i < num; i++) {
    const uint8_t* e = ents.data() + static_cast<size_t>(i) * esz;
    if (std::memcmp(e, kApfsPartGuid, 16) != 0) continue;
    uint64_t first_lba, last_lba;
    std::memcpy(&first_lba, e + 32, 8);
    std::memcpy(&last_lba, e + 40, 8);
    if (first_lba > last_lba || !LbaRangeFits(first_lba, ss, ss, dev.size()) ||
        last_lba >= dev.size() / ss)
      continue;
    return first_lba * ss;
  }
  return std::nullopt;
}

std::optional<uint64_t> FindApfsPartitionOffset(FileDevice& dev) {
  for (uint64_t ss : {uint64_t{512}, uint64_t{4096}})
    if (auto r = TrySectorSize(dev, ss)) return r;
  return std::nullopt;
}

// GPT 의 **모든** 파티션 시작 오프셋 (타입 무관). HFS+ 처럼 다른 시그니처를 찾는
// 호출자가 직접 훑어보게 하기 위한 것.
std::vector<uint64_t> ListPartitionOffsets(FileDevice& dev) {
  std::vector<uint64_t> out;
  for (const auto& e : ListPartitionExtents(dev)) out.push_back(e.start);
  return out;
}

std::vector<PartitionExtent> ListPartitionExtents(FileDevice& dev) {
  std::vector<PartitionExtent> out;
  for (uint64_t ss : {uint64_t{512}, uint64_t{4096}}) {
    if (dev.size() < ss * 2) continue;
    std::vector<uint8_t> hdr(ss);
    dev.ReadAt(ss, hdr.data(), hdr.size());
    if (std::memcmp(hdr.data(), "EFI PART", 8) != 0) continue;
    uint64_t entry_lba;
    uint32_t num, esz;
    std::memcpy(&entry_lba, hdr.data() + 72, 8);
    std::memcpy(&num, hdr.data() + 80, 4);
    std::memcpy(&esz, hdr.data() + 84, 4);
    if (esz < 128 || esz > 4096 || num == 0 || num > 1024) continue;
    std::vector<uint8_t> ents(static_cast<size_t>(num) * esz);
    if (!LbaRangeFits(entry_lba, ents.size(), ss, dev.size())) continue;
    dev.ReadAt(entry_lba * ss, ents.data(), ents.size());
    for (uint32_t i = 0; i < num; i++) {
      const uint8_t* e = ents.data() + static_cast<size_t>(i) * esz;
      bool empty = true;
      for (int k = 0; k < 16; k++)
        if (e[k]) { empty = false; break; }
      if (empty) continue;
      uint64_t first_lba, last_lba;
      std::memcpy(&first_lba, e + 32, 8);
      std::memcpy(&last_lba, e + 40, 8);
      if (first_lba > last_lba || !LbaRangeFits(first_lba, ss, ss, dev.size()) ||
          last_lba >= dev.size() / ss)
        continue;
      out.push_back({first_lba * ss, (last_lba + 1) * ss});
    }
    if (!out.empty()) return out;
  }
  return out;
}

// 52414944-0000-11AA-AA11-00306543ECAC (Apple_RAID) 와
// 52414944-5F4F-11AA-AA11-00306543ECAC (Apple_RAID_Offline).
// 실측: `diskutil appleRAID create` 로 이미지 두 장에 concat 세트를 만들면 멤버가
// 이 타입이 된다. 세트를 지우면 offline 쪽으로 바뀐다.
static const uint8_t kRaidGuid[16] = {0x44, 0x49, 0x41, 0x52, 0x00, 0x00,
                                      0xAA, 0x11, 0xAA, 0x11, 0x00, 0x30,
                                      0x65, 0x43, 0xEC, 0xAC};
static const uint8_t kRaidOfflineGuid[16] = {0x44, 0x49, 0x41, 0x52, 0x4F, 0x5F,
                                             0xAA, 0x11, 0xAA, 0x11, 0x00, 0x30,
                                             0x65, 0x43, 0xEC, 0xAC};

PartitionHint HintForMissingApfs(FileDevice& dev) {
  for (uint64_t ss : {uint64_t{512}, uint64_t{4096}}) {
    if (dev.size() < ss * 2) continue;
    std::vector<uint8_t> hdr(ss);
    dev.ReadAt(ss, hdr.data(), hdr.size());
    if (std::memcmp(hdr.data(), "EFI PART", 8) != 0) continue;
    uint64_t entry_lba;
    uint32_t num, esz;
    std::memcpy(&entry_lba, hdr.data() + 72, 8);
    std::memcpy(&num, hdr.data() + 80, 4);
    std::memcpy(&esz, hdr.data() + 84, 4);
    if (esz < 128 || esz > 4096 || num == 0 || num > 1024) continue;
    std::vector<uint8_t> ents(static_cast<size_t>(num) * esz);
    if (!LbaRangeFits(entry_lba, ents.size(), ss, dev.size())) continue;
    dev.ReadAt(entry_lba * ss, ents.data(), ents.size());
    for (uint32_t i = 0; i < num; i++) {
      const uint8_t* e = ents.data() + static_cast<size_t>(i) * esz;
      if (std::memcmp(e, kRaidGuid, 16) == 0 ||
          std::memcmp(e, kRaidOfflineGuid, 16) == 0)
        return PartitionHint::kAppleRaidMember;
    }
  }
  return PartitionHint::kNone;
}

const char* PartitionHintMessage(PartitionHint hint) {
  switch (hint) {
    case PartitionHint::kAppleRaidMember:
      return "이 디스크는 AppleRAID 세트의 멤버다 — 컨테이너가 멤버 여러 장에 "
             "걸쳐 있어 한 장만으로는 읽을 수 없다. 멤버를 모두 주면 조립해서 "
             "읽는다: raid:<멤버1>,<멤버2>[,...]";
    case PartitionHint::kNone:
      break;
  }
  return "";
}

}  // namespace apfs
