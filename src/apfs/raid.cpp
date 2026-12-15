#include "apfs/raid.h"

#include <algorithm>
#include <cstring>
#include <memory>
#include <stdexcept>

#include "apfs/device.h"
#include "apfs/gpt.h"

namespace apfs {
namespace {

constexpr size_t kHeaderBytes = 4096;
constexpr size_t kUuidField = 64;   // UUID 문자열이 들어가는 칸
constexpr size_t kPlistOff = 0x98;  // 헤더 안에서 <dict> 가 시작하는 자리

std::string FixedString(const uint8_t* p, size_t cap) {
  size_t n = 0;
  while (n < cap && p[n]) n++;
  return std::string(reinterpret_cast<const char*>(p), n);
}

// plist 는 손상 입력일 수 있다. 찾는 키가 없거나 형태가 다르면 빈 값을 준다.
std::string PlistString(const std::string& t, const std::string& key) {
  const std::string open = "<key>AppleRAID-" + key + "</key>";
  size_t i = t.find(open);
  if (i == std::string::npos) return {};
  i += open.size();
  // <string> 또는 <string ID="n">
  if (t.compare(i, 7, "<string") != 0) return {};
  size_t gt = t.find('>', i);
  if (gt == std::string::npos) return {};
  size_t end = t.find("</string>", gt);
  if (end == std::string::npos) return {};
  return t.substr(gt + 1, end - gt - 1);
}

std::optional<uint64_t> PlistInt(const std::string& t, const std::string& key) {
  const std::string open = "<key>AppleRAID-" + key + "</key><integer";
  size_t i = t.find(open);
  if (i == std::string::npos) return std::nullopt;
  size_t gt = t.find('>', i + open.size());
  if (gt == std::string::npos) return std::nullopt;
  size_t end = t.find("</integer>", gt);
  if (end == std::string::npos) return std::nullopt;
  std::string v = t.substr(gt + 1, end - gt - 1);
  if (v.compare(0, 2, "0x") != 0) return std::nullopt;
  uint64_t out = 0;
  for (size_t k = 2; k < v.size(); k++) {
    const char c = v[k];
    int d;
    if (c >= '0' && c <= '9') d = c - '0';
    else if (c >= 'a' && c <= 'f') d = c - 'a' + 10;
    else if (c >= 'A' && c <= 'F') d = c - 'A' + 10;
    else return std::nullopt;
    if (out > (UINT64_MAX - d) / 16) return std::nullopt;
    out = out * 16 + d;
  }
  return out;
}

// Members 배열: <string>UUID</string> 와 <string IDREF="n"/> 이 섞여 나온다.
// IDREF 는 이 헤더를 쓴 멤버 자신을 가리킨다(자기 UUID 를 앞에서 ID= 로 선언했다).
std::vector<std::string> PlistMembers(const std::string& t, const std::string& self) {
  std::vector<std::string> out;
  const std::string open = "<key>AppleRAID-Members</key><array>";
  size_t i = t.find(open);
  if (i == std::string::npos) return out;
  i += open.size();
  const size_t end = t.find("</array>", i);
  if (end == std::string::npos) return out;
  while (i < end) {
    size_t s = t.find("<string", i);
    if (s == std::string::npos || s >= end) break;
    size_t gt = t.find('>', s);
    if (gt == std::string::npos || gt >= end) break;
    if (t[gt - 1] == '/') {  // <string IDREF="n"/> — 자기 자신
      out.push_back(self);
      i = gt + 1;
      continue;
    }
    size_t close = t.find("</string>", gt);
    if (close == std::string::npos || close > end) break;
    out.push_back(t.substr(gt + 1, close - gt - 1));
    i = close + 9;
  }
  return out;
}

}  // namespace

std::optional<RaidMember> ReadRaidMember(const std::string& path) {
  FileDevice dev(path);
  // 헤더는 **파티션의 마지막 4096 바이트**에 있다. 파티션이 없는 raw 이미지는
  // 이미지 전체를 하나의 파티션으로 본다.
  std::vector<PartitionExtent> parts = ListPartitionExtents(dev);
  if (parts.empty()) parts.push_back({0, dev.size()});

  for (const auto& part : parts) {
    if (part.end <= part.start || part.end - part.start <= kHeaderBytes) continue;
    const uint64_t hoff = part.end - kHeaderBytes;
    if (!dev.ContainsRange(hoff, kHeaderBytes)) continue;
    std::vector<uint8_t> h(kHeaderBytes);
    dev.ReadAt(hoff, h.data(), h.size());
    if (std::memcmp(h.data(), "AppleRAIDHeader", 15) != 0) continue;

    RaidMember m;
    m.path = path;
    m.data_start = part.start;
    m.set_uuid = FixedString(h.data() + 0x10, kUuidField);
    m.member_uuid = FixedString(h.data() + 0x50, kUuidField);
    if (m.set_uuid.empty() || m.member_uuid.empty()) return std::nullopt;
    const std::string plist(reinterpret_cast<const char*>(h.data()) + kPlistOff,
                            kHeaderBytes - kPlistOff);
    m.level = PlistString(plist, "LevelName");
    m.set_name = PlistString(plist, "SetName");
    const auto cc = PlistInt(plist, "ChunkCount");
    const auto cs = PlistInt(plist, "ChunkSize");
    if (!cc || !cs || !*cc || !*cs) return std::nullopt;
    if (*cc > UINT64_MAX / *cs) return std::nullopt;
    m.chunk_count = *cc;
    m.chunk_size = *cs;
    m.data_length = *cc * *cs;
    // 데이터가 헤더를 밟으면 안 된다 (손상 입력 방어)
    if (m.data_length > hoff - m.data_start) return std::nullopt;
    if (!dev.ContainsRange(m.data_start, m.data_length)) return std::nullopt;
    if (const auto idx = PlistInt(plist, "MemberIndex"))
      m.index = static_cast<uint32_t>(*idx);
    m.order = PlistMembers(plist, m.member_uuid);
    return m;
  }
  return std::nullopt;
}

RaidSet AssembleRaidSet(const std::vector<std::string>& paths) {
  std::vector<RaidMember> found;
  for (const auto& p : paths) {
    auto m = ReadRaidMember(p);
    if (!m)
      throw std::runtime_error("AppleRAID 멤버가 아니다: " + p);
    found.push_back(std::move(*m));
  }
  if (found.empty()) throw std::runtime_error("멤버가 없다");

  RaidSet set;
  set.set_uuid = found.front().set_uuid;
  set.set_name = found.front().set_name;
  set.level = found.front().level;
  for (const auto& m : found)
    if (m.set_uuid != set.set_uuid)
      throw std::runtime_error("서로 다른 AppleRAID 세트가 섞였다: " + m.path);

  // 조립 순서는 Members 배열이 정한다. 배열에 있는데 안 준 멤버가 있으면 못 읽는다 —
  // 반쪽만 읽고 성공한 척하면 조용히 쓰레기를 내놓게 되므로 여기서 막는다.
  const auto& order = found.front().order;
  if (order.empty()) throw std::runtime_error("Members 배열을 읽지 못했다");
  for (const auto& want : order) {
    auto it = std::find_if(found.begin(), found.end(), [&](const RaidMember& m) {
      return m.member_uuid == want;
    });
    if (it == found.end())
      throw std::runtime_error("세트 멤버가 빠졌다: " + want + " (" +
                               std::to_string(order.size()) + "장 중 " +
                               std::to_string(found.size()) + "장만 주어졌다)");
    set.members.push_back(*it);
  }
  if (set.members.size() != found.size())
    throw std::runtime_error("Members 배열에 없는 멤버가 섞였다");

  if (set.level == "Concat") {
    for (const auto& m : set.members) set.total += m.data_length;
  } else if (set.level == "Mirror") {
    set.total = set.members.front().data_length;
    for (const auto& m : set.members)
      if (m.data_length != set.total)
        throw std::runtime_error("Mirror 멤버 크기가 다르다");
  } else if (set.level == "Stripe") {
    // 조립 오프셋 X → 멤버 (X/C)%N 의 ((X/C)/N)*C + X%C. 실측으로 확정했다.
    const uint64_t c = set.members.front().chunk_size;
    for (const auto& m : set.members) {
      if (m.data_length != set.members.front().data_length || m.chunk_size != c)
        throw std::runtime_error("Stripe 멤버 크기/청크가 다르다");
      set.total += m.data_length;
    }
  } else {
    throw std::runtime_error("아직 지원하지 않는 AppleRAID 종류: " +
                             (set.level.empty() ? std::string("(알 수 없음)")
                                                : set.level));
  }
  return set;
}

std::unique_ptr<FileDevice> OpenRaidSpec(const std::string& spec,
                                         bool writable) {
  if (spec.compare(0, 5, "raid:") != 0) return nullptr;
  std::vector<std::string> paths;
  size_t i = 5;
  while (i <= spec.size()) {
    const size_t c = spec.find(',', i);
    const std::string one =
        spec.substr(i, c == std::string::npos ? std::string::npos : c - i);
    if (!one.empty()) paths.push_back(one);
    if (c == std::string::npos) break;
    i = c + 1;
  }
  if (paths.empty()) throw std::runtime_error("raid: 뒤에 멤버 경로가 없다");
  const RaidSet set = AssembleRaidSet(paths);
  FileDevice::SegmentSet ss;
  ss.writable = writable;
  for (const auto& m : set.members)
    ss.segments.push_back({m.path, m.data_start, m.data_length});
  if (set.level == "Mirror") {
    // 읽기는 첫 멤버, 쓰기는 전부 — 한 쪽만 쓰면 세트가 조용히 어긋난다.
    ss.mirror = true;
  } else if (set.level == "Stripe") {
    ss.stripe_chunk = set.members.front().chunk_size;
  }
  return std::make_unique<FileDevice>(ss);
}

}  // namespace apfs
