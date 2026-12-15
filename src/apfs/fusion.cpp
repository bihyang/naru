#include "apfs/fusion.h"

#include <cstring>
#include <stdexcept>
#include <vector>

#include "apfs/fletcher.h"
#include "apfs/gpt.h"

namespace apfs {
namespace {

std::string Hex(const uint8_t u[16]) {
  static const char* d = "0123456789abcdef";
  std::string s;
  for (int i = 0; i < 16; i++) {
    if (i == 4 || i == 6 || i == 8 || i == 10) s += '-';
    s += d[u[i] >> 4];
    s += d[u[i] & 15];
  }
  return s;
}

// 한 장에서 블록 0 의 NXSB 사본을 읽는다. 짝을 맞추기 전에 **그 장 혼자서**
// 확인할 수 있는 것만 본다 — 매직·체크섬·Fusion 비트.
FusionMember ReadMember(const std::string& path) {
  FusionMember m;
  m.path = path;
  FileDevice dev(path);

  uint64_t base = 0;
  uint8_t head[4096];
  auto magic_at = [&](uint64_t off) {
    if (!dev.ContainsRange(off, sizeof head)) return false;
    dev.ReadAt(off, head, sizeof head);
    uint32_t magic;
    std::memcpy(&magic, head + offsetof(NxSuperblock, magic), 4);
    return magic == kNxMagic;
  };
  if (!magic_at(0)) {
    auto part = FindApfsPartitionOffset(dev);
    if (!part || !magic_at(*part))
      throw std::runtime_error("APFS 컨테이너가 아니다: " + path);
    base = *part;
  }
  m.container_offset = base;
  m.length = dev.AvailableFrom(base);

  std::memcpy(&m.sb, head, sizeof m.sb);
  if (m.sb.block_size < 4096 || m.sb.block_size > 65536 ||
      (m.sb.block_size & (m.sb.block_size - 1)))
    throw std::runtime_error("블록 크기가 이상하다: " + path);
  std::vector<uint8_t> block(m.sb.block_size);
  if (!dev.ContainsRange(base, block.size()))
    throw std::runtime_error("슈퍼블록이 파일 범위를 벗어난다: " + path);
  dev.ReadAt(base, block.data(), block.size());
  if (!VerifyBlockChecksum(block.data(), block.size()))
    throw std::runtime_error("블록 0 슈퍼블록 체크섬 불일치 (손상?): " + path);

  if (!(m.sb.incompat_features & kNxIncompatFusion))
    throw std::runtime_error(
        "Fusion 컨테이너가 아니다 (incompat 에 0x100 이 없다): " + path);
  // main 이 0, tier2 가 1. 두 벌의 픽스처에서 이 비트 하나만 달랐다.
  m.tier2 = m.sb.fusion_uuid[15] & 1;
  return m;
}

}  // namespace

FusionPair ReadFusionPair(const std::string& path_a, const std::string& path_b) {
  if (path_a == path_b)
    throw std::runtime_error("같은 경로를 두 번 줬다 — 두 장이 한 벌이어야 한다");
  FusionMember a = ReadMember(path_a);
  FusionMember b = ReadMember(path_b);

  if (std::memcmp(a.sb.uuid, b.sb.uuid, 16) != 0)
    throw std::runtime_error("다른 컨테이너의 디스크가 섞였다 (uuid " +
                             Hex(a.sb.uuid) + " vs " + Hex(b.sb.uuid) + ")");
  if (a.sb.block_size != b.sb.block_size || a.sb.block_count != b.sb.block_count)
    throw std::runtime_error("두 장의 블록 크기/개수가 다르다 — 한 벌이 아니다");
  // fusion_uuid 는 마지막 바이트 하위 비트 **하나만** 달라야 한다. 여기가 어긋나면
  // 애플 fsck 도 `superblock mismatch on fusion uuid` 로 잡는 자리다.
  if (std::memcmp(a.sb.fusion_uuid, b.sb.fusion_uuid, 15) != 0 ||
      (a.sb.fusion_uuid[15] >> 1) != (b.sb.fusion_uuid[15] >> 1))
    throw std::runtime_error("두 장의 fusion_uuid 가 한 벌이 아니다 (" +
                             Hex(a.sb.fusion_uuid) + " vs " +
                             Hex(b.sb.fusion_uuid) + ")");
  if (a.tier2 == b.tier2)
    throw std::runtime_error(
        std::string("둘 다 ") + (a.tier2 ? "tier2" : "main") +
        " 다 — 같은 장을 두 번 줬거나 짝이 아니다");

  FusionPair pair;
  pair.main = a.tier2 ? b : a;
  pair.tier2 = a.tier2 ? a : b;

  const uint64_t need = pair.main.sb.block_count * pair.main.sb.block_size;
  const uint64_t have = pair.main.length + pair.tier2.length;
  if (have < need)
    throw std::runtime_error(
        "두 장을 합쳐도 컨테이너보다 작다 (" + std::to_string(have) + " < " +
        std::to_string(need) + ") — 잘린 이미지인가?");
  return pair;
}

std::unique_ptr<FileDevice> OpenFusionSpec(const std::string& spec,
                                           bool writable) {
  if (spec.compare(0, 7, "fusion:") != 0) return nullptr;
  std::vector<std::string> paths;
  size_t i = 7;
  while (i <= spec.size()) {
    const size_t c = spec.find(',', i);
    const std::string one =
        spec.substr(i, c == std::string::npos ? std::string::npos : c - i);
    if (!one.empty()) paths.push_back(one);
    if (c == std::string::npos) break;
    i = c + 1;
  }
  if (paths.size() != 2)
    throw std::runtime_error(
        "fusion: 뒤에는 디스크 **둘**을 쉼표로 준다 (main 과 tier2, 순서는 무관)");
  const FusionPair pair = ReadFusionPair(paths[0], paths[1]);
  FileDevice::SegmentSet ss;
  ss.fusion = true;
  ss.writable = writable;
  ss.segments.push_back(
      {pair.main.path, pair.main.container_offset, pair.main.length});
  ss.segments.push_back(
      {pair.tier2.path, pair.tier2.container_offset, pair.tier2.length});
  return std::make_unique<FileDevice>(ss);
}

}  // namespace apfs
