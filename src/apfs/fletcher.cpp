#include "apfs/fletcher.h"

#include <cstring>

namespace apfs {

uint64_t Fletcher64(const uint8_t* data, size_t size) {
  // 64KiB 블록까지 중간 mod 없이 u64 오버플로 없음 (sum2 < 2^60)
  uint64_t sum1 = 0, sum2 = 0;
  for (size_t i = 0; i + 4 <= size; i += 4) {
    uint32_t w;
    std::memcpy(&w, data + i, 4);
    sum1 += w;
    sum2 += sum1;
  }
  const uint64_t m = 0xFFFFFFFFULL;
  sum1 %= m;
  sum2 %= m;
  uint32_t c1 = static_cast<uint32_t>(m - ((sum1 + sum2) % m));
  uint32_t c2 = static_cast<uint32_t>(m - ((sum1 + c1) % m));
  return (static_cast<uint64_t>(c2) << 32) | c1;
}

uint64_t ComputeBlockChecksum(const uint8_t* block, size_t block_size) {
  return Fletcher64(block + 8, block_size - 8);
}

bool VerifyBlockChecksum(const uint8_t* block, size_t block_size) {
  uint64_t stored;
  std::memcpy(&stored, block, 8);
  return stored == ComputeBlockChecksum(block, block_size);
}

}  // namespace apfs
