#pragma once
#include <cstddef>
#include <cstdint>

namespace apfs {

// APFS 변형 Fletcher-64. 블록 오프셋 8부터 끝까지를 LE u32 워드 열로 계산한 값이
// 블록 첫 8바이트에 저장된다.
uint64_t Fletcher64(const uint8_t* data, size_t size);

uint64_t ComputeBlockChecksum(const uint8_t* block, size_t block_size);
bool VerifyBlockChecksum(const uint8_t* block, size_t block_size);

}  // namespace apfs
