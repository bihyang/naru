#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

// 이식 가능한 암호 프리미티브 (의존성 없음). APFS FileVault 볼륨 해독에 필요한
// 최소 집합만. 전부 tools/cryptotest 에서 표준 벡터로 검증한다.
namespace apfs::crypto {

inline void SecureErase(void* data, size_t size) {
  volatile uint8_t* p = static_cast<volatile uint8_t*>(data);
  while (size--) *p++ = 0;
}

template <typename T, size_t N>
void SecureErase(std::array<T, N>& value) {
  SecureErase(value.data(), value.size() * sizeof(T));
}

template <typename T>
void SecureErase(std::vector<T>& value) {
  if (!value.empty()) SecureErase(value.data(), value.size() * sizeof(T));
}

inline void SecureErase(std::string& value) {
  if (!value.empty()) SecureErase(value.data(), value.size());
}

// AES-128/192/256 블록 암호 (ECB 코어). S-box는 런타임에 GF(2^8)로 생성 —
// 256바이트 표 오타 위험을 없앤다.
class Aes {
 public:
  Aes(const uint8_t* key, size_t key_len);  // 16/24/32
  ~Aes() { SecureErase(rk_); }
  void EncryptBlock(const uint8_t in[16], uint8_t out[16]) const;
  void DecryptBlock(const uint8_t in[16], uint8_t out[16]) const;

 private:
  int nr_;
  std::array<uint8_t, 240> rk_;
};

// AES-XTS 복호화. 데이터 유닛 하나(len 바이트, 16의 배수 — APFS는 512).
// k1=데이터 키, k2=트윅 키, 각 key_len 바이트(16 또는 32). unit = 128비트
// 트윅 번호(리틀엔디언).
void XtsEncryptUnit(const uint8_t* k1, const uint8_t* k2, size_t key_len,
                    uint64_t unit, const uint8_t* in, uint8_t* out, size_t len);
void XtsDecryptUnit(const uint8_t* k1, const uint8_t* k2, size_t key_len,
                    uint64_t unit, const uint8_t* in, uint8_t* out, size_t len);

void Sha256(const uint8_t* data, size_t len, uint8_t out[32]);
void HmacSha256(const uint8_t* key, size_t key_len, const uint8_t* data,
                size_t len, uint8_t out[32]);
void Pbkdf2HmacSha256(const uint8_t* pw, size_t pw_len, const uint8_t* salt,
                      size_t salt_len, uint32_t iters, uint8_t* out,
                      size_t out_len);

// RFC 3394 AES 키 언랩. 성공 시 true, IV(0xA6..) 불일치(=키 틀림)면 false.
// wrapped_len 은 8의 배수이며 ≥24. out 은 wrapped_len-8 바이트.
bool AesKeyUnwrap(const uint8_t* kek, size_t kek_len, const uint8_t* wrapped,
                  size_t wrapped_len, uint8_t* out);

}  // namespace apfs::crypto
