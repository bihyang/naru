#include "apfs/crypto.h"

#include <cstring>
#include <stdexcept>
#include <vector>

namespace apfs::crypto {
namespace {

// ---------------- AES ----------------

uint8_t g_sbox[256], g_inv_sbox[256];
bool g_init = false;

uint8_t GMul(uint8_t a, uint8_t b) {
  uint8_t p = 0;
  while (b) {
    if (b & 1) p ^= a;
    uint8_t hi = a & 0x80;
    a <<= 1;
    if (hi) a ^= 0x1b;
    b >>= 1;
  }
  return p;
}
uint8_t Rotl8(uint8_t x, int s) { return static_cast<uint8_t>((x << s) | (x >> (8 - s))); }

void InitTables() {
  if (g_init) return;
  uint8_t inv[256];
  inv[0] = 0;
  for (int a = 1; a < 256; a++)
    for (int b = 1; b < 256; b++)
      if (GMul(static_cast<uint8_t>(a), static_cast<uint8_t>(b)) == 1) {
        inv[a] = static_cast<uint8_t>(b);
        break;
      }
  for (int i = 0; i < 256; i++) {
    uint8_t b = inv[i];
    uint8_t s = b ^ Rotl8(b, 1) ^ Rotl8(b, 2) ^ Rotl8(b, 3) ^ Rotl8(b, 4) ^ 0x63;
    g_sbox[i] = s;
    g_inv_sbox[s] = static_cast<uint8_t>(i);
  }
  g_init = true;
}

}  // namespace

Aes::Aes(const uint8_t* key, size_t key_len) {
  // 키 길이는 반드시 16/24/32 여야 한다. 이 값은 온디스크 keybag(KEK·VEK)에서 오므로
  // 손상·조작된 이미지가 규격 밖 길이를 줄 수 있는데, 그대로 두면 rk_(240바이트) 를
  // memcpy 로 넘치거나(>240) rcon 을 벗어나 읽거나(<16) 0 으로 나눈다(<4). 막는다.
  if (key_len != 16 && key_len != 24 && key_len != 32)
    throw std::runtime_error("AES 키 길이가 규격 밖 (16/24/32 만 허용)");
  InitTables();
  int nk = static_cast<int>(key_len / 4);
  nr_ = nk + 6;
  int total = 4 * (nr_ + 1);
  uint8_t* rk = rk_.data();
  std::memcpy(rk, key, key_len);
  static const uint8_t rcon[15] = {0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80,
                                   0x1b, 0x36, 0x6c, 0xd8, 0xab, 0x4d, 0x9a};
  for (int i = nk; i < total; i++) {
    uint8_t t[4];
    std::memcpy(t, rk + 4 * (i - 1), 4);
    if (i % nk == 0) {
      uint8_t tmp = t[0];
      t[0] = t[1]; t[1] = t[2]; t[2] = t[3]; t[3] = tmp;
      for (int j = 0; j < 4; j++) t[j] = g_sbox[t[j]];
      t[0] ^= rcon[i / nk - 1];
    } else if (nk > 6 && i % nk == 4) {
      for (int j = 0; j < 4; j++) t[j] = g_sbox[t[j]];
    }
    for (int j = 0; j < 4; j++) rk[4 * i + j] = rk[4 * (i - nk) + j] ^ t[j];
  }
}

namespace {
void AddRoundKey(uint8_t s[16], const uint8_t* rk) {
  for (int i = 0; i < 16; i++) s[i] ^= rk[i];
}
void SubBytes(uint8_t s[16]) {
  for (int i = 0; i < 16; i++) s[i] = g_sbox[s[i]];
}
void InvSubBytes(uint8_t s[16]) {
  for (int i = 0; i < 16; i++) s[i] = g_inv_sbox[s[i]];
}
// 상태 바이트 색인 = row + 4*col
void ShiftRows(uint8_t s[16]) {
  uint8_t t[16];
  for (int c = 0; c < 4; c++)
    for (int r = 0; r < 4; r++) t[r + 4 * c] = s[r + 4 * ((c + r) & 3)];
  std::memcpy(s, t, 16);
}
void InvShiftRows(uint8_t s[16]) {
  uint8_t t[16];
  for (int c = 0; c < 4; c++)
    for (int r = 0; r < 4; r++) t[r + 4 * c] = s[r + 4 * ((c - r + 4) & 3)];
  std::memcpy(s, t, 16);
}
void MixColumns(uint8_t s[16]) {
  for (int c = 0; c < 4; c++) {
    uint8_t* a = s + 4 * c;
    uint8_t a0 = a[0], a1 = a[1], a2 = a[2], a3 = a[3];
    a[0] = GMul(a0, 2) ^ GMul(a1, 3) ^ a2 ^ a3;
    a[1] = a0 ^ GMul(a1, 2) ^ GMul(a2, 3) ^ a3;
    a[2] = a0 ^ a1 ^ GMul(a2, 2) ^ GMul(a3, 3);
    a[3] = GMul(a0, 3) ^ a1 ^ a2 ^ GMul(a3, 2);
  }
}
void InvMixColumns(uint8_t s[16]) {
  for (int c = 0; c < 4; c++) {
    uint8_t* a = s + 4 * c;
    uint8_t a0 = a[0], a1 = a[1], a2 = a[2], a3 = a[3];
    a[0] = GMul(a0, 14) ^ GMul(a1, 11) ^ GMul(a2, 13) ^ GMul(a3, 9);
    a[1] = GMul(a0, 9) ^ GMul(a1, 14) ^ GMul(a2, 11) ^ GMul(a3, 13);
    a[2] = GMul(a0, 13) ^ GMul(a1, 9) ^ GMul(a2, 14) ^ GMul(a3, 11);
    a[3] = GMul(a0, 11) ^ GMul(a1, 13) ^ GMul(a2, 9) ^ GMul(a3, 14);
  }
}
}  // namespace

void Aes::EncryptBlock(const uint8_t in[16], uint8_t out[16]) const {
  uint8_t s[16];
  std::memcpy(s, in, 16);
  const uint8_t* rk = rk_.data();
  AddRoundKey(s, rk);
  for (int r = 1; r < nr_; r++) {
    SubBytes(s);
    ShiftRows(s);
    MixColumns(s);
    AddRoundKey(s, rk + 16 * r);
  }
  SubBytes(s);
  ShiftRows(s);
  AddRoundKey(s, rk + 16 * nr_);
  std::memcpy(out, s, 16);
}

void Aes::DecryptBlock(const uint8_t in[16], uint8_t out[16]) const {
  uint8_t s[16];
  std::memcpy(s, in, 16);
  const uint8_t* rk = rk_.data();
  AddRoundKey(s, rk + 16 * nr_);
  for (int r = nr_ - 1; r >= 1; r--) {
    InvShiftRows(s);
    InvSubBytes(s);
    AddRoundKey(s, rk + 16 * r);
    InvMixColumns(s);
  }
  InvShiftRows(s);
  InvSubBytes(s);
  AddRoundKey(s, rk);
  std::memcpy(out, s, 16);
}

// ---------------- AES-XTS ----------------

namespace {
void Gf128MulX(uint8_t t[16]) {
  uint8_t carry = 0;
  for (int i = 0; i < 16; i++) {
    uint8_t c = t[i] >> 7;
    t[i] = static_cast<uint8_t>((t[i] << 1) | carry);
    carry = c;
  }
  if (carry) t[0] ^= 0x87;
}
}  // namespace

void XtsEncryptUnit(const uint8_t* k1, const uint8_t* k2, size_t key_len,
                    uint64_t unit, const uint8_t* in, uint8_t* out, size_t len) {
  // XTS 는 복호와 대칭이다 — 트윅 계산은 같고 데이터만 암호화 방향.
  Aes data(k1, key_len), tweak(k2, key_len);
  uint8_t t[16] = {0};
  for (int i = 0; i < 8; i++) t[i] = static_cast<uint8_t>(unit >> (8 * i));
  uint8_t tw[16];
  tweak.EncryptBlock(t, tw);
  for (size_t off = 0; off < len; off += 16) {
    uint8_t x[16];
    for (int i = 0; i < 16; i++) x[i] = in[off + i] ^ tw[i];
    data.EncryptBlock(x, x);
    for (int i = 0; i < 16; i++) out[off + i] = x[i] ^ tw[i];
    Gf128MulX(tw);
  }
}

void XtsDecryptUnit(const uint8_t* k1, const uint8_t* k2, size_t key_len,
                    uint64_t unit, const uint8_t* in, uint8_t* out, size_t len) {
  Aes data(k1, key_len), tweak(k2, key_len);
  uint8_t t[16] = {0};
  for (int i = 0; i < 8; i++) t[i] = static_cast<uint8_t>(unit >> (8 * i));
  uint8_t tw[16];
  tweak.EncryptBlock(t, tw);
  for (size_t off = 0; off < len; off += 16) {
    uint8_t x[16];
    for (int i = 0; i < 16; i++) x[i] = in[off + i] ^ tw[i];
    data.DecryptBlock(x, x);
    for (int i = 0; i < 16; i++) out[off + i] = x[i] ^ tw[i];
    Gf128MulX(tw);
  }
}

// ---------------- SHA-256 ----------------

namespace {
const uint32_t KSha[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
    0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
    0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
    0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
    0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};

inline uint32_t Ror(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }

struct Sha256Ctx {
  uint32_t h[8];
  uint64_t total = 0;
  uint8_t buf[64];
  size_t n = 0;
  Sha256Ctx() {
    static const uint32_t iv[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                                   0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    std::memcpy(h, iv, sizeof h);
  }
  void Block(const uint8_t* p) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++)
      w[i] = (uint32_t(p[4 * i]) << 24) | (uint32_t(p[4 * i + 1]) << 16) |
             (uint32_t(p[4 * i + 2]) << 8) | uint32_t(p[4 * i + 3]);
    for (int i = 16; i < 64; i++) {
      uint32_t s0 = Ror(w[i - 15], 7) ^ Ror(w[i - 15], 18) ^ (w[i - 15] >> 3);
      uint32_t s1 = Ror(w[i - 2], 17) ^ Ror(w[i - 2], 19) ^ (w[i - 2] >> 10);
      w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6],
             hh = h[7];
    for (int i = 0; i < 64; i++) {
      uint32_t S1 = Ror(e, 6) ^ Ror(e, 11) ^ Ror(e, 25);
      uint32_t ch = (e & f) ^ (~e & g);
      uint32_t t1 = hh + S1 + ch + KSha[i] + w[i];
      uint32_t S0 = Ror(a, 2) ^ Ror(a, 13) ^ Ror(a, 22);
      uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
      uint32_t t2 = S0 + maj;
      hh = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d;
    h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
  }
  void Update(const uint8_t* p, size_t len) {
    total += len;
    while (len) {
      size_t take = 64 - n;
      if (take > len) take = len;
      std::memcpy(buf + n, p, take);
      n += take; p += take; len -= take;
      if (n == 64) { Block(buf); n = 0; }
    }
  }
  void Final(uint8_t out[32]) {
    uint64_t bits = total * 8;
    uint8_t pad = 0x80;
    Update(&pad, 1);
    uint8_t z = 0;
    while (n != 56) Update(&z, 1);
    uint8_t lenb[8];
    for (int i = 0; i < 8; i++) lenb[i] = static_cast<uint8_t>(bits >> (56 - 8 * i));
    Update(lenb, 8);
    for (int i = 0; i < 8; i++) {
      out[4 * i] = static_cast<uint8_t>(h[i] >> 24);
      out[4 * i + 1] = static_cast<uint8_t>(h[i] >> 16);
      out[4 * i + 2] = static_cast<uint8_t>(h[i] >> 8);
      out[4 * i + 3] = static_cast<uint8_t>(h[i]);
    }
  }
};
}  // namespace

void Sha256(const uint8_t* data, size_t len, uint8_t out[32]) {
  Sha256Ctx c;
  c.Update(data, len);
  c.Final(out);
  SecureErase(&c, sizeof c);
}

void HmacSha256(const uint8_t* key, size_t key_len, const uint8_t* data,
                size_t len, uint8_t out[32]) {
  uint8_t k[64] = {0};
  if (key_len > 64) {
    Sha256(key, key_len, k);
  } else {
    std::memcpy(k, key, key_len);
  }
  uint8_t ipad[64], opad[64];
  for (int i = 0; i < 64; i++) {
    ipad[i] = k[i] ^ 0x36;
    opad[i] = k[i] ^ 0x5c;
  }
  uint8_t inner[32];
  Sha256Ctx c1;
  c1.Update(ipad, 64);
  c1.Update(data, len);
  c1.Final(inner);
  Sha256Ctx c2;
  c2.Update(opad, 64);
  c2.Update(inner, 32);
  c2.Final(out);
  SecureErase(k, sizeof k);
  SecureErase(ipad, sizeof ipad);
  SecureErase(opad, sizeof opad);
  SecureErase(inner, sizeof inner);
  SecureErase(&c1, sizeof c1);
  SecureErase(&c2, sizeof c2);
}

void Pbkdf2HmacSha256(const uint8_t* pw, size_t pw_len, const uint8_t* salt,
                      size_t salt_len, uint32_t iters, uint8_t* out,
                      size_t out_len) {
  uint32_t blocks = static_cast<uint32_t>((out_len + 31) / 32);
  std::vector<uint8_t> si(salt_len + 4);
  std::memcpy(si.data(), salt, salt_len);
  for (uint32_t i = 1; i <= blocks; i++) {
    si[salt_len] = static_cast<uint8_t>(i >> 24);
    si[salt_len + 1] = static_cast<uint8_t>(i >> 16);
    si[salt_len + 2] = static_cast<uint8_t>(i >> 8);
    si[salt_len + 3] = static_cast<uint8_t>(i);
    uint8_t u[32], t[32];
    HmacSha256(pw, pw_len, si.data(), si.size(), u);
    std::memcpy(t, u, 32);
    for (uint32_t j = 1; j < iters; j++) {
      HmacSha256(pw, pw_len, u, 32, u);
      for (int k = 0; k < 32; k++) t[k] ^= u[k];
    }
    size_t off = static_cast<size_t>(i - 1) * 32;
    size_t take = out_len - off < 32 ? out_len - off : 32;
    std::memcpy(out + off, t, take);
    SecureErase(u, sizeof u);
    SecureErase(t, sizeof t);
  }
  SecureErase(si);
}

// ---------------- RFC 3394 AES 키 언랩 ----------------

bool AesKeyUnwrap(const uint8_t* kek, size_t kek_len, const uint8_t* wrapped,
                  size_t wrapped_len, uint8_t* out) {
  if (wrapped_len < 24 || wrapped_len % 8) return false;
  size_t n = wrapped_len / 8 - 1;
  Aes aes(kek, kek_len);
  uint8_t a[8];
  std::memcpy(a, wrapped, 8);
  std::vector<uint8_t> r(wrapped, wrapped + wrapped_len);
  uint8_t b[16]{};
  for (int j = 5; j >= 0; j--) {
    for (size_t i = n; i >= 1; i--) {
      std::memcpy(b, a, 8);
      std::memcpy(b + 8, &r[i * 8], 8);
      uint64_t t = static_cast<uint64_t>(n) * j + i;
      for (int k = 0; k < 8; k++) b[7 - k] ^= static_cast<uint8_t>(t >> (8 * k));
      aes.DecryptBlock(b, b);
      std::memcpy(a, b, 8);
      std::memcpy(&r[i * 8], b + 8, 8);
    }
  }
  bool valid = true;
  for (int i = 0; i < 8; i++) valid = valid && a[i] == 0xA6;
  if (valid) std::memcpy(out, &r[8], n * 8);
  SecureErase(a, sizeof a);
  SecureErase(b, sizeof b);
  SecureErase(r);
  return valid;
}

}  // namespace apfs::crypto
