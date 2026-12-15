#include "apfs/keybag.h"

#include <cstring>
#include <map>
#include <stdexcept>

#include "apfs/crypto.h"
#include "apfs/fletcher.h"

namespace apfs {

static uint16_t Rd16(const uint8_t* p) {
  return static_cast<uint16_t>(p[0] | (p[1] << 8));
}

std::vector<uint8_t> DecryptKeybag(Container& c, int64_t paddr, uint64_t nblk,
                                   const uint8_t uuid[16]) {
  const uint32_t bs = c.block_size();
  constexpr uint64_t kMaxKeybagBytes = 64ull * 1024 * 1024;
  if (paddr < 0 || nblk == 0 || static_cast<uint64_t>(paddr) >= c.block_count() ||
      nblk > c.block_count() - static_cast<uint64_t>(paddr) ||
      nblk > kMaxKeybagBytes / bs || nblk > SIZE_MAX / bs)
    throw std::runtime_error("키백 블록 범위/크기가 이상함");
  std::vector<uint8_t> buf(static_cast<size_t>(nblk) * bs);
  for (uint64_t i = 0; i < nblk; i++) c.ReadBlock(paddr + i, buf.data() + i * bs);

  // AES-XTS-128, k1=k2=uuid, 512바이트 유닛. 유닛 번호는 물리 블록 기준.
  const uint64_t per_block = bs / 512;
  const uint64_t base = static_cast<uint64_t>(paddr) * per_block;
  std::vector<uint8_t> out(buf.size());
  for (size_t u = 0; u < buf.size() / 512; u++)
    crypto::XtsDecryptUnit(uuid, uuid, 16, base + u, buf.data() + u * 512,
                           out.data() + u * 512, 512);
  // 복호된 첫 블록의 Fletcher가 맞으면 키/트윅이 정확하다는 강한 신호
  if (!VerifyBlockChecksum(out.data(), bs)) {
    crypto::SecureErase(out);
    throw std::runtime_error("키백 복호 실패 (UUID 키 불일치 — Fletcher 오류)");
  }
  return out;
}

// 키백 블록: [0..31] obj_phys, [32..47] kb_locker 헤더, [48..] 엔트리
std::vector<KeybagEntry> ParseKeybag(const uint8_t* d, size_t len) {
  std::vector<KeybagEntry> out;
  constexpr size_t kHdr = 32;  // obj_phys
  if (len < kHdr + 16) return out;
  uint16_t version = Rd16(d + kHdr);
  uint16_t nkeys = Rd16(d + kHdr + 2);
  if (version != 2) return out;  // kb_locker 버전
  size_t off = kHdr + 16;
  for (uint16_t i = 0; i < nkeys; i++) {
    if (off + 24 > len) break;
    KeybagEntry e;
    std::memcpy(e.uuid, d + off, 16);
    e.tag = Rd16(d + off + 16);
    uint16_t klen = Rd16(d + off + 18);
    if (off + 24 + klen > len) break;
    e.data.assign(d + off + 24, d + off + 24 + klen);
    out.push_back(std::move(e));
    off += (24 + klen + 15) & ~size_t{15};  // 16바이트 정렬
  }
  return out;
}

// DER-lite TLV: 구성(constructed, 0x20 비트) 태그는 재귀, 원시(primitive)는 수집.
// APFS KEK/VEK 블롭은 태그 0x30/0xA3 컨테이너 안에 0x81~0x85 필드가 들어있다.
namespace {
bool ReadLen(const uint8_t* d, size_t len, size_t& pos, size_t& out) {
  if (pos >= len) return false;
  uint8_t b = d[pos++];
  if (b < 0x80) {
    out = b;
    return true;
  }
  int n = b & 0x7f;
  if (n == 0 || n > 4 || pos + n > len) return false;
  out = 0;
  for (int i = 0; i < n; i++) out = (out << 8) | d[pos++];
  return true;
}
void Flatten(const uint8_t* d, size_t len,
             std::multimap<uint8_t, std::vector<uint8_t>>& fields, int depth) {
  if (depth > 8) return;
  size_t pos = 0;
  while (pos < len) {
    uint8_t tag = d[pos++];
    size_t vlen;
    if (!ReadLen(d, len, pos, vlen) || pos + vlen > len) return;
    if (tag & 0x20)  // constructed → 재귀
      Flatten(d + pos, vlen, fields, depth + 1);
    else
      fields.emplace(tag, std::vector<uint8_t>(d + pos, d + pos + vlen));
    pos += vlen;
  }
}
std::multimap<uint8_t, std::vector<uint8_t>> ParseBlob(const std::vector<uint8_t>& b) {
  std::multimap<uint8_t, std::vector<uint8_t>> f;
  Flatten(b.data(), b.size(), f, 0);
  return f;
}
uint64_t AsU64(const std::vector<uint8_t>& v) {
  // APFS 블롭 정수는 빅엔디언 최소바이트 인코딩
  if (v.size() > 8) return UINT64_MAX;
  uint64_t x = 0;
  for (uint8_t c : v) x = (x << 8) | c;
  return x;
}
}  // namespace

KeyManager::KeyManager(Container& c, const NxSuperblock& nx) : c_(&c) {
  std::memcpy(nx_uuid_, nx.uuid, 16);
  if (nx.keylocker.start_paddr <= 0 || nx.keylocker.block_count == 0)
    throw std::runtime_error("컨테이너 키백(keylocker)이 없음 — 암호화 컨테이너가 아님");
  auto plain = DecryptKeybag(c, nx.keylocker.start_paddr, nx.keylocker.block_count,
                             nx_uuid_);
  entries_ = ParseKeybag(plain.data(), plain.size());
  crypto::SecureErase(plain);
  if (entries_.empty())
    throw std::runtime_error("컨테이너 키백 해독/파싱 실패 (nx UUID 키 불일치?)");
}

bool KeyManager::VolumeKeybagLocation(const uint8_t vol_uuid[16], int64_t* paddr,
                                      uint64_t* nblk) const {
  for (const auto& e : entries_) {
    if (e.tag != kKbTagVolumeUnlockRecords) continue;
    if (std::memcmp(e.uuid, vol_uuid, 16) != 0) continue;
    if (e.data.size() < sizeof(PRange)) return false;
    PRange pr;
    std::memcpy(&pr, e.data.data(), sizeof pr);
    *paddr = pr.start_paddr;
    *nblk = pr.block_count;
    return true;
  }
  return false;
}

std::optional<std::vector<uint8_t>> KeyManager::UnlockVek(
    const uint8_t vol_uuid[16], const std::string& password,
    std::string* err) const {
  auto set_err = [&](const std::string& m) {
    if (err) *err = m;
    return std::nullopt;
  };

  // 1) 컨테이너 키백에서 래핑된 VEK 블롭
  const std::vector<uint8_t>* wrapped_vek_blob = nullptr;
  for (const auto& e : entries_)
    if (e.tag == kKbTagVolumeKey && std::memcmp(e.uuid, vol_uuid, 16) == 0)
      wrapped_vek_blob = &e.data;
  if (!wrapped_vek_blob) return set_err("컨테이너 키백에 이 볼륨의 VEK 항목이 없음");

  // 2) 볼륨 키백 위치 → 해독 → KEK 항목들
  int64_t vk_paddr;
  uint64_t vk_nblk;
  if (!VolumeKeybagLocation(vol_uuid, &vk_paddr, &vk_nblk))
    return set_err("볼륨 키백 위치를 못 찾음");
  auto vol_plain = DecryptKeybag(*c_, vk_paddr, vk_nblk, vol_uuid);
  auto vol_entries = ParseKeybag(vol_plain.data(), vol_plain.size());
  crypto::SecureErase(vol_plain);
  if (vol_entries.empty()) return set_err("볼륨 키백 해독/파싱 실패");

  // VEK 블롭에서 래핑된 VEK 바이트 (태그 0x83)
  auto vek_fields = ParseBlob(*wrapped_vek_blob);
  auto vit = vek_fields.find(0x83);
  if (vit == vek_fields.end()) return set_err("VEK 블롭에서 래핑키(0x83)를 못 찾음");
  const std::vector<uint8_t>& wrapped_vek = vit->second;

  // 3) 각 KEK 항목을 패스워드로 풀어보고, 그 KEK로 VEK가 풀리면 성공
  for (const auto& e : vol_entries) {
    if (e.tag != kKbTagVolumeUnlockRecords) continue;
    auto kf = ParseBlob(e.data);
    auto wk = kf.find(0x83);   // 래핑된 KEK
    auto it_it = kf.find(0x84);  // 반복 횟수
    auto salt = kf.find(0x85);   // 솔트
    if (wk == kf.end() || it_it == kf.end() || salt == kf.end()) continue;
    uint32_t iters = static_cast<uint32_t>(AsU64(it_it->second));
    if (iters < 1 || iters > 1000000 || wk->second.size() < 16 ||
        (wk->second.size() & 7) || wrapped_vek.size() < 16 ||
        (wrapped_vek.size() & 7))
      continue;

    uint8_t derived[32];
    crypto::Pbkdf2HmacSha256(reinterpret_cast<const uint8_t*>(password.data()),
                             password.size(), salt->second.data(),
                             salt->second.size(), iters, derived, 32);
    std::vector<uint8_t> kek(wk->second.size() - 8);
    const bool kek_ok = crypto::AesKeyUnwrap(
        derived, 32, wk->second.data(), wk->second.size(), kek.data());
    crypto::SecureErase(derived, sizeof derived);
    if (!kek_ok) {
      crypto::SecureErase(kek);
      continue;  // 이 사용자 패스워드 아님
    }

    std::vector<uint8_t> vek(wrapped_vek.size() - 8);
    const bool vek_ok = crypto::AesKeyUnwrap(
        kek.data(), kek.size(), wrapped_vek.data(), wrapped_vek.size(), vek.data());
    crypto::SecureErase(kek);
    if (!vek_ok) {
      crypto::SecureErase(vek);
      return set_err("KEK는 풀렸으나 VEK 언랩 실패 (구조 오류?)");
    }
    return vek;
  }
  return set_err("패스워드가 맞는 KEK 항목이 없음 (암호 틀림?)");
}

}  // namespace apfs
