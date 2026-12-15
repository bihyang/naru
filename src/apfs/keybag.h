#pragma once
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "apfs/container.h"
#include "apfs/types.h"

namespace apfs {

// APFS 키백 태그 (kb_tag)
constexpr uint16_t kKbTagVolumeKey            = 2;  // 컨테이너 키백: 래핑된 VEK
constexpr uint16_t kKbTagVolumeUnlockRecords  = 3;  // 컨테이너: 볼륨 키백 위치(prange)
                                                    // 볼륨: 사용자별 래핑된 KEK
constexpr uint16_t kKbTagVolumePassphraseHint = 4;

struct KeybagEntry {
  uint8_t uuid[16];
  uint16_t tag;
  std::vector<uint8_t> data;
};

// 키백 블록(해독된 평문)을 엔트리 목록으로. version!=2면 빈 목록.
std::vector<KeybagEntry> ParseKeybag(const uint8_t* data, size_t len);

// prange 위치의 키백을 uuid 키(k1=k2=uuid)로 AES-XTS 복호화해 평문 바이트 반환.
std::vector<uint8_t> DecryptKeybag(Container& c, int64_t paddr, uint64_t nblk,
                                   const uint8_t uuid[16]);

class KeyManager {
 public:
  // 컨테이너 키백(nx.keylocker)을 nx UUID로 해독한다. keylocker가 없으면 throw.
  KeyManager(Container& c, const NxSuperblock& nx);

  const std::vector<KeybagEntry>& container_entries() const { return entries_; }
  // 컨테이너 키백에서 vol_uuid 볼륨의 키백 위치(prange)를 찾는다.
  bool VolumeKeybagLocation(const uint8_t vol_uuid[16], int64_t* paddr,
                            uint64_t* nblk) const;

  // vol_uuid 볼륨을 패스워드로 열어 VEK(32 또는 64바이트)를 얻는다.
  // 실패 시 nullopt, err에 사유.
  std::optional<std::vector<uint8_t>> UnlockVek(const uint8_t vol_uuid[16],
                                                const std::string& password,
                                                std::string* err) const;

 private:
  Container* c_;
  uint8_t nx_uuid_[16];
  std::vector<KeybagEntry> entries_;
};

}  // namespace apfs
