#include "apfs/volume.h"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <limits>
#include <stdexcept>

#include "apfs/btree.h"
#include "apfs/crypto.h"
#include "apfs/fletcher.h"
#include "apfs/decmpfs.h"
#include "apfs/extentref_lifecycle.h"
#include "apfs/uniname.h"

namespace apfs {

Volume::~Volume() { crypto::SecureErase(vek_); }

void Volume::SetVek(std::vector<uint8_t> vek) {
  crypto::SecureErase(vek_);
  vek_.swap(vek);
  crypto::SecureErase(vek);
}

namespace {
int64_t AddPhysicalBlock(int64_t start, uint64_t index) {
  if (start < 0 || index > static_cast<uint64_t>(INT64_MAX) ||
      static_cast<uint64_t>(start) > static_cast<uint64_t>(INT64_MAX) - index)
    throw std::runtime_error("물리 블록 주소 오버플로");
  return start + static_cast<int64_t>(index);
}

void ValidateVolumeCapabilities(const ApsbSuperblock& sb) {
  // readonly_compat 은 **읽기를 막는 비트가 아니다** (types.h 의 그 자리 주석 참고).
  // 여기서 던지지 않고, 쓰기 경로가 Volume::read_only_reason() 으로 막는다.
  if (sb.incompat_features & kApfsIncompatDataLessSnapshots)
    throw std::runtime_error("dataless 스냅샷 볼륨은 지원하지 않음");
  if (sb.incompat_features & kApfsIncompatIncompleteRestore)
    throw std::runtime_error("복원 미완료 APFS 볼륨은 지원하지 않음");
  // 뜻을 아는 비트는 **이름을 대고** 거부한다. "모르는 비트" 로 뭉뚱그리면 다음 사람이
  // 무엇이 없는지 알 수 없다. 둘 다 우리가 안 읽는 **별도 B-트리**를 요구하므로,
  // 읽어도 온전한 그림이 아니다 — 그래서 읽기부터 막는다(rocompat 과 다른 점).
  if (sb.incompat_features & kApfsIncompatPfk)
    throw std::runtime_error(
        "PFK(per-file key) 볼륨은 미지원 — apfs_pfkur_tree_oid 트리를 안 읽는다");
  if (sb.incompat_features & kApfsIncompatSecondaryFsroot)
    throw std::runtime_error(
        "secondary fsroot 볼륨은 미지원 — apfs_sec_root_tree_oid 트리를 안 읽는다");
  if (sb.incompat_features & kApfsIncompatUnnamed80)
    // 애플이 정의한 비트인데(fsck 가 받아들이고 macOS 가 마운트한다) 뜻을 못 찾았다.
    // 비트만 세운 볼륨에서는 fsck·마운트·내용이 다 그대로였지만, 그건 "이 기능을 실제로
    // 쓰는 볼륨" 이 아니다. 무엇이 달라지는지 모르는 채로 읽으면 조용히 틀릴 수 있다.
    throw std::runtime_error(
        "볼륨 incompat 0x80 은 애플이 정의했으나 뜻을 아직 못 밝혔다 — 거부한다");
  if (sb.incompat_features & ~kApfsSupportedIncompat) {
    // **어느 비트인지 말해 준다.** 값 없이 거부하면 "우리가 못 읽는 것" 과 "애플도 못
    // 읽는 것" 을 구분할 수 없다 — 실제로 게스트의 `Program version wrong` 과 같은
    // 원인을 쫓는 데 이 값이 필요했다(2026-08-18).
    char buf[96];
    std::snprintf(buf, sizeof buf,
                  "지원하지 않는 APFS 볼륨 incompat 기능: 0x%llx (모르는 비트 0x%llx)",
                  static_cast<unsigned long long>(sb.incompat_features),
                  static_cast<unsigned long long>(sb.incompat_features &
                                                  ~kApfsSupportedIncompat));
    throw std::runtime_error(buf);
  }
}
}  // namespace

void Volume::DecryptMeta(int64_t paddr, uint8_t* block) const {
  const uint32_t bs = c_->block_size();
  size_t kl = vek_.size() / 2;
  const uint8_t* k1 = vek_.data();
  const uint8_t* k2 = vek_.data() + kl;
  uint64_t per = bs / 512;
  for (uint64_t s = 0; s < per; s++)
    crypto::XtsDecryptUnit(k1, k2, kl, static_cast<uint64_t>(paddr) * per + s,
                           block + s * 512, block + s * 512, 512);
}

void Volume::EncryptMetaBlock(int64_t paddr, uint8_t* block) const {
  const uint32_t bs = c_->block_size();
  size_t kl = vek_.size() / 2;
  const uint8_t* k1 = vek_.data();
  const uint8_t* k2 = vek_.data() + kl;
  uint64_t per = bs / 512;
  for (uint64_t s = 0; s < per; s++)
    crypto::XtsEncryptUnit(k1, k2, kl, static_cast<uint64_t>(paddr) * per + s,
                           block + s * 512, block + s * 512, 512);
}

void Volume::DecryptData(uint64_t crypto_id, uint64_t block_index,
                         uint8_t* block) const {
  const uint32_t bs = c_->block_size();
  size_t kl = vek_.size() / 2;
  const uint8_t* k1 = vek_.data();
  const uint8_t* k2 = vek_.data() + kl;
  uint64_t per = bs / 512;
  uint64_t base = (crypto_id + block_index) * per;
  for (uint64_t s = 0; s < per; s++)
    crypto::XtsDecryptUnit(k1, k2, kl, base + s, block + s * 512, block + s * 512,
                           512);
}

void Volume::EncryptData(uint64_t crypto_id, uint64_t block_index,
                         uint8_t* block) const {
  const uint32_t bs = c_->block_size();
  size_t kl = vek_.size() / 2;
  const uint8_t* k1 = vek_.data();
  const uint8_t* k2 = vek_.data() + kl;
  uint64_t per = bs / 512;
  uint64_t base = (crypto_id + block_index) * per;
  for (uint64_t s = 0; s < per; s++)
    crypto::XtsEncryptUnit(k1, k2, kl, base + s, block + s * 512, block + s * 512,
                           512);
}

Volume::Volume(Container& c, const NxSuperblock& cpsb, uint32_t fs_index)
    : c_(&c), xid_(cpsb.o.xid), fs_index_(fs_index) {
  if (fs_index >= kNxMaxFileSystems || cpsb.fs_oid[fs_index] == 0)
    throw std::runtime_error("해당 인덱스에 볼륨이 없음");
  fs_oid_ = cpsb.fs_oid[fs_index];

  // 볼륨 슈퍼블록 oid는 가상 — 컨테이너 omap으로 푼다
  OmapIndex container_omap(c, static_cast<int64_t>(cpsb.omap_oid));
  auto paddr = container_omap.Resolve(cpsb.fs_oid[fs_index], xid_);
  if (!paddr) throw std::runtime_error("컨테이너 omap에서 볼륨 슈퍼블록을 못 찾음");
  apsb_paddr_ = *paddr;

  std::vector<uint8_t> blk(c.block_size());
  c.ReadBlock(*paddr, blk.data());
  if (!VerifyBlockChecksum(blk.data(), blk.size()))
    throw std::runtime_error("볼륨 슈퍼블록 체크섬 불일치");
  std::memcpy(&sb_, blk.data(), sizeof sb_);
  if (sb_.magic != kApsbMagic) throw std::runtime_error("APSB 매직 불일치");
  if (sb_.o.oid != fs_oid_) throw std::runtime_error("APSB oid가 NXSB fs_oid와 불일치");
  ValidateVolumeCapabilities(sb_);
  hashed_drec_ = sb_.incompat_features &
                 (kApfsIncompatCaseInsensitive | kApfsIncompatNormalizationInsensitive);
}

std::vector<Volume::SnapshotInfo> Volume::ListSnapshots() const {
  std::vector<SnapshotInfo> out;
  if (!sb_.snap_meta_tree_oid) {
    if (sb_.num_snapshots)
      throw std::runtime_error("snapshot count exists without snap_meta tree");
    return out;
  }

  // snap_meta 트리의 저장 방식은 APSB 가 알려 준다. 물리면 oid 가 곧 블록 주소이고,
  // 가상이면 볼륨 omap 으로 푼다 (실제로는 물리로 관측된다).
  const uint32_t storage = sb_.snap_meta_tree_type & kObjStorageMask;
  if (storage != kObjPhysical && storage != kObjVirtual)
    throw std::runtime_error("unsupported snap_meta tree storage type");
  std::optional<OmapIndex> local_omap;
  const OmapIndex* om = nullptr;
  if (storage != kObjPhysical) {
    if (omap_)
      om = &*omap_;
    else {
      local_omap.emplace(*c_, static_cast<int64_t>(sb_.omap_oid));
      om = &*local_omap;
    }
  }
  int64_t root;
  if (storage == kObjPhysical) {
    if (sb_.snap_meta_tree_oid > static_cast<uint64_t>(INT64_MAX))
      throw std::runtime_error("snap_meta tree address overflow");
    root = static_cast<int64_t>(sb_.snap_meta_tree_oid);
  } else {
    auto p = om->Resolve(sb_.snap_meta_tree_oid, xid_);
    if (!p) throw std::runtime_error("snap_meta 트리 oid 해석 실패");
    root = *p;
  }

  std::vector<uint8_t> root_block(c_->block_size());
  c_->ReadBlock(root, root_block.data());
  if (!VerifyBlockChecksum(root_block.data(), root_block.size()))
    throw std::runtime_error("snap_meta tree root checksum mismatch");
  ObjPhys root_object{};
  std::memcpy(&root_object, root_block.data(), sizeof root_object);
  if ((root_object.type & kObjTypeMask) != kObjTypeBtree ||
      root_object.subtype != kObjTypeSnapMetaTree ||
      (root_object.type & kObjStorageMask) != storage ||
      (storage == kObjPhysical && root_object.oid != static_cast<uint64_t>(root)))
    throw std::runtime_error("snap_meta tree root identity mismatch");

  // **복호를 걸지 않는다.** FileVault 볼륨이라도 snap_meta 트리는 평문이다 —
  // extentref 트리와 같은 부류다(암호화되는 건 fs-tree 와 파일 데이터).
  // 실측 근거: 암호화 이미지의 이 블록을 그냥 읽으면 헤더가 그대로 나온다
  // (type=0x40000002 subtype=0x10 oid=160 xid=2 — 평문 이미지와 한 글자도 안 다르다).
  // 여기에 DecryptMeta 를 걸면 멀쩡한 노드를 뭉개서 체크섬 불일치로 죽는다.
  BTree t(*c_, root, [&](uint64_t oid) -> int64_t {
    if (storage == kObjPhysical) return static_cast<int64_t>(oid);
    auto p = om->Resolve(oid, xid_);
    if (!p) throw std::runtime_error("snap_meta 노드 oid 해석 실패");
    return *p;
  });

  std::map<std::string, uint64_t> names;
  t.WalkLeaves([&](std::span<const uint8_t> k, std::span<const uint8_t> v) {
    if (k.size() < sizeof(JKey))
      throw std::runtime_error("snapshot record key is truncated");
    JKey jk;
    std::memcpy(&jk, k.data(), sizeof jk);
    const uint8_t type = static_cast<uint8_t>(jk.obj_id_and_type >> kJObjTypeShift);
    if (type == kJTypeSnapName) {
      if (k.size() < sizeof(JKey) + sizeof(uint16_t) || v.size() != sizeof(uint64_t))
        throw std::runtime_error("snapshot name record is truncated");
      uint16_t name_len = 0;
      std::memcpy(&name_len, k.data() + sizeof(JKey), sizeof name_len);
      const size_t name_off = sizeof(JKey) + sizeof name_len;
      if (!name_len || name_off + name_len != k.size() || k.back() != 0 ||
          std::memchr(k.data() + name_off, 0, name_len - 1))
        throw std::runtime_error("snapshot name record has invalid name");
      if ((jk.obj_id_and_type & kJObjIdMask) != kJObjIdMask)
        throw std::runtime_error("snapshot name record has invalid object id");
      uint64_t target_xid = 0;
      std::memcpy(&target_xid, v.data(), sizeof target_xid);
      std::string name(reinterpret_cast<const char*>(k.data()) + name_off,
                       name_len - 1);
      if (!target_xid || !names.emplace(std::move(name), target_xid).second)
        throw std::runtime_error("duplicate snapshot name record");
      return;
    }
    if (type != kJTypeSnapMetadata)
      throw std::runtime_error("unknown snapshot metadata record type");
    if (k.size() != sizeof(JKey) || v.size() < sizeof(JSnapMetadataVal))
      throw std::runtime_error("snapshot metadata record is truncated");
    JSnapMetadataVal sv;
    std::memcpy(&sv, v.data(), sizeof sv);
    SnapshotInfo s;
    s.xid = jk.obj_id_and_type & kJObjIdMask;
    if (!s.xid || !sv.name_len ||
        sizeof(JSnapMetadataVal) + sv.name_len != v.size() || v.back() != 0 ||
        std::memchr(v.data() + sizeof(JSnapMetadataVal), 0, sv.name_len - 1))
      throw std::runtime_error("snapshot metadata record has invalid name");
    if (std::any_of(out.begin(), out.end(),
                    [&](const SnapshotInfo& existing) { return existing.xid == s.xid; }))
      throw std::runtime_error("duplicate snapshot xid record");
    s.sblock_oid = sv.sblock_oid;
    s.extentref_tree_oid = sv.extentref_tree_oid;
    s.create_time = sv.create_time;
    const size_t off = sizeof(JSnapMetadataVal);
    s.name.assign(reinterpret_cast<const char*>(v.data()) + off,
                  sv.name_len - 1);  // NUL 제거
    out.push_back(std::move(s));
  });
  if (out.size() != sb_.num_snapshots || names.size() != out.size())
    throw std::runtime_error("snapshot metadata count mismatch");
  for (const auto& snapshot : out) {
    const auto name = names.find(snapshot.name);
    if (name == names.end() || name->second != snapshot.xid)
      throw std::runtime_error("snapshot name index mismatch");
  }
  std::sort(out.begin(), out.end(),
            [](const SnapshotInfo& a, const SnapshotInfo& b) { return a.xid < b.xid; });
  return out;
}

void Volume::UseSnapshot(const SnapshotInfo& s) {
  if (loaded_) throw std::runtime_error("LoadTree 전에 UseSnapshot 을 불러야 함");
  if (!s.xid || !s.sblock_oid || s.sblock_oid > static_cast<uint64_t>(INT64_MAX))
    throw std::runtime_error("스냅샷 APSB 주소 또는 xid가 잘못됨");

  // 스냅샷 APSB 사본은 물리 주소에 그대로 있다.
  std::vector<uint8_t> blk(c_->block_size());
  c_->ReadBlock(static_cast<int64_t>(s.sblock_oid), blk.data());
  if (!VerifyBlockChecksum(blk.data(), blk.size()))
    throw std::runtime_error("스냅샷 APSB 체크섬 불일치");
  ApsbSuperblock snap;
  std::memcpy(&snap, blk.data(), sizeof snap);
  if (snap.magic != kApsbMagic)
    throw std::runtime_error("스냅샷 APSB 매직 불일치");
  if ((snap.o.type & (kObjStorageMask | kObjTypeMask)) !=
          (kObjPhysical | kObjTypeFs) ||
      snap.o.oid != s.sblock_oid || snap.o.xid != s.xid)
    throw std::runtime_error("스냅샷 APSB 오브젝트 정체성 불일치");
  if (snap.fs_index != sb_.fs_index ||
      std::memcmp(snap.vol_uuid, sb_.vol_uuid, sizeof snap.vol_uuid) != 0)
    throw std::runtime_error("스냅샷 APSB가 현재 볼륨과 일치하지 않음");
  if (snap.extentref_tree_oid != s.extentref_tree_oid)
    throw std::runtime_error("스냅샷 extentref tree가 metadata와 일치하지 않음");
  ValidateVolumeCapabilities(snap);

  live_omap_oid_ = sb_.omap_oid;  // 스냅샷 APSB 는 omap 을 안 들고 있을 수 있다
  sb_ = snap;
  if (!sb_.omap_oid) sb_.omap_oid = live_omap_oid_;
  snapshot_xid_ = s.xid;
  xid_ = s.xid;  // omap 조회 상한 — 이게 "그 시점"을 만든다
  apsb_paddr_ = static_cast<int64_t>(s.sblock_oid);
  hashed_drec_ = sb_.incompat_features &
                 (kApfsIncompatCaseInsensitive | kApfsIncompatNormalizationInsensitive);
}

std::string Volume::name() const {
  const char* p = reinterpret_cast<const char*>(sb_.volname);
  return std::string(p, strnlen(p, sizeof sb_.volname));
}

void Volume::LoadTree() {
  if (loaded_) return;
  if (encrypted() && vek_.empty())
    throw std::runtime_error("암호화된 볼륨 — SetVek()로 VEK를 먼저 주입해야 함");

  // 볼륨 omap 은 암호화 볼륨에서도 평문 (실측 확인). fs-tree 노드만 VEK로 암호화.
  omap_.emplace(*c_, static_cast<int64_t>(sb_.omap_oid));
  auto root = omap_->Resolve(sb_.root_tree_oid, xid_);
  if (!root) throw std::runtime_error("볼륨 omap에서 fs-tree 루트를 못 찾음");

  BTree::Decrypt dec;
  if (!vek_.empty())
    dec = [this](int64_t paddr, uint8_t* blk) { DecryptMeta(paddr, blk); };
  // 봉인(sealed) 볼륨: fs-tree 가 해시드/NOHEADER 라 Fletcher 대신 **해시 사슬**로
  // 검증한다. 앵커(루트 해시)는 integrity metadata 에 있다 — 그걸 못 읽거나 해시
  // 종류가 SHA-256(1) 이 아니면 검증 수단이 없으므로 열지 않는다.
  BTree::HashedAnchor anchor;
  const BTree::HashedAnchor* anchor_p = nullptr;
  if (sealed()) {
    if (!sb_.integrity_meta_oid)
      throw std::runtime_error("봉인 볼륨인데 integrity metadata 가 없음");
    auto imp = omap_->Resolve(sb_.integrity_meta_oid, xid_);
    if (!imp) throw std::runtime_error("integrity metadata oid 해석 실패");
    std::vector<uint8_t> im(c_->block_size());
    c_->ReadBlock(*imp, im.data());
    if (!VerifyBlockChecksum(im.data(), im.size()))
      throw std::runtime_error("integrity metadata 체크섬 불일치");
    uint32_t hash_type, root_hash_off;
    std::memcpy(&hash_type, im.data() + 40, 4);
    std::memcpy(&root_hash_off, im.data() + 44, 4);
    if (hash_type != 1)
      throw std::runtime_error("봉인 볼륨 해시 종류가 SHA-256 이 아님 (" +
                               std::to_string(hash_type) + ") — 검증 불가라 거부");
    if (root_hash_off + size_t{32} > im.size())
      throw std::runtime_error("integrity metadata 루트 해시가 범위 밖");
    anchor.root_oid = sb_.root_tree_oid;
    std::memcpy(anchor.root_hash, im.data() + root_hash_off, 32);
    std::memcpy(sealed_root_hash_, anchor.root_hash, 32);
    anchor_p = &anchor;
  }
  BTree fs(*c_, *root,
           [this](uint64_t oid) {
             auto p = omap_->Resolve(oid, xid_);
             if (!p) throw std::runtime_error("fs-tree 노드 oid 해석 실패");
             return *p;
           },
           dec, anchor_p);

  fs.WalkLeaves([this](std::span<const uint8_t> k, std::span<const uint8_t> v) {
    if (k.size() < sizeof(JKey)) return;
    JKey jk;
    std::memcpy(&jk, k.data(), sizeof jk);
    uint64_t id = jk.obj_id_and_type & kJObjIdMask;
    uint8_t type = static_cast<uint8_t>(jk.obj_id_and_type >> kJObjTypeShift);
    switch (type) {
      case kJTypeInode:
        ParseInode(id, v);
        break;
      case kJTypeDirRec:
        ParseDrec(id, k, v);
        break;
      case kJTypeFileExtent: {
        if (k.size() < 16 || v.size() < sizeof(JFileExtentVal)) return;
        uint64_t logical;
        std::memcpy(&logical, k.data() + 8, 8);
        JFileExtentVal ev;
        std::memcpy(&ev, v.data(), sizeof ev);
        const uint64_t len = ev.len_and_flags & kFileExtentLenMask;
        if (len == 0 || logical > UINT64_MAX - len ||
            ev.phys_block_num > static_cast<uint64_t>(INT64_MAX))
          throw std::runtime_error("파일 익스텐트 범위가 이상함");
        extents_[id].push_back(ExtentRec{
            logical, len,
            static_cast<int64_t>(ev.phys_block_num), ev.crypto_id});
        break;
      }
      case kJTypeXattr:
        ParseXattr(id, k, v);
        break;
      case kJTypeDstreamId: {
        // 이 스트림을 쓰는 **inode 수**. >1 이면 클론이다(cp -c 는 다른 inode 가
        // 같은 private_id 를 가리킨다 — 하드링크는 inode 가 하나라 여기 안 잡힌다).
        // 부분 쓰기가 "공유를 끊어야 하는가"를 이걸로 판단한다.
        uint32_t rc = 0;
        if (v.size() >= 4) std::memcpy(&rc, v.data(), 4);
        dstream_refcnt_[id] = rc;
        break;
      }
      case kJTypeSiblingLink: {
        // 키 뒤 8바이트가 sibling id, 값은 부모(8) + 이름길이(2) + 이름+NUL.
        if (k.size() < 16 || v.size() < 10) break;
        Sibling sib;
        std::memcpy(&sib.sibling_id, k.data() + 8, 8);
        std::memcpy(&sib.parent, v.data(), 8);
        uint16_t nl = 0;
        std::memcpy(&nl, v.data() + 8, 2);
        if (!nl || v.size() < size_t{10} + nl) break;
        sib.name.assign(reinterpret_cast<const char*>(v.data() + 10), nl - 1);
        siblings_[id].push_back(std::move(sib));
        break;
      }
      default:
        break;  // sibling map 등은 안 씀
    }
  });

  // 봉인 볼륨: 파일 익스텐트가 fs-tree 에 없고 **별도 물리 fext 트리**에 산다
  // (실측: 고정 KV 16/16, 키 {private_id, 논리 오프셋(바이트)}, 값 {길이(바이트)|플래그,
  //  물리 블록}. private_id 는 j-key 와 같은 값 공간 — 0x0fffffff… 대역).
  if (sealed() && sb_.fext_tree_oid) {
    BTree fext(*c_, static_cast<int64_t>(sb_.fext_tree_oid),
               [](uint64_t oid) { return static_cast<int64_t>(oid); });
    fext.WalkLeaves([this](std::span<const uint8_t> k, std::span<const uint8_t> v) {
      if (k.size() < 16 || v.size() < 16) return;
      uint64_t id, logical, lf, pbn;
      std::memcpy(&id, k.data(), 8);
      std::memcpy(&logical, k.data() + 8, 8);
      std::memcpy(&lf, v.data(), 8);
      std::memcpy(&pbn, v.data() + 8, 8);
      const uint64_t len = lf & kFileExtentLenMask;
      if (len == 0 || logical > UINT64_MAX - len ||
          pbn > static_cast<uint64_t>(INT64_MAX))
        throw std::runtime_error("fext 트리 익스텐트 범위가 이상함");
      extents_[id].push_back(
          ExtentRec{logical, len, static_cast<int64_t>(pbn), 0});
    });
  }

  for (auto& [dir, ents] : children_)
    std::sort(ents.begin(), ents.end(),
              [](const DirEntry& a, const DirEntry& b) { return a.name < b.name; });
  for (auto& [id, ext] : extents_)
    std::sort(ext.begin(), ext.end(),
              [](const ExtentRec& a, const ExtentRec& b) {
                return a.logical < b.logical;
              });
  loaded_ = true;

  // decmpfs 압축 파일은 데이터스트림이 없어 크기가 0으로 보인다 — 실제 크기는
  // decmpfs 헤더에 있다. 목록·stat 이 맞으려면 여기서 채워야 한다.
  // (압축 파일에만 도는 후처리다. loaded_ 를 먼저 세워야 ReadXattrData 가 동작한다)
  for (auto& [id, info] : inodes_) {
    if (!(info.bsd_flags & kBsdFlagCompressed)) continue;
    auto xa = ReadXattrData(id, "com.apple.decmpfs");
    if (!xa) continue;
    DecmpfsHeader h;
    if (!ParseDecmpfsHeader(xa->data(), xa->size(), &h)) continue;
    info.size = h.size;
    info.has_dstream = true;  // 읽기 경로에선 내용이 있는 파일로 취급된다
  }
}

void Volume::ParseInode(uint64_t id, std::span<const uint8_t> val) {
  if (val.size() < sizeof(JInodeVal)) return;
  JInodeVal iv;
  std::memcpy(&iv, val.data(), sizeof iv);
  InodeInfo& info = inodes_[id];
  info.parent = iv.parent_id;
  info.private_id = iv.private_id;
  info.mode = iv.mode;
  info.bsd_flags = iv.bsd_flags;
  info.internal_flags = iv.internal_flags;
  info.nlink_or_children = iv.nchildren_or_nlink;
  info.owner = iv.owner;
  info.group = iv.group;
  info.mod_time = iv.mod_time;
  info.create_time = iv.create_time;
  info.change_time = iv.change_time;
  info.access_time = iv.access_time;

  // 확장 필드에서 dstream(논리 크기)을 찾는다
  size_t pos = sizeof(JInodeVal);
  if (val.size() < pos + sizeof(XfBlob)) return;
  XfBlob blob;
  std::memcpy(&blob, val.data() + pos, sizeof blob);
  size_t entry_pos = pos + sizeof(XfBlob);
  size_t data_pos = entry_pos + blob.num_exts * sizeof(XField);
  for (uint16_t i = 0; i < blob.num_exts; i++) {
    if (entry_pos + sizeof(XField) > val.size()) break;
    XField f;
    std::memcpy(&f, val.data() + entry_pos, sizeof f);
    entry_pos += sizeof(XField);
    if (data_pos + f.size > val.size()) break;
    if (f.type == kInoExtTypeDstream && f.size >= sizeof(JDstream)) {
      JDstream ds;
      std::memcpy(&ds, val.data() + data_pos, sizeof ds);
      info.has_dstream = true;
      info.size = ds.size;
    }
    data_pos += (f.size + 7) & ~size_t{7};
  }
}

void Volume::ParseDrec(uint64_t parent_id, std::span<const uint8_t> key,
                       std::span<const uint8_t> val) {
  size_t name_off;
  size_t name_len;  // NUL 포함
  if (hashed_drec_) {
    if (key.size() < 12) return;
    uint32_t len_and_hash;
    std::memcpy(&len_and_hash, key.data() + 8, 4);
    name_len = len_and_hash & 0x3ff;
    name_off = 12;
  } else {
    if (key.size() < 10) return;
    uint16_t len;
    std::memcpy(&len, key.data() + 8, 2);
    name_len = len;
    name_off = 10;
  }
  if (name_len == 0 || name_off + name_len > key.size()) return;
  std::string name(reinterpret_cast<const char*>(key.data() + name_off),
                   name_len - 1);  // NUL 제거

  if (val.size() < sizeof(JDrecVal)) return;
  JDrecVal dv;
  std::memcpy(&dv, val.data(), sizeof dv);
  children_[parent_id].push_back(
      DirEntry{std::move(name), dv.file_id,
               static_cast<uint16_t>(dv.flags & kDrecTypeMask)});
}

void Volume::ParseXattr(uint64_t id, std::span<const uint8_t> key,
                        std::span<const uint8_t> val) {
  if (key.size() < 10) return;
  uint16_t name_len;  // NUL 포함
  std::memcpy(&name_len, key.data() + 8, 2);
  if (name_len == 0 || 10 + name_len > key.size()) return;
  std::string name(reinterpret_cast<const char*>(key.data() + 10), name_len - 1);

  if (val.size() < 4) return;
  uint16_t flags, xdata_len;
  std::memcpy(&flags, val.data(), 2);
  std::memcpy(&xdata_len, val.data() + 2, 2);
  XattrRec rec;
  rec.flags = flags;
  if (flags & kXattrDataEmbedded) {
    if (4 + size_t{xdata_len} > val.size()) return;
    rec.inline_data.assign(val.begin() + 4, val.begin() + 4 + xdata_len);
  } else if (flags & kXattrDataStream) {
    if (val.size() < 4 + 8 + sizeof(JDstream)) return;
    std::memcpy(&rec.stream_id, val.data() + 4, 8);
    JDstream ds;
    std::memcpy(&ds, val.data() + 12, sizeof ds);
    rec.stream_size = ds.size;
  }
  xattrs_[id][std::move(name)] = std::move(rec);
}

std::optional<uint64_t> Volume::LookupPath(const std::string& path) const {
  uint64_t cur = kRootDirInode;
  size_t pos = 0;
  while (pos < path.size()) {
    while (pos < path.size() && path[pos] == '/') pos++;
    if (pos >= path.size()) break;
    size_t end = path.find('/', pos);
    if (end == std::string::npos) end = path.size();
    std::string comp = path.substr(pos, end - pos);
    pos = end;

    auto it = children_.find(cur);
    if (it == children_.end()) return std::nullopt;
    const DirEntry* found = nullptr;
    for (const auto& e : it->second)
      if (e.name == comp) {  // 정확 일치를 먼저 — 대소문자 무시 볼륨에서도 이게 우선
        found = &e;
        break;
      }
    if (!found && (case_insensitive() || hashed_drec_)) {
      // 정규화(NFD)·대소문자 무시로 재시도. 윈도우는 NFC·아무 대소문자로 보내는데
      // 디스크엔 macOS가 저장한 NFD 가 들어 있을 수 있다.
      for (const auto& e : it->second)
        if (uniname::Equal(e.name, comp, hashed_drec_, case_insensitive())) {
          found = &e;
          break;
        }
    }
    if (!found) return std::nullopt;
    cur = found->file_id;
  }
  return cur;
}

std::optional<Volume::DstreamLoc> Volume::LocateDstreamSize(uint64_t file_id) {
  if (!loaded_) throw std::runtime_error("LoadTree를 먼저 호출해야 함");
  auto root = omap_->Resolve(sb_.root_tree_oid, xid_);
  if (!root) return std::nullopt;
  BTree::Decrypt dec;
  if (!vek_.empty())
    dec = [this](int64_t paddr, uint8_t* blk) { DecryptMeta(paddr, blk); };
  BTree fs(*c_, *root,
           [this](uint64_t oid) {
             auto p = omap_->Resolve(oid, xid_);
             if (!p) throw std::runtime_error("fs-tree 노드 oid 해석 실패");
             return *p;
           },
           dec);

  std::optional<DstreamLoc> found;
  fs.WalkLeavesLoc([&](std::span<const uint8_t> k, std::span<const uint8_t> v,
                       int64_t leaf_paddr, size_t val_off) -> bool {
    if (k.size() < sizeof(JKey)) return false;
    JKey jk;
    std::memcpy(&jk, k.data(), sizeof jk);
    if ((jk.obj_id_and_type & kJObjIdMask) != file_id) return false;
    if ((jk.obj_id_and_type >> kJObjTypeShift) != kJTypeInode) return false;
    if (v.size() < sizeof(JInodeVal)) return false;

    JInodeVal iv;
    std::memcpy(&iv, v.data(), sizeof iv);

    // dstream 확장 필드의 데이터 위치를 찾는다 (ParseInode와 동일 로직)
    size_t pos = sizeof(JInodeVal);
    if (v.size() < pos + sizeof(XfBlob)) return true;  // dstream 없음 → 중단
    XfBlob blob;
    std::memcpy(&blob, v.data() + pos, sizeof blob);
    size_t entry_pos = pos + sizeof(XfBlob);
    size_t data_pos = entry_pos + blob.num_exts * sizeof(XField);
    for (uint16_t i = 0; i < blob.num_exts; i++) {
      if (entry_pos + sizeof(XField) > v.size()) break;
      XField f;
      std::memcpy(&f, v.data() + entry_pos, sizeof f);
      entry_pos += sizeof(XField);
      if (data_pos + f.size > v.size()) break;
      if (f.type == kInoExtTypeDstream && f.size >= sizeof(JDstream)) {
        JDstream ds;
        std::memcpy(&ds, v.data() + data_pos, sizeof ds);
        found = DstreamLoc{leaf_paddr,   val_off + data_pos, val_off,
                           ds.size,      ds.alloced_size,    iv.internal_flags,
                           iv.mod_time};
        return true;
      }
      data_pos += (f.size + 7) & ~size_t{7};
    }
    return true;  // inode는 찾았으나 dstream 없음
  });
  return found;
}

void Volume::RefreshMetadata(const NxSuperblock& nxsb) {
  if (!loaded_) throw std::runtime_error("LoadTree 뒤에만 갱신할 수 있음");
  if (fs_index_ >= kNxMaxFileSystems || nxsb.fs_oid[fs_index_] == 0)
    throw std::runtime_error("갱신할 볼륨이 컨테이너에서 제거됨");
  if (nxsb.fs_oid[fs_index_] != fs_oid_)
    throw std::runtime_error("NXSB fs_oid가 열린 볼륨과 불일치");
  xid_ = nxsb.o.xid;
  // 볼륨 슈퍼블록은 가상 oid — 컨테이너 omap 으로 새 자리를 찾는다.
  OmapIndex container_omap(*c_, static_cast<int64_t>(nxsb.omap_oid));
  auto paddr = container_omap.Resolve(nxsb.fs_oid[fs_index_], xid_);
  if (!paddr) throw std::runtime_error("컨테이너 omap 에서 볼륨 슈퍼블록을 못 찾음");
  apsb_paddr_ = *paddr;
  std::vector<uint8_t> blk(c_->block_size());
  c_->ReadBlock(*paddr, blk.data());
  if (!VerifyBlockChecksum(blk.data(), blk.size()))
    throw std::runtime_error("볼륨 슈퍼블록 체크섬 불일치");
  std::memcpy(&sb_, blk.data(), sizeof sb_);
  if (sb_.magic != kApsbMagic) throw std::runtime_error("APSB 매직 불일치");
  if (sb_.o.oid != fs_oid_) throw std::runtime_error("APSB oid가 NXSB fs_oid와 불일치");
  // 볼륨 omap 색인만 다시 짓는다 — fs-tree 맵(비싼 쪽)은 그대로 둔다.
  omap_.emplace(*c_, static_cast<int64_t>(sb_.omap_oid));
  decmp_cache_id_ = 0;
  decmp_cache_.clear();
}

void Volume::ApplyDelta(const FsDelta& d) {
  auto drop_child = [&](uint64_t parent, const std::string& name) {
    auto it = children_.find(parent);
    if (it == children_.end()) return;
    auto& v = it->second;
    for (size_t i = 0; i < v.size(); i++)
      if (v[i].name == name) { v.erase(v.begin() + i); break; }
    if (v.empty()) children_.erase(it);
  };
  auto add_child = [&](uint64_t parent, const std::string& name, uint64_t id,
                       bool is_dir) {
    DirEntry e;
    e.name = name;
    e.file_id = id;
    e.dt = is_dir ? kDtDir : kDtReg;
    auto& v = children_[parent];
    v.push_back(std::move(e));
    std::sort(v.begin(), v.end(),
              [](const DirEntry& a, const DirEntry& b) { return a.name < b.name; });
  };

  switch (d.kind) {
    case FsDelta::kCreate: {
      InodeInfo in;
      in.parent = d.parent;
      in.private_id = d.private_id ? d.private_id : d.id;
      in.mode = d.mode;
      in.owner = d.owner;
      in.group = d.group;
      in.nlink_or_children = d.is_dir ? 0 : 1;
      in.has_dstream = false;
      in.size = 0;
      in.create_time = d.create_time;
      in.mod_time = d.mod_time;
      in.change_time = d.change_time;
      in.access_time = d.access_time;
      inodes_[d.id] = in;
      add_child(d.parent, d.name, d.id, d.is_dir);
      auto pit = inodes_.find(d.parent);
      if (pit != inodes_.end()) pit->second.nlink_or_children++;
      break;
    }
    case FsDelta::kRemove: {
      drop_child(d.parent, d.name);
      auto it = inodes_.find(d.id);
      if (it != inodes_.end()) {
        extents_.erase(it->second.private_id);
        inodes_.erase(it);
      }
      xattrs_.erase(d.id);
      auto pit = inodes_.find(d.parent);
      if (pit != inodes_.end() && pit->second.nlink_or_children > 0)
        pit->second.nlink_or_children--;
      break;
    }
    case FsDelta::kRename: {
      drop_child(d.parent, d.name);
      add_child(d.new_parent, d.new_name, d.id, d.is_dir);
      auto it = inodes_.find(d.id);
      if (it != inodes_.end()) {
        it->second.parent = d.new_parent;
        if (d.change_time) it->second.change_time = d.change_time;
      }
      if (d.parent != d.new_parent) {
        auto o = inodes_.find(d.parent);
        if (o != inodes_.end() && o->second.nlink_or_children > 0)
          o->second.nlink_or_children--;
        auto n = inodes_.find(d.new_parent);
        if (n != inodes_.end()) n->second.nlink_or_children++;
      }
      break;
    }
    case FsDelta::kContent: {
      // WriteNewFile 은 **없던 파일을 만들면서** 내용까지 넣는다(교체는 삭제 뒤
      // 재생성이라 이 시점에 아이노드가 없다). 이름이 함께 오면 먼저 만들어 준다.
      if (inodes_.find(d.id) == inodes_.end() && !d.name.empty()) {
        InodeInfo in;
        in.parent = d.parent;
        in.private_id = d.private_id ? d.private_id : d.id;
        in.mode = d.mode ? d.mode : 0x81a4;
        in.owner = d.owner;
        in.group = d.group;
        in.nlink_or_children = 1;
        in.create_time = d.create_time;
        in.mod_time = d.mod_time;
        in.change_time = d.change_time;
        in.access_time = d.access_time;
        inodes_[d.id] = in;
        add_child(d.parent, d.name, d.id, false);
        auto pit = inodes_.find(d.parent);
        if (pit != inodes_.end()) pit->second.nlink_or_children++;
      }
      auto it = inodes_.find(d.id);
      if (it != inodes_.end()) {
        it->second.size = d.size;
        if (d.mod_time) it->second.mod_time = d.mod_time;
        if (d.change_time) it->second.change_time = d.change_time;
        if (d.access_time) it->second.access_time = d.access_time;
        // 내용 트랜잭션은 **언제나** dstream 을 남긴다. SetInodeDstream 은 크기가 0이어도
        // DSTREAM 확장필드를 지우지 않고, dstream_id 레코드를 지우는 경로는 kRemove 뿐이다.
        // 크기로 다시 계산하면 파일을 비운 뒤 상주 캐시만 has_dstream=false 가 되는데,
        // 디스크에는 레코드가 남아 있어 다음 쓰기가 "없으니 만들자"며 dstream_id 를 또
        // 삽입하려다 "이미 있는 키 — 삽입 거부"로 죽는다. 덮어쓰기가 첫 시도에 실패하고
        // 파일이 0바이트로 남던 결함이 이것이다 (2026-08-15 윈도우 실기 · macOS 재현).
        it->second.has_dstream = true;
        if (d.private_id && d.private_id != it->second.private_id) {
          // 스트림 id 가 바뀌었다 = 부분 쓰기가 클론 공유를 끊었다.
          // 옛 스트림은 쓰는 inode 가 하나 줄고 새 스트림은 우리 하나뿐이다.
          auto o = dstream_refcnt_.find(it->second.private_id);
          if (o != dstream_refcnt_.end() && o->second > 0) o->second--;
          dstream_refcnt_[d.private_id] = 1;
        }
        if (d.private_id) it->second.private_id = d.private_id;
      }
      const uint64_t pid =
          d.private_id ? d.private_id
                       : (it != inodes_.end() ? it->second.private_id : d.id);
      auto& ex = extents_[pid];
      if (d.reset_extents) ex.clear();
      for (const auto& e : d.extents) ex.push_back(e);
      std::sort(ex.begin(), ex.end(), [](const ExtentRec& a, const ExtentRec& b) {
        return a.logical < b.logical;
      });
      if (ex.empty()) extents_.erase(pid);
      decmp_cache_id_ = 0;
      decmp_cache_.clear();
      break;
    }
    case FsDelta::kNone:
      break;
  }
}

// 검증 모드용: 상주 상태가 갓 읽은 것과 같은지 본다. 같으면 빈 문자열.
std::string Volume::DiffAgainst(const Volume& f) const {
  auto num = [](size_t a, size_t b) {
    return std::to_string(a) + " != " + std::to_string(b);
  };
  if (inodes_.size() != f.inodes_.size())
    return "아이노드 수 " + num(inodes_.size(), f.inodes_.size());
  if (children_.size() != f.children_.size())
    return "디렉터리 수 " + num(children_.size(), f.children_.size());
  if (extents_.size() != f.extents_.size())
    return "익스텐트 소유자 수 " + num(extents_.size(), f.extents_.size());
  for (const auto& [id, in] : inodes_) {
    auto it = f.inodes_.find(id);
    if (it == f.inodes_.end()) return "아이노드 " + std::to_string(id) + " 없음";
    if (in.size != it->second.size)
      return "아이노드 " + std::to_string(id) + " 크기 " +
             num(static_cast<size_t>(in.size), static_cast<size_t>(it->second.size));
    if (in.parent != it->second.parent)
      return "아이노드 " + std::to_string(id) + " 부모 다름";
    if (in.mode != it->second.mode || in.owner != it->second.owner ||
        in.group != it->second.group || in.create_time != it->second.create_time ||
        in.mod_time != it->second.mod_time ||
        in.change_time != it->second.change_time ||
        in.access_time != it->second.access_time)
      return "아이노드 " + std::to_string(id) + " 메타데이터 다름";
    // has_dstream 이 빠져 있어서 상주 캐시가 갓 읽은 볼륨과 어긋나도 조용했다.
    // 그 틈으로 덮어쓰기 데이터 손실이 새어 나갔다 — 크기만으로는 안 드러난다.
    if (in.has_dstream != it->second.has_dstream)
      return "아이노드 " + std::to_string(id) + " dstream 유무 다름";
  }
  for (const auto& [dir, ents] : children_) {
    auto it = f.children_.find(dir);
    if (it == f.children_.end()) return "디렉터리 " + std::to_string(dir) + " 없음";
    if (ents.size() != it->second.size())
      return "디렉터리 " + std::to_string(dir) + " 항목 수 " +
             num(ents.size(), it->second.size());
    for (size_t i = 0; i < ents.size(); i++)
      if (ents[i].name != it->second[i].name || ents[i].file_id != it->second[i].file_id)
        return "디렉터리 " + std::to_string(dir) + " 항목 다름: " + ents[i].name;
  }
  for (const auto& [pid, ex] : extents_) {
    auto it = f.extents_.find(pid);
    if (it == f.extents_.end()) return "익스텐트 " + std::to_string(pid) + " 없음";
    if (ex.size() != it->second.size())
      return "익스텐트 " + std::to_string(pid) + " 개수 " +
             num(ex.size(), it->second.size());
    for (size_t i = 0; i < ex.size(); i++)
      if (ex[i].logical != it->second[i].logical || ex[i].len != it->second[i].len ||
          ex[i].pbn != it->second[i].pbn)
        return "익스텐트 " + std::to_string(pid) + " 내용 다름";
  }
  return {};
}

int64_t Volume::fstree_root_paddr() {
  if (!loaded_) throw std::runtime_error("LoadTree를 먼저 호출해야 함");
  auto root = omap_->Resolve(sb_.root_tree_oid, xid_);
  if (!root) throw std::runtime_error("fs-tree 루트 해석 실패");
  return *root;
}

std::optional<int64_t> Volume::ResolveVirtual(uint64_t oid) const {
  if (!loaded_) throw std::runtime_error("LoadTree를 먼저 호출해야 함");
  return omap_->Resolve(oid, xid_);
}

std::optional<uint64_t> Volume::VirtualXid(uint64_t oid) const {
  if (!omap_) return std::nullopt;
  auto k = omap_->ResolveKey(oid, xid_);
  if (!k) return std::nullopt;
  return k->xid;
}

std::optional<Volume::RecLoc> Volume::LocateFileExtent(uint64_t private_id,
                                                       uint64_t logical) {
  if (!loaded_) throw std::runtime_error("LoadTree를 먼저 호출해야 함");
  auto root = omap_->Resolve(sb_.root_tree_oid, xid_);
  if (!root) return std::nullopt;
  BTree::Decrypt dec;
  if (!vek_.empty())
    dec = [this](int64_t p, uint8_t* b) { DecryptMeta(p, b); };
  BTree fs(*c_, *root,
           [this](uint64_t oid) {
             auto p = omap_->Resolve(oid, xid_);
             if (!p) throw std::runtime_error("fs-tree 노드 oid 해석 실패");
             return *p;
           },
           dec);
  std::optional<RecLoc> found;
  fs.WalkLeavesLoc([&](std::span<const uint8_t> k, std::span<const uint8_t> v,
                       int64_t paddr, size_t off) -> bool {
    if (k.size() < 16) return false;
    JKey jk;
    std::memcpy(&jk, k.data(), sizeof jk);
    if ((jk.obj_id_and_type & kJObjIdMask) != private_id) return false;
    if ((jk.obj_id_and_type >> kJObjTypeShift) != kJTypeFileExtent) return false;
    uint64_t lg;
    std::memcpy(&lg, k.data() + 8, 8);
    if (lg != logical) return false;
    found = RecLoc{paddr, off, v.size()};
    return true;
  });
  return found;
}

std::optional<Volume::RecLoc> Volume::LocateExtentRef(uint64_t phys) {
  // extentref 트리는 물리 트리 (자식 oid == paddr)
  BTree er(*c_, static_cast<int64_t>(sb_.extentref_tree_oid),
           [](uint64_t oid) { return static_cast<int64_t>(oid); });
  std::optional<RecLoc> found;
  er.WalkLeavesLoc([&](std::span<const uint8_t> k, std::span<const uint8_t> v,
                       int64_t paddr, size_t off) -> bool {
    if (k.size() < 8) return false;
    JKey jk;
    std::memcpy(&jk, k.data(), sizeof jk);
    if ((jk.obj_id_and_type & kJObjIdMask) != phys) return false;
    found = RecLoc{paddr, off, v.size()};
    return true;
  });
  return found;
}

std::vector<Volume::PhysExtent> Volume::ExtentRefsOverlapping(uint64_t start,
                                                              uint64_t len) {
  if (!len || start > UINT64_MAX - len)
    throw std::runtime_error("extentref 조회 범위가 잘못됨");
  std::vector<PhysExtent> out;
  const uint64_t end = start + len;
  for (const auto& record : ExtentRefs()) {
    if (record.start >= end) break;
    if (record.start + record.len > start) out.push_back(record);
  }
  return out;
}

std::vector<Volume::PhysExtent> Volume::ExtentRefs() {
  BTree er(*c_, static_cast<int64_t>(sb_.extentref_tree_oid),
           [](uint64_t oid) { return static_cast<int64_t>(oid); });
  std::vector<PhysExtent> out;
  er.WalkLeavesLoc([&](std::span<const uint8_t> k, std::span<const uint8_t> v,
                       int64_t, size_t) -> bool {
    if (k.size() != sizeof(JKey) || v.size() != 20)
      throw std::runtime_error("extentref record 크기가 잘못됨");
    JKey jk;
    std::memcpy(&jk, k.data(), sizeof jk);
    if ((jk.obj_id_and_type >> kJObjTypeShift) != kJTypeExtent)
      throw std::runtime_error("extentref tree에 다른 record type이 있음");
    const uint64_t s = jk.obj_id_and_type & kJObjIdMask;
    const auto record = DecodeExtentRefValue(s, v);
    if (!out.empty() && out.back().start + out.back().len > record.start)
      throw std::runtime_error("extentref record 범위가 겹침");
    out.push_back(PhysExtent{record.start, record.len, record.kind, record.owner,
                             record.refcnt});
    return false;
  });
  return out;
}

std::string Volume::SymlinkTarget(uint64_t id) const {
  auto it = xattrs_.find(id);
  if (it == xattrs_.end()) return {};
  auto x = it->second.find("com.apple.fs.symlink");
  if (x == it->second.end() || x->second.inline_data.empty()) return {};
  const auto& d = x->second.inline_data;
  size_t n = strnlen(reinterpret_cast<const char*>(d.data()), d.size());
  return std::string(reinterpret_cast<const char*>(d.data()), n);
}

std::vector<std::pair<std::string, uint64_t>> Volume::XattrList(uint64_t id) const {
  std::vector<std::pair<std::string, uint64_t>> out;
  auto it = xattrs_.find(id);
  if (it == xattrs_.end()) return out;
  for (const auto& [name, rec] : it->second)
    out.emplace_back(name, (rec.flags & kXattrDataStream) ? rec.stream_size
                                                          : rec.inline_data.size());
  return out;
}

std::optional<Volume::XattrPlace> Volume::XattrInfo(
    uint64_t id, const std::string& name) const {
  auto it = xattrs_.find(id);
  if (it == xattrs_.end()) return std::nullopt;
  auto rec = it->second.find(name);
  if (rec == it->second.end()) return std::nullopt;
  XattrPlace p;
  p.streamed = (rec->second.flags & kXattrDataStream) != 0;
  p.size = p.streamed ? rec->second.stream_size : rec->second.inline_data.size();
  p.stream_id = p.streamed ? rec->second.stream_id : 0;
  return p;
}

bool Volume::HasStreamedXattr(uint64_t id) const {
  auto it = xattrs_.find(id);
  if (it == xattrs_.end()) return false;
  for (const auto& [name, rec] : it->second) {
    (void)name;
    if (rec.flags & kXattrDataStream) return true;
  }
  return false;
}

// 디렉터리 nlink 는 볼륨 종류에 따라 세는 법이 다르다 — types.h 의
// kApfsIncompatDirNlinkConformance 주석 참고. 우리는 트리에서 직접 센다:
// 저장된 값을 믿는 것보다 확실하고, 두 방식 모두 같은 코드로 나온다.
uint32_t Volume::LinkCount(uint64_t id) const {
  auto it = inodes_.find(id);
  if (it == inodes_.end()) return 1;
  const InodeInfo& info = it->second;
  const bool is_dir = (info.mode & 0xf000) == 0x4000;
  if (!is_dir)
    return info.nlink_or_children > 0
               ? static_cast<uint32_t>(info.nlink_or_children)
               : 1u;
  uint64_t n = 0;
  auto cit = children_.find(id);
  if (cit != children_.end()) {
    if (dir_nlink_conformance()) {
      for (const DirEntry& e : cit->second)
        if (e.dt == kDtDir) n++;
    } else {
      n = cit->second.size();
    }
  }
  return static_cast<uint32_t>(2 + n);
}

std::optional<std::vector<uint8_t>> Volume::ReadXattrData(
    uint64_t id, const std::string& name) const {
  auto it = xattrs_.find(id);
  if (it == xattrs_.end()) return std::nullopt;
  auto xit = it->second.find(name);
  if (xit == it->second.end()) return std::nullopt;
  const XattrRec& rec = xit->second;
  if (!(rec.flags & kXattrDataStream)) return rec.inline_data;

  // 값을 통째로 올리는 경로다. 매체가 담을 수 있는 것보다 큰 선언은 거짓이므로
  // 여기서 막는다 — 임의의 상수가 아니라 이 컨테이너의 실제 용량이 기준이다.
  // (파일 **내용** 읽기는 이 함수를 안 탄다: 리소스 포크형은 청크 경로로 간다.)
  const uint64_t medium = MediumBytes();
  if (rec.stream_size > SIZE_MAX || (medium && rec.stream_size > medium))
    throw std::runtime_error("xattr 데이터 스트림 선언 크기가 매체 용량을 넘음");
  // 데이터 스트림: stream_id 를 obj_id 로 갖는 file_extent 레코드들을 읽는다.
  std::vector<uint8_t> out(static_cast<size_t>(rec.stream_size), 0);
  auto eit = extents_.find(rec.stream_id);
  if (eit == extents_.end()) return out;  // 익스텐트 없음 = 전부 0
  const uint32_t bs = c_->block_size();
  std::vector<uint8_t> buf(bs);
  for (const ExtentRec& e : eit->second) {
    if (e.pbn == 0) continue;  // 구멍 → 이미 0
    for (uint64_t done = 0; done < e.len; done += bs) {
      const uint64_t pos = e.logical + done;
      if (pos >= out.size()) break;
      const uint64_t bi = done / bs;
      c_->ReadBlock(AddPhysicalBlock(e.pbn, bi), buf.data());
      if (!vek_.empty()) DecryptData(e.crypto_id, bi, buf.data());
      const size_t take =
          static_cast<size_t>(std::min<uint64_t>(bs, out.size() - pos));
      std::memcpy(out.data() + pos, buf.data(), take);
    }
  }
  return out;
}

std::unique_ptr<Volume> Volume::Clone(const NxSuperblock& cpsb) const {
  auto v = std::make_unique<Volume>(*c_, cpsb, fs_index_);
  if (!vek_.empty()) v->vek_ = vek_;
  v->inodes_ = inodes_;
  v->children_ = children_;
  v->extents_ = extents_;
  v->dstream_refcnt_ = dstream_refcnt_;
  v->xattrs_ = xattrs_;
  v->loaded_ = loaded_;
  return v;
}

// 이 컨테이너가 담을 수 있는 바이트 수. 통째로 펴는 경로의 상한으로 쓴다 —
// 그보다 큰 선언은 매체가 뒷받침하지 못하므로 거짓이다.
uint64_t Volume::MediumBytes() const {
  const uint64_t n = c_->block_count(), bs = c_->block_size();
  if (!n || !bs || n > UINT64_MAX / bs) return 0;  // 모르면 검사하지 않는다
  return n * bs;
}

bool Volume::XattrSize(uint64_t id, const std::string& name,
                       uint64_t* out) const {
  auto it = xattrs_.find(id);
  if (it == xattrs_.end()) return false;
  auto xit = it->second.find(name);
  if (xit == it->second.end()) return false;
  const XattrRec& rec = xit->second;
  *out = (rec.flags & kXattrDataStream) ? rec.stream_size
                                        : rec.inline_data.size();
  return true;
}

bool Volume::ReadXattrRange(uint64_t id, const std::string& name, uint64_t off,
                            size_t len, uint8_t* out) const {
  auto it = xattrs_.find(id);
  if (it == xattrs_.end()) return false;
  auto xit = it->second.find(name);
  if (xit == it->second.end()) return false;
  const XattrRec& rec = xit->second;
  if (!(rec.flags & kXattrDataStream)) {
    if (off > rec.inline_data.size() || len > rec.inline_data.size() - off)
      return false;
    std::memcpy(out, rec.inline_data.data() + static_cast<size_t>(off), len);
    return true;
  }
  if (off > rec.stream_size || len > rec.stream_size - off) return false;
  if (len == 0) return true;
  std::memset(out, 0, len);  // 구멍·미커버 구간은 0 (ReadXattrData 와 같은 규약)
  auto eit = extents_.find(rec.stream_id);
  if (eit == extents_.end()) return true;
  const uint32_t bs = c_->block_size();
  std::vector<uint8_t> buf(bs);
  const uint64_t end = off + len;
  for (const ExtentRec& e : eit->second) {
    if (e.pbn == 0) continue;  // 구멍 → 이미 0
    const uint64_t es = e.logical, ee = e.logical + e.len;
    const uint64_t s = std::max(es, off), en = std::min(ee, end);
    if (s >= en) continue;  // 이 익스텐트는 범위 밖
    for (uint64_t pos = s; pos < en;) {
      const uint64_t bi = (pos - es) / bs;
      const uint64_t boff = (pos - es) % bs;
      c_->ReadBlock(AddPhysicalBlock(e.pbn, bi), buf.data());
      if (!vek_.empty()) DecryptData(e.crypto_id, bi, buf.data());
      const size_t take =
          static_cast<size_t>(std::min<uint64_t>(bs - boff, en - pos));
      std::memcpy(out + (pos - off), buf.data() + boff, take);
      pos += take;
    }
  }
  return true;
}

const Volume::CompInfo& Volume::CompressedInfo(uint64_t id) const {
  if (comp_info_id_ == id && comp_info_.type) return comp_info_;
  auto xa = ReadXattrData(id, "com.apple.decmpfs");
  if (!xa)
    throw std::runtime_error("압축 파일인데 com.apple.decmpfs 속성이 없음");
  DecmpfsHeader h;
  if (!ParseDecmpfsHeader(xa->data(), xa->size(), &h))
    throw std::runtime_error("decmpfs 헤더가 아님");
  CompInfo ci;
  ci.xattr = std::move(*xa);
  ci.type = h.type;
  ci.size = h.size;
  ci.rsrc = DecmpfsNeedsResourceFork(h.type);
  if (ci.rsrc && !XattrSize(id, "com.apple.ResourceFork", &ci.rsrc_size))
    throw std::runtime_error("압축 타입 " + std::to_string(h.type) +
                             " 인데 리소스 포크가 없음");
  comp_info_ = std::move(ci);
  comp_info_id_ = id;
  return comp_info_;
}

// 리소스 포크형은 청크 하나씩만 푼다. 리소스 포크도 통째로 안 읽고 **표에서 그 청크
// 자리만** 짚어 읽는다 — 그래서 3GB 짜리 dyld 공유 캐시도 메모리 64KB 로 읽힌다.
const std::vector<uint8_t>& Volume::CompressedChunk(uint64_t id,
                                                    uint64_t index) const {
  if (chunk_cache_id_ == id && chunk_cache_index_ == index &&
      !chunk_cache_.empty())
    return chunk_cache_;
  const CompInfo& ci = CompressedInfo(id);
  chunk_cache_.assign(kDecmpfsChunk, 0);
  chunk_cache_id_ = 0;  // 실패하면 캐시가 남지 않게 먼저 무효화한다
  size_t got = 0;
  std::string err;
  auto read = [&](uint64_t off, size_t len, uint8_t* out) {
    return ReadXattrRange(id, "com.apple.ResourceFork", off, len, out);
  };
  if (!DecmpfsDecodeChunkAt(ci.xattr, ci.rsrc_size, read, index,
                            chunk_cache_.data(), &got, &err)) {
    chunk_cache_.clear();
    throw std::runtime_error("압축 해제 실패: " + err);
  }
  chunk_cache_.resize(got);
  chunk_cache_id_ = id;
  chunk_cache_index_ = index;
  return chunk_cache_;
}

const std::vector<uint8_t>& Volume::CompressedContent(uint64_t id) const {
  if (decmp_cache_id_ == id && !decmp_cache_.empty()) return decmp_cache_;
  const CompInfo& ci = CompressedInfo(id);
  std::vector<uint8_t> rsrc;
  if (ci.rsrc) {
    auto rf = ReadXattrData(id, "com.apple.ResourceFork");
    if (!rf)
      throw std::runtime_error("압축 타입 " + std::to_string(ci.type) +
                               " 인데 리소스 포크가 없음");
    rsrc = std::move(*rf);
  }
  std::vector<uint8_t> out;
  std::string err;
  if (!DecmpfsDecompress(ci.xattr, rsrc, out, &err))
    throw std::runtime_error("압축 해제 실패: " + err);
  decmp_cache_id_ = id;
  decmp_cache_ = std::move(out);
  return decmp_cache_;
}

void Volume::ReadFile(uint64_t id,
                      const std::function<void(const uint8_t*, size_t)>& sink) {
  auto it = inodes_.find(id);
  if (it == inodes_.end()) throw std::runtime_error("아이노드가 없음");
  const InodeInfo& info = it->second;
  if (sealed()) {
    // 봉인 볼륨은 **검증한 바이트만** 내보낸다. 16 KiB 조각 단위로 대조한다.
    std::vector<uint8_t> chunk;
    for (uint64_t off = 0; off < info.size; off += kSealedHashChunk) {
      const size_t real = VerifiedChunk(id, off, chunk);
      if (real == 0) break;
      sink(chunk.data(), real);
      if (real < kSealedHashChunk) break;
    }
    return;
  }
  if (info.bsd_flags & kBsdFlagCompressed) {
    std::lock_guard<std::mutex> lk(decmp_mtx_);  // 참조를 쓰는 동안 캐시 교체를 막는다
    const CompInfo& ci = CompressedInfo(id);
    if (!ci.rsrc) {  // 인라인 타입 — xattr 안에 다 있어 작다
      const auto& d = CompressedContent(id);
      if (!d.empty()) sink(d.data(), d.size());
      return;
    }
    const uint64_t n = (ci.size + kDecmpfsChunk - 1) / kDecmpfsChunk;
    for (uint64_t i = 0; i < n; i++) {
      const auto& c = CompressedChunk(id, i);
      sink(c.data(), c.size());
    }
    return;
  }
  const uint64_t size = info.has_dstream ? info.size : 0;
  if (size == 0) return;

  static const std::vector<uint8_t> zeros(65536, 0);
  auto emit_zeros = [&](uint64_t n) {
    while (n > 0) {
      size_t chunk = static_cast<size_t>(std::min<uint64_t>(n, zeros.size()));
      sink(zeros.data(), chunk);
      n -= chunk;
    }
  };

  const uint32_t bs = c_->block_size();
  std::vector<uint8_t> buf(bs);
  uint64_t pos = 0;
  auto ext_it = extents_.find(info.private_id);
  if (ext_it != extents_.end()) {
    for (const ExtentRec& e : ext_it->second) {
      if (pos >= size) break;
      if (e.logical > pos) {
        uint64_t gap = std::min(e.logical, size) - pos;
        emit_zeros(gap);
        pos += gap;
        if (pos >= size) break;
      }
      // 이 익스텐트에서 내보낼 바이트 수 (익스텐트 중간 진입은 없음 — 정렬 순회)
      uint64_t want = std::min(e.len, size - pos);
      if (e.pbn == 0) {
        emit_zeros(want);
        pos += want;
        continue;
      }
      uint64_t done = 0;
      while (done < want) {
        uint64_t bi = done / bs;
        int64_t blk = AddPhysicalBlock(e.pbn, bi);
        c_->ReadBlock(blk, buf.data());
        if (!vek_.empty()) DecryptData(e.crypto_id, bi, buf.data());
        size_t take = static_cast<size_t>(std::min<uint64_t>(bs, want - done));
        sink(buf.data(), take);
        done += take;
      }
      pos += want;
    }
  }
  if (pos < size) emit_zeros(size - pos);
}

size_t Volume::ReadRangeUnverified(uint64_t id, uint64_t offset,
                                   size_t len, uint8_t* out) {
  auto it = inodes_.find(id);
  if (it == inodes_.end()) throw std::runtime_error("아이노드가 없음");
  const InodeInfo& info = it->second;
  if (info.bsd_flags & kBsdFlagCompressed) {
    std::lock_guard<std::mutex> lk(decmp_mtx_);  // 참조를 쓰는 동안 캐시 교체를 막는다
    const CompInfo& ci = CompressedInfo(id);
    if (!ci.rsrc) {  // 인라인 타입 — xattr 안에 다 있어 작다
      const auto& d = CompressedContent(id);
      if (offset >= d.size() || len == 0) return 0;
      const size_t take = std::min(len, d.size() - static_cast<size_t>(offset));
      std::memcpy(out, d.data() + offset, take);
      return take;
    }
    if (offset >= ci.size || len == 0) return 0;
    const size_t total =
        static_cast<size_t>(std::min<uint64_t>(len, ci.size - offset));
    size_t done = 0;
    while (done < total) {
      const uint64_t pos = offset + done;
      const auto& c = CompressedChunk(id, pos / kDecmpfsChunk);
      const size_t coff = static_cast<size_t>(pos % kDecmpfsChunk);
      if (coff >= c.size()) break;  // 청크가 표보다 짧다 — 여기서 멈춘다
      const size_t take = std::min(total - done, c.size() - coff);
      std::memcpy(out + done, c.data() + coff, take);
      done += take;
    }
    return done;
  }
  const uint64_t size = info.has_dstream ? info.size : 0;
  if (offset >= size || len == 0) return 0;
  const uint64_t want_end =
      std::min<uint64_t>(size, static_cast<uint64_t>(len) > size - offset
                                   ? size
                                   : offset + static_cast<uint64_t>(len));
  const size_t total = static_cast<size_t>(want_end - offset);
  std::memset(out, 0, total);  // 구멍·미커버 구간은 0

  const uint32_t bs = c_->block_size();
  std::vector<uint8_t> buf(bs);
  auto ext_it = extents_.find(info.private_id);
  if (ext_it == extents_.end()) return total;  // 전부 구멍
  for (const ExtentRec& e : ext_it->second) {
    if (e.pbn == 0) continue;  // 구멍 → 이미 0
    uint64_t es = e.logical, ee = e.logical + e.len;
    uint64_t s = std::max(es, offset), en = std::min(ee, want_end);
    if (s >= en) continue;  // 이 익스텐트는 범위 밖
    // [s, en) 을 블록 단위로 읽어 out의 (s-offset) 위치에 복사
    for (uint64_t p = s; p < en;) {
      uint64_t bi = (p - es) / bs;                    // 익스텐트 내 블록 인덱스
      uint64_t boff = (p - es) % bs;                  // 블록 내 오프셋
      c_->ReadBlock(AddPhysicalBlock(e.pbn, bi), buf.data());
      if (!vek_.empty()) DecryptData(e.crypto_id, bi, buf.data());
      size_t take = static_cast<size_t>(std::min<uint64_t>(bs - boff, en - p));
      std::memcpy(out + (p - offset), buf.data() + boff, take);
      p += take;
    }
  }
  return total;
}


// ── 봉인 볼륨의 데이터 무결성 ────────────────────────────────────────────────
// 봉인 볼륨은 메타데이터 트리를 해시 사슬로 지키지만, **파일 데이터는 그 사슬 밖**이다.
// 데이터는 fs-tree 의 FILE_INFO 레코드(types.h 의 그 절에 형식이 있다)가 지킨다:
// 논리 내용을 16 KiB 씩 SHA-256 한 값이다. 그걸 안 보면 데이터 블록을 고친 볼륨을
// **조용히** 정상으로 읽어 준다 — 봉인 볼륨을 읽는다는 말이 무의미해진다.
// (애플의 `apfs_checkseal` 도 같은 것을 본다: 데이터 한 바이트를 뒤집으면
//  `Hash mismatch for 4096 bytes at offset 0 in data stream <id>` 로 문다.)
uint64_t Volume::DataHashStreamId(uint64_t id) const {
  auto it = inodes_.find(id);
  if (it == inodes_.end()) return 0;
  const InodeInfo& info = it->second;
  if (info.bsd_flags & kBsdFlagCompressed) {
    // 리소스 포크형이면 그 스트림이 해시 대상이고, 인라인형은 내용이 xattr 안이라
    // 해시 레코드가 아예 없다(실측: 인라인 압축 26,614개 전부 없음).
    auto x = XattrInfo(id, "com.apple.ResourceFork");
    return (x && x->streamed && x->stream_id) ? x->stream_id : 0;
  }
  if (!info.has_dstream || info.size == 0) return 0;  // 빈 파일은 레코드가 없다
  return info.private_id;
}

size_t Volume::VerifiedChunk(uint64_t id, uint64_t start,
                             std::vector<uint8_t>& buf) {
  auto iit = inodes_.find(id);
  if (iit == inodes_.end()) throw std::runtime_error("아이노드가 없음");
  const InodeInfo& info = iit->second;
  const uint64_t size = info.size;  // 논리 크기 (압축이면 푼 크기)
  if (start >= size) return 0;
  const uint64_t left = size - start;
  const size_t real =
      static_cast<size_t>(std::min<uint64_t>(left, kSealedHashChunk));

  const uint64_t sid = DataHashStreamId(id);
  if (sid == 0) {
    // 해시 레코드를 가질 수 없는 파일(인라인 압축·빈 파일). 내용이 메타데이터 트리
    // 안에 있어 노드 해시 사슬이 이미 덮으므로, 여기서 더 볼 것이 없다.
    buf.assign(real, 0);
    return ReadRangeUnverified(id, start, real, buf.data());
  }

  // FILE_INFO 레코드를 **하강으로** 찾는다 (읽기마다 트리를 훑을 수는 없다).
  std::vector<uint8_t> key(16);
  const uint64_t kt = (sid & kJObjIdMask) |
                      (static_cast<uint64_t>(kJTypeFileInfo) << kJObjTypeShift);
  const uint64_t info_and_lba =
      (static_cast<uint64_t>(kFileInfoDataHash) << kFileInfoTypeShift) |
      (start & kFileInfoLbaMask);
  std::memcpy(key.data(), &kt, 8);
  std::memcpy(key.data() + 8, &info_and_lba, 8);

  auto root = omap_->Resolve(sb_.root_tree_oid, xid_);
  if (!root) throw std::runtime_error("봉인 볼륨 fs-tree 루트를 못 찾음");
  BTree::HashedAnchor anchor;
  anchor.root_oid = sb_.root_tree_oid;
  std::memcpy(anchor.root_hash, sealed_root_hash_, 32);
  BTree fs(*c_, *root,
           [this](uint64_t oid) {
             auto p = omap_->Resolve(oid, xid_);
             if (!p) throw std::runtime_error("fs-tree 노드 oid 해석 실패");
             return *p;
           },
           {}, &anchor);

  uint16_t hashed_len = 0;
  uint8_t want[kSealedHashSize];
  bool found = false;
  const bool ok = fs.Find(
      key,
      // 찾는 키는 늘 FILE_INFO 라, 종류가 같은 비교는 전부 FILE_INFO 끼리다.
      // 그 꼬리(info_and_lba)는 **수로** 정렬된다 — 바이트 비교(memcmp)로 하면
      // 리틀엔디언이라 16384 가 65536 보다 크게 나와 하강이 엉뚱한 데로 간다.
      [](std::span<const uint8_t> a, std::span<const uint8_t> b) {
        uint64_t ao, bo;
        std::memcpy(&ao, a.data(), 8);
        std::memcpy(&bo, b.data(), 8);
        const uint64_t ai = ao & kJObjIdMask, bi = bo & kJObjIdMask;
        if (ai != bi) return ai < bi;
        const uint8_t at = ao >> kJObjTypeShift, bt = bo >> kJObjTypeShift;
        if (at != bt) return at < bt;
        if (at == kJTypeFileInfo && a.size() >= 16 && b.size() >= 16) {
          uint64_t al, bl;
          std::memcpy(&al, a.data() + 8, 8);
          std::memcpy(&bl, b.data() + 8, 8);
          return al < bl;
        }
        const size_t n = std::min(a.size(), b.size());
        const int c = std::memcmp(a.data(), b.data(), n);
        if (c) return c < 0;
        return a.size() < b.size();
      },
      [&](std::span<const uint8_t>, std::span<const uint8_t> val) {
        if (val.size() < kFileDataHashOff + kSealedHashSize) return;
        std::memcpy(&hashed_len, val.data(), 2);
        if (val[2] != kSealedHashSize) return;
        std::memcpy(want, val.data() + kFileDataHashOff, kSealedHashSize);
        found = true;
      });
  if (!ok || !found)
    throw std::runtime_error(
        "봉인 볼륨: 파일 데이터 해시 레코드가 없다 (스트림 " +
        std::to_string(sid) + " 오프셋 " + std::to_string(start) + ")");

  // hashed_len 은 4KiB 블록 수다. 파일 끝 조각은 블록 경계까지 0으로 채워 해시한다.
  const uint32_t bs = c_->block_size();
  const uint64_t span = static_cast<uint64_t>(hashed_len) * bs;
  const uint64_t expect = std::min<uint64_t>(kSealedHashChunk,
                                             ((left + bs - 1) / bs) * bs);
  if (span == 0 || span > kSealedHashChunk || span != expect)
    throw std::runtime_error("봉인 볼륨: 데이터 해시 길이가 규칙과 다르다");

  buf.assign(static_cast<size_t>(span), 0);
  const size_t got = ReadRangeUnverified(id, start, real, buf.data());
  if (got != real)
    throw std::runtime_error("봉인 볼륨: 해시 대상 구간을 다 읽지 못했다");
  uint8_t got_hash[kSealedHashSize];
  crypto::Sha256(buf.data(), buf.size(), got_hash);
  if (std::memcmp(got_hash, want, kSealedHashSize) != 0)
    throw std::runtime_error(
        "봉인 볼륨: 파일 데이터 해시 불일치 — 내용이 변조/손상됨 (스트림 " +
        std::to_string(sid) + " 오프셋 " + std::to_string(start) + ")");
  return real;
}

size_t Volume::ReadRange(uint64_t id, uint64_t offset, size_t len, uint8_t* out) {
  if (!sealed()) return ReadRangeUnverified(id, offset, len, out);
  if (len == 0) return 0;
  // 해시는 16 KiB 조각 단위라, 요청이 조각 중간을 걸치면 조각을 통째로 만들어
  // 검증한 뒤 필요한 부분만 잘라 준다.
  std::vector<uint8_t> chunk;
  size_t produced = 0;
  const uint64_t end = offset + len;
  for (uint64_t start = offset - (offset % kSealedHashChunk); start < end;
       start += kSealedHashChunk) {
    const size_t real = VerifiedChunk(id, start, chunk);
    if (real == 0) break;  // 파일 끝
    const uint64_t s = std::max(offset, start);
    const uint64_t e = std::min(end, start + real);
    if (s >= e) break;
    std::memcpy(out + (s - offset), chunk.data() + (s - start),
                static_cast<size_t>(e - s));
    produced = static_cast<size_t>(e - offset);
    if (real < kSealedHashChunk) break;  // 마지막 조각
  }
  return produced;
}

}  // namespace apfs
