#include "apfs/crypto.h"
#include "apfs/format.h"

#include <sys/stat.h>

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <stdexcept>
#include <vector>

#include "apfs/btree_edit.h"
#include "apfs/fletcher.h"
#include "apfs/ops.h"
#include "apfs/types.h"

namespace apfs {

namespace {

constexpr uint64_t kXpDescBase = 1;
constexpr uint32_t kIpBmTxMultiplier = 16;

// 체크포인트 링·max_file_systems·ephemeral_info 는 **컨테이너 크기를 따라 커진다**.
// 8/124 로 못박아 두면 fsck 는 통과하는데 macOS 가 볼륨을 안 띄운다(32MB 는 되고
// 128MB 부터 안 됐다). 아래 값은 hdiutil 이 만든 이미지 11개를 재서 맞춘 것이다.
struct RingLayout {
  uint32_t desc_blocks, data_blocks, max_fs, eph_min, fq_main_limit;
};
// fq[IP] 의 node_limit 을 정하는 제수. 142(노드 하나의 레코드 수) × 8 이다.
// 애플이 포맷한 컨테이너 12개로 확정했다 — 자세한 근거는 이 값을 쓰는 자리의 주석.
constexpr uint64_t kFqIpBlocksPerNode = 1136;

RingLayout ComputeRings(uint64_t blocks, uint32_t bs, uint32_t forced_desc,
                        uint32_t forced_data, uint32_t forced_fq) {
  RingLayout r{};
  const uint64_t bytes = blocks * bs;
  // 512MiB 당 볼륨 하나 (실측: 512MB→1 · 768MB→2 · 1GB→2 · 2GB→4 · 4GB→8)
  const uint64_t half_gib = 512ull * 1024 * 1024;
  r.max_fs = static_cast<uint32_t>((bytes + half_gib - 1) / half_gib);
  if (r.max_fs < 1) r.max_fs = 1;
  if (r.max_fs > kNxMaxFileSystems) r.max_fs = kNxMaxFileSystems;
  // ephemeral_info 최소 블록수: blocks/4096 을 [3,8] 로 자른다
  // (실측: 8192→3 · 16384→4 · 24576→6 · 32768→8 · 그 위는 전부 8)
  uint64_t em = blocks / 4096;
  if (em < 3) em = 3;
  if (em > 8) em = 8;
  r.eph_min = static_cast<uint32_t>(em);
  // 메인 프리큐의 노드 한도. **macOS 드라이버가 자기 값으로 계산해 정확히 대조한다**
  // — 1 만 달라도 볼륨을 안 띄운다(fsck 는 통과한다). 65536블록에서 13~32 를 쓸어
  // 15 하나만 마운트되는 걸 확인했다. 그래서 여기는 "충분히 크게"가 아니라 정확히
  // 맞춰야 한다.
  //
  // hdiutil 이 만든 이미지 32개를 재서 맞춘 규칙 (전 지점 일치):
  //   프리큐 노드 하나에 레코드 142개가 들어간다(4096 - 헤더56 - toc576 - info40 = 3424,
  //   레코드 24바이트). 한도는 "담아야 할 레코드 수 / 142" 이고, 담아야 할 양이
  //   1GB 를 넘는 컨테이너에서 두 배가 된다.
  //     blocks <  262144(1GB) : ceil(blocks / (32 × 142))
  //     blocks <  1048576(4GB): ceil(blocks / (16 × 142))
  //     그 이상               : 512 (고정)
  //   단 **값 2 는 3 으로 올린다** — 리프가 둘이면 그 위에 루트가 한 겹 더 필요해서
  //   노드가 3개가 된다. 실측이 정확히 그렇다: 4352블록→1 · 4608블록→3 (2 는 없다).
  uint64_t nl;
  if (blocks < 262144)
    nl = (blocks + 4543) / 4544;
  else if (blocks < 1048576)
    nl = (blocks + 2271) / 2272;
  else
    nl = 512;
  if (nl < 1) nl = 1;
  if (nl == 2) nl = 3;
  if (forced_fq) nl = forced_fq;
  r.fq_main_limit = static_cast<uint32_t>(nl);
  r.desc_blocks = forced_desc ? forced_desc : 8;
  // 데이터 링. 작은 컨테이너에선 실측이 정확히 36×한도+16 이다(3→124·4→160·6→232·
  // 8→304). **드라이버는 이 값을 대조하지 않는다** — 56MB 에 애플값(160) 대신 124 를
  // 넣어도 마운트됐다. 그래도 프리큐 노드가 임페멀이라 이 링에 사니, 한도만큼은
  // 담을 수 있게 같은 비율로 키운다(한도 512 에서 18448블록 = 72MB, 32GB 카드의 0.2%).
  r.data_blocks = forced_data ? forced_data : static_cast<uint32_t>(36 * nl + 16);
  return r;
}

// oid 배정 (FORMAT-PLAN.md 2절)
constexpr uint64_t kOidSpaceman = 1024, kOidReaper = 1025;
constexpr uint64_t kOidFqIp = 1026, kOidFqMain = 1027;
constexpr uint64_t kOidApsb = 1028, kOidFsTree = 1029;
constexpr uint64_t kOidIntegrity = 1030;  // 봉인 볼륨의 무결성 메타 (가상)
constexpr uint64_t kNextOid = 1031;       // 봉인이 아니어도 하나 비워 두는 게 무해하다
constexpr uint64_t kFormatXid = 1;

constexpr size_t align8(size_t v) { return (v + 7) & ~size_t{7}; }

// 한 블록을 담아 두었다가 마지막에 한꺼번에 쓴다. 중간에 실패하면 디스크는 그대로다.
struct Blocks {
  uint32_t bs;
  uint64_t base = 0;  // 컨테이너 시작 절대 오프셋 (파티션 안에 쓸 때 0이 아니다)
  std::vector<std::pair<uint64_t, std::vector<uint8_t>>> out;
  std::vector<uint8_t>& At(uint64_t paddr) {
    out.push_back({paddr, std::vector<uint8_t>(bs, 0)});
    return out.back().second;
  }
  void Flush(FileDevice& dev) {
    for (auto& [paddr, b] : out)
      dev.WriteAt(base + paddr * bs, b.data(), b.size());
  }
};

void SealAt(std::vector<uint8_t>& b) { SealBlock(b.data(), static_cast<uint32_t>(b.size())); }

// 고정 KV B-트리 노드(단일 리프 루트)를 짓는다. omap 트리·프리큐 트리가 쓴다.
// 값은 val_end 에서 역방향 오프셋 — btree.cpp 의 규약과 같다.
// key_size/val_size 가 0이면 엔트리 없는 빈 트리(프리큐)다.
void BuildFixedRoot(std::vector<uint8_t>& b, uint32_t bs, uint64_t oid, uint32_t type,
                    uint32_t subtype, uint32_t key_size, uint32_t val_size,
                    uint32_t info_flags, const std::vector<uint8_t>& keys,
                    const std::vector<uint8_t>& vals, uint32_t nkeys,
                    uint32_t toc_len) {
  const size_t val_end = bs - sizeof(BTreeInfo);
  const size_t toc = sizeof(BTNodePhys);
  const size_t keybase = toc + toc_len;

  for (uint32_t i = 0; i < nkeys; i++) {
    const size_t koff = i * key_size;
    const size_t voff = (i + 1) * val_size;
    std::memcpy(b.data() + keybase + koff, keys.data() + koff, key_size);
    std::memcpy(b.data() + val_end - voff, vals.data() + i * val_size, val_size);
    KVOff e{static_cast<uint16_t>(koff), static_cast<uint16_t>(voff)};
    std::memcpy(b.data() + toc + i * sizeof(KVOff), &e, sizeof e);
  }

  BTNodePhys h{};
  h.o.oid = oid;
  h.o.xid = kFormatXid;
  h.o.type = type;
  h.o.subtype = subtype;
  h.flags = kBtnodeRoot | kBtnodeLeaf | kBtnodeFixedKvSize;
  h.level = 0;
  h.nkeys = nkeys;
  h.table_space.off = 0;
  h.table_space.len = static_cast<uint16_t>(toc_len);
  h.free_space.off = static_cast<uint16_t>(nkeys * key_size);
  h.free_space.len = static_cast<uint16_t>((val_end - nkeys * val_size) -
                                           (keybase + nkeys * key_size));
  h.key_free_list.off = kBtoffInvalid;
  h.key_free_list.len = 0;
  h.val_free_list.off = kBtoffInvalid;
  h.val_free_list.len = 0;
  std::memcpy(b.data(), &h, sizeof h);

  BTreeInfo bi{};
  bi.fixed.flags = info_flags;
  bi.fixed.node_size = bs;
  bi.fixed.key_size = key_size;
  bi.fixed.val_size = val_size;
  bi.longest_key = key_size;
  bi.longest_val = val_size;
  bi.key_count = nkeys;
  bi.node_count = 1;
  std::memcpy(b.data() + val_end, &bi, sizeof bi);
  SealAt(b);
}

// 빈 볼륨 fs-tree 의 레코드 4개 (FORMAT-PLAN.md 6절)
std::vector<LeafEditor::KV> BuildRootRecords(bool fold_case, uint32_t owner,
                                             uint32_t group, uint64_t ts) {
  auto drec = [&](uint64_t parent, const std::string& name, uint64_t file_id) {
    LeafEditor::KV kv;
    const uint64_t kt = (parent & kJObjIdMask) |
                        (static_cast<uint64_t>(kJTypeDirRec) << kJObjTypeShift);
    const uint32_t nlh = (NameHash(name, fold_case) << 10) |
                         (static_cast<uint32_t>(name.size() + 1) & 0x3ff);
    kv.key.assign(12 + name.size() + 1, 0);
    std::memcpy(kv.key.data(), &kt, 8);
    std::memcpy(kv.key.data() + 8, &nlh, 4);
    std::memcpy(kv.key.data() + 12, name.data(), name.size());
    JDrecVal dv{};
    dv.file_id = file_id;
    dv.date_added = ts;
    dv.flags = kDtDir;
    kv.val.assign(sizeof dv, 0);
    std::memcpy(kv.val.data(), &dv, sizeof dv);
    return kv;
  };
  auto inode = [&](uint64_t id, uint64_t parent, const std::string& name) {
    LeafEditor::KV kv;
    const uint64_t kt = (id & kJObjIdMask) |
                        (static_cast<uint64_t>(kJTypeInode) << kJObjTypeShift);
    kv.key.assign(8, 0);
    std::memcpy(kv.key.data(), &kt, 8);

    JInodeVal iv{};
    iv.parent_id = parent;
    iv.private_id = id;
    iv.create_time = iv.mod_time = iv.change_time = iv.access_time = ts;
    iv.internal_flags = 0x8000;  // NO_RSRC_FORK
    iv.nchildren_or_nlink = 0;   // 빈 디렉터리
    iv.write_generation_counter = 1;
    iv.owner = owner;
    iv.group = group;
    iv.mode = 0x41ed;  // S_IFDIR | 0755
    const size_t namelen = name.size() + 1;
    const size_t padded = align8(namelen);
    kv.val.assign(sizeof(JInodeVal) + sizeof(XfBlob) + sizeof(XField) + padded, 0);
    size_t o = 0;
    std::memcpy(kv.val.data() + o, &iv, sizeof iv);
    o += sizeof iv;
    XfBlob blob{1, static_cast<uint16_t>(padded)};
    std::memcpy(kv.val.data() + o, &blob, sizeof blob);
    o += sizeof blob;
    XField xf{kInoExtTypeName, 0x02, static_cast<uint16_t>(namelen)};
    std::memcpy(kv.val.data() + o, &xf, sizeof xf);
    o += sizeof xf;
    std::memcpy(kv.val.data() + o, name.data(), name.size());
    return kv;
  };
  // fs-tree 키 정렬: obj_id ASC → type ASC. obj 1 의 drec 둘이 먼저, 그 다음 inode 2·3.
  // 같은 obj_id·type 안에서는 이름 해시 순 — DREC 둘의 상대 순서는 키 바이트가 정한다.
  std::vector<LeafEditor::KV> recs;
  auto d_priv = drec(1, "private-dir", 3);
  auto d_root = drec(1, "root", 2);
  uint32_t hp, hr;
  std::memcpy(&hp, d_priv.key.data() + 8, 4);
  std::memcpy(&hr, d_root.key.data() + 8, 4);
  if (hp <= hr) {
    recs.push_back(std::move(d_priv));
    recs.push_back(std::move(d_root));
  } else {
    recs.push_back(std::move(d_root));
    recs.push_back(std::move(d_priv));
  }
  recs.push_back(inode(2, 1, "root"));
  recs.push_back(inode(3, 1, "private-dir"));
  return recs;
}

}  // namespace

// 빈 볼륨 하나가 쓰는 블록 여섯을 만든다. 포맷과 **같은 코드**를 컨테이너에 볼륨을
// 더할 때도 쓰려고 꺼냈다 — 포맷이 fsck 로 검증된 모양이므로 새로 짓지 않는다.
std::vector<std::vector<uint8_t>> BuildEmptyVolumeBlocks(
    const EmptyVolumeLayout& L, uint32_t bs, uint64_t xid, uint64_t ts,
    const std::string& volname, bool case_sensitive, uint32_t owner,
    uint32_t group, const uint8_t vol_uuid[16], uint32_t fs_index) {
  std::vector<std::vector<uint8_t>> out(6, std::vector<uint8_t>(bs, 0));
  auto& fstree = out[0]; auto& vom_tree = out[1]; auto& vom_phys = out[2];
  auto& extref = out[3]; auto& snapmeta = out[4]; auto& apsb = out[5];
  {
    auto recs = BuildRootRecords(!case_sensitive, owner, group, ts);
    BTreeInfo info{};
    info.fixed.flags = kBtreeKvNonaligned | kBtreeSequentialInsert;
    info.fixed.node_size = bs;
    uint32_t lk = 0, lv = 0;
    for (const auto& r : recs) {
      lk = std::max<uint32_t>(lk, static_cast<uint32_t>(r.key.size()));
      lv = std::max<uint32_t>(lv, static_cast<uint32_t>(r.val.size()));
    }
    info.longest_key = lk;
    info.longest_val = lv;
    if (!BuildVarKvNode(fstree.data(), bs, kBtnodeRoot | kBtnodeLeaf, 0,
                        L.fstree_oid, xid, kObjVirtual | kObjTypeBtree,
                        kObjTypeFsTree, recs, &info, recs.size(), 1))
      throw std::runtime_error("fs-tree 루트 작성 실패");
  }
  {
    std::vector<uint8_t> k(sizeof(OmapKey)), v(sizeof(OmapVal));
    OmapKey ok{L.fstree_oid, xid};
    OmapVal ov{0, bs, L.fstree};
    std::memcpy(k.data(), &ok, sizeof ok);
    std::memcpy(v.data(), &ov, sizeof ov);
    BuildFixedRoot(vom_tree, bs, L.vom_tree, kObjPhysical | kObjTypeBtree,
                   kObjTypeOmap, sizeof(OmapKey), sizeof(OmapVal),
                   kBtreePhysical | kBtreeSequentialInsert, k, v, 1, 448);
    // BuildFixedRoot 는 포맷 xid 를 박는다 — 지금 트랜잭션의 xid 로 고쳐 준다.
    BTNodePhys h;
    std::memcpy(&h, vom_tree.data(), sizeof h);
    h.o.xid = xid;
    std::memcpy(vom_tree.data(), &h, sizeof h);
    SealAt(vom_tree);
  }
  {
    OmapPhys om{};
    om.o.oid = L.vom_phys;
    om.o.xid = xid;
    om.o.type = kObjPhysical | kObjTypeOmap;
    om.tree_type = kObjPhysical | kObjTypeBtree;
    om.snapshot_tree_type = kObjPhysical | kObjTypeBtree;
    om.tree_oid = L.vom_tree;
    std::memcpy(vom_phys.data(), &om, sizeof om);
    SealAt(vom_phys);
  }
  {
    const std::pair<std::vector<uint8_t>*, std::pair<uint64_t, uint32_t>> both[] = {
        {&extref, {L.extref, kObjTypeExtentRefTree}},
        {&snapmeta, {L.snapmeta, kObjTypeSnapMetaTree}}};
    for (const auto& [buf, spec] : both) {
      std::vector<LeafEditor::KV> none;
      BTreeInfo info{};
      info.fixed.flags = kBtreeKvNonaligned | kBtreePhysical | kBtreeSequentialInsert;
      info.fixed.node_size = bs;
      if (!BuildVarKvNode(buf->data(), bs, kBtnodeRoot | kBtnodeLeaf, 0, spec.first,
                          xid, kObjPhysical | kObjTypeBtree, spec.second, none,
                          &info, 0, 1))
        throw std::runtime_error("빈 트리 작성 실패");
    }
  }
  {
    ApsbSuperblock a{};
    a.o.oid = L.apsb_oid;
    a.o.xid = xid;
    a.o.type = kObjVirtual | kObjTypeFs;
    a.magic = kApsbMagic;
    a.fs_index = fs_index;
    a.incompat_features = case_sensitive ? kApfsIncompatNormalizationInsensitive
                                         : kApfsIncompatCaseInsensitive;
    a.fs_flags = kApfsFsUnencrypted;
    a.features = 0x2;
    a.root_tree_type = kObjVirtual | kObjTypeBtree;
    a.extentref_tree_type = kObjPhysical | kObjTypeBtree;
    a.snap_meta_tree_type = kObjPhysical | kObjTypeBtree;
    a.omap_oid = L.vom_phys;
    a.root_tree_oid = L.fstree_oid;
    a.extentref_tree_oid = L.extref;
    a.snap_meta_tree_oid = L.snapmeta;
    a.next_obj_id = 16;
    a.next_doc_id = 3;
    a.fs_alloc_count = 5;
    a.last_mod_time = ts;
    a.unmount_time = ts;
    std::memcpy(a.vol_uuid, vol_uuid, 16);
    std::snprintf(reinterpret_cast<char*>(a.volname), sizeof a.volname, "%s",
                  volname.c_str());
    std::snprintf(reinterpret_cast<char*>(a.formatted_by.id), sizeof a.formatted_by.id,
                  "naru nxformat (0.1)");
    a.formatted_by.timestamp = ts;
    a.formatted_by.last_xid = xid;
    std::memcpy(apsb.data(), &a, sizeof a);
    SealAt(apsb);
  }
  return out;
}

bool PathLooksLikeDevice(const std::string& path) {
  if (path.rfind("\\\\.\\", 0) == 0 || path.rfind("//./", 0) == 0) return true;
#ifndef _WIN32
  struct stat st{};
  if (::stat(path.c_str(), &st) == 0 && (S_ISBLK(st.st_mode) || S_ISCHR(st.st_mode)))
    return true;
#endif
  return false;
}

FormatResult FormatContainer(FileDevice& dev, const std::string& path,
                             const FormatOptions& opt) {
  const uint32_t bs = opt.block_size;
  if (bs != 4096) throw std::runtime_error("블록 크기는 4096만 지원");
  if (!opt.allow_device && PathLooksLikeDevice(path))
    throw std::runtime_error(
        "raw 디바이스 포맷은 막혀 있습니다 — 이미지 파일에만 하세요 "
        "(fsck_apfs 채점 통과 전까지의 안전핀)");

  // base 를 줬는데 blocks 가 없으면 크기를 알 길이 없다 (dev.size() 는 파일 전체다).
  if (opt.base && !opt.blocks)
    throw std::runtime_error("파티션 안에 포맷하려면 blocks 도 함께 줘야 합니다");
  uint64_t blocks = opt.blocks ? opt.blocks : dev.size() / bs;
  if (blocks < 512) throw std::runtime_error("컨테이너가 너무 작습니다 (최소 512블록)");

  const RingLayout rl = ComputeRings(blocks, bs, opt.xp_desc_blocks, opt.xp_data_blocks,
                                    opt.fq_main_limit);
  const uint64_t kXpDescBlocks = rl.desc_blocks;
  const uint64_t kXpDataBase = kXpDescBase + kXpDescBlocks;
  const uint64_t kXpDataBlocks = rl.data_blocks;
  const uint64_t kIpBmBase = kXpDataBase + kXpDataBlocks;

  // ── 배치 계산 (FORMAT-PLAN.md 1절)
  const uint32_t blocks_per_chunk = bs * 8;                    // 32768
  const uint32_t chunks_per_cib = (bs - sizeof(ChunkInfoBlock)) / sizeof(ChunkInfo);
  const uint64_t chunk_count = (blocks + blocks_per_chunk - 1) / blocks_per_chunk;
  const uint64_t cib_count = (chunk_count + chunks_per_cib - 1) / chunks_per_cib;
  const uint64_t ip_block_count = 3 * (cib_count + chunk_count);
  const uint32_t ip_bm_size_in_blocks =
      static_cast<uint32_t>((ip_block_count + bs * 8 - 1) / (bs * 8));
  const uint32_t ip_bm_block_count = kIpBmTxMultiplier * ip_bm_size_in_blocks;
  const uint64_t ip_base = kIpBmBase + ip_bm_block_count;

  // spaceman_phys 가변부 오프셋 (4절). 한 블록을 넘으면 CAB 가 필요한데 초판은 거부.
  const uint32_t xid_off = 2520;
  const uint32_t bitmap_off = xid_off + static_cast<uint32_t>(align8(8 * ip_bm_size_in_blocks));
  const uint32_t free_next_off = bitmap_off + static_cast<uint32_t>(align8(2 * ip_bm_size_in_blocks));
  const uint32_t addr_offset = free_next_off + static_cast<uint32_t>(align8(2 * ip_bm_block_count));
  if (addr_offset + cib_count * 8 > bs)
    throw std::runtime_error("cib 주소 배열이 한 블록을 넘습니다 (CAB 미지원)");

  // ── 일반 영역: 구조 블록을 순서대로 배치 (7절)
  uint64_t p = ip_base + ip_block_count;
  const uint64_t p_com_tree = p++;   // 컨테이너 omap 트리 루트
  const uint64_t p_com_phys = p++;   // 컨테이너 omap_phys
  const uint64_t p_apsb = p++;       // APSB
  const uint64_t p_vom_tree = p++;   // 볼륨 omap 트리 루트
  const uint64_t p_vom_phys = p++;   // 볼륨 omap_phys
  const uint64_t p_fstree = p++;     // fs-tree 루트
  const uint64_t p_extref = p++;     // extentref 트리 루트 (물리)
  const uint64_t p_snapmeta = p++;   // snap_meta 트리 루트 (물리)
  // 봉인 볼륨은 두 장이 더 든다: 빈 fext 트리(물리)와 무결성 메타(가상).
  const uint64_t p_fext = opt.sealed ? p++ : 0;
  const uint64_t p_integ = opt.sealed ? p++ : 0;
  const uint64_t first_free = p;
  if (first_free >= blocks) throw std::runtime_error("컨테이너가 너무 작습니다");
  // ⚠️ 대용량 미지원(fail-closed): 메타데이터 영역 [0, first_free) 가 청크 하나(32768
  // 블록 ≈ 128MiB)를 넘으면 여러 청크에 걸친다. 그러면 청크 0 은 온전히 메타라
  // free_count=0 이어야 하고(비트맵 all-set), 경계 청크는 부분 비트맵이 필요한데
  // 초판 포맷터는 청크 0 용 비트맵 하나만 놓는다 — 그대로 두면 청크 0 의 free_count 가
  // 언더플로하고 경계 너머 메타 블록이 free 로 표시돼, 첫 쓰기가 슈퍼블록·omap 을 덮는다.
  // 실측 경계: first_free 는 ~700GiB 부근에서 32768 을 넘는다. 여러 청크에 걸치는
  // 비트맵·free_count 를 제대로 지을 때까지, 조용히 깨진 이미지를 만드느니 거부한다.
  // (읽기·쓰기는 이 크기의 애플제 컨테이너를 이미 다룬다 — 막는 건 포맷 생성뿐이다.)
  if (first_free > blocks_per_chunk)
    throw std::runtime_error(
        "메타데이터가 청크 하나를 넘는 대용량 컨테이너 포맷은 미지원 "
        "(~700GiB 이상). 이 크기의 기존 APFS 는 읽기·쓰기가 된다");

  // internal pool 안 배치: cib 들 + 청크 0 의 비트맵 (5절)
  if (cib_count + 1 > ip_block_count)
    throw std::runtime_error("internal pool 이 cib+비트맵을 못 담습니다");
  const uint64_t ip_cib0 = ip_base;                 // cib 는 앞에서부터
  const uint64_t ip_bitmap0 = ip_base + cib_count;  // 그 다음이 청크0 비트맵

  Blocks bl{bs, opt.base, {}};
  const uint64_t ts = 0x18c9eca63563ef83ULL;
  uint8_t seal_root_hash[32] = {};  // 봉인 볼륨: fs-tree 루트 블록의 SHA-256

  // ── fs-tree 루트 (가변 KV, 가상 오브젝트)
  {
    auto recs = BuildRootRecords(!opt.case_sensitive, opt.owner, opt.group, ts);
    BTreeInfo info{};
    info.fixed.flags = kBtreeKvNonaligned | kBtreeSequentialInsert;  // 0x42 실측
    info.fixed.node_size = bs;
    info.fixed.key_size = 0;  // 가변
    info.fixed.val_size = 0;
    uint32_t lk = 0, lv = 0;
    for (const auto& r : recs) {
      lk = std::max<uint32_t>(lk, static_cast<uint32_t>(r.key.size()));
      lv = std::max<uint32_t>(lv, static_cast<uint32_t>(r.val.size()));
    }
    info.longest_key = lk;
    info.longest_val = lv;
    uint16_t node_flags = kBtnodeRoot | kBtnodeLeaf;
    if (opt.sealed) {
      // 봉인 볼륨의 fs-tree 노드는 **obj_phys 가 통째로 0** 이다(NOHEADER) — 그래서
      // Fletcher 체크섬이 없고, 무결성은 블록 전체의 SHA-256 사슬이 대신한다.
      // 노드 플래그와 bt_flags 를 같이 세운다(실측: 0x0019 / 0x1c2).
      node_flags |= kBtnodeNoheader | kBtnodeHashed;
      info.fixed.flags |= kBtreeHashed | kBtreeNoheader;
    }
    auto& b = bl.At(p_fstree);
    if (!BuildVarKvNode(b.data(), bs, node_flags, 0, kOidFsTree,
                        kFormatXid, kObjVirtual | kObjTypeBtree, kObjTypeFsTree,
                        recs, &info, recs.size(), 1))
      throw std::runtime_error("fs-tree 루트 작성 실패");
    if (opt.sealed) {
      // BuildVarKvNode 는 헤더와 체크섬을 채운다 — NOHEADER 는 그 자리를 지운 것이
      // 정의다. 지운 **뒤에** 해시를 뜬다(해시 대상은 블록 4096 전체).
      std::memset(b.data(), 0, sizeof(ObjPhys));
      crypto::Sha256(b.data(), bs, seal_root_hash);
    }
  }

  // ── 볼륨 omap: 트리(엔트리 1: fs-tree oid → paddr) + omap_phys
  {
    // 봉인 볼륨은 무결성 메타도 가상 오브젝트라 엔트리가 둘이다(oid 오름차순).
    // ⚠️fs-tree 노드 엔트리에는 **NOHEADER 플래그**를 세워야 한다 — 안 그러면 macOS 가
    // 헤더 있는 오브젝트로 알고 체크섬을 검사해 볼륨을 통째로 기각한다.
    const uint32_t n = opt.sealed ? 2 : 1;
    std::vector<uint8_t> k(n * sizeof(OmapKey)), v(n * sizeof(OmapVal));
    OmapKey ok{kOidFsTree, kFormatXid};
    OmapVal ov{opt.sealed ? kOmapValNoheader : 0u, bs, p_fstree};
    std::memcpy(k.data(), &ok, sizeof ok);
    std::memcpy(v.data(), &ov, sizeof ov);
    if (opt.sealed) {
      OmapKey ik{kOidIntegrity, kFormatXid};
      OmapVal iv{0, bs, p_integ};
      std::memcpy(k.data() + sizeof(OmapKey), &ik, sizeof ik);
      std::memcpy(v.data() + sizeof(OmapVal), &iv, sizeof iv);
    }
    auto& b = bl.At(p_vom_tree);
    BuildFixedRoot(b, bs, p_vom_tree, kObjPhysical | kObjTypeBtree, kObjTypeOmap,
                   sizeof(OmapKey), sizeof(OmapVal),
                   kBtreePhysical | kBtreeSequentialInsert, k, v, n, 448);
  }
  {
    auto& b = bl.At(p_vom_phys);
    OmapPhys om{};
    om.o.oid = p_vom_phys;
    om.o.xid = kFormatXid;
    om.o.type = kObjPhysical | kObjTypeOmap;
    om.tree_type = kObjPhysical | kObjTypeBtree;
    om.snapshot_tree_type = kObjPhysical | kObjTypeBtree;
    om.tree_oid = p_vom_tree;
    std::memcpy(b.data(), &om, sizeof om);
    SealAt(b);
  }

  // ── extentref·snap_meta 트리 (빈, 물리 오브젝트라 oid == paddr)
  for (auto [paddr, sub] : {std::pair<uint64_t, uint32_t>{p_extref, kObjTypeExtentRefTree},
                            std::pair<uint64_t, uint32_t>{p_snapmeta, kObjTypeSnapMetaTree}}) {
    auto& b = bl.At(paddr);
    std::vector<LeafEditor::KV> none;
    BTreeInfo info{};
    info.fixed.flags = kBtreeKvNonaligned | kBtreePhysical | kBtreeSequentialInsert;  // 0x52
    info.fixed.node_size = bs;
    auto& bb = b;
    if (!BuildVarKvNode(bb.data(), bs, kBtnodeRoot | kBtnodeLeaf, 0, paddr,
                        kFormatXid, kObjPhysical | kObjTypeBtree, sub, none, &info,
                        0, 1))
      throw std::runtime_error("빈 트리 작성 실패");
  }

  // ── 봉인 볼륨: 빈 fext 트리(물리) + 무결성 메타(가상)
  if (opt.sealed) {
    {
      // 파일 익스텐트가 사는 자리. 봉인 볼륨은 fs-tree 대신 여기에 둔다.
      // 고정 KV 16/16 (키 {스트림 id, 논리 오프셋}, 값 {길이|플래그, 물리 블록}).
      auto& b = bl.At(p_fext);
      std::vector<uint8_t> none;
      BuildFixedRoot(b, bs, p_fext, kObjPhysical | kObjTypeBtree, kObjTypeFextTree,
                     16, 16, kBtreePhysical | kBtreeSequentialInsert, none, none,
                     0, 448);
    }
    {
      auto& b = bl.At(p_integ);
      IntegrityMetaPhys im{};
      im.o.oid = kOidIntegrity;
      im.o.xid = kFormatXid;
      im.o.type = kObjVirtual | kObjTypeIntegrityMeta;
      im.version = kIntegrityMetaVersion2;
      im.hash_type = kApfsHashSha256;
      im.root_hash_offset = sizeof(IntegrityMetaPhys);  // 구조체 바로 뒤 (실측 128)
      std::memcpy(b.data(), &im, sizeof im);
      std::memcpy(b.data() + im.root_hash_offset, seal_root_hash, 32);
      SealAt(b);
    }
  }

  // ── APSB (가상 오브젝트 — 컨테이너 omap 이 푼다)
  {
    auto& b = bl.At(p_apsb);
    ApsbSuperblock a{};
    a.o.oid = kOidApsb;
    a.o.xid = kFormatXid;
    a.o.type = kObjVirtual | kObjTypeFs;
    a.magic = kApsbMagic;
    a.fs_index = 0;
    // macOS 기본값과 짝을 맞춘다 — drec 키가 해시드인 것과 일치해야 한다
    a.incompat_features = opt.case_sensitive ? kApfsIncompatNormalizationInsensitive
                                             : kApfsIncompatCaseInsensitive;
    a.fs_flags = kApfsFsUnencrypted;
    a.features = 0x2;  // HARDLINK_MAP_RECORDS — newfs_apfs 기본값(실측)
    a.root_tree_type = kObjVirtual | kObjTypeBtree;
    a.extentref_tree_type = kObjPhysical | kObjTypeBtree;
    a.snap_meta_tree_type = kObjPhysical | kObjTypeBtree;
    a.omap_oid = p_vom_phys;
    a.root_tree_oid = kOidFsTree;
    a.extentref_tree_oid = p_extref;
    a.snap_meta_tree_oid = p_snapmeta;
    a.next_obj_id = 16;  // MIN_USER_INO
    a.next_doc_id = 3;   // MIN_DOC_ID — fsck 가 3 미만을 거부한다
    a.num_files = 0;
    a.num_directories = 0;
    // 볼륨이 쓰는 블록 수: APSB·omap_phys·omap 트리·fs-tree·extentref·snap_meta 중
    // 볼륨 소유 5개 (실측 flat.dmg 도 5). 봉인이면 fext·무결성 메타가 더 붙는다.
    a.fs_alloc_count = opt.sealed ? 7 : 5;
    if (opt.sealed) {
      a.incompat_features |= kApfsIncompatSealedVolume;
      a.integrity_meta_oid = kOidIntegrity;
      a.fext_tree_oid = p_fext;
      a.fext_tree_type = kObjPhysical | kObjTypeBtree;
    }
    a.last_mod_time = ts;
    a.unmount_time = ts;
    for (int i = 0; i < 16; i++) a.vol_uuid[i] = static_cast<uint8_t>(0x40 + i * 7);
    std::snprintf(reinterpret_cast<char*>(a.volname), sizeof a.volname, "%s",
                  opt.volname.c_str());
    std::snprintf(reinterpret_cast<char*>(a.formatted_by.id), sizeof a.formatted_by.id,
                  "naru nxformat (0.1)");
    a.formatted_by.timestamp = ts;
    a.formatted_by.last_xid = kFormatXid;
    std::memcpy(b.data(), &a, sizeof a);
    SealAt(b);
  }

  // ── 컨테이너 omap: 트리(엔트리 1: APSB oid → paddr) + omap_phys
  {
    std::vector<uint8_t> k(sizeof(OmapKey)), v(sizeof(OmapVal));
    OmapKey ok{kOidApsb, kFormatXid};
    OmapVal ov{0, bs, p_apsb};
    std::memcpy(k.data(), &ok, sizeof ok);
    std::memcpy(v.data(), &ov, sizeof ov);
    auto& b = bl.At(p_com_tree);
    BuildFixedRoot(b, bs, p_com_tree, kObjPhysical | kObjTypeBtree, kObjTypeOmap,
                   sizeof(OmapKey), sizeof(OmapVal),
                   kBtreePhysical | kBtreeSequentialInsert, k, v, 1, 448);
  }
  {
    auto& b = bl.At(p_com_phys);
    OmapPhys om{};
    om.o.oid = p_com_phys;
    om.o.xid = kFormatXid;
    om.o.type = kObjPhysical | kObjTypeOmap;
    om.flags = kOmapManuallyManaged;  // 컨테이너 omap 만 (볼륨은 0). 실측
    om.tree_type = kObjPhysical | kObjTypeBtree;
    om.snapshot_tree_type = kObjPhysical | kObjTypeBtree;
    om.tree_oid = p_com_tree;
    std::memcpy(b.data(), &om, sizeof om);
    SealAt(b);
  }

  // ── spaceman: 청크 0 비트맵 + cib + spaceman_phys (5절)
  // 메인 비트맵에서 0..first_free-1 을 사용중으로 칠한다.
  {
    auto& bm = bl.At(ip_bitmap0);
    const uint64_t chunk0_blocks = std::min<uint64_t>(blocks_per_chunk, blocks);
    for (uint64_t i = 0; i < first_free && i < chunk0_blocks; i++)
      bm[i >> 3] |= static_cast<uint8_t>(1u << (i & 7));
    // 비트맵은 raw — 체크섬 없음
  }
  {
    // 청크를 cib 들에 나눠 담는다. 마지막 cib 말고는 정확히 chunks_per_cib 개여야
    // 한다 — fsck: "cib N wrong number of chunks: X, expected 126".
    for (uint64_t k = 0; k < cib_count; k++) {
      auto& b = bl.At(ip_cib0 + k);
      const uint64_t first = k * chunks_per_cib;
      const uint32_t n = static_cast<uint32_t>(
          std::min<uint64_t>(chunks_per_cib, chunk_count - first));
      ChunkInfoBlock cibh{};
      cibh.o.oid = ip_cib0 + k;  // 물리 오브젝트 — oid == paddr
      cibh.o.xid = kFormatXid;
      cibh.o.type = kObjPhysical | kObjTypeSpacemanCib;
      cibh.index = static_cast<uint32_t>(k);
      cibh.chunk_info_count = n;
      std::memcpy(b.data(), &cibh, sizeof cibh);
      size_t off = sizeof(ChunkInfoBlock);
      for (uint32_t j = 0; j < n; j++) {
        const uint64_t ci = first + j;
        const uint64_t start = ci * blocks_per_chunk;
        const uint32_t cnt =
            static_cast<uint32_t>(std::min<uint64_t>(blocks_per_chunk, blocks - start));
        ChunkInfo c{};
        c.xid = kFormatXid;
        c.addr = start;
        c.block_count = cnt;
        if (ci == 0) {
          c.free_count = static_cast<uint32_t>(cnt - first_free);
          c.bitmap_addr = ip_bitmap0;
        } else {
          // 통째로 빈 청크는 비트맵을 안 가진다 (APFS 가 허용하는 형태)
          c.free_count = cnt;
          c.bitmap_addr = 0;
        }
        std::memcpy(b.data() + off, &c, sizeof c);
        off += sizeof c;
      }
      SealAt(b);
    }
  }

  // 프리큐 둘 (빈 단일 리프, 임페멀)
  const uint64_t p_fq_ip = kXpDataBase + 2, p_fq_main = kXpDataBase + 3;
  for (auto [slot, oid] : {std::pair<uint64_t, uint64_t>{p_fq_ip, kOidFqIp},
                           std::pair<uint64_t, uint64_t>{p_fq_main, kOidFqMain}}) {
    auto& b = bl.At(slot);
    std::vector<uint8_t> none;
    BuildFixedRoot(b, bs, oid, kObjEphemeral | kObjTypeBtree,
                   kObjTypeSpacemanFreeQueue, 16, 8,
                   kBtreeEphemeral | kBtreeAllowGhosts | kBtreeSequentialInsert,
                   none, none, 0, 576);
  }

  // spaceman_phys (임페멀 — 데이터 링 슬롯 0)
  const uint64_t p_sm = kXpDataBase + 0;
  {
    auto& b = bl.At(p_sm);
    SpacemanPhys sm{};
    sm.o.oid = kOidSpaceman;
    sm.o.xid = kFormatXid;
    sm.o.type = kObjEphemeral | kObjTypeSpaceman;
    sm.block_size = bs;
    sm.blocks_per_chunk = blocks_per_chunk;
    sm.chunks_per_cib = chunks_per_cib;
    // CAB 를 안 써도 값은 채워야 한다 (fsck: "cibs per cab 0 is inconsistent")
    sm.cibs_per_cab = static_cast<uint32_t>((bs - sizeof(ChunkInfoBlock)) / 8);
    sm.flags = 0x1;  // SM_FLAG_VERSIONED (실측)
    sm.dev[kSdMain].block_count = blocks;
    sm.dev[kSdMain].chunk_count = chunk_count;
    sm.dev[kSdMain].cib_count = static_cast<uint32_t>(cib_count);
    sm.dev[kSdMain].cab_count = 0;
    sm.dev[kSdMain].free_count = blocks - first_free;
    sm.dev[kSdMain].addr_offset = addr_offset;
    // tier2 는 안 쓰지만 오프셋은 main 배열 바로 뒤를 가리킨다 (실측)
    sm.dev[kSdMain + 1].addr_offset = addr_offset + static_cast<uint32_t>(cib_count * 8);
    sm.ip_bm_tx_multiplier = kIpBmTxMultiplier;
    sm.ip_block_count = ip_block_count;
    sm.ip_bm_size_in_blocks = ip_bm_size_in_blocks;
    sm.ip_bm_block_count = ip_bm_block_count;
    sm.ip_bm_base = kIpBmBase;
    sm.ip_base = ip_base;
    // node_limit: 둘 다 컨테이너 크기를 따라간다. **macOS 드라이버가 자기 값으로
    // 계산해 정확히 대조하고, 1 만 달라도 볼륨을 안 띄운다** — fq[MAIN] 에서 이미
    // 겪은 그대로다(ComputeRings 주석). fq[IP] 도 같았다:
    //   64GB 를 1(옛 상수)로 쓰면 → attach failed - 마운트 가능한 파일 시스템 없음
    //   같은 64GB 를 3으로 쓰면   → 마운트된다
    //   32GB 를 3으로 쓰면        → 다시 거부 (애플 값은 1)
    // fsck_apfs 는 세 경우 모두 통과한다. 즉 **fsck 로는 못 잡는 자리**다.
    //
    // 규칙은 애플이 포맷한 컨테이너 12개(48MB~512GB)를 재서 맞췄다 — 전 지점 일치:
    //   ceil(ip_block_count / 1136), 단 2 는 3 으로 올린다
    // 1136 = 142 × 8 이고 142 는 fq 노드 하나에 들어가는 레코드 수다(fq[MAIN] 과
    // 같은 상수). 실측점: ip 777→1 · 1551→3 · 2325→3 · 2880→3 · 3099→3 ·
    // 6195→6 · 12387→11. **2 는 애플 값에 없다** — 리프가 둘이면 루트가 한 겹 더
    // 붙어 노드가 3개가 되기 때문으로, fq[MAIN] 과 같은 성질이다.
    uint64_t ip_nl = (ip_block_count + kFqIpBlocksPerNode - 1) / kFqIpBlocksPerNode;
    if (ip_nl < 1) ip_nl = 1;
    if (ip_nl == 2) ip_nl = 3;
    sm.fq[0].tree_oid = kOidFqIp;
    sm.fq[0].tree_node_limit = static_cast<uint16_t>(ip_nl);
    sm.fq[1].tree_oid = kOidFqMain;
    sm.fq[1].tree_node_limit = rl.fq_main_limit;
    sm.ip_bm_free_head = 1;  // 슬롯 0 을 현재로 쓰므로 자유 목록은 1 부터
    sm.ip_bm_free_tail = static_cast<uint16_t>(ip_bm_block_count - 1);
    sm.ip_bm_xid_offset = xid_off;
    sm.ip_bitmap_offset = bitmap_off;
    sm.ip_bm_free_next_offset = free_next_off;
    sm.version = 1;
    // struct_size 는 sm_datazone 까지 포함한 가변부 시작점이다 (실측 2520)
    sm.struct_size = xid_off;
    std::memcpy(b.data(), &sm, sizeof sm);

    // 가변부: xid[] · cur_blocks[] · free_next[] · cib 주소[]
    uint64_t x = kFormatXid;
    std::memcpy(b.data() + xid_off, &x, 8);
    uint16_t cur = 0;  // IP 비트맵 링의 현재 슬롯
    std::memcpy(b.data() + bitmap_off, &cur, 2);
    for (uint32_t i = 0; i < ip_bm_block_count; i++) {
      // 0 은 사용중, 나머지는 i → i+1 로 잇고 마지막은 끝(0xFFFF)
      uint16_t nxt = (i == 0) ? 0xFFFF
                              : (i + 1 < ip_bm_block_count ? static_cast<uint16_t>(i + 1)
                                                           : 0xFFFF);
      std::memcpy(b.data() + free_next_off + i * 2, &nxt, 2);
    }
    for (uint64_t k = 0; k < cib_count; k++) {
      uint64_t cib_addr = ip_cib0 + k;
      std::memcpy(b.data() + addr_offset + k * 8, &cib_addr, 8);
    }
    SealAt(b);
  }

  // IP 비트맵 링 슬롯 0 — 풀 안에서 cib·비트맵이 쓰는 자리를 사용중으로
  {
    auto& b = bl.At(kIpBmBase);
    for (uint64_t i = 0; i < cib_count + 1; i++)
      b[i >> 3] |= static_cast<uint8_t>(1u << (i & 7));
  }

  // reaper (임페멀, 데이터 링 슬롯 1) — 빈 것으로 충분하다
  const uint64_t p_reaper = kXpDataBase + 1;
  {
    auto& b = bl.At(p_reaper);
    NxReaperPhys rp{};
    rp.o.oid = kOidReaper;
    rp.o.xid = kFormatXid;
    rp.o.type = kObjEphemeral | kObjTypeNxReaper;
    rp.next_reap_id = 1;  // completed(0) < next_reap 여야 한다
    rp.completed_id = 0;
    rp.flags = 1;  // NR_BHM_FLAG (실측)
    rp.state_buffer_size = static_cast<uint32_t>(bs - sizeof(NxReaperPhys));
    std::memcpy(b.data(), &rp, sizeof rp);
    SealAt(b);
  }

  // ── 체크포인트 맵 (디스크립터 링 슬롯 0) — 임페멀 4개를 가리킨다
  const uint64_t p_cpmap = kXpDescBase + 0, p_nxsb = kXpDescBase + 1;
  {
    auto& b = bl.At(p_cpmap);
    CheckpointMapPhys mh{};
    mh.o.oid = p_cpmap;  // 물리: oid == paddr
    mh.o.xid = kFormatXid;
    mh.o.type = kObjPhysical | kObjTypeCheckpointMap;
    mh.flags = 0x1;  // CHECKPOINT_MAP_LAST
    mh.count = 4;
    std::memcpy(b.data(), &mh, sizeof mh);
    const struct {
      uint32_t type, subtype;
      uint64_t oid, paddr;
    } ent[4] = {
        {kObjEphemeral | kObjTypeSpaceman, 0, kOidSpaceman, p_sm},
        {kObjEphemeral | kObjTypeNxReaper, 0, kOidReaper, p_reaper},
        {kObjEphemeral | kObjTypeBtree, kObjTypeSpacemanFreeQueue, kOidFqIp, p_fq_ip},
        {kObjEphemeral | kObjTypeBtree, kObjTypeSpacemanFreeQueue, kOidFqMain, p_fq_main},
    };
    size_t off = sizeof(CheckpointMapPhys);
    for (const auto& e : ent) {
      CheckpointMapping m{};
      m.type = e.type;
      m.subtype = e.subtype;
      m.size = bs;
      m.oid = e.oid;
      m.paddr = e.paddr;
      std::memcpy(b.data() + off, &m, sizeof m);
      off += sizeof m;
    }
    SealAt(b);
  }

  // ── NX 슈퍼블록 (디스크립터 링 슬롯 1) + 블록 0 앵커
  std::vector<uint8_t> nxb(bs, 0);
  {
    NxSuperblock n{};
    n.o.oid = 1;  // NX 슈퍼블록의 oid 는 1 (OID_NX_SUPERBLOCK)
    n.o.xid = kFormatXid;
    n.o.type = kObjEphemeral | kObjTypeNxSuperblock;
    n.magic = kNxMagic;
    n.block_size = bs;
    n.block_count = blocks;
    n.incompat_features = 0x2;  // VERSION2
    for (int i = 0; i < 16; i++) n.uuid[i] = static_cast<uint8_t>(0x10 + i * 5);
    n.next_oid = kNextOid;
    n.next_xid = kFormatXid + 1;
    n.xp_desc_blocks = static_cast<uint32_t>(kXpDescBlocks);
    n.xp_data_blocks = static_cast<uint32_t>(kXpDataBlocks);
    n.xp_desc_base = kXpDescBase;
    n.xp_data_base = kXpDataBase;
    n.xp_desc_next = 2;
    n.xp_data_next = 4;
    n.xp_desc_index = 0;
    n.xp_desc_len = 2;
    n.xp_data_index = 0;
    n.xp_data_len = 4;
    n.spaceman_oid = kOidSpaceman;
    n.omap_oid = p_com_phys;
    n.reaper_oid = kOidReaper;
    n.max_file_systems = rl.max_fs;
    n.fs_oid[0] = kOidApsb;
    // (최소블록수 3 << 32) | (fs당 구조체수 4 << 16) | 버전 1 — 실측 flat.dmg
    n.ephemeral_info[0] =
        (uint64_t{rl.eph_min} << 32) | (uint64_t{4} << 16) | 1;
    std::memcpy(nxb.data(), &n, sizeof n);
    SealAt(nxb);
  }
  bl.At(p_nxsb) = nxb;
  bl.At(0) = nxb;  // 앵커 사본

  // ── 여기까지 예외가 없었으면 한꺼번에 쓴다
  bl.Flush(dev);
  dev.Sync();

  FormatResult r;
  r.blocks = blocks;
  r.ip_base = ip_base;
  r.ip_block_count = ip_block_count;
  r.first_free = first_free;
  return r;
}

}  // namespace apfs
