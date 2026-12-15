#pragma once
#include <bit>
#include <cstddef>
#include <cstdint>

// APFS 온디스크 구조 (리틀엔디언, 패킹).
// 정본: Apple File System Reference. 필드 오프셋은 static_assert로 고정한다.

static_assert(std::endian::native == std::endian::little,
              "리틀엔디언 호스트 가정 (x86/ARM 맥·윈도우 전부 해당)");

namespace apfs {

#pragma pack(push, 1)

struct ObjPhys {
  uint64_t cksum;    // Fletcher64 — 블록의 8바이트 이후 전체를 덮는다
  uint64_t oid;
  uint64_t xid;
  uint32_t type;     // 하위 16비트 타입, 상위 16비트 플래그
  uint32_t subtype;
};
static_assert(sizeof(ObjPhys) == 32);

constexpr uint32_t kObjTypeMask       = 0x0000ffff;
// obj_type 상위 비트 = 저장 방식. 물리는 oid 가 곧 블록 주소, 가상은 omap 으로 푼다.
constexpr uint32_t kObjStorageMask    = 0xc0000000;
constexpr uint32_t kObjVirtual        = 0x00000000;
constexpr uint32_t kObjEphemeral      = 0x80000000;
constexpr uint32_t kObjPhysical       = 0x40000000;
constexpr uint32_t kObjTypeFlagsMask  = 0xffff0000;

constexpr uint32_t kObjTypeNxSuperblock  = 0x0001;
constexpr uint32_t kObjTypeBtree         = 0x0002;
constexpr uint32_t kObjTypeBtreeNode     = 0x0003;
constexpr uint32_t kObjTypeSpaceman      = 0x0005;
constexpr uint32_t kObjTypeOmap          = 0x000b;
constexpr uint32_t kObjTypeCheckpointMap = 0x000c;
constexpr uint32_t kObjTypeFs            = 0x000d;  // 볼륨 슈퍼블록(APSB)
constexpr uint32_t kObjTypeOmapSnapshot  = 0x0013;  // omap 스냅샷 트리
constexpr uint32_t kObjTypeSpacemanCib   = 0x0007;  // spaceman 청크정보 블록
constexpr uint32_t kObjTypeNxReaper      = 0x0011;
// 봉인 볼륨(SSV) 전용 오브젝트 둘 (실측: 게스트의 봉인 System 볼륨).
constexpr uint32_t kObjTypeIntegrityMeta = 0x001e;  // 가상 — 루트 해시 앵커
constexpr uint32_t kObjTypeFextTree      = 0x001f;  // 물리 B-트리 서브타입 (파일 익스텐트)
// B-트리 서브타입
constexpr uint32_t kObjTypeFsTree            = 0x000e;
constexpr uint32_t kObjTypeExtentRefTree     = 0x000f;
constexpr uint32_t kObjTypeSnapMetaTree      = 0x0010;
constexpr uint32_t kObjTypeSpacemanFreeQueue = 0x0009;  // 실측(flat.dmg cpmap) — 0x19 아님
// 물리 익스텐트 목록 트리. 체크포인트 영역이 **조각났을 때**(nx_xp_desc_blocks 최상위
// 비트) `nx_xp_desc_base` 가 이 트리의 oid 다. 키 8바이트 = 영역 안 논리 블록 번호,
// 값 16바이트 = prange{물리 주소, 블록 수}. 애플 검증기(newfs_apfs 의
// `nx_metadata_fragmented_sanity_check`)를 읽어 확정했다 (2026-08-19).
constexpr uint32_t kObjTypeExtentListTree = 0x000a;

// btree_info.bt_fixed.bt_flags — 실측으로 확정한 값들
constexpr uint32_t kBtreeUint64Keys      = 0x01;
constexpr uint32_t kBtreeSequentialInsert= 0x02;
constexpr uint32_t kBtreeAllowGhosts     = 0x04;
constexpr uint32_t kBtreeEphemeral       = 0x08;
constexpr uint32_t kBtreePhysical        = 0x10;
constexpr uint32_t kBtreeNonpersistent   = 0x20;
constexpr uint32_t kBtreeKvNonaligned    = 0x40;
// 봉인 볼륨의 fs-tree 는 이 둘이 더 선다 (실측: 보통 볼륨 0x42 → 봉인 0x1c2).
constexpr uint32_t kBtreeHashed          = 0x080;  // 논리프 값에 자식 해시가 붙는다
constexpr uint32_t kBtreeNoheader        = 0x100;  // 노드에 obj_phys 가 없다

struct PRange {
  int64_t  start_paddr;
  uint64_t block_count;
};
static_assert(sizeof(PRange) == 16);

constexpr uint32_t kNxMagic = 0x4253584e;  // 'NXSB'
constexpr uint64_t kNxIncompatVersion1 = 0x1;
constexpr uint64_t kNxIncompatVersion2 = 0x2;
constexpr uint64_t kNxIncompatFusion = 0x100;
// Fusion 주소는 **장치 선택자**를 달고 다닌다. 켜져 있으면 tier2(느린 쪽)이고 남은
// 비트가 그 장치 안에서의 블록 번호다. 두 장을 이어 붙인 선형 주소가 **아니다** —
// 두 장치가 각자 0번 블록부터 센다.
//
// ⚠️ **애플의 상수는 바이트 주소용이다** (`FUSION_TIER2_DEVICE_BYTE_ADDR`, 1<<62).
// 디스크에 실제로 적히는 `paddr_t` 는 **블록** 주소라 그걸 블록 크기로 나눈 값이
// 표시자가 된다 — 4096 바이트 블록에서는 1<<50 이다. 1<<62 를 블록 주소에 그대로
// 대면 트리·xattr 은 멀쩡히 읽히고 **파일 데이터만** 안 읽혀서 오진하기 딱 좋다
// (2026-08-18 실측: 실제 주소가 0x00040000002a594d 였다).
constexpr uint64_t kFusionTier2ByteAddr = 1ull << 62;
constexpr uint64_t FusionTier2Flag(uint32_t block_size) {
  return kFusionTier2ByteAddr / block_size;
}
constexpr uint64_t kNxSupportedIncompat = kNxIncompatVersion2;
constexpr int kNxMaxFileSystems = 100;
constexpr int kNxNumCounters    = 32;
constexpr int kNxEphInfoCount   = 4;

struct NxSuperblock {
  ObjPhys  o;                          //    0
  uint32_t magic;                      //   32
  uint32_t block_size;                 //   36
  uint64_t block_count;                //   40
  uint64_t features;                   //   48
  uint64_t readonly_compat_features;   //   56
  uint64_t incompat_features;          //   64
  uint8_t  uuid[16];                   //   72
  uint64_t next_oid;                   //   88
  uint64_t next_xid;                   //   96
  uint32_t xp_desc_blocks;             //  104  최상위 비트 = 트리형(비연속) 영역
  uint32_t xp_data_blocks;             //  108
  int64_t  xp_desc_base;               //  112
  int64_t  xp_data_base;               //  120
  uint32_t xp_desc_next;               //  128
  uint32_t xp_data_next;               //  132
  uint32_t xp_desc_index;              //  136
  uint32_t xp_desc_len;                //  140
  uint32_t xp_data_index;              //  144
  uint32_t xp_data_len;                //  148
  uint64_t spaceman_oid;               //  152
  uint64_t omap_oid;                   //  160
  uint64_t reaper_oid;                 //  168
  uint32_t test_type;                  //  176
  uint32_t max_file_systems;           //  180
  uint64_t fs_oid[kNxMaxFileSystems];  //  184
  uint64_t counters[kNxNumCounters];   //  984
  PRange   blocked_out_prange;         // 1240
  uint64_t evict_mapping_tree_oid;     // 1256
  uint64_t flags;                      // 1264
  int64_t  efi_jumpstart;              // 1272
  uint8_t  fusion_uuid[16];            // 1280
  PRange   keylocker;                  // 1296
  uint64_t ephemeral_info[kNxEphInfoCount];  // 1312
  uint64_t test_oid;                   // 1344
  uint64_t fusion_mt_oid;              // 1352
  uint64_t fusion_wbc_oid;             // 1360
  PRange   fusion_wbc;                 // 1368
  uint64_t newest_mounted_version;     // 1384
  PRange   mkb_locker;                 // 1392
};                                     // 1408
static_assert(offsetof(NxSuperblock, magic) == 32);
static_assert(offsetof(NxSuperblock, block_size) == 36);
static_assert(offsetof(NxSuperblock, block_count) == 40);
static_assert(offsetof(NxSuperblock, uuid) == 72);
static_assert(offsetof(NxSuperblock, next_xid) == 96);
static_assert(offsetof(NxSuperblock, xp_desc_blocks) == 104);
static_assert(offsetof(NxSuperblock, xp_desc_base) == 112);
static_assert(offsetof(NxSuperblock, spaceman_oid) == 152);
static_assert(offsetof(NxSuperblock, omap_oid) == 160);
static_assert(offsetof(NxSuperblock, max_file_systems) == 180);
static_assert(offsetof(NxSuperblock, fs_oid) == 184);
static_assert(offsetof(NxSuperblock, counters) == 984);
static_assert(offsetof(NxSuperblock, flags) == 1264);
static_assert(sizeof(NxSuperblock) == 1408);

// 체크포인트 맵 블록 — 임페멀 오브젝트(oid → 체크포인트 데이터 영역 내 paddr) 매핑
struct CheckpointMapping {
  uint32_t type;
  uint32_t subtype;
  uint32_t size;
  uint32_t pad;
  uint64_t fs_oid;
  uint64_t oid;
  uint64_t paddr;
};
static_assert(sizeof(CheckpointMapping) == 40);

struct CheckpointMapPhys {
  ObjPhys  o;
  uint32_t flags;   // 0x1 = 이 체크포인트의 마지막 맵 블록
  uint32_t count;
  // CheckpointMapping map[count] 가 뒤따른다
};
static_assert(sizeof(CheckpointMapPhys) == 40);

// ---------- B-트리 ----------

struct NLoc {
  uint16_t off;
  uint16_t len;
};
static_assert(sizeof(NLoc) == 4);

constexpr uint16_t kBtoffInvalid = 0xffff;

constexpr uint16_t kBtnodeRoot        = 0x0001;
constexpr uint16_t kBtnodeLeaf        = 0x0002;
constexpr uint16_t kBtnodeFixedKvSize = 0x0004;
constexpr uint16_t kBtnodeNoheader    = 0x0008;
constexpr uint16_t kBtnodeHashed      = 0x0010;

struct BTNodePhys {
  ObjPhys  o;              //  0
  uint16_t flags;          // 32
  uint16_t level;          // 34  0 = 리프
  uint32_t nkeys;          // 36
  NLoc     table_space;    // 40  btn_data(56) 기준 상대 오프셋
  NLoc     free_space;     // 44
  NLoc     key_free_list;  // 48
  NLoc     val_free_list;  // 52
};                         // 이후 56부터 btn_data
static_assert(sizeof(BTNodePhys) == 56);

struct KVOff {
  uint16_t k;
  uint16_t v;
};
struct KVLoc {
  NLoc k;
  NLoc v;
};

struct BTreeInfoFixed {
  uint32_t flags;
  uint32_t node_size;
  uint32_t key_size;
  uint32_t val_size;
};
struct BTreeInfo {
  BTreeInfoFixed fixed;
  uint32_t longest_key;
  uint32_t longest_val;
  uint64_t key_count;
  uint64_t node_count;
};  // ROOT 노드 맨 끝 40바이트
static_assert(sizeof(BTreeInfo) == 40);

// ---------- 오브젝트맵 ----------

struct OmapPhys {
  ObjPhys  o;                   //  0
  uint32_t flags;               // 32
  uint32_t snap_count;          // 36
  uint32_t tree_type;           // 40
  uint32_t snapshot_tree_type;  // 44
  uint64_t tree_oid;            // 48  물리 트리 — 루트 노드의 paddr
  uint64_t snapshot_tree_oid;   // 56
  uint64_t most_recent_snap;    // 64
  uint64_t pending_revert_min;  // 72
  uint64_t pending_revert_max;  // 80
};
static_assert(sizeof(OmapPhys) == 88);

struct OmapKey {
  uint64_t oid;
  uint64_t xid;
};
struct OmapVal {
  uint32_t flags;
  uint32_t size;
  uint64_t paddr;
};
struct OmapSnapshot {
  uint32_t flags;
  uint32_t pad;
  uint64_t oid;
};
static_assert(sizeof(OmapSnapshot) == 16);
constexpr uint32_t kOmapManuallyManaged = 0x1;
constexpr uint32_t kOmapValDeleted = 0x1;
// **암호화 볼륨의 fs-tree 노드 매핑엔 이 플래그가 서 있다** (enc.dmg 실측: 전 항목 0x4).
// 안 세우면 macOS 가 그 노드를 복호 없이 읽어 체크섬 실패 → 체크포인트째 기각하고
// 옛것으로 폴백한다 — "우리 리더론 보이는데 macOS 는 무시"의 정체. 컨테이너 omap 은 0.
constexpr uint32_t kOmapValEncrypted = 0x4;
// **헤더 없는 오브젝트**. 봉인 볼륨의 fs-tree 노드는 obj_phys 가 통째로 0이라
// 체크섬 검사가 불가능한데, macOS 는 이 플래그를 보고 그걸 안다. 빠뜨리면 체크섬이
// 안 맞는 노드로 취급돼 볼륨이 통째로 기각된다 — 암호화 볼륨의 0x4 와 같은 부류의
// 함정이다(실측: 게스트 봉인 볼륨의 fs-tree 노드 47,419개 전부 0x8, 무결성 메타는 0).
constexpr uint32_t kOmapValNoheader  = 0x8;

// ---------- 볼륨 슈퍼블록 (APSB) ----------

constexpr uint32_t kApsbMagic = 0x42535041;  // 'APSB'

// 볼륨 incompat 비트
constexpr uint64_t kApfsIncompatCaseInsensitive          = 0x01;
constexpr uint64_t kApfsIncompatDataLessSnapshots        = 0x02;
constexpr uint64_t kApfsIncompatEncRolled                = 0x04;
constexpr uint64_t kApfsIncompatNormalizationInsensitive = 0x08;
constexpr uint64_t kApfsIncompatIncompleteRestore        = 0x10;
constexpr uint64_t kApfsIncompatSealedVolume             = 0x20;
// 아래 넷은 애플이 공개한 스펙(Apple File System Reference)에 없다. 오늘 macOS(26)의
// fsck_apfs 에 비트를 하나씩 세워 물어 확정했다 (2026-08-19). 정의된 비트는 0~9(0x3FF).
constexpr uint64_t kApfsIncompatPfk                      = 0x40;   // per-file key 트리
constexpr uint64_t kApfsIncompatUnnamed80                = 0x80;   // 이름 미상
constexpr uint64_t kApfsIncompatSecondaryFsroot          = 0x100;  // 두 번째 fs 루트 트리
// **POSIX 규격 디렉터리 nlink**. `newfs_apfs -x` 가 이 볼륨을 만든다.
// 보통 APFS 는 디렉터리 nlink 를 `2 + 자식 수` 로 주는데(POSIX 아님), 이 볼륨은
// `2 + 하위디렉터리 수` 로 준다. 두 볼륨의 모든 디렉터리에서 실측 확인했다.
// 저장 자리는 JInodeVal 오프셋 84 (스펙의 `uncompressed_size`) 이고 값은 **하위
// 디렉터리 수**다 — 쓰기 경로가 이걸 유지한다(`ops.cpp` 의 `ChildCountOp`).
constexpr uint64_t kApfsIncompatDirNlinkConformance      = 0x200;
constexpr uint64_t kApfsKnownIncompat = 0x3FF;  // 애플이 오늘 정의한 전부
constexpr uint64_t kApfsSupportedIncompat =
    kApfsIncompatCaseInsensitive | kApfsIncompatEncRolled |
    kApfsIncompatNormalizationInsensitive | kApfsIncompatSealedVolume |
    kApfsIncompatDirNlinkConformance;

// **읽기 전용 호환 비트(readonly_compat)**: 형식이 정한 뜻은 "이 비트를 모르면 읽기
// 전용으로는 붙어도 되고, 쓰기만 하지 마라" 다. 그래서 모른다고 읽기까지 막으면
// 규격보다 엄격한 것이다 — 우리는 **모르는 비트가 있으면 읽기만 연다**.
// 우리가 뜻을 아는 비트는 아직 없다(그래서 0). 오늘 macOS(26)가 정의한 비트는
// 1·2·3·5(0x2E) 다 — fsck_apfs 에 비트를 하나씩 세워 물어 확인했다(2026-08-19).
constexpr uint64_t kApfsSupportedRoCompat = 0;
// 볼륨 fs_flags 비트
constexpr uint64_t kApfsFsUnencrypted = 0x01;
// 스펙이 `APFS_FS_RESERVED_100` 이라 부르던 자리. **PFK 비트**다 — incompat 0x40 과
// 짝이고 둘이 어긋나면 fsck 가 `PFK bit inconsistent` 로 잡는다 (실측 확정).
constexpr uint64_t kApfsFsPfk          = 0x100;

// nx_reaper_phys — 삭제 대기 오브젝트 정리 큐. 빈 볼륨에선 비어 있다.
struct NxReaperPhys {
  ObjPhys  o;
  uint64_t next_reap_id;
  uint64_t completed_id;   // fsck: completed < next_reap 여야 한다
  uint64_t head, tail;
  uint32_t flags;          // 1 = NR_BHM_FLAG (실측)
  uint32_t rlcount, type, size;
  uint64_t fs_oid, oid, xid;
  uint32_t nrle_flags;
  uint32_t state_buffer_size;
};
static_assert(sizeof(NxReaperPhys) == 112);

struct ApfsModifiedBy {
  uint8_t  id[32];
  uint64_t timestamp;
  uint64_t last_xid;
};
static_assert(sizeof(ApfsModifiedBy) == 48);

struct WrappedMetaCryptoState {
  uint16_t major_version;
  uint16_t minor_version;
  uint32_t cpflags;
  uint32_t persistent_class;
  uint32_t key_os_version;
  uint16_t key_revision;
  uint16_t unused;
};
static_assert(sizeof(WrappedMetaCryptoState) == 20);

struct ApsbSuperblock {
  ObjPhys  o;                        //    0
  uint32_t magic;                    //   32
  uint32_t fs_index;                 //   36
  uint64_t features;                 //   40
  uint64_t readonly_compat_features; //   48
  uint64_t incompat_features;        //   56
  uint64_t unmount_time;             //   64
  uint64_t fs_reserve_block_count;   //   72
  uint64_t fs_quota_block_count;     //   80
  uint64_t fs_alloc_count;           //   88
  WrappedMetaCryptoState meta_crypto;//   96
  uint32_t root_tree_type;           //  116
  uint32_t extentref_tree_type;      //  120
  uint32_t snap_meta_tree_type;      //  124
  uint64_t omap_oid;                 //  128  물리 oid (블록 주소)
  uint64_t root_tree_oid;            //  136  가상 oid — 볼륨 omap으로 해석
  uint64_t extentref_tree_oid;       //  144
  uint64_t snap_meta_tree_oid;       //  152
  uint64_t revert_to_xid;            //  160
  uint64_t revert_to_sblock_oid;     //  168
  uint64_t next_obj_id;              //  176
  uint64_t num_files;                //  184
  uint64_t num_directories;          //  192
  uint64_t num_symlinks;             //  200
  uint64_t num_other_fsobjects;      //  208
  uint64_t num_snapshots;            //  216
  uint64_t total_blocks_alloced;     //  224
  uint64_t total_blocks_freed;       //  232
  uint8_t  vol_uuid[16];             //  240
  uint64_t last_mod_time;            //  256
  uint64_t fs_flags;                 //  264
  ApfsModifiedBy formatted_by;       //  272
  ApfsModifiedBy modified_by[8];     //  320
  uint8_t  volname[256];             //  704
  uint32_t next_doc_id;              //  960
  uint16_t role;                     //  964  APFS_VOL_ROLE_*
  uint16_t reserved;                 //  966
  uint64_t root_to_xid;              //  968
  uint64_t er_state_oid;             //  976
  uint64_t cloneinfo_id_epoch;       //  984
  uint64_t cloneinfo_xid;            //  992
  uint64_t snap_meta_ext_oid;        // 1000
  uint8_t  volume_group_id[16];      // 1008
  // 봉인(sealed) 볼륨 (실측 2026-08-19, 게스트 15.6.1 System 볼륨):
  uint64_t integrity_meta_oid;       // 1024  가상 oid — 볼륨 omap 으로
  uint64_t fext_tree_oid;            // 1032  **물리 주소** — 파일 익스텐트가 여기 산다
  uint32_t fext_tree_type;           // 1040
  // 스펙이 `reserved_type`·`reserved_oid` 라 부르던 두 자리는 **PFK 트리**다.
  // incompat 0x40 이 서면 fsck 가 이 둘을 요구한다 (타입 0x40000002 = 물리 B-트리).
  uint32_t pfkur_tree_type;          // 1044  (스펙의 reserved_type)
  uint64_t pfkur_tree_oid;           // 1048  (스펙의 reserved_oid)
  uint8_t  unknown_1056[40];         // 1056  아직 뜻을 모르는 자리
  // 스펙 이후에 붙은 자리. incompat 0x100(secondary fsroot)이 서면 fsck 가 요구한다.
  uint64_t sec_root_tree_oid;        // 1096
  uint32_t sec_root_tree_type;       // 1104
  uint32_t unknown_1108;             // 1108
};                                   // 1112
static_assert(offsetof(ApsbSuperblock, magic) == 32);
static_assert(offsetof(ApsbSuperblock, incompat_features) == 56);
static_assert(offsetof(ApsbSuperblock, omap_oid) == 128);
static_assert(offsetof(ApsbSuperblock, root_tree_oid) == 136);
static_assert(offsetof(ApsbSuperblock, num_files) == 184);
static_assert(offsetof(ApsbSuperblock, vol_uuid) == 240);
static_assert(offsetof(ApsbSuperblock, fs_flags) == 264);
static_assert(offsetof(ApsbSuperblock, volname) == 704);
static_assert(offsetof(ApsbSuperblock, integrity_meta_oid) == 1024);
static_assert(offsetof(ApsbSuperblock, fext_tree_oid) == 1032);
static_assert(offsetof(ApsbSuperblock, pfkur_tree_type) == 1044);
static_assert(offsetof(ApsbSuperblock, pfkur_tree_oid) == 1048);
static_assert(offsetof(ApsbSuperblock, sec_root_tree_oid) == 1096);
static_assert(offsetof(ApsbSuperblock, sec_root_tree_type) == 1104);
static_assert(sizeof(ApsbSuperblock) == 1112);

// ---------- 파일시스템 레코드 (fs-tree) ----------

constexpr uint64_t kJObjIdMask = 0x0fffffffffffffffULL;
constexpr int      kJObjTypeShift = 60;

enum JType : uint8_t {
  kJTypeSnapMetadata = 1,
  kJTypeExtent       = 2,
  kJTypeInode        = 3,
  kJTypeXattr        = 4,
  kJTypeSiblingLink  = 5,
  kJTypeDstreamId    = 6,
  kJTypeCryptoState  = 7,
  kJTypeFileExtent   = 8,
  kJTypeDirRec       = 9,
  kJTypeDirStats     = 10,
  kJTypeSnapName     = 11,
  kJTypeSiblingMap   = 12,
  kJTypeFileInfo     = 13,
};

// 봉인 볼륨의 무결성 메타데이터. 해시 사슬의 **앵커**(fs-tree 루트 해시)가 여기 있다.
// 오프셋은 게스트의 봉인 볼륨에서 실측했다: version=2 · flags=0 · hash_type=1(SHA-256) ·
// root_hash_offset=128 (= 이 구조체 바로 뒤). broken_xid 는 봉인이 깨진 xid 표시다(0).
struct IntegrityMetaPhys {
  ObjPhys  o;                 //   0
  uint32_t version;           //  32
  uint32_t flags;             //  36
  uint32_t hash_type;         //  40  1 = SHA-256
  uint32_t root_hash_offset;  //  44  블록 안에서 루트 해시가 시작하는 자리
  uint64_t broken_xid;        //  48
  uint64_t reserved[9];       //  56
};                            // 128, 뒤에 루트 해시
static_assert(sizeof(IntegrityMetaPhys) == 128);
constexpr uint32_t kIntegrityMetaVersion2 = 2;
constexpr uint32_t kApfsHashSha256        = 1;

// ── 봉인 볼륨의 파일 데이터 해시 (FILE_INFO) ────────────────────────────────────
// 2026-08-20 실측(게스트 macOS 15.6.1 의 봉인 System 볼륨, 레코드 1,224,124개 전량):
//
//   키 = {obj_id = **데이터 스트림 id** | type 13, uint64 info_and_lba}
//        상위 8비트 = 종류(1 = 데이터 해시), 하위 56비트 = **파일 안 논리 바이트 오프셋**
//   값 = {uint16 hashed_len(4KiB 블록 수), uint8 hash_size(32), uint8 hash[32]}
//
//   해시 대상은 **논리 내용**이다 — decmpfs 압축 파일이면 푼 뒤의 바이트다(레코드가
//   압축 스트림 크기가 아니라 푼 크기까지 뻗는 것으로 확인). 조각은 16 KiB 고정이고
//   마지막 조각은 **블록 경계까지 0으로 채워** 해시한다.
//   hashed_len = min(4, ceil((논리크기 - 오프셋) / 4096)) — 전량에서 위반 0.
//
//   레코드를 갖는 파일도 규칙이 딱 떨어진다(같은 볼륨 전수 조사):
//     · 일반 파일(내용 있음)          → private_id 로 있음   (127,129개)
//     · 압축 + 리소스 포크 스트림     → 그 스트림 id 로 있음 (101,797개)
//     · **인라인 압축**·빈 파일       → 없음 — 내용이 xattr(=메타데이터 트리) 안이라
//       노드 해시 사슬이 이미 덮는다
//
//   채점자: `apfs_checkseal` 이 이 해시를 검사한다. 데이터 블록 한 바이트를 뒤집으면
//   `validate_hash_of_record:202: Hash mismatch for 4096 bytes at offset 0 in
//    data stream <id>` 라고 문다 (실측).
constexpr uint64_t kFileInfoLbaMask   = 0x00ffffffffffffffull;
constexpr int      kFileInfoTypeShift = 56;
constexpr uint8_t  kFileInfoDataHash  = 1;
constexpr uint64_t kSealedHashChunk   = 16384;  // 16 KiB = 4블록
constexpr uint8_t  kSealedHashSize    = 32;     // SHA-256
struct JFileDataHashVal {
  uint16_t hashed_len;  // 4KiB 블록 수 (1~4)
  uint8_t  hash_size;   // 32
};                      // 뒤에 hash[hash_size]
static_assert(sizeof(JFileDataHashVal) == 3);  // 팩됨 — 해시는 오프셋 3부터
constexpr size_t kFileDataHashOff = 3;         // 값 안에서 해시가 시작하는 자리

constexpr uint64_t kRootDirInode = 2;  // 볼륨 루트 디렉터리의 fsoid

struct JKey {
  uint64_t obj_id_and_type;
};

struct JInodeVal {
  uint64_t parent_id;                 //  0
  uint64_t private_id;                //  8  데이터 스트림 id (file_extent 키가 이걸 쓴다)
  uint64_t create_time;               // 16  ns since epoch
  uint64_t mod_time;                  // 24
  uint64_t change_time;               // 32
  uint64_t access_time;               // 40
  uint64_t internal_flags;            // 48
  int32_t  nchildren_or_nlink;        // 56
  uint32_t default_protection_class;  // 60
  uint32_t write_generation_counter;  // 64
  uint32_t bsd_flags;                 // 68
  uint32_t owner;                     // 72
  uint32_t group;                     // 76
  uint16_t mode;                      // 80
  uint16_t pad1;                      // 82
  // 84. 스펙 이름은 `uncompressed_size` 지만 **디렉터리에서는 dir_nlink 자리**다:
  // 규격 볼륨(incompat 0x200)이면 하위 디렉터리 수가 여기 들어가고 fsck_apfs 가
  // 검사한다(`dir_nlink of inode object ... does not match expected value`).
  // 보통 볼륨의 디렉터리는 0 이다. 둘 다 2026-08-20 실측.
  uint64_t uncompressed_size;         // 84
};                                    // 92, 뒤에 xfields
static_assert(sizeof(JInodeVal) == 92);

constexpr uint32_t kBsdFlagCompressed = 0x20;  // UF_COMPRESSED
constexpr uint64_t kInodeIsSparse = 0x200;     // internal_flags: 스파스 파일
// 리소스 포크가 있나/없나 — **둘 중 하나만** 켜져 있어야 한다(실측: 평범한 파일은
// 0x8000, macOS 가 압축을 푼 뒤 빈 리소스 포크가 남은 파일은 0x4000).
constexpr uint64_t kInodeHasRsrcFork = 0x4000;
constexpr uint64_t kInodeNoRsrcFork  = 0x8000;
// 압축 파일이 원본 크기를 따로 들고 있다는 표시. 압축을 풀면 macOS 가 이걸 끈다(실측).
constexpr uint64_t kInodeHasUncompressedSize = 0x40000;
// internal_flags: 지금 클론 상태인가. 부분 쓰기로 스트림 공유를 끊으면 macOS 는
// 이 비트를 끄고 WAS_EVER_CLONED(0x400)는 남긴다(실측).
constexpr uint64_t kInodeWasCloned = 0x10;

// 확장 필드 (inode/drec 값 꼬리)
struct XfBlob {
  uint16_t num_exts;
  uint16_t used_data;
};
struct XField {
  uint8_t  type;
  uint8_t  flags;
  uint16_t size;
};
constexpr uint8_t kInoExtTypeName    = 4;
constexpr uint8_t kInoExtTypeDstream = 8;
// 구멍(pbn=0 익스텐트)의 **바이트 합**. macOS 는 이걸로 `st_blocks` 를 낸다
// (실측: alloced_size − 이 값 = 실제 잡은 바이트). 없으면 `du`·`ls -s` 가 스파스
// 파일을 통째 크기로 세어 macOS 와 답이 갈린다. 구멍이 없으면 필드 자체가 없다.
constexpr uint8_t kInoExtTypeSparseBytes = 13;
constexpr uint8_t kInoExtFlagSparseBytes = 0x28;  // 실측

struct JDstream {
  uint64_t size;                 // 논리 크기 (바이트)
  uint64_t alloced_size;
  uint64_t default_crypto_id;
  uint64_t total_bytes_written;
  uint64_t total_bytes_read;
};
static_assert(sizeof(JDstream) == 40);

struct JDrecVal {
  uint64_t file_id;
  uint64_t date_added;
  uint16_t flags;  // 하위 4비트 = DT 타입
};                 // 18, 뒤에 xfields
static_assert(sizeof(JDrecVal) == 18);

constexpr uint16_t kDrecTypeMask = 0x000f;
constexpr uint16_t kDtDir = 4, kDtReg = 8, kDtLnk = 10;

struct JFileExtentVal {
  uint64_t len_and_flags;   // 하위 56비트 = 길이 (바이트)
  uint64_t phys_block_num;  // 0이면 구멍 취급
  uint64_t crypto_id;
};
static_assert(sizeof(JFileExtentVal) == 24);
constexpr uint64_t kFileExtentLenMask = 0x00ffffffffffffffULL;
// 암호화 볼륨의 file_extent (enc.dmg 실측): len_and_flags 상위 8비트에 플래그 0x01
// (crypto_id 가 곧 트윅), crypto_id = 익스텐트 시작 물리 블록. 즉 트윅 = paddr.
constexpr uint64_t kFextFlagCryptoIdIsTweak = 0x01ULL << 56;
// dstream default_crypto_id: 소프트웨어 암호화 예약 ID (별도 크립토 레코드 불필요).
constexpr uint64_t kCryptoSwId = 4;

// extentref(물리 익스텐트) 값의 len_and_kind: 하위 60비트=블록 수, 상위 4비트=kind.
// 디스크에 유효한 kind는 Apple 규약상 NEW=1, UPDATE=2다. ANY/DEAD/
// UPDATE_REFCNT는 검색·메모리 내부용이라 디스크에서 만나면 거부한다.
constexpr uint64_t kPhysExtLenMask = 0x0fffffffffffffffULL;
constexpr int      kPhysExtKindShift = 60;
constexpr uint64_t kObjKindNew = 1;
constexpr uint64_t kObjKindUpdate = 2;

// ---------- 공간 관리자 (spaceman) ----------

struct SpacemanFreeQueue {
  uint64_t count;
  uint64_t tree_oid;
  uint64_t oldest_xid;
  uint16_t tree_node_limit;
  uint16_t pad16;
  uint32_t pad32;
  uint64_t reserved;
};
static_assert(sizeof(SpacemanFreeQueue) == 40);

struct SpacemanDevice {
  uint64_t block_count;
  uint64_t chunk_count;
  uint32_t cib_count;
  uint32_t cab_count;
  uint64_t free_count;
  uint32_t addr_offset;  // spaceman 블록 내 cib/cab 주소 배열 오프셋
  uint32_t reserved;
  uint64_t reserved2;
};
static_assert(sizeof(SpacemanDevice) == 48);

constexpr int kSdMain = 0;
constexpr int kSdTier2 = 1;  // Fusion 의 느린 장치. 비Fusion 컨테이너에선 전부 0이다
constexpr int kSfqIp = 0;    // internal pool 프리큐
constexpr int kSfqMain = 1;  // 메인 디바이스 프리큐
constexpr int kSfqTier2 = 2; // Fusion tier2 디바이스 프리큐 (비Fusion 이면 안 쓴다)
constexpr int kSdCount = 2;
constexpr int kSfqCount = 3;

struct SpacemanPhys {
  ObjPhys  o;                       //   0
  uint32_t block_size;              //  32
  uint32_t blocks_per_chunk;        //  36
  uint32_t chunks_per_cib;          //  40
  uint32_t cibs_per_cab;            //  44
  SpacemanDevice dev[kSdCount];     //  48  (main=48, tier2=96)
  uint32_t flags;                   // 144
  uint32_t ip_bm_tx_multiplier;     // 148
  uint64_t ip_block_count;          // 152
  uint32_t ip_bm_size_in_blocks;    // 160
  uint32_t ip_bm_block_count;       // 164
  int64_t  ip_bm_base;              // 168
  int64_t  ip_base;                 // 176
  uint64_t fs_reserve_block_count;  // 184
  uint64_t fs_reserve_alloc_count;  // 192
  SpacemanFreeQueue fq[kSfqCount];  // 200 (3*40=120 → 320)
  uint16_t ip_bm_free_head;         // 320
  uint16_t ip_bm_free_tail;         // 322
  uint32_t ip_bm_xid_offset;        // 324
  uint32_t ip_bitmap_offset;        // 328
  uint32_t ip_bm_free_next_offset;  // 332
  uint32_t version;                 // 336
  uint32_t struct_size;             // 340
  // 이후 sm_datazone — M3에선 안 씀
};
static_assert(offsetof(SpacemanPhys, block_size) == 32);
static_assert(offsetof(SpacemanPhys, dev) == 48);
static_assert(offsetof(SpacemanPhys, flags) == 144);
static_assert(offsetof(SpacemanPhys, fq) == 200);
static_assert(offsetof(SpacemanPhys, version) == 336);
static_assert(offsetof(SpacemanPhys, struct_size) == 340);

struct ChunkInfo {
  uint64_t xid;
  uint64_t addr;         // 청크 첫 블록의 paddr
  uint32_t block_count;  // 청크 블록 수
  uint32_t free_count;   // 여유 블록 수
  int64_t  bitmap_addr;  // 이 청크 할당 비트맵 블록 (0 = 비트맵 없음)
};
static_assert(sizeof(ChunkInfo) == 32);

struct ChunkInfoBlock {
  ObjPhys  o;
  uint32_t index;
  uint32_t chunk_info_count;
  // ChunkInfo chunk_info[] 가 뒤따른다
};
static_assert(sizeof(ChunkInfoBlock) == 40);

// 볼륨 역할 (APSB.role). Catalina 이후 시스템은 SYSTEM 과 DATA 를 한 컨테이너에 두고
// `/usr/share/firmlinks` 로 이어 붙인다. 값은 diskutil 이 그대로 보고한다(실측).
constexpr uint16_t kVolRoleNone     = 0x0000;
constexpr uint16_t kVolRoleSystem   = 0x0001;
constexpr uint16_t kVolRoleUser     = 0x0002;
constexpr uint16_t kVolRoleRecovery = 0x0004;
constexpr uint16_t kVolRoleVm       = 0x0008;
constexpr uint16_t kVolRolePreboot  = 0x0010;
constexpr uint16_t kVolRoleInstaller= 0x0020;
constexpr uint16_t kVolRoleData     = 0x0040;
constexpr uint16_t kVolRoleBaseband = 0x0080;

constexpr uint16_t kXattrDataStream   = 0x1;
constexpr uint16_t kXattrDataEmbedded = 0x2;
// 파일시스템이 소유하는 속성 — 심볼릭 링크 대상이 이 비트를 단다(실측: flags=0x6).
constexpr uint16_t kXattrFileSystemOwned = 0x4;
// 스펙에 없는 비트. macOS 는 **보통 사용자 속성**을 데이터 스트림으로 저장할 때
// 0x11 을 쓰고, `com.apple.ResourceFork` 만 0x01 로 쓴다(실측 2026-08-19, macOS 26).
// 읽기는 커널이 둘 다 받는다 — 0x11 을 0x01 로 바꿔 놓은 이미지를 그대로 읽었다.
// 그래도 쓸 때는 macOS 가 쓰는 값을 그대로 쓴다(같은 파일이 두 형태로 갈리지 않게).
constexpr uint16_t kXattrStreamUser = 0x10;
// 리소스 포크 속성 이름. macOS 는 이 이름만 **크기와 무관하게 언제나** 데이터
// 스트림으로 저장하고(100바이트도, 0바이트도), extentref 소유자를 스트림 id 가
// 아니라 **파일 inode** 로 적는다. decmpfs 타입 4·8·12·14 의 몸통이 여기 들어간다.
inline constexpr char kXattrResourceForkName[] = "com.apple.ResourceFork";
// 심볼릭 링크 대상이 담기는 속성 이름과, drec 확장필드의 sibling id 타입.
constexpr uint8_t kDrecExtTypeSiblingId = 1;

// ---------- 스냅샷 ----------
// snap_meta 트리(APSB.snap_meta_tree_oid)에 두 종류가 들어간다:
//   · SNAP_METADATA: 키의 obj_id = 스냅샷 xid, 값이 아래 구조 + 뒤에 이름
//   · SNAP_NAME:     키에 이름, 값은 xid 하나 (이름→xid 역방향 색인)
// 스냅샷 읽기의 핵심: APFS omap 은 (oid, xid) → paddr 이고 스냅샷이 옛 매핑을 살려
// 두므로, **그 스냅샷 xid 를 상한으로 조회하면** 그 시점의 트리가 그대로 나온다.
struct JSnapMetadataVal {
  uint64_t extentref_tree_oid;
  uint64_t sblock_oid;      // 그 시점 볼륨 슈퍼블록(APSB) 사본
  uint64_t create_time;
  uint64_t change_time;
  uint64_t inum;
  uint32_t extentref_tree_type;
  uint32_t flags;
  uint16_t name_len;        // NUL 포함, 뒤에 이름이 이어진다
};
static_assert(sizeof(JSnapMetadataVal) == 50);

#pragma pack(pop)

}  // namespace apfs
