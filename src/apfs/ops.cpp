#include "apfs/ops.h"

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cinttypes>
#include <cstdio>
#include <cstring>
#include <functional>
#include <map>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <system_error>
#include <vector>

#include "apfs/btree.h"
#include "apfs/btree_edit.h"
#include "apfs/decmpfs.h"
#include "apfs/extentref_lifecycle.h"
#include "apfs/fletcher.h"
#include "apfs/fstree_write.h"
#include "apfs/gpt.h"
#include "apfs/keybag.h"
#include "apfs/omap_write.h"
#include "apfs/snapshot_verify.h"
#include "apfs/spaceman.h"
#include "apfs/uniname.h"
#include "apfs/volume.h"
#include "ng_clock.h"

namespace apfs {

static uint64_t NowNs() { return ng::NowNanos(); }

static uint32_t Crc32c(const uint8_t* d, size_t n) {
  uint32_t c = 0xFFFFFFFFu;
  for (size_t i = 0; i < n; i++) {
    c ^= d[i];
    for (int j = 0; j < 8; j++)
      c = (c >> 1) ^ (0x82F63B78u & static_cast<uint32_t>(-static_cast<int>(c & 1)));
  }
  return c;
}
// drec 키의 이름 해시. **대소문자 무시 볼륨(incompat 0x1)은 소문자로 접어서 해시한다** —
// macOS가 만든 "UPPER.TXT"/"MiXeD.bin" 의 키를 떠서 확정했다(소문자 해시와 일치).
// 안 접으면 목록엔 보이는데 **macOS가 이름으로 못 여는 파일**이 만들어진다(실측).
// 우리가 만드는 이름은 ASCII 전용이라 ASCII 접기로 충분하다.
uint32_t NameHash(const std::string& raw, bool fold_case) {
  // **NFD 로 정규화한 코드포인트**를 UTF-32 LE 로 늘어놓고 crc32c (실측 확정).
  // 예전엔 UTF-8 바이트를 그대로 코드포인트 취급했는데 ASCII에서만 우연히 맞았다.
  const auto cps = uniname::Normalize(raw, fold_case);
  std::vector<uint8_t> u;
  u.reserve(cps.size() * 4);
  for (uint32_t c : cps) {
    u.push_back(static_cast<uint8_t>(c));
    u.push_back(static_cast<uint8_t>(c >> 8));
    u.push_back(static_cast<uint8_t>(c >> 16));
    u.push_back(static_cast<uint8_t>(c >> 24));
  }
  return Crc32c(u.data(), u.size()) & 0x3FFFFFu;
}

// fs-tree 키 정렬: obj_id ASC → type ASC → (file_extent) logical ASC /
// (hashed drec) name_len_and_hash ASC / (xattr) 이름 ASC.
//
// **xattr 은 이름으로 정렬한다 — 길이가 아니다.** 꼬리를 memcmp 로 넘기면 키의 다음
// 바이트가 `name_len`(uint16 LE)이라 사실상 길이순이 되는데, macOS 가 만든 트리를 떠
// 보면 `aaa · b · com.apple.provenance · mmmm · zz` 로 **이름순**이었다(길이순이면
// `b · zz · aaa · mmmm · …`). 읽기만 할 땐 안 드러나던 차이고, 삽입을 시작하면 순서가
// 어긋난 트리가 된다. NUL 까지 넣어 비교하므로 "ab" < "abc" 도 맞는다.
static bool FsKeyLess(const std::vector<uint8_t>& a, const std::vector<uint8_t>& b) {
  uint64_t ao, bo;
  std::memcpy(&ao, a.data(), 8);
  std::memcpy(&bo, b.data(), 8);
  uint64_t ai = ao & kJObjIdMask, bi = bo & kJObjIdMask;
  if (ai != bi) return ai < bi;
  uint8_t at = ao >> kJObjTypeShift, bt = bo >> kJObjTypeShift;
  if (at != bt) return at < bt;
  if (at == kJTypeFileExtent && a.size() >= 16 && b.size() >= 16) {
    uint64_t al, bl;
    std::memcpy(&al, a.data() + 8, 8);
    std::memcpy(&bl, b.data() + 8, 8);
    return al < bl;
  }
  // 봉인 볼륨의 파일 데이터 해시(FILE_INFO) 키의 꼬리는 `info_and_lba`(uint64)다.
  // **수로** 정렬된다 — 아래 기본 가지의 memcmp 로 두면 리틀엔디언이라 16384 가
  // 65536 보다 크게 나와 삽입 순서가 어긋난다(실측 볼륨은 수 순서였다).
  if (at == kJTypeFileInfo && a.size() >= 16 && b.size() >= 16) {
    uint64_t ai2, bi2;
    std::memcpy(&ai2, a.data() + 8, 8);
    std::memcpy(&bi2, b.data() + 8, 8);
    return ai2 < bi2;
  }
  if (at == kJTypeDirRec && a.size() >= 12 && b.size() >= 12) {
    uint32_t ah, bh;
    std::memcpy(&ah, a.data() + 8, 4);
    std::memcpy(&bh, b.data() + 8, 4);
    if (ah != bh) return ah < bh;
  }
  // sibling_link 키의 꼬리는 sibling_id(uint64 LE)다. 한 아이노드의 하드링크 이름들이
  // 이 값으로만 갈리는데, 아래 memcmp 는 리틀엔디언 최하위 바이트부터 봐서 sibling_id
  // 가 256 경계를 넘으면 순서가 뒤집힌다(250 → FA 00.., 300 → 2C 01.. 라 300 이 앞으로
  // 간다). FileExtent·FileInfo 와 같은 부류 — **수로** 정렬해야 한다.
  if (at == kJTypeSiblingLink && a.size() >= 16 && b.size() >= 16) {
    uint64_t asid, bsid;
    std::memcpy(&asid, a.data() + 8, 8);
    std::memcpy(&bsid, b.data() + 8, 8);
    return asid < bsid;
  }
  // xattr 과 snap_name 은 둘 다 obj_id(8) + name_len(2) + 이름 꼴이고 **이름 순**이다.
  // 꼬리를 memcmp 로 넘기면 다음 바이트가 name_len(uint16 LE)이라 길이순이 된다 —
  // snap_name 은 obj_id 가 전부 ~0 이라 이름으로만 갈려 이 차이가 그대로 드러난다.
  if ((at == kJTypeXattr || at == kJTypeSnapName) && a.size() > 10 && b.size() > 10) {
    const size_t an = a.size() - 10, bn = b.size() - 10;
    const int c = std::memcmp(a.data() + 10, b.data() + 10, std::min(an, bn));
    if (c) return c < 0;
    return an < bn;
  }
  size_t n = std::min(a.size(), b.size());
  int cmp = std::memcmp(a.data(), b.data(), n);
  if (cmp) return cmp < 0;
  return a.size() < b.size();
}

// fs-tree(가상 오브젝트) 편집기는 어디서나 같은 재료로 만들어진다 — oid 를 omap 으로
// 푸는 리졸버, FsKeyLess, 커밋될 xid, physical=false, 그리고 암호화 볼륨이면 메타
// 블록 암/복호 훅 한 쌍. 열 곳에서 이름만 바꿔 그대로 베끼고 있었다.
// **v 는 편집기보다 오래 살아야 한다** — 호출자가 Apply 까지 v 를 잡고 있다.
static FsTreeEditor MakeFsTreeEditor(Container& c, Volume& v, uint64_t new_xid) {
  return FsTreeEditor(
      c,
      [&v](uint64_t oid) {
        auto p = v.ResolveVirtual(oid);
        if (!p) throw std::runtime_error("fs-tree 노드 oid 해석 실패");
        return *p;
      },
      FsKeyLess, new_xid, /*physical=*/false,
      v.has_vek() ? FsTreeEditor::Crypt(
                        [&v](int64_t p, uint8_t* b) { v.EncryptMetaBlock(p, b); })
                  : FsTreeEditor::Crypt{},
      v.has_vek() ? FsTreeEditor::Crypt(
                        [&v](int64_t p, uint8_t* b) { v.DecryptMetaBlock(p, b); })
                  : FsTreeEditor::Crypt{});
}

// 봉인 볼륨(SSV)이면 편집기에 봉인 모드를 건다 — 노드를 NOHEADER+HASHED 로 쓰고
// 부모 값에 자식 해시를 채운다. 옛 xid 는 봉인 노드 헤더가 0 이라 omap 에서 가져온다.
// (평문 볼륨이면 아무것도 안 한다. 여섯 곳이 이 블록을 그대로 베끼고 있었다.)
static void SealIfNeeded(FsTreeEditor& ed, Volume& v) {
  if (!v.sealed()) return;
  ed.SetSealed(v.sb().root_tree_oid, [&v](uint64_t oid) {
    auto xid = v.VirtualXid(oid);
    if (!xid) throw std::runtime_error("봉인 노드의 옛 omap 매핑을 못 찾음");
    return *xid;
  });
}

// (선언은 ops.h)

static uint8_t KeyType(const std::vector<uint8_t>& k) {
  uint64_t v;
  std::memcpy(&v, k.data(), 8);
  return static_cast<uint8_t>(v >> kJObjTypeShift);
}

// 부모 밑에서 **이름이 일치하는** drec 하나만 고르는 술어.
// file_id 로 고르면 안 된다 — 하드링크는 같은 file_id 를 가리키는 별개의 drec 이라
// 형제 링크까지 함께 지워진다(fsck 의 directory valence 검사가 실제로 잡아냈다).
// 볼륨을 열고, 암호화 볼륨이면 password 로 VEK 를 풀어 주입한다.
// 이걸 통과하면 LoadTree 와 트리 편집이 암호화 볼륨에서도 그대로 돌아간다.
//
// **암호화 볼륨 쓰기가 오래 막혀 있던 이유 (2026-08-11 규명·해결)**: macOS 가 우리
// 체크포인트를 통째로 무시하고 옛것에서 이어쓰던 원인은 **볼륨 omap 값의 암호화
// 플래그(kOmapValEncrypted=0x4) 누락**이었다. macOS 는 이 플래그를 보고 fs-tree 노드의
// 복호 여부를 정하므로, 없으면 평문으로 읽어 체크섬 실패 → 체크포인트째 기각·폴백.
// 우리 리더는 플래그와 무관하게 무조건 복호해서 "우리 눈엔 보이는데 macOS 는 무시"라는
// 착시가 났다. 컨테이너 층은 무죄임을 nxwrite fullcheckpoint(볼륨 무접촉 커밋 +
// next_oid 마커 생존 여부)로 먼저 갈라 확정했다. 범인 지목은 nxwrite omapdump —
// 진짜 enc.dmg 의 볼륨 omap 전 항목이 flags=0x4 였다(컨테이너 omap 은 0).
// 내용 파일은 추가로: 데이터 블록 XTS(트윅=paddr), file_extent 에 IS_TWEAK 플래그 +
// crypto_id=시작 블록, dstream default_crypto_id=4(CRYPTO_SW_ID). 검증은
// tests/enc-write-check.sh — **fsck 는 암호화 이미지를 못 보므로("crypto I/O mode")
// 네이티브 마운트 왕복이 유일한 채점자**다 (언락은 diskutil apfs unlockVolume).
static void OpenVolumeFwd(Container& c, const CheckpointInfo& cp, Volume& v,
                          const std::string& password);

// 트랜잭션 문맥을 연다. 마운트가 상주 볼륨을 줬으면 그걸 빌려 쓰고(LoadTree 생략 —
// 쓰기 비용의 95%였다), 아니면 여기서 새로 연다(CLI 경로는 그대로).
// 기본 경로는 snapshot-bearing container 전체를 막는다. 현재 역사 보존이 연결된
// WriteRange/ReplaceFile/TruncateFile/Create/Rename/SetAttrs/Remove만
// Open(true)와 operation preflight를 쓴다. Create는 빈 파일·빈 디렉터리,
// Remove는 unlink·rmdir을 함께 다룬다.
//
// 왜 위험한가 (둘 다 조용히 스냅샷을 파괴한다):
//   ① 스냅샷은 **omap 의 옛 매핑**(oid, xid<=스냅샷xid)→paddr 로 그 시점 fs-tree 를
//      푼다. 우리 omap 편집기는 노드를 CoW 하며 **옛 매핑을 지운다** — 지우는 순간
//      스냅샷은 자기 트리를 못 찾는다.
//   ② 우리는 CoW 로 밀려난 옛 노드·데이터 블록을 그 트랜잭션에서 **반납**한다.
//      스냅샷이 아직 그 블록을 보고 있으므로 재할당되면 내용이 덮인다.
//
// 그래서 허용된 연산은 메인 프리큐, 옛 OMAP 매핑, 필요한 extentref delta와 세 단계
// 내구성 장벽을 모두 통과한다. 나머지 연산은 이 기본 가드에서 계속 fail-closed다.
static std::vector<uint64_t> SnapshotXidsForVolume(
    Container& c, const CheckpointInfo& cp, uint32_t fs_index) {
  Volume volume(c, cp.sb, fs_index);
  const auto snapshots = volume.ListSnapshots();
  if (volume.sb().num_snapshots != snapshots.size())
    throw std::runtime_error("APSB snapshot 수와 snap-meta 레코드 수 불일치");
  std::vector<uint64_t> xids;
  xids.reserve(snapshots.size());
  for (const auto& snapshot : snapshots) xids.push_back(snapshot.xid);
  return xids;
}

static uint64_t OldestSnapshotXid(Container& c, const CheckpointInfo& cp) {
  uint64_t oldest = 0;
  for (uint32_t i = 0; i < kNxMaxFileSystems; i++) {
    if (!cp.sb.fs_oid[i]) continue;
    const auto xids = SnapshotXidsForVolume(c, cp, i);
    if (!xids.empty() && (!oldest || xids.front() < oldest))
      oldest = xids.front();
  }
  return oldest;
}

static void ValidateOmapSnapshotPolicy(Container& c, const CheckpointInfo& cp,
                                       const Volume& volume) {
  std::vector<uint8_t> block(c.block_size());
  c.ReadBlock(static_cast<int64_t>(volume.sb().omap_oid), block.data());
  OmapPhys volume_omap{};
  std::memcpy(&volume_omap, block.data(), sizeof volume_omap);
  if (volume_omap.flags & kOmapManuallyManaged)
    throw std::runtime_error("volume OMAP에 MANUALLY_MANAGED flag가 있음");

  c.ReadBlock(static_cast<int64_t>(cp.sb.omap_oid), block.data());
  OmapPhys container_omap{};
  std::memcpy(&container_omap, block.data(), sizeof container_omap);
  if (!(container_omap.flags & kOmapManuallyManaged))
    throw std::runtime_error("container OMAP에 MANUALLY_MANAGED flag가 없음");
}

bool ContainerHasSnapshots(Container& c, const CheckpointInfo& cp) {
  for (uint32_t i = 0; i < kNxMaxFileSystems; i++) {
    if (!cp.sb.fs_oid[i]) continue;
    if (!SnapshotXidsForVolume(c, cp, i).empty()) return true;
  }
  return false;
}

void RefuseSnapshotBearingContainer(Container& c, const CheckpointInfo& cp) {
  if (!ContainerHasSnapshots(c, cp)) return;
  throw std::system_error(
      ENOTSUP, std::generic_category(),
      "snapshot이 있는 APFS 컨테이너의 쓰기는 역사 보존 완성 전까지 미지원");
}

// 트리형(비연속) 체크포인트 영역은 **읽기만** 한다. 체크포인트 링 재작성이
// `xp_desc_base` 를 주소로 쓰는데 트리형에서는 그게 트리의 oid 라, 열어 두면
// 엉뚱한 블록을 덮는다. **쓰기의 맨 앞에서** 막는다 — 커밋 직전에 막으면 이미
// 데이터 블록을 써 놓은 뒤라 "거부했는데 이미지가 바뀐" 상태가 된다.
void RefuseFragmentedCheckpointRings(const CheckpointInfo& cp) {
  if ((cp.sb.xp_desc_blocks & 0x80000000u) ||
      (cp.sb.xp_data_blocks & 0x80000000u))
    throw std::system_error(
        ENOTSUP, std::generic_category(),
        "트리형(비연속) 체크포인트 영역의 쓰기는 미지원 — 읽기만 한다");
}

void PreflightSnapshotMutation(Container& c, const CheckpointInfo& cp,
                               Spaceman& sm,
                               const SnapshotMutationPreflight* request) {
  const uint64_t oldest = OldestSnapshotXid(c, cp);
  if (!oldest) return;
  if (!request)
    throw std::system_error(
        ENOTSUP, std::generic_category(),
        "snapshot mutation에 operation별 exact first-write preflight가 없음");
  switch (request->operation) {
    case SnapshotMutationPreflight::Operation::kCreate:
    case SnapshotMutationPreflight::Operation::kWrite:
    case SnapshotMutationPreflight::Operation::kReplace:
    case SnapshotMutationPreflight::Operation::kTruncate:
    case SnapshotMutationPreflight::Operation::kAttrs:
    case SnapshotMutationPreflight::Operation::kRename:
    case SnapshotMutationPreflight::Operation::kRemove:
      break;
    case SnapshotMutationPreflight::Operation::kCloneBreak:
    case SnapshotMutationPreflight::Operation::kEncrypted:
    default:
      throw std::system_error(
          ENOTSUP, std::generic_category(),
          "snapshot mutation operation is not admitted");
  }
  sm.SetOldestSnapshotXid(oldest);
  // This is only the pre-mutation shape/layout check. The exact reservation is
  // made by CommitFsTreePlan after every staged Free has produced pending runs.
  sm.PreflightMainFq(0);
  (void)PreflightCheckpointFull(c, cp);
}

static void SetContainerSnapshotHorizon(Container& c, const CheckpointInfo& cp,
                                        Spaceman& sm) {
  uint64_t oldest = 0;
  for (uint32_t i = 0; i < kNxMaxFileSystems; i++) {
    if (!cp.sb.fs_oid[i]) continue;
    const auto xids = SnapshotXidsForVolume(c, cp, i);
    if (!xids.empty() && (!oldest || xids.front() < oldest)) oldest = xids.front();
  }
  if (!oldest) return;
  sm.SetOldestSnapshotXid(oldest);
  // horizon과 현재 지원하는 fq shape를 모든 쓰기 문맥에 연결하되, 정확한 operation별
  // pending-run 상한과 OMAP/extentref 역사 보존이 완성되기 전에는 컨테이너 안 다른
  // 볼륨으로 우회하는 쓰기도 첫 Allocate/WriteBlock 전에 막는다.
  sm.PreflightMainFq(0);
  throw std::system_error(
      ENOTSUP, std::generic_category(),
      "snapshot이 있는 APFS 컨테이너의 쓰기는 역사 보존 완성 전까지 미지원");
}

static void SetLifecycleSnapshotHorizon(Container& c, const CheckpointInfo& cp,
                                        Spaceman& sm, uint32_t target_fs_index,
                                        uint64_t deleting_xid,
                                        size_t reserve_records) {
  uint64_t oldest = 0;
  for (uint32_t i = 0; i < kNxMaxFileSystems; i++) {
    if (!cp.sb.fs_oid[i]) continue;
    Volume volume(c, cp.sb, i);
    const auto snapshots = volume.ListSnapshots();
    if (volume.sb().num_snapshots != snapshots.size())
      throw std::runtime_error("APSB snapshot count mismatch");
    for (const auto& snapshot : snapshots) {
      if (i == target_fs_index && snapshot.xid == deleting_xid) continue;
      if (!oldest || snapshot.xid < oldest) oldest = snapshot.xid;
    }
  }
  sm.SetOldestSnapshotXid(oldest);
  sm.PreflightMainFq(reserve_records, /*lifecycle=*/true);
}

static size_t SnapshotLifecycleFreeBound(Container& c,
                                         const CheckpointInfo& cp,
                                         const ApsbSuperblock& apsb,
                                         bool has_snapshot_tree) {
  size_t bound = 5;  // two omap_phys blocks, APSB, and conservative tree roots
  BTree snap_meta(
      c, static_cast<int64_t>(apsb.snap_meta_tree_oid),
      [](uint64_t oid) { return static_cast<int64_t>(oid); });
  bound += snap_meta.CollectBlocks().size();

  std::vector<uint8_t> block(c.block_size());
  c.ReadBlock(static_cast<int64_t>(apsb.omap_oid), block.data());
  OmapPhys volume_omap{};
  std::memcpy(&volume_omap, block.data(), sizeof volume_omap);
  bound += OmapTreeScan(c, static_cast<int64_t>(volume_omap.tree_oid)).nodes;
  c.ReadBlock(static_cast<int64_t>(cp.sb.omap_oid), block.data());
  OmapPhys container_omap{};
  std::memcpy(&container_omap, block.data(), sizeof container_omap);
  bound += OmapTreeScan(c, static_cast<int64_t>(container_omap.tree_oid)).nodes;
  if (has_snapshot_tree) bound++;
  return bound;
}

struct SnapshotIndexState {
  OmapPhys omap{};
  OmapSnapshotTree tree;
};

static SnapshotIndexState ReadSnapshotIndexState(
    Container& c, const ApsbSuperblock& apsb,
    const std::vector<Volume::SnapshotInfo>& snapshots) {
  SnapshotIndexState state;
  std::vector<uint8_t> block(c.block_size());
  c.ReadBlock(static_cast<int64_t>(apsb.omap_oid), block.data());
  std::memcpy(&state.omap, block.data(), sizeof state.omap);
  state.tree = ReadOmapSnapshotTree(
      c, static_cast<int64_t>(state.omap.snapshot_tree_oid));
  if (state.omap.snap_count != snapshots.size() ||
      state.tree.entries.size() != snapshots.size() ||
      state.omap.most_recent_snap !=
          (snapshots.empty() ? 0 : snapshots.back().xid))
    throw std::runtime_error("OMAP/APSB snapshot counters disagree");
  for (size_t i = 0; i < snapshots.size(); i++)
    if (state.tree.entries[i].first != snapshots[i].xid)
      throw std::runtime_error("OMAP snapshot xid index disagrees with metadata");
  return state;
}

// readonly_compat 비트의 뜻을 모르면 **쓰기만** 막는다. 읽기는 형식이 허용한다.
//
// 봉인 볼륨(SSV)은 **연산별로 연다.** 기본은 거부다 — 해시드/NOHEADER 가 아닌 노드를
// 쓰면 봉인이 조용히 깨지기 때문이다(스냅샷 없는 봉인 볼륨이면 컨테이너 가드도 안
// 걸린다). 지금 열린 것은 **메타데이터만 건드리는 생성**뿐이고, 파일 데이터를 쓰는
// 연산은 fext 트리와 FILE_INFO 해시 갱신이 붙기 전까지 계속 막는다.
static void RefuseReadOnlyVolume(const Volume& v, bool allow_sealed = false) {
  const std::string why = v.read_only_reason();
  if (!why.empty())
    throw std::system_error(EROFS, std::generic_category(), why);
  if (!v.sealed()) return;
  if (!allow_sealed)
    throw std::system_error(
        EROFS, std::generic_category(),
        "봉인 볼륨(SSV)의 이 연산은 미지원 — 파일 데이터 해시(FILE_INFO)와 fext "
        "트리 갱신이 필요하다");
  // **스냅샷이 있는 봉인 볼륨은 아직 안 연다.** 스냅샷은 자기 무결성 메타를 따로
  // 들고 있다(재봉인 실험에서 확인: 라이브 앵커만 갈면 fsck 가 스냅샷 단계에서
  // `invalid node hash for node <root>` 로 막는다). CoW 라 옛 노드가 그대로 남으므로
  // 아마 괜찮겠지만 **아마**로 열 수는 없다 — 채점해 본 적이 없으면 닫아 둔다.
  // 실물 봉인 볼륨(맥의 System)은 전부 여기 해당한다.
  // (실험 중: 스냅샷 있는 봉인 볼륨 쓰기)
}

WriteOps::Ctx WriteOps::Open(bool allow_snapshots, bool allow_sealed) {
  Ctx x;
  if (res_v_) {
    x.c = res_c_;
    x.cp = res_cp_;
    x.v = res_v_;
    // 볼륨 자체가 쓰기를 못 받는 종류인지부터 본다 — 스냅샷 유무보다 앞선 사실이고,
    // 뒤에 두면 봉인 볼륨에 "스냅샷이 있어서" 라는 엉뚱한 이유가 나간다.
    RefuseReadOnlyVolume(*x.v, allow_sealed);
    ValidateOmapSnapshotPolicy(*x.c, *x.cp, *x.v);
    RefuseFragmentedCheckpointRings(*x.cp);
    if (!allow_snapshots) RefuseSnapshotBearingContainer(*x.c, *x.cp);
    return x;
  }
  x.own_c = std::make_unique<Container>(Container::Open(*dev_, base_));
  x.c = x.own_c.get();
  auto cpv = x.c->FindLatestCheckpoint();
  if (!cpv) throw std::runtime_error("유효한 체크포인트가 없음");
  x.own_cp = std::make_unique<CheckpointInfo>(*cpv);
  x.cp = x.own_cp.get();
  x.own_v = std::make_unique<Volume>(*x.c, x.cp->sb, fs_index_);
  x.v = x.own_v.get();
  OpenVolumeFwd(*x.c, *x.cp, *x.v, password_);
  RefuseReadOnlyVolume(*x.v, allow_sealed);
  ValidateOmapSnapshotPolicy(*x.c, *x.cp, *x.v);
  RefuseFragmentedCheckpointRings(*x.cp);
  if (!allow_snapshots) RefuseSnapshotBearingContainer(*x.c, *x.cp);
  return x;
}

static void OpenVolume(Container& c, const CheckpointInfo& cp, Volume& v,
                       const std::string& password) {
  if (v.encrypted()) {
    if (password.empty())
      throw std::runtime_error("암호화 볼륨입니다 — --password-stdin 필요");
    KeyManager km(c, cp.sb);
    std::string err;
    auto vek = km.UnlockVek(v.sb().vol_uuid, password, &err);
    if (!vek) throw std::runtime_error("잠금 해제 실패: " + err);
    v.SetVek(std::move(*vek));
  }
  v.LoadTree();
}

static void OpenVolumeFwd(Container& c, const CheckpointInfo& cp, Volume& v,
                          const std::string& password) {
  OpenVolume(c, cp, v, password);
}

// 경로를 (부모 디렉터리 id, 이름)으로 가른다. 부모가 없거나 디렉터리가 아니면 예외.
// 이걸로 생성 계열이 루트 밖에서도 된다 (삭제·이름변경은 원래 경로를 타고 있었다).
static std::pair<uint64_t, std::string> SplitParent(const Volume& v,
                                                    const std::string& path) {
  const size_t slash = path.rfind('/');
  if (path.empty() || path[0] != '/' || slash == std::string::npos ||
      slash + 1 >= path.size())
    throw std::runtime_error("경로 형식 오류 (\"/…/이름\" 이어야 함): " + path);
  const std::string dir = (slash == 0) ? "/" : path.substr(0, slash);
  const std::string name = path.substr(slash + 1);
  if (name.size() > 250) throw std::runtime_error("이름이 너무 김");
  if (!uniname::IsCreatable(name))
    throw std::runtime_error(
        "파일명으로 성립하지 않는 이름 (빈 이름 · '/' · NUL 은 안 된다): " + name);
  uint64_t parent = kRootDirInode;
  if (dir != "/") {
    auto p = v.LookupPath(dir);
    if (!p)
      throw std::system_error(ENOENT, std::generic_category(),
                              "상위 디렉터리 없음: " + dir);
    parent = *p;
  }
  auto it = v.inodes().find(parent);
  if (it == v.inodes().end() || (it->second.mode & 0xf000) != 0x4000)
    throw std::runtime_error("상위가 디렉터리가 아님: " + dir);
  return {parent, name};
}

// 경로가 가리키는 drec 의 **저장된 이름**을 돌려준다. 대소문자 무시 볼륨에서는 사용자가
// 다른 철자로 불러도(LookupPath 가 받아 준다) 키에 든 실제 이름을 써야 drec 을 정확히 집는다.
// 하드링크는 같은 file_id 를 가리키는 drec 이 여럿이라 이름으로도 걸러야 한다.
static std::string StoredDrecName(const Volume& v, uint64_t parent, uint64_t id,
                                  const std::string& requested) {
  auto it = v.children().find(parent);
  if (it != v.children().end()) {
    for (const auto& e : it->second)          // 정확 일치 우선
      if (e.file_id == id && e.name == requested) return e.name;
    for (const auto& e : it->second)          // 정규화·대소문자 무시로 재시도
      if (e.file_id == id &&
          uniname::Equal(e.name, requested, v.hashed_drec(), v.case_insensitive()))
        return e.name;
  }
  return requested;  // 못 찾으면 준 대로 (아래 술어가 어차피 못 맞히고 크게 실패한다)
}

// 디렉터리의 자식 수를 고치는 연산. **규격 볼륨이면 dir_nlink 까지 한 연산으로 같이
// 고친다** — 같은 키를 한 판에서 두 번 Mutate 할 수 없기 때문이다.
//
// 규격 볼륨(incompat 0x200, `newfs_apfs -x`)은 디렉터리마다 **하위 디렉터리 수**를
// 아이노드에 저장하고 `fsck_apfs` 가 그 값을 검사한다 (2026-08-20 실측):
//   `error: dir_nlink of inode object (id 16) does not match expected value (2)`
// 자리는 스펙이 `uncompressed_size` 라 부르는 **오프셋 84**다 — 디렉터리에는 그 뜻이
// 없어 애플이 겸용한다. 보통 볼륨에서는 디렉터리마다 0 이고, 우리도 0 으로 둔다.
// POSIX st_nlink = 2 + 이 값이며, 읽기는 저장값을 믿지 않고 트리에서 센다
// (`Volume::LinkCount`) — 두 답이 어긋나면 fsck 가 문다.
static FsTreeEditor::Op ChildCountOp(uint64_t dir, int32_t nchildren_delta,
                                     int64_t dir_nlink_delta) {
  std::vector<uint8_t> key(8);
  const uint64_t kt = (dir & kJObjIdMask) |
                      (static_cast<uint64_t>(kJTypeInode) << kJObjTypeShift);
  std::memcpy(key.data(), &kt, 8);
  return FsTreeEditor::MutateOp(
      std::move(key),
      [nchildren_delta, dir_nlink_delta](std::vector<uint8_t>& val) {
        if (val.size() < sizeof(JInodeVal))
          throw std::runtime_error("부모 inode 값이 짧음");
        int32_t nch;
        std::memcpy(&nch, val.data() + offsetof(JInodeVal, nchildren_or_nlink),
                    4);
        nch += nchildren_delta;
        if (nch < 0) throw std::runtime_error("디렉터리 자식 수가 음수가 됨");
        std::memcpy(val.data() + offsetof(JInodeVal, nchildren_or_nlink), &nch,
                    4);
        if (!dir_nlink_delta) return;
        uint64_t dn;
        std::memcpy(&dn, val.data() + offsetof(JInodeVal, uncompressed_size), 8);
        if (dir_nlink_delta < 0 &&
            dn < static_cast<uint64_t>(-dir_nlink_delta))
          throw std::runtime_error("dir_nlink 가 음수가 됨");
        dn = static_cast<uint64_t>(static_cast<int64_t>(dn) + dir_nlink_delta);
        std::memcpy(val.data() + offsetof(JInodeVal, uncompressed_size), &dn, 8);
      });
}

// ── 봉인 볼륨의 파일 데이터 ────────────────────────────────────────────────
// 봉인 볼륨은 파일 내용도 해시로 지킨다. 형식은 types.h 의 "봉인 볼륨의 파일 데이터
// 해시" 절에 있다: **논리 내용**을 16 KiB 씩 SHA-256 하고, 마지막 조각은 블록
// 경계까지 0으로 채워 해시한다. 우리 쓰기는 압축을 안 하므로 논리 내용 = 쓰는 바이트다.
static void AppendDataHashOps(std::vector<FsTreeEditor::Op>& ops,
                              uint64_t stream_id,
                              const std::vector<uint8_t>& data, uint32_t bs) {
  for (uint64_t off = 0; off < data.size(); off += kSealedHashChunk) {
    const uint64_t left = data.size() - off;
    const uint64_t span =
        std::min<uint64_t>(kSealedHashChunk, ((left + bs - 1) / bs) * bs);
    std::vector<uint8_t> buf(static_cast<size_t>(span), 0);
    std::memcpy(buf.data(), data.data() + off,
                static_cast<size_t>(std::min<uint64_t>(left, span)));
    uint8_t h[kSealedHashSize];
    crypto::Sha256(buf.data(), buf.size(), h);
    LeafEditor::KV kv;
    kv.key.resize(16);
    const uint64_t kt = (stream_id & kJObjIdMask) |
                        (static_cast<uint64_t>(kJTypeFileInfo) << kJObjTypeShift);
    const uint64_t info =
        (static_cast<uint64_t>(kFileInfoDataHash) << kFileInfoTypeShift) |
        (off & kFileInfoLbaMask);
    std::memcpy(kv.key.data(), &kt, 8);
    std::memcpy(kv.key.data() + 8, &info, 8);
    kv.val.assign(kFileDataHashOff + kSealedHashSize, 0);
    const uint16_t hashed_len = static_cast<uint16_t>(span / bs);
    std::memcpy(kv.val.data(), &hashed_len, 2);
    kv.val[2] = kSealedHashSize;
    std::memcpy(kv.val.data() + kFileDataHashOff, h, kSealedHashSize);
    ops.push_back(FsTreeEditor::InsertOp(std::move(kv)));
  }
}

// 봉인 볼륨은 파일 익스텐트가 fs-tree 가 아니라 **fext 트리**(물리, 고정 KV 16/16)에
// 산다. 그런데 우리 트리 편집기는 **가변 KV** 노드만 다룬다(fs-tree·extentref 가 전부
// 그렇다) — 그래서 첫 판에서는 트리를 **한 노드로 유지하며 통째로 다시 쓴다.**
// 한 노드에 안 들어가면 **쓰기를 시작하기 전에** 거부한다. 다중 노드 fext 쓰기는
// 다음 사람 몫이고, **읽기는 이미 다중 노드를 걷는다.**
struct FextRec {
  uint64_t stream_id, logical, len_and_flags, phys;
  bool operator<(const FextRec& o) const {
    return stream_id != o.stream_id ? stream_id < o.stream_id
                                    : logical < o.logical;
  }
};

static std::vector<FextRec> ReadFextRecords(Container& c, int64_t root_paddr,
                                            std::vector<int64_t>* blocks) {
  std::vector<FextRec> out;
  BTree t(c, root_paddr, [](uint64_t oid) { return static_cast<int64_t>(oid); });
  t.WalkLeaves([&](std::span<const uint8_t> k, std::span<const uint8_t> v) {
    if (k.size() < 16 || v.size() < 16)
      throw std::runtime_error("fext 레코드 크기가 이상함");
    FextRec r{};
    std::memcpy(&r.stream_id, k.data(), 8);
    std::memcpy(&r.logical, k.data() + 8, 8);
    std::memcpy(&r.len_and_flags, v.data(), 8);
    std::memcpy(&r.phys, v.data() + 8, 8);
    out.push_back(r);
  });
  if (blocks) *blocks = t.CollectBlocks();
  return out;
}

// fext 트리 노드의 자리 계산. 전부 게스트의 진짜 봉인 볼륨에서 실측해 맞췄다:
//   리프    flags 0x0006(LEAF|FIXED_KV) · TOC 448 · 값 16바이트
//   내부    flags 0x0004(FIXED_KV)      · TOC 576 · 값 **8바이트(자식 paddr)**
//   루트    +ROOT · 끝에 BTreeInfo 40바이트 · o_type BTREE(0x2), 나머지는 BTREE_NODE(0x3)
// ⚠️`table_space.len` 은 **레코드 수가 아니라 노드의 공칭 용량**이다(프리큐에서 배운 것 —
// 내용에 맞춰 줄이면 fsck 가 `invalid btn_table_space` 로 거부한다).
constexpr size_t kFextLeafToc = 448;      // 112칸
constexpr size_t kFextInternalToc = 576;  // 144칸

static size_t FextNodeCapacity(uint32_t bs, bool leaf, bool root) {
  const size_t toc = leaf ? kFextLeafToc : kFextInternalToc;
  const size_t entry = 16 + (leaf ? 16u : 8u);
  const size_t space = bs - sizeof(BTNodePhys) - toc -
                       (root ? sizeof(BTreeInfo) : 0);
  return std::min(toc / sizeof(KVOff), space / entry);
}

// 고정 KV 노드 하나를 쓴다. 값은 val_end 에서 역방향 오프셋 (btree.cpp 의 규약).
static int64_t WriteFextNode(Container& c, uint64_t new_xid,
                             const std::function<int64_t()>& alloc, bool leaf,
                             bool root, uint16_t level,
                             const std::vector<std::array<uint8_t, 16>>& keys,
                             const std::vector<std::vector<uint8_t>>& vals,
                             const BTreeInfo* info) {
  const uint32_t bs = c.block_size();
  const size_t toc_len = leaf ? kFextLeafToc : kFextInternalToc;
  const size_t vsz = leaf ? 16 : 8;
  const int64_t p = alloc();
  std::vector<uint8_t> b(bs, 0);
  const size_t toc = sizeof(BTNodePhys);
  const size_t keybase = toc + toc_len;
  const size_t val_end = bs - (root ? sizeof(BTreeInfo) : 0);
  for (size_t i = 0; i < keys.size(); i++) {
    const size_t koff = i * 16, voff = (i + 1) * vsz;
    std::memcpy(b.data() + keybase + koff, keys[i].data(), 16);
    std::memcpy(b.data() + val_end - voff, vals[i].data(), vsz);
    KVOff e{static_cast<uint16_t>(koff), static_cast<uint16_t>(voff)};
    std::memcpy(b.data() + toc + i * sizeof(KVOff), &e, sizeof e);
  }
  BTNodePhys h{};
  h.o.oid = static_cast<uint64_t>(p);  // 물리 오브젝트: oid == paddr
  h.o.xid = new_xid;
  h.o.type = kObjPhysical | (root ? kObjTypeBtree : kObjTypeBtreeNode);
  h.o.subtype = kObjTypeFextTree;
  h.flags = static_cast<uint16_t>(kBtnodeFixedKvSize | (root ? kBtnodeRoot : 0) |
                                  (leaf ? kBtnodeLeaf : 0));
  h.level = level;
  h.nkeys = static_cast<uint32_t>(keys.size());
  h.table_space.off = 0;
  h.table_space.len = static_cast<uint16_t>(toc_len);
  h.free_space.off = static_cast<uint16_t>(keys.size() * 16);
  h.free_space.len = static_cast<uint16_t>((val_end - keys.size() * vsz) -
                                           (keybase + keys.size() * 16));
  h.key_free_list.off = kBtoffInvalid;
  h.val_free_list.off = kBtoffInvalid;
  std::memcpy(b.data(), &h, sizeof h);
  if (info) std::memcpy(b.data() + val_end, info, sizeof *info);
  SealBlock(b.data(), bs);
  c.WriteBlock(p, b.data());
  return p;
}

// fext 트리를 레코드 목록에서 **통째로 짓는다**(아래에서 위로 벌크 빌드).
//
// 왜 증분 편집이 아닌가: 우리 트리 편집기는 **가변 KV 노드만** 다루는데(fs-tree·
// extentref 가 전부 그렇다) fext 만 고정 KV 다. 어차피 트랜잭션마다 트리를 다시 쓰므로,
// 편집기를 고정 KV 로 확장하는 것보다 벌크 빌드가 단순하고 검증도 쉽다.
// 비용은 O(레코드 수) — 트리가 아주 커지면 그때 증분으로 바꿀 것.
static int64_t BuildFextTree(Container& c, const std::vector<FextRec>& recs,
                             uint64_t new_xid,
                             const std::function<int64_t()>& alloc,
                             uint64_t* out_nodes) {
  const uint32_t bs = c.block_size();
  BTreeInfo bi{};
  bi.fixed.flags = kBtreePhysical | kBtreeSequentialInsert;  // 0x12 (실측)
  bi.fixed.node_size = bs;
  bi.fixed.key_size = 16;
  bi.fixed.val_size = 16;  // **리프의** 값 크기다 (내부 노드가 8이어도 이 값이다 — 실측)
  bi.longest_key = 16;
  bi.longest_val = 16;
  bi.key_count = recs.size();
  uint64_t nodes = 0;

  auto key_of = [&](size_t i) {
    std::array<uint8_t, 16> k{};
    std::memcpy(k.data(), &recs[i].stream_id, 8);
    std::memcpy(k.data() + 8, &recs[i].logical, 8);
    return k;
  };
  auto val_of = [&](size_t i) {
    std::vector<uint8_t> v(16);
    std::memcpy(v.data(), &recs[i].len_and_flags, 8);
    std::memcpy(v.data() + 8, &recs[i].phys, 8);
    return v;
  };
  auto child_val = [](int64_t paddr) {
    std::vector<uint8_t> v(8);
    const uint64_t u = static_cast<uint64_t>(paddr);
    std::memcpy(v.data(), &u, 8);
    return v;  // **물리 트리의 라우팅 값은 paddr 이다** (가상 트리만 oid)
  };

  // 한 노드에 다 들어가면 루트 리프 하나로 끝 (빈 트리도 여기로 온다).
  if (recs.size() <= FextNodeCapacity(bs, /*leaf=*/true, /*root=*/true)) {
    std::vector<std::array<uint8_t, 16>> keys;
    std::vector<std::vector<uint8_t>> vals;
    for (size_t i = 0; i < recs.size(); i++) {
      keys.push_back(key_of(i));
      vals.push_back(val_of(i));
    }
    bi.node_count = 1;
    if (out_nodes) *out_nodes = 1;
    return WriteFextNode(c, new_xid, alloc, true, true, 0, keys, vals, &bi);
  }

  // 리프 층
  const size_t leaf_cap = FextNodeCapacity(bs, true, false);
  std::vector<std::pair<std::array<uint8_t, 16>, int64_t>> level;
  for (size_t i = 0; i < recs.size(); i += leaf_cap) {
    const size_t n = std::min(leaf_cap, recs.size() - i);
    std::vector<std::array<uint8_t, 16>> keys;
    std::vector<std::vector<uint8_t>> vals;
    for (size_t j = 0; j < n; j++) {
      keys.push_back(key_of(i + j));
      vals.push_back(val_of(i + j));
    }
    const int64_t p = WriteFextNode(c, new_xid, alloc, true, false, 0, keys, vals,
                                    nullptr);
    nodes++;
    level.push_back({keys.front(), p});
  }

  // 내부 층을 하나로 접힐 때까지 얹는다
  uint16_t lvl = 1;
  for (;;) {
    const size_t root_cap = FextNodeCapacity(bs, false, true);
    if (level.size() <= root_cap) {
      std::vector<std::array<uint8_t, 16>> keys;
      std::vector<std::vector<uint8_t>> vals;
      for (const auto& [k, p] : level) { keys.push_back(k); vals.push_back(child_val(p)); }
      nodes++;
      bi.node_count = nodes;
      if (out_nodes) *out_nodes = nodes;
      return WriteFextNode(c, new_xid, alloc, false, true, lvl, keys, vals, &bi);
    }
    const size_t cap = FextNodeCapacity(bs, false, false);
    std::vector<std::pair<std::array<uint8_t, 16>, int64_t>> up;
    for (size_t i = 0; i < level.size(); i += cap) {
      const size_t n = std::min(cap, level.size() - i);
      std::vector<std::array<uint8_t, 16>> keys;
      std::vector<std::vector<uint8_t>> vals;
      for (size_t j = 0; j < n; j++) {
        keys.push_back(level[i + j].first);
        vals.push_back(child_val(level[i + j].second));
      }
      const int64_t p = WriteFextNode(c, new_xid, alloc, false, false, lvl, keys,
                                      vals, nullptr);
      nodes++;
      up.push_back({keys.front(), p});
    }
    level = std::move(up);
    lvl++;
    if (lvl > 8) throw std::runtime_error("fext 트리가 너무 깊다");
  }
}

static std::function<bool(const std::vector<uint8_t>&, const std::vector<uint8_t>&)>
DrecNamedPred(bool hashed, const std::string& name) {
  const size_t off = hashed ? 12 : 10;  // obj_id(8) + (해시+길이 4 | 길이 2)
  return [off, name](const std::vector<uint8_t>& k, const std::vector<uint8_t>&) {
    if (KeyType(k) != kJTypeDirRec || k.size() <= off + 1) return false;
    // 키의 이름은 NUL 을 포함해 저장된다
    return std::string(reinterpret_cast<const char*>(k.data() + off),
                       k.size() - off - 1) == name;
  };
}

// 이름 하나를 fs-tree 에서 떼는 연산들. **Remove 와 Rename(대상 덮어쓰기)이 같이 쓴다.**
// keep_inode 면 하드링크 이름 하나만 떼는 것이라 inode·데이터는 남는다:
// drec + 그 이름의 sibling_link + **sibling_map** + nlink−−. sibling_map 을 빼면
// 이름마다 레코드가 하나씩 조용히 쌓인다(macOS 는 같이 지운다 — 양쪽을 떠서 대조했다).
// 아니면 obj_id 를 통째로 지우고(inode·xattr·dstream·익스텐트) 확장 속성 스트림도
// 같이 지운다 — 그 file_extent 는 obj_id 가 달라 통째 삭제로는 안 지워진다.
//
// shared_stream(클론)이면 또 다르다. **macOS 실측**: inode·xattr 은 지우면서
// dstream_id 와 file_extent 는 그대로 두고 dstream_id 참조수만 1 줄인다.
// 원본을 지워도 규칙이 같다 — 그때는 남는 레코드의 obj_id 가 지운 inode 와 같은
// 값(= private_id)이라, 아이노드만 사라지고 스트림이 클론 밑에 계속 산다.
struct NameRemoval {
  uint64_t id = 0;
  uint64_t private_id = 0;
  uint64_t parent = 0;
  std::string stored_name;
  bool keep_inode = false;     // 하드링크 이름 하나만 뗀다
  bool shared_stream = false;  // 클론 — inode 는 지우되 스트림은 남긴다
  std::vector<uint64_t> xattr_streams;
};

static void AppendNameRemovalOps(const Volume& v, const NameRemoval& nr,
                                 std::vector<FsTreeEditor::Op>& ops) {
  const uint64_t id = nr.id, parent = nr.parent;
  const std::string& stored_name = nr.stored_name;
  if (nr.keep_inode) {
    ops.push_back(FsTreeEditor::EraseOp(
        id, [stored_name, parent](const std::vector<uint8_t>& k,
                                  const std::vector<uint8_t>& val) {
          if (KeyType(k) != kJTypeSiblingLink || val.size() < 10) return false;
          // val: parent(8) + name_len(2) + 이름(NUL 포함). **부모까지 봐야 한다** —
          // 같은 이름의 하드링크가 두 디렉터리에 걸리면 이름만으로는 둘 다 맞아
          // sibling_link 를 둘 다 지우는데 sibling_map 은 하나만 지워 어긋난다.
          uint64_t sib_parent;
          std::memcpy(&sib_parent, val.data(), 8);
          if (sib_parent != parent) return false;
          uint16_t nl;
          std::memcpy(&nl, val.data() + 8, 2);
          if (nl == 0 || val.size() < size_t{10} + nl) return false;
          return std::string(reinterpret_cast<const char*>(val.data() + 10),
                             nl - 1) == stored_name;
        }));
    if (const auto* sibs = v.Siblings(id))
      for (const auto& sib : *sibs)
        if (sib.name == stored_name && sib.parent == parent)
          ops.push_back(FsTreeEditor::EraseOp(
              sib.sibling_id,
              [](const std::vector<uint8_t>& k, const std::vector<uint8_t>&) {
                return KeyType(k) == kJTypeSiblingMap;
              }));
    std::vector<uint8_t> ikey(8);
    const uint64_t ik = (id & kJObjIdMask) |
                        (static_cast<uint64_t>(kJTypeInode) << kJObjTypeShift);
    std::memcpy(ikey.data(), &ik, 8);
    ops.push_back(FsTreeEditor::MutateOp(ikey, [](std::vector<uint8_t>& val) {
      int32_t n;
      std::memcpy(&n, val.data() + offsetof(JInodeVal, nchildren_or_nlink), 4);
      n -= 1;
      std::memcpy(val.data() + offsetof(JInodeVal, nchildren_or_nlink), &n, 4);
    }));
  } else if (nr.shared_stream) {
    ops.push_back(FsTreeEditor::EraseOp(
        id, [](const std::vector<uint8_t>& k, const std::vector<uint8_t>&) {
          const uint8_t t = KeyType(k);
          return t != kJTypeDstreamId && t != kJTypeFileExtent;
        }));
    for (uint64_t sid : nr.xattr_streams)
      ops.push_back(FsTreeEditor::EraseOp(sid));
    std::vector<uint8_t> dkey(8);
    const uint64_t dk = (nr.private_id & kJObjIdMask) |
                        (static_cast<uint64_t>(kJTypeDstreamId) << kJObjTypeShift);
    std::memcpy(dkey.data(), &dk, 8);
    ops.push_back(FsTreeEditor::MutateOp(dkey, [](std::vector<uint8_t>& val) {
      if (val.size() < 4) throw std::runtime_error("dstream_id 값이 짧음");
      uint32_t rc;
      std::memcpy(&rc, val.data(), 4);
      if (rc == 0) throw std::runtime_error("dstream 참조수가 이미 0");
      rc -= 1;
      std::memcpy(val.data(), &rc, 4);
    }));
  } else {
    ops.push_back(FsTreeEditor::EraseOp(id));
    // 마지막 사용자가 사라지는 클론이면 스트림 레코드가 **다른 obj_id 밑**에 있다
    // (원본을 먼저 지운 뒤 남은 클론이 이 꼴이다). 같이 지우지 않으면 이미 반납한
    // 블록을 가리키는 dstream_id·file_extent 가 유령으로 남는다 — fsck 는 통과하고
    // 다음 할당이 그 블록을 다시 내주므로 조용히 어긋난다.
    if (nr.private_id && nr.private_id != id)
      ops.push_back(FsTreeEditor::EraseOp(
          nr.private_id,
          [](const std::vector<uint8_t>& k, const std::vector<uint8_t>&) {
            const uint8_t t = KeyType(k);
            return t == kJTypeDstreamId || t == kJTypeFileExtent;
          }));
    for (uint64_t sid : nr.xattr_streams)
      ops.push_back(FsTreeEditor::EraseOp(sid));
  }
  ops.push_back(
      FsTreeEditor::EraseOp(parent, DrecNamedPred(v.hashed_drec(), stored_name)));
}

// 아이노드에 달린 데이터 스트림 확장 속성의 stream_id 들.
static std::vector<uint64_t> StreamedXattrIds(const Volume& v, uint64_t id) {
  std::vector<uint64_t> out;
  for (const auto& [name, size] : v.XattrList(id)) {
    (void)size;
    if (auto place = v.XattrInfo(id, name); place && place->streamed)
      out.push_back(place->stream_id);
  }
  return out;
}

// xattr 키를 조립한다: obj_id|type · name_len(NUL 포함) · 이름+NUL.
static std::vector<uint8_t> XattrKey(uint64_t id, const std::string& name) {
  std::vector<uint8_t> key(10 + name.size() + 1);
  const uint64_t kt = (id & kJObjIdMask) |
                      (static_cast<uint64_t>(kJTypeXattr) << kJObjTypeShift);
  std::memcpy(key.data(), &kt, 8);
  const uint16_t nlen = static_cast<uint16_t>(name.size() + 1);
  std::memcpy(key.data() + 8, &nlen, 2);
  std::memcpy(key.data() + 10, name.data(), name.size());
  key[10 + name.size()] = 0;
  return key;
}

// 압축 파일이면 내용을 펴서 돌려준다. 압축이 아니면 빈 optional.
//
// 부분 쓰기·자르기는 압축본을 조금만 고칠 수가 없어서 **풀어서 통째로 다시 쓰는 것**과
// 같다. 그래서 여기서 한 번 펴고 검증된 ReplaceFile 경로에 넘긴다.
// 압축 파일과 클론은 **부분 수정이 안 된다**는 점이 같다: 압축본은 조금만 못 고치고,
// 클론은 옛 블록이 상대 것이라 제자리로 못 덮는다. 둘 다 ReplaceFile 로 보낸다.
//
// 예전엔 여기서 내용을 통째로 메모리에 폈고 그래서 256MB 상한이 있었다. 지금은
// **판정만** 하고, 옛 내용은 ReplaceFile 이 블록을 쓰는 자리에서 조금씩 읽는다
// (압축이면 64KB 청크 단위로 풀린다). 그래서 크기 상한이 없다.
static bool NeedsWholeFileReplace(Volume& v, uint64_t id, uint64_t* old_size) {
  auto it = v.inodes().find(id);
  if (it == v.inodes().end()) return false;
  const bool compressed = (it->second.bsd_flags & kBsdFlagCompressed) != 0;
  const bool cloned = v.DstreamRefcnt(it->second.private_id) > 1;
  // 봉인 볼륨의 부분 쓰기도 같은 길로 보낸다. 내용이 바뀌면 그 자리를 덮는 16 KiB
  // 조각의 **해시를 다시 떠야** 하는데, 조각 해시는 그 조각 전체의 최종 내용을
  // 알아야 나온다. ReplaceFile 은 옛 내용 위에 덮을 조각을 얹어 **최종 내용을 블록
  // 단위로 만들어 주므로** 그 자리에서 해시를 같이 뜰 수 있다.
  // ⚠️대가: 파일을 통째로 새 블록에 다시 쓴다(구멍 없는 dense 결과). 압축·클론을 푸는
  // 경로가 원래 그렇고, 봉인 볼륨은 부분 갱신을 아직 안 한다 — 큰 파일이 아프면
  // "바뀐 조각만 다시 해시" 를 그때 만들 것.
  if (v.sealed() && !compressed && !cloned && it->second.nlink_or_children <= 1) {
    *old_size = it->second.size;
    return true;
  }
  if (!compressed && !cloned) return false;
  // 하드링크가 걸린 파일은 이 지름길을 타지 않는다 — 이름 하나로 고치면 나머지
  // 이름에도 그대로 보여야 하는데, 여기서 스트림을 갈라 버리면 그게 깨진다.
  // 아래 원래 경로가 하드링크를 거부하므로 그쪽으로 흘려보낸다.
  if (it->second.nlink_or_children > 1) return false;
  *old_size = it->second.size;
  return true;
}

// decmpfs 압축 파일의 **내용을 담는** 확장 속성 둘. 이 이름만 특별 취급한다.
static bool IsCompressedContentXattr(const std::string& name) {
  return name == "com.apple.decmpfs" || name == "com.apple.ResourceFork";
}

// allow_compressed: 압축 파일을 통째로 갈아 끼우는 경로(ReplaceFile)만 켠다.
// 그러면 decmpfs 거부와, **내용 속성 둘에 한한** 스트림 xattr 거부를 넘긴다.
// 다른 이름의 스트림 xattr 이 있으면 여전히 거부한다 — 그건 우리가 못 옮긴다.
static const InodeInfo& ValidateExistingRegularFile(
    const Volume& volume, const std::string& path, uint64_t id,
    bool allow_compressed = false, bool allow_clone = false) {
  auto it = volume.inodes().find(id);
  if (it == volume.inodes().end()) throw std::runtime_error("아이노드 없음");
  const InodeInfo& info = it->second;
  const bool compressed =
      allow_compressed && (info.bsd_flags & kBsdFlagCompressed);
  if ((info.mode & 0xf000) != 0x8000) {
    const int error = (info.mode & 0xf000) == 0x4000 ? EISDIR : ENOTSUP;
    throw std::system_error(error, std::generic_category(),
                            "정규 파일만 변경 가능: " + path);
  }
  if (!allow_clone && volume.DstreamRefcnt(info.private_id) > 1)
    throw std::system_error(ENOTSUP, std::generic_category(),
                            "클론 또는 공유 데이터 스트림은 미지원: " + path);
  for (const auto& [name, size] : volume.XattrList(id)) {
    (void)size;
    if (name == "com.apple.decmpfs" && !compressed)
      throw std::system_error(ENOTSUP, std::generic_category(),
                              "압축(decmpfs) 파일 변경은 미지원: " + path);
    // 내용 속성이 아닌 스트림 xattr 은 압축 파일이라도 못 옮긴다.
    if (!IsCompressedContentXattr(name)) {
      auto place = volume.XattrInfo(id, name);
      if (place && place->streamed)
        throw std::system_error(ENOTSUP, std::generic_category(),
                                "스트리밍 확장 속성이 있는 파일은 미지원: " + path);
    }
  }
  if (!compressed && volume.HasStreamedXattr(id))
    throw std::system_error(ENOTSUP, std::generic_category(),
                            "스트리밍 확장 속성이 있는 파일은 미지원: " + path);
  return info;
}


// 블록의 Fletcher64 체크섬을 첫 8바이트에 채운다 (obj_phys.cksum).
void SealBlock(uint8_t* blk, uint32_t bs) {
  uint64_t ck = ComputeBlockChecksum(blk, bs);
  std::memcpy(blk, &ck, 8);
}

// fs-tree 트랜잭션의 마무리. FsTreeEditor가 노드를 다 써낸 뒤:
//  ① 볼륨 omap을 새 매핑으로 갱신(옛 매핑 제거, 넘치면 스스로 분할) + omap_phys CoW
//  ② APSB를 새 paddr로 CoW(+새 xid, 할당 회계 포함)
//  ③ 컨테이너 omap도 CoW로 (fs_oid,새xid)→새 APSB 등록, 새 자리는 NX.omap_oid로
//  ④ 옛 블록 반납 + spaceman 메타 확정.
// 전부 CoW라 마지막 NX 슈퍼블록 쓰기 전까지 옛 체크포인트가 온전하다(크래시 내성).
// 커밋(CommitCheckpointFull)은 호출자가 한다 — 새 가상 오브젝트가 생기므로 임페멀 재작성
// 경로여야 macOS가 받는다(M3.5b에서 확인).
// deferred_frees: (시작, 블록수) — 이번 트랜잭션이 해제하는 **데이터/구 메타 블록**.
// 반드시 여기(모든 할당이 끝난 ④)까지 미뤄야 한다. 호출자가 미리 sm.Free 하면 이후
// 할당이 그 블록을 재사용해 메타데이터를 덮어쓰는데, 커밋 전 크래시로 옛 체크포인트에
// 돌아가면 그 블록은 아직 파일 내용이다 — 롤백된 파일이 깨진다(delete 크래시 스윕에서 실측).
// snap: 스냅샷을 만드는 트랜잭션이면 omap_phys 의 스냅샷 트리 정보도 같이 갱신한다.
// **fsck 가 요구한다**: "no omap_snap tree entry found for snap_meta entry with xid N"
// — snap_meta 레코드만으론 부족하고 omap 쪽에도 그 xid 가 등록돼 있어야 한다.
// 이게 "이 xid 아래 매핑은 살려 둬라"는 표시다.
struct OmapSnapUpdate {
  bool active = false;
  int64_t tree_paddr = 0;
  uint32_t count = 0;
  uint64_t most_recent = 0;
  std::vector<uint64_t> active_xids;
};

static void AccountVolumeBlocks(ApsbSuperblock& apsb, uint64_t allocated,
                                uint64_t freed) {
  if (allocated > UINT64_MAX - apsb.fs_alloc_count ||
      allocated > UINT64_MAX - apsb.total_blocks_alloced ||
      freed > UINT64_MAX - apsb.total_blocks_freed)
    throw std::runtime_error("APSB allocation counters overflow");
  const uint64_t next = apsb.fs_alloc_count + allocated;
  if (freed > next)
    throw std::runtime_error("APSB allocation counter underflow");
  apsb.fs_alloc_count = next - freed;
  apsb.total_blocks_alloced += allocated;
  apsb.total_blocks_freed += freed;
}

static OmapTreeWriter::Result CommitFsTreePlan(
    Container& c, const CheckpointInfo& cp, Spaceman& sm, uint64_t fs_oid,
    int64_t old_apsb_paddr, ApsbSuperblock apsb, const FsTreeInsertPlan& plan,
    const std::vector<std::pair<uint64_t, uint64_t>>& deferred_frees = {},
    const OmapSnapUpdate& snap = {}, uint64_t* out_vol_omap_oid = nullptr,
    bool exact_main_fq = false) {
  const uint32_t bs = c.block_size();
  const NxSuperblock& nx = cp.sb;
  const uint64_t new_xid = nx.o.xid + 1;
  const uint64_t old_apsb_xid = apsb.o.xid;

  // ① 볼륨 omap: 새 매핑 추가 + 옛 매핑 제거
  std::vector<uint8_t> omp(bs);
  c.ReadBlock(static_cast<int64_t>(apsb.omap_oid), omp.data());
  OmapPhys om;
  std::memcpy(&om, omp.data(), sizeof om);

  std::vector<std::pair<OmapKey, OmapVal>> vadd;
  // 암호화 볼륨이면 fs-tree 노드 매핑에 암호화 플래그 — macOS 가 이 플래그를 보고
  // 복호를 결정한다 (없으면 평문으로 읽어 체크섬 실패 → 체크포인트 기각, 실측).
  // 봉인 볼륨의 fs-tree 노드는 obj_phys 가 없다(NOHEADER) — macOS 가 그걸 알아야
  // 체크섬을 안 본다. 암호화 플래그와 같은 자리, 같은 부류의 함정이다.
  const uint32_t oflags =
      ((apsb.fs_flags & kApfsFsUnencrypted) ? 0u : kOmapValEncrypted) |
      ((apsb.incompat_features & kApfsIncompatSealedVolume) ? kOmapValNoheader
                                                            : 0u);
  for (const auto& [oid, p] : plan.mapped)
    vadd.push_back({{oid, new_xid}, {oflags, bs, static_cast<uint64_t>(p)}});
  // Apple OMAP lookup은 xid 상한 이하의 최신 mapping을 고른다. active snapshot별로
  // 선택되는 옛 key와 그 물리 노드는 보존한다. 이 단계는 OMAP history만 다루며,
  // extentref/data/free-queue lifecycle이 아직 별도 blocker라 전역 RW guard는 유지한다.
  OmapIndex old_omap(c, static_cast<int64_t>(apsb.omap_oid));
  const auto old_mappings = old_omap.Mappings(true);

  // 봉인 볼륨: fs-tree 루트가 바뀌었으니 **같은 트랜잭션에서 앵커도 갈아야** 한다.
  // 무결성 메타도 가상 오브젝트라 CoW 로 새 자리에 쓰고 매핑을 바꾼다. 앵커가 낡으면
  // macOS 가 볼륨을 아예 안 띄운다(해시 사슬의 시작점이 안 맞는다).
  std::vector<OmapKey> remapped_all = plan.remapped;
  int64_t integ_freed = -1;
  uint64_t integ_alloc = 0;
  if (plan.sealed) {
    if (!apsb.integrity_meta_oid)
      throw std::runtime_error("봉인 볼륨인데 integrity metadata oid 가 없음");
    auto oldk = old_omap.ResolveKey(apsb.integrity_meta_oid, nx.o.xid);
    if (!oldk) throw std::runtime_error("integrity metadata 매핑을 못 찾음");
    auto oldp = old_omap.ResolveExact(*oldk);
    if (!oldp) throw std::runtime_error("integrity metadata paddr 를 못 찾음");
    std::vector<uint8_t> im(bs);
    c.ReadBlock(*oldp, im.data());
    IntegrityMetaPhys imh{};
    std::memcpy(&imh, im.data(), sizeof imh);
    if (imh.hash_type != kApfsHashSha256 ||
        static_cast<size_t>(imh.root_hash_offset) + 32 > im.size())
      throw std::runtime_error("integrity metadata 형식이 예상과 다름");
    std::memcpy(im.data() + imh.root_hash_offset, plan.root_hash, 32);
    imh.o.xid = new_xid;
    std::memcpy(im.data(), &imh, sizeof imh);
    auto nb = sm.Allocate(1);
    if (nb.empty()) throw std::runtime_error("integrity metadata용 여유 블록 없음");
    SealBlock(im.data(), bs);
    c.WriteBlock(nb[0], im.data());
    vadd.push_back({{apsb.integrity_meta_oid, new_xid},
                    {0, bs, static_cast<uint64_t>(nb[0])}});
    remapped_all.push_back(*oldk);
    integ_freed = *oldp;
    integ_alloc = 1;
  }
  std::vector<OmapKey> history_entries;
  history_entries.reserve(old_mappings.size() + vadd.size());
  for (const auto& mapping : old_mappings)
    history_entries.push_back(mapping.key);
  for (const auto& [key, val] : vadd) {
    (void)val;
    history_entries.push_back(key);
  }
  uint32_t fs_index = kNxMaxFileSystems;
  for (uint32_t i = 0; i < kNxMaxFileSystems; i++)
    if (cp.sb.fs_oid[i] == fs_oid) { fs_index = i; break; }
  if (fs_index == kNxMaxFileSystems)
    throw std::runtime_error("CommitFsTreePlan volume fs_oid가 NXSB에 없음");
  auto snapshot_xids = snap.active
                           ? snap.active_xids
                           : SnapshotXidsForVolume(c, cp, fs_index);
  const OmapHistoryPlan history = PlanOmapHistory(history_entries, snapshot_xids);
  std::set<std::pair<uint64_t, uint64_t>> retained;
  for (const auto& key : history.retained) retained.insert({key.oid, key.xid});

  // **사라진 노드**의 oid — 편집이 매핑 제거를 요청했는데 새로 쓰지는 않은 것들.
  // `PlanOmapHistory` 는 oid 별 최신 매핑을 "live 상태"로 보고 보존하라고 하는데,
  // 그건 **아직 있는 노드** 이야기다. 삭제로 없어진 노드까지 보존하면 아무도 안
  // 가리키는 매핑이 남는다 — 새 검사 ⑥이 `omap 엔트리 10 ≠ 노드 9` 로 잡았다.
  // 스냅샷이 있으면 옛 시점이 그 매핑을 여전히 고르므로 이 예외를 걸지 않는다.
  std::set<uint64_t> rewritten;
  for (const auto& [oid, paddr] : plan.mapped) rewritten.insert(oid);
  const bool no_snapshots = snapshot_xids.empty();

  // 사라진 노드인지 한 군데서 판정한다 — **매핑과 블록을 같이** 놓아야 한다.
  // 매핑만 지우고 블록을 붙잡으면 fsck 가 `overallocation` 으로, 블록만 놓고 매핑을
  // 남기면 `orphan omap mapping` 으로 잡는다. 둘 다 실제로 밟았다.
  const auto is_gone = [&](uint64_t oid) {
    return no_snapshots && !rewritten.contains(oid);
  };

  std::vector<OmapKey> vrem;
  std::set<int64_t> retained_paddrs;
  for (const OmapKey& key : history.retained) {
    if (is_gone(key.oid)) continue;  // 없어진 노드의 자리는 붙잡지 않는다
    if (auto paddr = old_omap.ResolveExact(key)) retained_paddrs.insert(*paddr);
  }
  for (const OmapKey& key : remapped_all) {
    const bool gone = is_gone(key.oid);
    if (gone || !retained.contains({key.oid, key.xid})) {
      vrem.push_back(key);
      continue;
    }
    auto paddr = old_omap.ResolveExact(key);
    if (!paddr) throw std::runtime_error("보존할 OMAP mapping의 paddr를 못 찾음");
    retained_paddrs.insert(*paddr);
  }
  std::set<uint64_t> deferred_blocks;
  const auto defer_range = [&deferred_blocks](uint64_t start, uint64_t count) {
    if (count > UINT64_MAX - start)
      throw std::runtime_error("deferred free 범위가 오버플로");
    for (uint64_t p = start; p < start + count; p++)
      deferred_blocks.insert(p);
  };
  for (const auto& [start, count] : deferred_frees)
    defer_range(start, count);

  std::set<uint64_t> release_blocks;
  const auto release_block = [&release_blocks](int64_t paddr) {
    if (paddr < 0) throw std::runtime_error("음수 free paddr");
    release_blocks.insert(static_cast<uint64_t>(paddr));
  };
  std::set<uint64_t> container_release_blocks;
  const auto release_container_block = [&container_release_blocks](int64_t paddr) {
    if (paddr < 0) throw std::runtime_error("음수 container free paddr");
    container_release_blocks.insert(static_cast<uint64_t>(paddr));
  };
  for (int64_t paddr : plan.freed)
    if (!retained_paddrs.contains(paddr)) release_block(paddr);
  if (integ_freed >= 0 && !retained_paddrs.contains(integ_freed))
    release_block(integ_freed);
  auto oalloc = [&]() -> int64_t {
    auto b = sm.Allocate(1);
    if (b.empty()) throw std::runtime_error("omap 노드용 여유 블록 없음");
    return b[0];
  };
  OmapTreeWriter ow(c, new_xid);
  auto ores = ow.Apply(static_cast<int64_t>(om.tree_oid), vadd, vrem, oalloc);
  // omap 트리가 통째로 새 자리로 갔다 → omap_phys도 CoW해서 새 루트를 가리키게 하고,
  // APSB.omap_oid를 그 새 자리로 옮긴다. 여기까지 해야 옛 체크포인트가 온전히 남는다.
  {
    auto np = sm.Allocate(1);
    if (np.empty()) throw std::runtime_error("omap_phys용 여유 블록 없음");
    om.o.oid = static_cast<uint64_t>(np[0]);  // 물리 오브젝트: oid == paddr
    om.o.xid = new_xid;
    om.tree_oid = static_cast<uint64_t>(ores.new_root_paddr);
    if (snap.active) {
      om.snapshot_tree_oid = static_cast<uint64_t>(snap.tree_paddr);
      om.snap_count = snap.count;
      om.most_recent_snap = snap.most_recent;
    }
    std::memcpy(omp.data(), &om, sizeof om);
    SealBlock(omp.data(), bs);
    c.WriteBlock(np[0], omp.data());
    ores.allocated.push_back(np[0]);
    ores.freed.push_back(static_cast<int64_t>(apsb.omap_oid));
    apsb.omap_oid = static_cast<uint64_t>(np[0]);
    if (out_vol_omap_oid) *out_vol_omap_oid = apsb.omap_oid;
  }

  // ② APSB를 새 paddr로 CoW (o_xid = 새 체크포인트 xid) + 할당 회계.
  auto pa = sm.Allocate(1);
  if (pa.empty()) throw std::runtime_error("APSB용 여유 블록 없음");
  const int64_t PA = pa[0];
  // 볼륨 omap(트리+omap_phys)까지 볼륨 회계에 든다. 컨테이너 omap은 컨테이너 것이라 뺀다.
  for (int64_t paddr : ores.freed) release_block(paddr);
  release_block(old_apsb_paddr);
  std::set<uint64_t> own_free_blocks;
  for (uint64_t paddr : release_blocks)
    if (!deferred_blocks.contains(paddr) &&
        !retained_paddrs.contains(static_cast<int64_t>(paddr)))
      own_free_blocks.insert(paddr);
  // **실제로 쓴 노드 수**로 센다. `mapped.size()` 는 등록된 oid 수다 — 지금은 노드마다
  // oid 가 하나라 둘이 같지만, 한 판에서 같은 oid 를 두 번 쓰는 편집(언더플로 병합)을
  // 넣으면 등록 수가 실제 할당보다 적어져 반납이 더 많아지고
  // `APSB allocation counter underflow` 로 죽는다. 세는 기준을 실제 쓰기로 못박아 둔다.
  const uint64_t nalloc =
      plan.allocated_nodes + ores.allocated.size() + 1 + integ_alloc;
  const uint64_t nfree = own_free_blocks.size();
  // 삭제로 빈 노드가 사라지면 반납이 할당보다 많을 수 있다 — 부호 있는 연산으로 처리
  AccountVolumeBlocks(apsb, nalloc, nfree);
  apsb.o.oid = fs_oid;
  apsb.o.xid = new_xid;
  // **옛 블록을 통째로 읽어 와 아는 필드만 덮는다.** 제로 블록에 구조체(976B)만 복사하면
  // 우리가 모델링하지 않은 뒷부분(실측 1128B까지 내용이 있다 — 약 152B)이 날아간다.
  // 평문 볼륨에선 티가 안 났지만 암호화 볼륨에선 macOS 가 새 파일을 못 보게 만들었다.
  std::vector<uint8_t> ab(bs);
  c.ReadBlock(old_apsb_paddr, ab.data());
  std::memcpy(ab.data(), &apsb, sizeof apsb);
  SealBlock(ab.data(), bs);
  c.WriteBlock(PA, ab.data());

  // ③ 컨테이너 omap도 같은 방식으로 CoW: (fs_oid,옛xid) 제거 + (fs_oid,새xid)→새 APSB.
  // 새 컨테이너 omap_phys 자리는 NX 슈퍼블록의 omap_oid 로 넘어간다(호출자가 커밋에 전달).
  // Apple 규약상 container OMAP은 MANUALLY_MANAGED라 snapshot을 지원하지 않는다.
  // UseSnapshot도 latest APSB에서 snap-meta를 찾은 뒤 sblock_oid 물리 APSB를 직접 읽고
  // volume OMAP에 xid 상한을 적용하므로 container APSB history를 snapshot용으로 남기지 않는다.
  std::vector<uint8_t> cop(bs);
  c.ReadBlock(static_cast<int64_t>(nx.omap_oid), cop.data());
  OmapPhys com;
  std::memcpy(&com, cop.data(), sizeof com);
  OmapTreeWriter cw(c, new_xid);
  auto cres = cw.Apply(static_cast<int64_t>(com.tree_oid),
                       {{{fs_oid, new_xid}, {0, bs, static_cast<uint64_t>(PA)}}},
                       {{fs_oid, old_apsb_xid}}, oalloc);
  {
    auto np = sm.Allocate(1);
    if (np.empty()) throw std::runtime_error("컨테이너 omap_phys용 여유 블록 없음");
    com.o.oid = static_cast<uint64_t>(np[0]);
    com.o.xid = new_xid;
    com.tree_oid = static_cast<uint64_t>(cres.new_root_paddr);
    std::memcpy(cop.data(), &com, sizeof com);
    SealBlock(cop.data(), bs);
    c.WriteBlock(np[0], cop.data());
    cres.allocated.push_back(np[0]);
    cres.freed.push_back(static_cast<int64_t>(nx.omap_oid));
    ores.new_nx_omap_oid = static_cast<uint64_t>(np[0]);
  }
  for (int64_t paddr : cres.freed) release_container_block(paddr);
  std::set<uint64_t> free_blocks = deferred_blocks;
  free_blocks.insert(release_blocks.begin(), release_blocks.end());
  free_blocks.insert(container_release_blocks.begin(),
                     container_release_blocks.end());
  for (int64_t paddr : retained_paddrs)
    free_blocks.erase(static_cast<uint64_t>(paddr));

  // ④ 옛 블록 반납 (할당이 다 끝난 뒤여야 방금 쓴 블록과 겹치지 않는다).
  // 모든 해제 경로를 합쳐 한 번만 반영한다. snapshot history에 남은 OMAP
  // mapping의 paddr는 최종 union에서도 제외한다.
  for (auto it = free_blocks.begin(); it != free_blocks.end();) {
    const uint64_t start = *it;
    uint64_t count = 1;
    auto next = it;
    ++next;
    while (next != free_blocks.end() && *next == start + count) {
      count++;
      ++next;
    }
    sm.Free(start, count);
    it = next;
  }
  if (exact_main_fq) sm.PreflightPendingMainFq();
  // 비트맵·cib 도 **CoW** — 새 자리는 internal pool 에서 잡고(아무 여유 블록이나 쓰면
  // fsck 가 "cib address is not in the internal pool" 로 거부한다 — 실측), 옛 자리는
  // fq[IP] 프리큐에 등록한다. 커밋 전 크래시 시 옛 체크포인트의 비트맵·cib 가 그대로
  // 남으므로 누수도 이중 할당도 없다. 모든 Free() 이후여야 더러운 청크 집합이 최종이다.
  sm.CommitMetadataCoW(new_xid);
  return ores;
}

// inode 값의 DSTREAM 확장필드를 새 크기로 갱신한다. 없으면 새로 붙인다(빈 파일에
// 처음 내용을 이어 쓸 때). **확장필드는 타입 오름차순**이라 NAME(4) 뒤, 그 자리에 넣는다.
// 나머지 확장필드는 그대로 보존한다 — 통째로 다시 만들면 다른 정보가 날아간다.
// inode 값의 확장필드를 뜯고 다시 조립하는 공통 골격. 확장필드는 (타입 오름차순)
// XField 배열 + 8바이트 정렬된 데이터로 이어 붙는다.
struct InodeXFields {
  std::vector<XField> fields;
  std::vector<std::vector<uint8_t>> datas;
};

static InodeXFields ParseInodeXFields(const std::vector<uint8_t>& val) {
  if (val.size() < sizeof(JInodeVal) + sizeof(XfBlob))
    throw std::runtime_error("inode 값에 확장필드가 없음");
  XfBlob blob;
  std::memcpy(&blob, val.data() + sizeof(JInodeVal), sizeof blob);
  size_t epos = sizeof(JInodeVal) + sizeof(XfBlob);
  size_t dpos = epos + blob.num_exts * sizeof(XField);
  InodeXFields out;
  for (uint16_t i = 0; i < blob.num_exts; i++) {
    if (epos + sizeof(XField) > val.size()) throw std::runtime_error("확장필드 잘림");
    XField f;
    std::memcpy(&f, val.data() + epos, sizeof f);
    epos += sizeof(XField);
    if (dpos + f.size > val.size()) throw std::runtime_error("확장필드 데이터 잘림");
    out.datas.emplace_back(val.begin() + dpos, val.begin() + dpos + f.size);
    out.fields.push_back(f);
    dpos += (f.size + 7) & ~size_t{7};
  }
  return out;
}

static std::vector<uint8_t> BuildInodeValue(const std::vector<uint8_t>& val,
                                            const InodeXFields& xf,
                                            uint64_t timestamp) {
  size_t used = 0;
  for (const auto& d : xf.datas) used += (d.size() + 7) & ~size_t{7};
  std::vector<uint8_t> out(val.begin(), val.begin() + sizeof(JInodeVal));
  if (timestamp) {
    JInodeVal inode;
    std::memcpy(&inode, out.data(), sizeof inode);
    inode.mod_time = inode.change_time = timestamp;
    std::memcpy(out.data(), &inode, sizeof inode);
  }
  XfBlob nb{static_cast<uint16_t>(xf.fields.size()),
            static_cast<uint16_t>(used)};
  const uint8_t* nbp = reinterpret_cast<const uint8_t*>(&nb);
  out.insert(out.end(), nbp, nbp + sizeof nb);
  for (const auto& f : xf.fields) {
    const uint8_t* fp = reinterpret_cast<const uint8_t*>(&f);
    out.insert(out.end(), fp, fp + sizeof f);
  }
  for (const auto& d : xf.datas) {
    out.insert(out.end(), d.begin(), d.end());
    out.resize(out.size() + (((d.size() + 7) & ~size_t{7}) - d.size()), 0);
  }
  return out;
}

// 확장필드 하나를 넣거나 고치거나(데이터가 비면) 뺀다. 타입 오름차순을 지킨다.
static void PutInodeXField(InodeXFields& xf, uint8_t type, uint8_t flags,
                           const std::vector<uint8_t>& data) {
  for (size_t i = 0; i < xf.fields.size(); i++) {
    if (xf.fields[i].type != type) continue;
    if (data.empty()) {
      xf.fields.erase(xf.fields.begin() + static_cast<long>(i));
      xf.datas.erase(xf.datas.begin() + static_cast<long>(i));
    } else {
      xf.fields[i].size = static_cast<uint16_t>(data.size());
      xf.datas[i] = data;
    }
    return;
  }
  if (data.empty()) return;
  size_t at = xf.fields.size();
  for (size_t i = 0; i < xf.fields.size(); i++)
    if (xf.fields[i].type > type) { at = i; break; }
  xf.fields.insert(xf.fields.begin() + static_cast<long>(at),
                   XField{type, flags, static_cast<uint16_t>(data.size())});
  xf.datas.insert(xf.datas.begin() + static_cast<long>(at), data);
}

static std::vector<uint8_t> SetInodeDstream(const std::vector<uint8_t>& val,
                                            uint64_t new_size,
                                            uint64_t alloced,
                                            uint64_t default_crypto_id,
                                            uint64_t timestamp) {
  InodeXFields xf = ParseInodeXFields(val);
  bool found = false;
  for (size_t i = 0; i < xf.fields.size(); i++) {
    if (xf.fields[i].type != kInoExtTypeDstream) continue;
    if (xf.datas[i].size() < sizeof(JDstream))
      throw std::runtime_error("DSTREAM 확장필드가 짧음");
    JDstream ds;
    std::memcpy(&ds, xf.datas[i].data(), sizeof ds);
    ds.size = new_size;
    ds.alloced_size = alloced;
    ds.total_bytes_written = new_size;
    std::memcpy(xf.datas[i].data(), &ds, sizeof ds);
    found = true;
    break;
  }
  if (!found) {  // 빈 파일에 처음 붙이는 경우
    JDstream ds{};
    ds.size = new_size;
    ds.alloced_size = alloced;
    ds.default_crypto_id = default_crypto_id;
    ds.total_bytes_written = new_size;
    ds.total_bytes_read = 0;
    const uint8_t* p = reinterpret_cast<const uint8_t*>(&ds);
    PutInodeXField(xf, kInoExtTypeDstream, 0x20,  // flags 0x20 (실측)
                   std::vector<uint8_t>(p, p + sizeof ds));
  }
  return BuildInodeValue(val, xf, timestamp);
}

// 익스텐트 목록의 구멍(pbn=0) 바이트 합.
static uint64_t SparseBytesOf(const std::vector<ExtentRec>& exts) {
  uint64_t n = 0;
  for (const auto& e : exts)
    if (e.pbn == 0) n += e.len;
  return n;
}

// 구멍 바이트 수를 아이노드에 적는다. macOS 는 이 값으로 `st_blocks` 를 낸다
// (alloced_size − 이 값). 0 이면 확장필드와 SPARSE 비트를 걷어낸다.
static std::vector<uint8_t> SetInodeSparseBytes(const std::vector<uint8_t>& val,
                                                uint64_t sparse_bytes) {
  InodeXFields xf = ParseInodeXFields(val);
  std::vector<uint8_t> data;
  if (sparse_bytes) {
    data.resize(8);
    std::memcpy(data.data(), &sparse_bytes, 8);
  }
  PutInodeXField(xf, kInoExtTypeSparseBytes, kInoExtFlagSparseBytes, data);
  std::vector<uint8_t> out = BuildInodeValue(val, xf, /*timestamp=*/0);
  JInodeVal inode;
  std::memcpy(&inode, out.data(), sizeof inode);
  if (sparse_bytes)
    inode.internal_flags |= kInodeIsSparse;
  else
    inode.internal_flags &= ~kInodeIsSparse;
  std::memcpy(out.data(), &inode, sizeof inode);
  return out;
}

// inode 값의 NAME 확장필드만 새 이름으로 갈아끼운다. **다른 확장필드(DSTREAM 등)는 반드시
// 보존해야 한다** — 통째로 다시 만들면 데이터 있는 파일의 스트림 정보가 날아간다.
// 배치: JInodeVal | XfBlob{개수, 데이터부 크기} | XField[개수] | 각 데이터(8정렬 패딩)
static std::vector<uint8_t> ReplaceInodeName(const std::vector<uint8_t>& val,
                                             const std::string& newname) {
  if (val.size() < sizeof(JInodeVal) + sizeof(XfBlob))
    throw std::runtime_error("inode 값에 확장필드가 없음");
  XfBlob blob;
  std::memcpy(&blob, val.data() + sizeof(JInodeVal), sizeof blob);
  size_t epos = sizeof(JInodeVal) + sizeof(XfBlob);
  size_t dpos = epos + blob.num_exts * sizeof(XField);

  std::vector<XField> fields;
  std::vector<std::vector<uint8_t>> datas;
  for (uint16_t i = 0; i < blob.num_exts; i++) {
    if (epos + sizeof(XField) > val.size()) throw std::runtime_error("확장필드 잘림");
    XField f;
    std::memcpy(&f, val.data() + epos, sizeof f);
    epos += sizeof(XField);
    if (dpos + f.size > val.size()) throw std::runtime_error("확장필드 데이터 잘림");
    datas.emplace_back(val.begin() + dpos, val.begin() + dpos + f.size);
    fields.push_back(f);
    dpos += (f.size + 7) & ~size_t{7};
  }

  bool found = false;
  for (size_t i = 0; i < fields.size(); i++) {
    if (fields[i].type != kInoExtTypeName) continue;
    fields[i].size = static_cast<uint16_t>(newname.size() + 1);  // NUL 포함
    datas[i].assign(newname.begin(), newname.end());
    datas[i].push_back(0);
    found = true;
  }
  if (!found) throw std::runtime_error("inode에 NAME 확장필드가 없음");

  size_t used = 0;
  for (const auto& d : datas) used += (d.size() + 7) & ~size_t{7};
  std::vector<uint8_t> out(val.begin(), val.begin() + sizeof(JInodeVal));
  XfBlob nb{static_cast<uint16_t>(fields.size()), static_cast<uint16_t>(used)};
  const uint8_t* nbp = reinterpret_cast<const uint8_t*>(&nb);
  out.insert(out.end(), nbp, nbp + sizeof nb);
  for (const auto& f : fields) {
    const uint8_t* fp = reinterpret_cast<const uint8_t*>(&f);
    out.insert(out.end(), fp, fp + sizeof f);
  }
  for (const auto& d : datas) {
    out.insert(out.end(), d.begin(), d.end());
    out.resize(out.size() + (((d.size() + 7) & ~size_t{7}) - d.size()), 0);
  }
  return out;
}

// 임페멀 오브젝트를 재사용하며 xid만 올린 새 체크포인트를 디스크립터 링에 추가.
// (오프라인 편집: 물리/가상 오브젝트를 제자리 갱신한 뒤 이걸로 새 트랜잭션을 확정)
// new_next_oid>0 이면 새 NX 슈퍼블록의 next_oid를 그 값으로 올린다 (노드 oid 할당용).
uint64_t CommitReuseCheckpoint(Container& c, const CheckpointInfo& cp,
                               uint64_t new_next_oid) {
  const NxSuperblock& old = cp.sb;
  // 트리형(비연속) 체크포인트 영역은 **읽기만** 한다. 여기서 막지 않으면 아래가
  // `xp_desc_base + i` 를 주소로 써서 엉뚱한 블록을 덮는다 — base 가 트리 oid 다.
  if ((old.xp_desc_blocks & 0x80000000u) || (old.xp_data_blocks & 0x80000000u))
    throw std::system_error(
        ENOTSUP, std::generic_category(),
        "non-contiguous checkpoint rings are unsupported for writes");
  const uint32_t bs = c.block_size();
  uint32_t ring = old.xp_desc_blocks & 0x7fffffffu;

  // 맵이 여러 블록일 수 있다 — **전부** 모은다. 하나만 다시 쓰면 나머지가 옛 xid 로
  // 남아 체크포인트가 어긋난다.
  std::vector<uint32_t> map_slots_found;
  for (uint32_t k = 0; k < old.xp_desc_len; k++) {
    uint32_t i = (old.xp_desc_index + k) % ring;
    std::vector<uint8_t> b(bs);
    c.ReadBlock(old.xp_desc_base + i, b.data());
    ObjPhys o;
    std::memcpy(&o, b.data(), sizeof o);
    if ((o.type & kObjTypeMask) == kObjTypeCheckpointMap) map_slots_found.push_back(i);
  }
  if (map_slots_found.empty())
    throw std::runtime_error("체크포인트 맵 블록을 못 찾음");

  uint64_t new_xid = old.o.xid + 1;
  // 링을 전진시키지 않고 현재 체크포인트의 슬롯을 제자리 덮어쓴다.
  // (오프라인 편집: 링 wrap이 마운트 드라이버와 어긋나는 문제를 피한다.
  //  맵은 xp_desc_index, 슈퍼블록은 index+1 — dumpcp로 확인한 배치)
  uint32_t map_slot = old.xp_desc_index % ring;
  uint32_t sb_slot =
      (old.xp_desc_index + static_cast<uint32_t>(map_slots_found.size())) % ring;

  for (uint32_t slot : map_slots_found) {
    std::vector<uint8_t> mapblk(bs);
    c.ReadBlock(old.xp_desc_base + slot, mapblk.data());
    ObjPhys mo;
    std::memcpy(&mo, mapblk.data(), sizeof mo);
    mo.xid = new_xid;
    mo.oid = old.xp_desc_base + slot;  // 물리 오브젝트: oid==paddr (fsck cpm 검사)
    std::memcpy(mapblk.data(), &mo, sizeof mo);
    SealBlock(mapblk.data(), bs);
    c.WriteBlock(old.xp_desc_base + slot, mapblk.data());
  }

  std::vector<uint8_t> sbblk(bs);
  c.ReadBlock(old.xp_desc_base + cp.desc_index, sbblk.data());
  NxSuperblock ns;
  std::memcpy(&ns, sbblk.data(), sizeof ns);
  ns.o.xid = new_xid;
  if (ns.next_xid <= new_xid) ns.next_xid = new_xid + 1;
  if (new_next_oid > ns.next_oid) ns.next_oid = new_next_oid;
  ns.xp_desc_index = map_slot;
  ns.xp_desc_len = static_cast<uint32_t>(map_slots_found.size()) + 1;
  ns.xp_desc_next = old.xp_desc_next;  // 슬롯 재사용이라 next는 그대로
  std::memcpy(sbblk.data(), &ns, sizeof ns);
  SealBlock(sbblk.data(), bs);
  c.WriteBlock(old.xp_desc_base + sb_slot, sbblk.data());
  // 앵커(block 0)도 최신 슈퍼블록으로 갱신한다. 실제 APFS가 매 커밋마다 하는 것 —
  // 안 하면 링이 감긴 뒤 앵커가 낡아 마운트 드라이버가 컨테이너를 거부한다.
  c.WriteBlock(0, sbblk.data());
  return new_xid;
}

CheckpointSlotPreflight PreflightCheckpointFull(Container& c,
                                                 const CheckpointInfo& cp) {
  const NxSuperblock& nx = cp.sb;
  if ((nx.xp_desc_blocks & 0x80000000u) ||
      (nx.xp_data_blocks & 0x80000000u))
    throw std::system_error(
        ENOTSUP, std::generic_category(),
        "non-contiguous checkpoint rings are unsupported for snapshot lifecycle");
  const uint32_t dring = nx.xp_desc_blocks;
  const uint32_t vring = nx.xp_data_blocks;
  if (dring < 4 || !vring || nx.xp_desc_len > dring || nx.xp_data_len > vring ||
      nx.xp_desc_index >= dring || nx.xp_desc_next >= dring ||
      nx.xp_data_index >= vring || nx.xp_data_next >= vring ||
      nx.xp_desc_base < 0 || nx.xp_data_base < 0 ||
      static_cast<uint64_t>(nx.xp_desc_base) >= c.block_count() ||
      dring > c.block_count() - static_cast<uint64_t>(nx.xp_desc_base) ||
      static_cast<uint64_t>(nx.xp_data_base) >= c.block_count() ||
      vring > c.block_count() - static_cast<uint64_t>(nx.xp_data_base))
    throw std::system_error(ENOTSUP, std::generic_category(),
                            "unsupported checkpoint ring layout");
  const uint64_t desc_begin = static_cast<uint64_t>(nx.xp_desc_base);
  const uint64_t desc_end = desc_begin + dring;
  const uint64_t data_begin = static_cast<uint64_t>(nx.xp_data_base);
  const uint64_t data_end = data_begin + vring;
  if (desc_begin < data_end && data_begin < desc_end)
    throw std::system_error(ENOTSUP, std::generic_category(),
                            "checkpoint descriptor/data rings overlap");

  std::vector<bool> desc_live(dring, false), data_live(vring, false);
  for (uint32_t i = 0; i < nx.xp_desc_len; i++)
    desc_live[(nx.xp_desc_index + i) % dring] = true;
  for (uint32_t i = 0; i < nx.xp_data_len; i++)
    data_live[(nx.xp_data_index + i) % vring] = true;

  size_t mappings = 0;
  std::set<uint64_t> mapping_oids;
  const size_t mapping_capacity =
      (c.block_size() - sizeof(CheckpointMapPhys)) / sizeof(CheckpointMapping);
  for (uint32_t k = 0; k < nx.xp_desc_len; k++) {
    const uint32_t i = (nx.xp_desc_index + k) % dring;
    std::vector<uint8_t> block(c.block_size());
    c.ReadBlock(nx.xp_desc_base + i, block.data());
    ObjPhys object{};
    std::memcpy(&object, block.data(), sizeof object);
    if ((object.type & kObjTypeMask) != kObjTypeCheckpointMap) continue;
    CheckpointMapPhys map{};
    std::memcpy(&map, block.data(), sizeof map);
    if (map.count > mapping_capacity || map.count > vring ||
        mappings > vring - map.count)
      throw std::runtime_error("checkpoint mapping count out of range");
    size_t off = sizeof map;
    for (uint32_t m = 0; m < map.count; m++) {
      CheckpointMapping mapping{};
      std::memcpy(&mapping, block.data() + off, sizeof mapping);
      off += sizeof mapping;
      if ((mapping.type & kObjStorageMask) != kObjEphemeral ||
          mapping.size != c.block_size() || !mapping.oid ||
          mapping.paddr < static_cast<uint64_t>(nx.xp_data_base) ||
          mapping.paddr >= static_cast<uint64_t>(nx.xp_data_base) + vring ||
          !mapping_oids.insert(mapping.oid).second)
        throw std::system_error(
            ENOTSUP, std::generic_category(),
            "checkpoint mapping shape은 단일 블록 ephemeral만 지원");
    }
    mappings += map.count;
  }
  if (!mappings || mappings > vring)
    throw std::system_error(ENOTSUP, std::generic_category(),
                            "unsupported checkpoint mapping count");
  for (size_t i = 0; i < mappings; i++)
    if (data_live[(nx.xp_data_next + i) % vring])
      throw std::system_error(ENOTSUP, std::generic_category(),
                              "checkpoint data ring would overlap live checkpoint");
  // 매핑이 많으면 맵 블록이 여러 개가 된다. 블록마다 헤더가 붙으므로 용량은
  // (블록 - 헤더) / 매핑 이고, 마지막 블록에만 CHECKPOINT_MAP_LAST 를 준다.
  const uint32_t map_slots = static_cast<uint32_t>(
      (mappings + mapping_capacity - 1) / mapping_capacity);
  if (!map_slots || map_slots + 1 > dring)
    throw std::system_error(ENOTSUP, std::generic_category(),
                            "checkpoint map 이 디스크립터 링을 넘는다");
  // 맵 블록들 + NX 슈퍼블록이 살아 있는 체크포인트와 겹치면 안 된다.
  for (uint32_t i = 0; i <= map_slots; i++)
    if (desc_live[(nx.xp_desc_next + i) % dring])
      throw std::system_error(
          ENOTSUP, std::generic_category(),
          "checkpoint descriptor ring would overlap live checkpoint");
  return {static_cast<uint32_t>(mappings), map_slots + 1};
}

static void PreflightLifecycleReaper(Container& c,
                                     const CheckpointInfo& cp) {
  const auto paddr = c.ResolveEphemeral(cp.sb, cp.sb.reaper_oid);
  if (!paddr)
    throw std::system_error(ENOTSUP, std::generic_category(),
                            "snapshot lifecycle reaper is unavailable");
  std::vector<uint8_t> block(c.block_size());
  c.ReadBlock(*paddr, block.data());
  NxReaperPhys reaper{};
  std::memcpy(&reaper, block.data(), sizeof reaper);
  if (!VerifyBlockChecksum(block.data(), c.block_size()) ||
      reaper.o.oid != cp.sb.reaper_oid ||
      (reaper.o.type & (kObjStorageMask | kObjTypeMask)) !=
          (kObjEphemeral | kObjTypeNxReaper) ||
      reaper.completed_id >= reaper.next_reap_id ||
      reaper.head != reaper.tail ||
      reaper.rlcount != 0 || reaper.type != 0 || reaper.size != 0 ||
      reaper.fs_oid != 0 || reaper.oid != 0 || reaper.xid != 0 ||
      reaper.nrle_flags != 0 ||
      reaper.state_buffer_size > c.block_size() - sizeof(NxReaperPhys))
    throw std::system_error(
        ENOTSUP, std::generic_category(),
        "active or unsupported reaper requires stage-1/2 lifecycle integration");
}

// 제대로 된 체크포인트 커밋: 임페멀 오브젝트(spaceman·reaper·프리큐 트리)를 전부 새 xp_data
// 슬롯에 새 xid로 다시 쓰고, 새 체크포인트 맵과 NX 슈퍼블록을 링에 전진 배치한다.
// (linux-apfs-rw transaction.c 방식. 새 가상 오브젝트를 만드는 트랜잭션은 이게 필요 —
//  임페멀 재사용으론 macOS가 거부.) sm 은 CommitMetadataCoW 까지 끝난 상태로 넘긴다 —
//  spaceman_phys 는 SealedPhys 로, fq[IP] 트리는 SealedFqIpTree 로 갱신본을 받는다.
uint64_t CommitCheckpointFull(Container& c, const CheckpointInfo& cp,
                              Spaceman& sm, uint64_t new_next_oid,
                              uint64_t new_nx_omap_oid,
                              Container::WriteBatch* snapshot_batch,
                              const std::function<void(NxSuperblock&)>* nx_patch) {
  std::optional<Container::WriteBatch> owned_batch;
  if (!snapshot_batch) {
    owned_batch.emplace(c.BeginWriteBatch());
    snapshot_batch = &*owned_batch;
  }
  const auto preflight = PreflightCheckpointFull(c, cp);
  const NxSuperblock& old = cp.sb;
  const uint32_t bs = c.block_size();
  const uint64_t new_xid = old.o.xid + 1;
  const uint32_t dring = old.xp_desc_blocks;
  const uint32_t vring = old.xp_data_blocks;

  // 1) 현재 체크포인트 맵에서 임페멀 매핑 수집
  std::vector<CheckpointMapping> ephs;
  for (uint32_t k = 0; k < old.xp_desc_len; k++) {
    uint32_t i = (old.xp_desc_index + k) % dring;
    std::vector<uint8_t> b(bs);
    c.ReadBlock(old.xp_desc_base + i, b.data());
    ObjPhys o;
    std::memcpy(&o, b.data(), sizeof o);
    if ((o.type & kObjTypeMask) != kObjTypeCheckpointMap) continue;
    CheckpointMapPhys h;
    std::memcpy(&h, b.data(), sizeof h);
    size_t off = sizeof(CheckpointMapPhys);
    for (uint32_t m = 0; m < h.count; m++) {
      CheckpointMapping cm;
      std::memcpy(&cm, b.data() + off, sizeof cm);
      off += sizeof cm;
      ephs.push_back(cm);
    }
  }
  if (ephs.empty()) throw std::runtime_error("임페멀 매핑을 못 찾음");
  if (ephs.size() != preflight.data_slots)
    throw std::runtime_error("checkpoint slot preflight와 mapping 수가 달라짐");

  // 2) 각 임페멀을 새 xp_data 슬롯에 새 xid로 쓴다 (xp_data_next부터 전진)
  uint32_t data_start = old.xp_data_next % vring;
  uint32_t data_slot = data_start;
  std::vector<CheckpointMapping> nm;
  // 다중 노드였던 fq[MAIN] 을 리프 하나로 접었으면 나머지 노드는 트리에 없다.
  // 그 매핑을 새 맵에 실으면 아무도 안 가리키는 노드가 계속 따라다니고, 다음 읽기에서
  // node_count 와 실제 노드 수가 어긋난다. 블록은 체크포인트 데이터 링에 있으므로
  // 싣지 않는 것만으로 슬롯이 재사용된다 — 비트맵 회계와는 무관하다.
  const auto dropped_list = sm.AllFqDroppedOids();
  std::set<uint64_t> superseded(dropped_list.begin(), dropped_list.end());
  // 이번에 다시 쓴 노드도 옛 매핑을 통과시키면 **같은 oid 가 맵에 두 번** 들어간다.
  // 그러면 ResolveEphemeral 이 낡은 쪽을 집어 레코드가 조용히 사라진다 (실제로 겪었다:
  // key_count 160 인데 걸어서 154 만 나왔다).
  for (const auto& extra : sm.AllFqExtraNodes()) superseded.insert(extra.oid);
  for (auto& e : ephs) {
    if (superseded.count(e.oid)) continue;
    std::vector<uint8_t> obj;
    if (e.oid == old.spaceman_oid) {
      obj = sm.SealedPhys(new_xid);
    } else if (e.oid == sm.fq_ip_tree_oid()) {
      // 이번 트랜잭션이 IP 를 썼으면 갱신된 fq[IP] 트리 (안 썼으면 빈 벡터 → 복사 폴백)
      obj = sm.SealedFqIpTree(new_xid);
    } else {
      // 프리큐 루트면 갱신된 트리 (안 건드렸으면 빈 벡터 → 복사 폴백).
      // Fusion 은 큐가 둘이라 oid 로 물어본다.
      obj = sm.SealedFqTreeForOid(e.oid, new_xid);
    }
    if (obj.empty()) {
      obj.resize(bs);
      c.ReadBlock(static_cast<int64_t>(e.paddr), obj.data());
      ObjPhys o;
      std::memcpy(&o, obj.data(), sizeof o);
      o.xid = new_xid;
      std::memcpy(obj.data(), &o, sizeof o);
      SealBlock(obj.data(), bs);
    }
    int64_t np = old.xp_data_base + data_slot;
    c.WriteBlock(np, obj.data());
    CheckpointMapping x = e;
    x.paddr = static_cast<uint64_t>(np);
    nm.push_back(x);
    data_slot = (data_slot + 1) % vring;
  }
  // fq[MAIN] 이 리프 하나를 넘어 분할됐으면 새 노드들도 링에 싣고 매핑을 추가한다.
  // 이 노드들은 기존 맵에 없던 임페멀 오브젝트다 — oid 는 nx.next_oid 공간에서 나온다.
  for (const auto& extra : sm.AllFqExtraNodes()) {
    std::vector<uint8_t> obj = extra.block;
    ObjPhys o;
    std::memcpy(&o, obj.data(), sizeof o);
    o.xid = new_xid;
    std::memcpy(obj.data(), &o, sizeof o);
    SealBlock(obj.data(), bs);
    const int64_t np = old.xp_data_base + data_slot;
    c.WriteBlock(np, obj.data());
    CheckpointMapping x{};
    x.type = kObjEphemeral | kObjTypeBtreeNode;
    x.subtype = kObjTypeSpacemanFreeQueue;
    x.size = bs;
    x.oid = extra.oid;
    x.paddr = static_cast<uint64_t>(np);
    nm.push_back(x);
    data_slot = (data_slot + 1) % vring;
  }
  uint32_t data_len = static_cast<uint32_t>(nm.size());
  // 링과 맵 블록이 늘어난 매핑을 감당하는지 — preflight 는 옛 개수로만 확인했다.
  {
    const size_t map_capacity =
        (bs - sizeof(CheckpointMapPhys)) / sizeof(CheckpointMapping);
    // 맵은 여러 블록으로 나뉜다 — 이제 매핑 수가 아니라 **디스크립터 링에 맵 N장 +
    // 슈퍼블록 1장이 들어가는가**가 한계다.
    const size_t need_maps = (nm.size() + map_capacity - 1) / map_capacity;
    if (data_len > vring || need_maps + 1 > dring)
      throw std::system_error(
          ENOTSUP, std::generic_category(),
          "fq[MAIN] 분할이 체크포인트 링을 넘는다");
    std::vector<bool> data_live(vring, false);
    for (uint32_t i = 0; i < old.xp_data_len; i++)
      data_live[(old.xp_data_index + i) % vring] = true;
    for (uint32_t i = 0; i < data_len; i++)
      if (data_live[(old.xp_data_next + i) % vring])
        throw std::system_error(
            ENOTSUP, std::generic_category(),
            "체크포인트 데이터 링이 살아 있는 체크포인트와 겹친다");
  }

  // 3) 새 체크포인트 맵 블록들. 매핑이 한 블록에 안 들어가면 여러 장으로 나누고
  //    **마지막 장에만** CHECKPOINT_MAP_LAST 를 준다.
  const size_t map_capacity =
      (bs - sizeof(CheckpointMapPhys)) / sizeof(CheckpointMapping);
  const uint32_t map_slots =
      static_cast<uint32_t>((nm.size() + map_capacity - 1) / map_capacity);
  const uint32_t map_slot = old.xp_desc_next % dring;
  const uint32_t sb_slot = (map_slot + map_slots) % dring;
  for (uint32_t mi = 0; mi < map_slots; mi++) {
    const uint32_t slot = (map_slot + mi) % dring;
    const size_t first = static_cast<size_t>(mi) * map_capacity;
    const size_t count = std::min(map_capacity, nm.size() - first);
    std::vector<uint8_t> mb(bs, 0);
    CheckpointMapPhys mh{};
    mh.o.oid = old.xp_desc_base + slot;  // 물리: oid==paddr
    mh.o.xid = new_xid;
    mh.o.type = kObjTypeCheckpointMap | 0x40000000u;  // PHYSICAL
    mh.flags = (mi + 1 == map_slots) ? 0x1 : 0x0;     // 마지막만 LAST
    mh.count = static_cast<uint32_t>(count);
    std::memcpy(mb.data(), &mh, sizeof mh);
    size_t off = sizeof(CheckpointMapPhys);
    for (size_t k = 0; k < count; k++) {
      std::memcpy(mb.data() + off, &nm[first + k], sizeof nm[first + k]);
      off += sizeof nm[first + k];
    }
    SealBlock(mb.data(), bs);
    c.WriteBlock(old.xp_desc_base + slot, mb.data());
  }

  // 새 NX가 가리킬 임페멀 객체와 checkpoint map을 먼저 내구화한다.
  // 이 장벽 뒤에만 NX ring과 block-0 anchor를 공개할 수 있다.
  snapshot_batch->FlushPhase();
  c.device().Sync();

  // 4) NX 슈퍼블록
  std::vector<uint8_t> sbblk(bs);
  c.ReadBlock(old.xp_desc_base + cp.desc_index, sbblk.data());
  NxSuperblock ns;
  std::memcpy(&ns, sbblk.data(), sizeof ns);
  ns.o.xid = new_xid;
  ns.next_xid = new_xid + 1;
  if (new_next_oid > ns.next_oid) ns.next_oid = new_next_oid;
  // fq[MAIN] 분할이 임페멀 노드 oid 를 발급했으면 카운터가 그만큼 올라가야 한다 —
  // 안 그러면 다음 트랜잭션이 같은 oid 를 다시 내준다.
  if (sm.next_oid() > ns.next_oid) ns.next_oid = sm.next_oid();
  if (new_nx_omap_oid) ns.omap_oid = new_nx_omap_oid;  // 컨테이너 omap이 CoW로 옮겨감
  ns.xp_desc_index = map_slot;
  ns.xp_desc_len = map_slots + 1;   // 맵 블록들 + 슈퍼블록
  ns.xp_desc_next = (sb_slot + 1) % dring;
  ns.xp_data_index = data_start;
  ns.xp_data_len = data_len;
  ns.xp_data_next = data_slot;
  // 중간 트리가 옮겨 갔으면 새 자리를 적는다 (물리 오브젝트라 oid == paddr).
  if (const int64_t mt = sm.new_fusion_mt_oid())
    ns.fusion_mt_oid = static_cast<uint64_t>(mt);
  if (nx_patch) (*nx_patch)(ns);  // 볼륨 목록 등 이 함수가 모르는 필드
  std::memcpy(sbblk.data(), &ns, sizeof ns);
  SealBlock(sbblk.data(), bs);
  c.WriteBlock(old.xp_desc_base + sb_slot, sbblk.data());
  c.WriteBlock(0, sbblk.data());  // 앵커 갱신
  if (owned_batch) {
    owned_batch->Flush();
    c.device().Sync();
  }
  return new_xid;
}

std::vector<uint8_t> ReadLocalFile(const std::string& p) {
  FILE* f = fopen(p.c_str(), "rb");
  if (!f) throw std::runtime_error(p + " 열기 실패");
  std::vector<uint8_t> v;
  uint8_t buf[65536];
  size_t n;
  while ((n = fread(buf, 1, sizeof buf, f)) > 0) v.insert(v.end(), buf, buf + n);
  int error = ferror(f) ? (errno ? errno : EIO) : 0;
  if (fclose(f) != 0 && error == 0) error = errno ? errno : EIO;
  if (error != 0)
    throw std::system_error(error, std::generic_category(), p + " 읽기 실패");
  return v;
}

WriteOps::Result WriteOps::CreateSymlink(const std::string& path,
                                         const std::string& target) {
  if (target.empty())
    throw std::system_error(EINVAL, std::generic_category(), "링크 대상이 비었음");
  if (target.find('\0') != std::string::npos)
    throw std::system_error(EINVAL, std::generic_category(),
                            "링크 대상에 NUL 은 안 된다");
  // 대상은 인라인 속성 하나에 들어가야 한다 (스트림으로 넘기지 않는다).
  if (target.size() + 1 > MaxInlineXattr("com.apple.fs.symlink"))
    throw std::system_error(ENAMETOOLONG, std::generic_category(),
                            "링크 대상이 너무 김: " + target);
  return Create(path, /*is_dir=*/false, &target);
}

// drec 값 하나를 만든다. sibling 이 있으면 뒤에 SIBLING_ID 확장필드를 얹는다
// (실측: XfBlob{1,8} + XField{type=1,flags=2,size=8} + sibling_id 8바이트).
static std::vector<uint8_t> MakeDrecVal(uint64_t file_id, uint64_t date_added,
                                        uint16_t dt, uint64_t sibling_id) {
  JDrecVal dv{};
  dv.file_id = file_id;
  dv.date_added = date_added;
  dv.flags = dt;
  std::vector<uint8_t> val(sizeof dv);
  std::memcpy(val.data(), &dv, sizeof dv);
  if (!sibling_id) return val;
  const XfBlob blob{1, 8};
  const XField xf{kDrecExtTypeSiblingId, 0x02, 8};
  const size_t at = val.size();
  val.resize(at + sizeof blob + sizeof xf + 8);
  std::memcpy(val.data() + at, &blob, sizeof blob);
  std::memcpy(val.data() + at + sizeof blob, &xf, sizeof xf);
  std::memcpy(val.data() + at + sizeof blob + sizeof xf, &sibling_id, 8);
  return val;
}

// (부모, 이름) → drec 키. Create 가 만드는 것과 같은 규칙이다.
static std::vector<uint8_t> DrecKey(const Volume& v, uint64_t parent,
                                    const std::string& name) {
  const uint64_t kt = (parent & kJObjIdMask) |
                      (static_cast<uint64_t>(kJTypeDirRec) << kJObjTypeShift);
  std::vector<uint8_t> key;
  if (v.hashed_drec()) {
    const uint32_t nlh = (NameHash(name, v.case_insensitive()) << 10) |
                         (static_cast<uint32_t>(name.size() + 1) & 0x3ff);
    key.assign(12 + name.size() + 1, 0);
    std::memcpy(key.data(), &kt, 8);
    std::memcpy(key.data() + 8, &nlh, 4);
    std::memcpy(key.data() + 12, name.data(), name.size());
  } else {
    const uint16_t nl = static_cast<uint16_t>(name.size() + 1);
    key.assign(10 + name.size() + 1, 0);
    std::memcpy(key.data(), &kt, 8);
    std::memcpy(key.data() + 8, &nl, 2);
    std::memcpy(key.data() + 10, name.data(), name.size());
  }
  return key;
}

// sibling link 레코드: 키 = inode|type5 + sibling_id, 값 = 부모(8) + 이름길이(2) + 이름+NUL.
static LeafEditor::KV MakeSiblingLink(uint64_t id, uint64_t sibling_id,
                                      uint64_t parent, const std::string& name) {
  LeafEditor::KV kv;
  const uint64_t kt = (id & kJObjIdMask) |
                      (static_cast<uint64_t>(kJTypeSiblingLink) << kJObjTypeShift);
  kv.key.resize(16);
  std::memcpy(kv.key.data(), &kt, 8);
  std::memcpy(kv.key.data() + 8, &sibling_id, 8);
  const uint16_t nl = static_cast<uint16_t>(name.size() + 1);
  kv.val.resize(10 + name.size() + 1, 0);
  std::memcpy(kv.val.data(), &parent, 8);
  std::memcpy(kv.val.data() + 8, &nl, 2);
  std::memcpy(kv.val.data() + 10, name.data(), name.size());
  return kv;
}

// sibling map 레코드: 키 = sibling_id|type12, 값 = file_id.
static LeafEditor::KV MakeSiblingMap(uint64_t sibling_id, uint64_t file_id) {
  LeafEditor::KV kv;
  const uint64_t kt = (sibling_id & kJObjIdMask) |
                      (static_cast<uint64_t>(kJTypeSiblingMap) << kJObjTypeShift);
  kv.key.resize(8);
  std::memcpy(kv.key.data(), &kt, 8);
  kv.val.resize(8);
  std::memcpy(kv.val.data(), &file_id, 8);
  return kv;
}

WriteOps::Result WriteOps::CreateHardlink(const std::string& existing,
                                          const std::string& newpath) {
  FileDevice& dev = *dev_;
  // 허용된 snapshot-bearing mutation 집합에 없다 — Open 이 막는다.
  Ctx x = Open(/*allow_snapshots=*/false);
  Container& c = *x.c;
  const CheckpointInfo* cp = x.cp;
  Volume& v = *x.v;
  Result r;

  auto idopt = v.LookupPath(existing);
  if (!idopt)
    throw std::system_error(ENOENT, std::generic_category(), "경로 없음: " + existing);
  const uint64_t id = *idopt;
  auto iit = v.inodes().find(id);
  if (iit == v.inodes().end()) throw std::runtime_error("아이노드 없음");
  const InodeInfo info = iit->second;
  const uint16_t fmt = info.mode & 0xf000;
  if (fmt == 0x4000)
    throw std::system_error(EPERM, std::generic_category(),
                            "디렉터리에는 하드링크를 못 건다: " + existing);
  if (fmt != 0x8000)
    throw std::system_error(ENOTSUP, std::generic_category(),
                            "정규 파일에만 하드링크를 건다: " + existing);
  if (v.LookupPath(newpath))
    throw std::system_error(EEXIST, std::generic_category(),
                            "이미 있는 이름: " + newpath);
  const auto [new_parent, new_name] = SplitParent(v, newpath);

  const uint32_t bs = c.block_size();
  std::vector<uint8_t> ab(bs);
  c.ReadBlock(v.apsb_paddr(), ab.data());
  ApsbSuperblock apsb;
  std::memcpy(&apsb, ab.data(), sizeof apsb);

  // 이미 sibling 이 달린 파일인가. 안 달렸으면 **기존 이름도 같이** 바꿔 줘야 한다.
  // nlink 가 아니라 실제 레코드를 본다 — 둘이 어긋난 볼륨에서도 맞게 굴러가야 한다.
  const auto* existing_siblings = v.Siblings(id);
  const bool already_linked = existing_siblings && !existing_siblings->empty();
  uint64_t next_oid = apsb.next_obj_id;
  const uint64_t new_sibling = next_oid++;

  std::vector<FsTreeEditor::Op> ops;
  const uint64_t ts = NowNs();

  if (!already_linked) {
    // 기존 이름을 찾아 sibling 으로 승격한다.
    const std::string slash_name = existing.substr(existing.rfind('/') + 1);
    const std::string old_name =
        StoredDrecName(v, info.parent, id, slash_name);
    const uint64_t old_sibling = next_oid++;
    const std::vector<uint8_t> old_key = DrecKey(v, info.parent, old_name);
    ops.push_back(FsTreeEditor::MutateOp(
        old_key, [old_sibling](std::vector<uint8_t>& val) {
          if (val.size() < sizeof(JDrecVal))
            throw std::runtime_error("drec 값이 짧음");
          if (val.size() > sizeof(JDrecVal))
            throw std::runtime_error("이미 확장필드가 있는 drec");
          JDrecVal dv;
          std::memcpy(&dv, val.data(), sizeof dv);
          val = MakeDrecVal(dv.file_id, dv.date_added, dv.flags, old_sibling);
        }));
    ops.push_back(FsTreeEditor::InsertOp(
        MakeSiblingLink(id, old_sibling, info.parent, old_name)));
    ops.push_back(FsTreeEditor::InsertOp(MakeSiblingMap(old_sibling, id)));
  }

  {  // 새 이름
    LeafEditor::KV kv;
    kv.key = DrecKey(v, new_parent, new_name);
    kv.val = MakeDrecVal(id, ts, kDtReg, new_sibling);
    ops.push_back(FsTreeEditor::InsertOp(std::move(kv)));
  }
  ops.push_back(FsTreeEditor::InsertOp(
      MakeSiblingLink(id, new_sibling, new_parent, new_name)));
  ops.push_back(FsTreeEditor::InsertOp(MakeSiblingMap(new_sibling, id)));

  {  // inode nlink++
    std::vector<uint8_t> ikey(8);
    const uint64_t kt = (id & kJObjIdMask) |
                        (static_cast<uint64_t>(kJTypeInode) << kJObjTypeShift);
    std::memcpy(ikey.data(), &kt, 8);
    ops.push_back(FsTreeEditor::MutateOp(ikey, [ts](std::vector<uint8_t>& val) {
      if (val.size() < sizeof(JInodeVal))
        throw std::runtime_error("inode 값이 짧음");
      JInodeVal iv;
      std::memcpy(&iv, val.data(), sizeof iv);
      iv.nchildren_or_nlink += 1;
      iv.change_time = ts;
      std::memcpy(val.data(), &iv, sizeof iv);
    }));
  }
  // 새 부모 nchildren++ (하드링크는 디렉터리에 걸 수 없어 dir_nlink 는 그대로다)
  ops.push_back(ChildCountOp(new_parent, +1, 0));
  // 객체 수는 안 올린다 — 이름만 늘었다(실측). oid 만 쓴 만큼 올린다.
  apsb.next_obj_id = next_oid;

  Spaceman sm(c, cp->sb);
  auto alloc = [&]() -> int64_t {
    auto b = sm.Allocate(1);
    if (b.empty())
      throw std::system_error(ENOSPC, std::generic_category(),
                              "트리 노드용 여유 블록 없음");
    return b[0];
  };
  FsTreeEditor ted = MakeFsTreeEditor(c, v, cp->sb.o.xid + 1);
  auto plan = ted.Apply(v.sb().root_tree_oid, v.fstree_root_paddr(),
                        std::move(ops), cp->sb.next_oid, alloc);
  auto ores = CommitFsTreePlan(c, *cp, sm, v.fs_oid(), v.apsb_paddr(),
                               apsb, plan, {}, {}, nullptr, /*snapshot_txn=*/false);
  dev.Sync();
  const uint64_t nxid = CommitCheckpointFull(c, *cp, sm, plan.next_oid,
                                             ores.new_nx_omap_oid, nullptr);
  dev.Sync();

  r.delta.kind = FsDelta::kNone;  // 이름·링크수가 겹쳐 바뀐다 — 다시 읽는 편이 안전하다
  r.new_id = id;
  r.xid = nxid;
  r.nodes_written = plan.mapped.size();
  r.reload = true;
  return r;
}

WriteOps::Result WriteOps::Create(const std::string& path, bool is_dir,
                                  const std::string* symlink_target) {
  FileDevice& dev = *dev_;
  Ctx x = Open(/*allow_snapshots=*/true, /*allow_sealed=*/true);
  Container& c = *x.c;
  const CheckpointInfo* cp = x.cp;
  Volume& v = *x.v;
  Result r;
      // 루트 아래에 빈 정규 파일(create) 또는 빈 디렉터리(mkdir) 생성.
      // 둘의 차이는 넷뿐이다(macOS가 만든 것을 dumprec로 떠서 확정):
      //   mode 040755 vs 0100644 · nchildren=0 vs nlink=1 · drec flags 4(DIR) vs 8(REG)
      //   · APSB num_directories vs num_files
      if (v.LookupPath(path))
        throw std::system_error(EEXIST, std::generic_category(),
                                "이미 있는 이름: " + path);
      const auto [parent, name] = SplitParent(v, path);

      const uint32_t bs = c.block_size();

      // APSB에서 next_obj_id 확보
      std::vector<uint8_t> ab(bs);
      c.ReadBlock(v.apsb_paddr(), ab.data());
      ApsbSuperblock apsb;
      std::memcpy(&apsb, ab.data(), sizeof apsb);
      uint64_t new_id = apsb.next_obj_id;
      uint64_t ts = NowNs();

      // INODE 레코드
      LeafEditor::KV inode_kv;
      {
        uint64_t kt = (new_id & kJObjIdMask) |
                      (static_cast<uint64_t>(kJTypeInode) << kJObjTypeShift);
        inode_kv.key.resize(8);
        std::memcpy(inode_kv.key.data(), &kt, 8);

        JInodeVal iv{};
        iv.parent_id = parent;
        iv.private_id = new_id;
        iv.create_time = iv.mod_time = iv.change_time = iv.access_time = ts;
        iv.internal_flags = 0x8000;  // NO_RSRC_FORK (실측)
        iv.nchildren_or_nlink = is_dir ? 0 : 1;  // 디렉터리는 자식수, 파일은 링크수
        iv.write_generation_counter = 1;
        iv.owner = 99;
        iv.group = 99;
        // S_IFDIR|0755 · S_IFLNK|0755 · S_IFREG|0644 (전부 실측)
        iv.mode = is_dir ? 0x41ed : (symlink_target ? 0xa1ed : 0x81a4);
        iv.uncompressed_size = 0;

        size_t namelen = name.size() + 1;                  // NUL 포함
        size_t padded = (namelen + 7) & ~size_t{7};        // 8정렬
        std::vector<uint8_t> val(sizeof(JInodeVal) + sizeof(XfBlob) +
                                 sizeof(XField) + padded, 0);
        std::memcpy(val.data(), &iv, sizeof iv);
        XfBlob blob{1, static_cast<uint16_t>(padded)};
        std::memcpy(val.data() + sizeof(JInodeVal), &blob, sizeof blob);
        XField xf{kInoExtTypeName, 0x02, static_cast<uint16_t>(namelen)};
        std::memcpy(val.data() + sizeof(JInodeVal) + sizeof(XfBlob), &xf, sizeof xf);
        std::memcpy(val.data() + sizeof(JInodeVal) + sizeof(XfBlob) + sizeof(XField),
                    name.data(), name.size());  // + NUL(이미 0)
        inode_kv.val = std::move(val);
      }

      // DREC 레코드 (부모 root dir 아래, 해시 키)
      LeafEditor::KV drec_kv;
      {
        uint64_t kt = (parent & kJObjIdMask) |
                      (static_cast<uint64_t>(kJTypeDirRec) << kJObjTypeShift);
        uint32_t nlh = (NameHash(name, v.case_insensitive()) << 10) |
                       (static_cast<uint32_t>(name.size() + 1) & 0x3ff);
        drec_kv.key.resize(12 + name.size() + 1, 0);
        std::memcpy(drec_kv.key.data(), &kt, 8);
        std::memcpy(drec_kv.key.data() + 8, &nlh, 4);
        std::memcpy(drec_kv.key.data() + 12, name.data(), name.size());

        JDrecVal dv{};
        dv.file_id = new_id;
        dv.date_added = ts;
        dv.flags = is_dir ? kDtDir : (symlink_target ? kDtLnk : kDtReg);  // 4/10/8
        drec_kv.val.resize(sizeof(JDrecVal));
        std::memcpy(drec_kv.val.data(), &dv, sizeof dv);
      }

      // fs-tree 삽입 + 부모 nchildren++
      int64_t root_paddr = v.fstree_root_paddr();
      // 트리 모양과 무관하게 한 경로(M3.6): 라우팅 키를 타고 내려가 목표 리프에 넣고,
      // 꽉 차면 분할해 부모에 라우팅 엔트리를 끼운다(위로 연쇄, 루트 분할 = 레벨 승격).
      // 단일 노드(ROOT|LEAF) 트리도 같은 코드가 다룬다. 바뀐 노드는 oid를 유지한 채 새
      // paddr로 CoW되고 omap 매핑만 갈아끼운다.
      apsb.next_obj_id = new_id + 1;
      // 하드링크는 아무 카운터도 안 올린다(이름만 는다) — 실측. 심볼릭 링크는 따로 센다.
      if (is_dir) apsb.num_directories += 1;
      else if (symlink_target) apsb.num_symlinks += 1;
      else apsb.num_files += 1;

      std::vector<FsTreeEditor::Op> ops;
      ops.push_back(FsTreeEditor::InsertOp(std::move(inode_kv)));
      ops.push_back(FsTreeEditor::InsertOp(std::move(drec_kv)));
      if (symlink_target) {
        // 대상은 `com.apple.fs.symlink` 에 **NUL 까지** 담긴다. flags 는 실측 0x6 —
        // EMBEDDED 에 FILE_SYSTEM_OWNED 가 얹힌다(사용자 속성이 아니라는 표시).
        LeafEditor::KV kv;
        kv.key = XattrKey(new_id, "com.apple.fs.symlink");
        const uint16_t flags = kXattrDataEmbedded | kXattrFileSystemOwned;
        const uint16_t xlen = static_cast<uint16_t>(symlink_target->size() + 1);
        kv.val.resize(4 + xlen, 0);
        std::memcpy(kv.val.data(), &flags, 2);
        std::memcpy(kv.val.data() + 2, &xlen, 2);
        std::memcpy(kv.val.data() + 4, symlink_target->data(),
                    symlink_target->size());
        ops.push_back(FsTreeEditor::InsertOp(std::move(kv)));
      }
      // 부모 디렉터리 nchildren++ — 삽입이 아니라 기존 값 수정이라 같은 하강에 얹는다.
      // 새 항목이 디렉터리면 규격 볼륨의 dir_nlink 도 같이 오른다.
      ops.push_back(ChildCountOp(
          parent, +1, (is_dir && v.dir_nlink_conformance()) ? +1 : 0));

      Spaceman sm(c, cp->sb);
      const bool snapshot_txn = OldestSnapshotXid(c, *cp) != 0;
      if (snapshot_txn && v.encrypted())
        throw std::system_error(
            ENOTSUP, std::generic_category(),
            "snapshot-bearing encrypted create is not proven safe");
      const SnapshotMutationPreflight preflight{
          SnapshotMutationPreflight::Operation::kCreate};
      PreflightSnapshotMutation(c, *cp, sm, &preflight);
      std::optional<Container::WriteBatch> batch;
      if (snapshot_txn) batch.emplace(c.BeginWriteBatch());
      auto alloc = [&]() -> int64_t {
        auto b = sm.Allocate(1);
        if (b.empty()) throw std::runtime_error("트리 노드용 여유 블록 없음");
        return b[0];
      };
      FsTreeEditor ins = MakeFsTreeEditor(c, v, cp->sb.o.xid + 1);
      SealIfNeeded(ins, v);
      auto plan = ins.Apply(v.sb().root_tree_oid, root_paddr, std::move(ops),
                            cp->sb.next_oid, alloc);

      // 할당 회계는 CommitFsTreePlan이 omap 분할까지 합쳐서 한다.
      auto ores =
          CommitFsTreePlan(c, *cp, sm, v.fs_oid(), v.apsb_paddr(), apsb, plan,
                           {}, {}, nullptr, snapshot_txn);
      if (batch) batch->FlushPhase();
      dev.Sync();
      uint64_t nxid = CommitCheckpointFull(
          c, *cp, sm, plan.next_oid, ores.new_nx_omap_oid,
          batch ? &*batch : nullptr);
      if (batch) batch->Flush();
      dev.Sync();
  r.delta.kind = FsDelta::kCreate;
  r.delta.id = new_id;
  r.delta.private_id = new_id;
  r.delta.parent = parent;
  r.delta.name = name;
  r.delta.is_dir = is_dir;
  r.delta.mode = is_dir ? 0x41ed : (symlink_target ? 0xa1ed : 0x81a4);
  // 심볼릭 링크의 대상은 확장 속성에 있고 상주 캐시는 xattr 을 델타로 못 받는다.
  // 다시 안 읽으면 방금 만든 링크의 readlink 가 빈 문자열이 된다(실제로 그랬다).
  if (symlink_target) r.reload = true;
  r.delta.owner = r.delta.group = 99;
  r.delta.create_time = r.delta.mod_time = r.delta.change_time =
      r.delta.access_time = ts;
  r.new_id = new_id;
  r.xid = nxid;
  r.nodes_written = plan.mapped.size();
  r.splits = plan.splits;
  r.grew_level = plan.grew_level;
  r.omap_splits = ores.splits;
  r.omap_levels = ores.levels;
  return r;
}

WriteOps::Result WriteOps::WriteNewFile(const std::string& path,
                                        const std::vector<uint8_t>& data) {
  // 이미 있는 이름은 inode/drec를 지우지 않고 데이터만 하나의
  // 체크포인트로 교체한다. 별도 Remove 커밋은 경로 부재 창을 만든다.
  {
    // 이름이 이미 있는지 보려고 여는 것뿐이다 — 봉인 볼륨에서도 열려야 한다
    // (거부는 진짜 쓰기 자리인 아래 Open 과 ReplaceFile 이 각각 한다).
    Ctx probe = Open(/*allow_snapshots=*/true, /*allow_sealed=*/true);
    if (probe.v->LookupPath(path)) return ReplaceFile(path, data);
  }
  FileDevice& dev = *dev_;
  Ctx x = Open(/*allow_snapshots=*/false, /*allow_sealed=*/true);
  Container& c = *x.c;
  const CheckpointInfo* cp = x.cp;
  Volume& v = *x.v;
  Result r;
      // 내용 있는 파일을 새로 만든다 (create + 데이터 할당을 한 트랜잭션으로).
      // 필요한 레코드는 넷 — macOS가 만든 plain.bin 을 dumprec 로 떠서 확정했다:
      //   inode(NAME + **DSTREAM 확장필드 flags=0x20**) · drec · dstream_id(refcnt=1)
      //   · file_extent(logical=0, len=블록정렬 크기, phys)
      // 그리고 extentref 트리(물리)에 (phys → 블록수/소유자/refcnt=1) 한 줄.
      if (v.LookupPath(path))
        throw std::system_error(EEXIST, std::generic_category(),
                                "이미 있는 이름: " + path);
      const auto [parent, name] = SplitParent(v, path);

      const uint32_t bs = c.block_size();
      const uint64_t nblocks = (data.size() + bs - 1) / bs;
      if (nblocks == 0) throw std::runtime_error("빈 파일은 create 를 쓰세요");

      std::vector<uint8_t> ab(bs);
      c.ReadBlock(v.apsb_paddr(), ab.data());
      ApsbSuperblock apsb;
      std::memcpy(&apsb, ab.data(), sizeof apsb);
      const uint64_t new_id = apsb.next_obj_id;
      const uint64_t ts = NowNs();

      Spaceman sm(c, cp->sb);
      SetContainerSnapshotHorizon(c, *cp, sm);
      // 연속 구간 하나로 안 되면 여러 구간에 나눠 담는다 (익스텐트도 그만큼 생긴다).
      uint64_t er_alloc = 0;  // extentref 트리가 실제로 새로 쓴 노드
      const auto runs = sm.AllocateRuns(nblocks);
      if (runs.empty())
        throw std::runtime_error("여유 블록 " + std::to_string(nblocks) + "개가 부족");
      // 데이터 기록 (마지막 블록은 0으로 채워 넘김). 암호화 볼륨이면 XTS —
      // crypto_id = 익스텐트 시작 블록이라 트윅이 곧 paddr 이 된다 (enc.dmg 실측).
      const bool enc = v.encrypted() && v.has_vek();
      {
        uint64_t written = 0;
        for (const auto& [st, len] : runs)
          for (uint64_t i = 0; i < len; i++) {
            std::vector<uint8_t> blk(bs, 0);
            const size_t off = static_cast<size_t>(written) * bs;
            if (off < data.size()) {
              const size_t n = std::min<size_t>(bs, data.size() - off);
              std::memcpy(blk.data(), data.data() + off, n);
            }
            if (enc) v.EncryptData(st, i, blk.data());
            c.WriteBlock(static_cast<int64_t>(st + i), blk.data());
            written++;
          }
      }
      const uint64_t alloced = nblocks * bs;
      const int64_t start = static_cast<int64_t>(runs.front().first);

      std::vector<FsTreeEditor::Op> ops;
      // ① inode — NAME + DSTREAM 두 확장필드 (타입 오름차순: 4, 8)
      {
        LeafEditor::KV kv;
        uint64_t kt = (new_id & kJObjIdMask) |
                      (static_cast<uint64_t>(kJTypeInode) << kJObjTypeShift);
        kv.key.resize(8);
        std::memcpy(kv.key.data(), &kt, 8);

        JInodeVal iv{};
        iv.parent_id = parent;
        iv.private_id = new_id;
        iv.create_time = iv.mod_time = iv.change_time = iv.access_time = ts;
        iv.internal_flags = 0x8000;  // NO_RSRC_FORK
        iv.nchildren_or_nlink = 1;
        iv.write_generation_counter = 1;
        iv.owner = 99;
        iv.group = 99;
        iv.mode = 0x81a4;  // S_IFREG | 0644
        iv.uncompressed_size = 0;

        const size_t namelen = name.size() + 1;
        const size_t npad = (namelen + 7) & ~size_t{7};
        JDstream ds{};
        ds.size = data.size();
        ds.alloced_size = alloced;
        ds.default_crypto_id = enc ? kCryptoSwId : 0;
        ds.total_bytes_written = data.size();
        ds.total_bytes_read = 0;
        const size_t dpad = (sizeof(JDstream) + 7) & ~size_t{7};

        kv.val.assign(sizeof(JInodeVal) + sizeof(XfBlob) + 2 * sizeof(XField) +
                          npad + dpad, 0);
        size_t o = 0;
        std::memcpy(kv.val.data() + o, &iv, sizeof iv); o += sizeof iv;
        XfBlob blob{2, static_cast<uint16_t>(npad + dpad)};
        std::memcpy(kv.val.data() + o, &blob, sizeof blob); o += sizeof blob;
        XField xn{kInoExtTypeName, 0x02, static_cast<uint16_t>(namelen)};
        std::memcpy(kv.val.data() + o, &xn, sizeof xn); o += sizeof xn;
        XField xd{kInoExtTypeDstream, 0x20, sizeof(JDstream)};  // flags 0x20 (실측)
        std::memcpy(kv.val.data() + o, &xd, sizeof xd); o += sizeof xd;
        std::memcpy(kv.val.data() + o, name.data(), name.size()); o += npad;
        std::memcpy(kv.val.data() + o, &ds, sizeof ds);
        ops.push_back(FsTreeEditor::InsertOp(std::move(kv)));
      }
      // ② drec
      {
        LeafEditor::KV kv;
        uint64_t kt = (parent & kJObjIdMask) |
                      (static_cast<uint64_t>(kJTypeDirRec) << kJObjTypeShift);
        uint32_t nlh = (NameHash(name, v.case_insensitive()) << 10) |
                       (static_cast<uint32_t>(name.size() + 1) & 0x3ff);
        kv.key.resize(12 + name.size() + 1, 0);
        std::memcpy(kv.key.data(), &kt, 8);
        std::memcpy(kv.key.data() + 8, &nlh, 4);
        std::memcpy(kv.key.data() + 12, name.data(), name.size());
        JDrecVal dv{};
        dv.file_id = new_id;
        dv.date_added = ts;
        dv.flags = kDtReg;
        kv.val.resize(sizeof(JDrecVal));
        std::memcpy(kv.val.data(), &dv, sizeof dv);
        ops.push_back(FsTreeEditor::InsertOp(std::move(kv)));
      }
      // ③ dstream_id (refcnt=1)
      {
        LeafEditor::KV kv;
        uint64_t kt = (new_id & kJObjIdMask) |
                      (static_cast<uint64_t>(kJTypeDstreamId) << kJObjTypeShift);
        kv.key.resize(8);
        std::memcpy(kv.key.data(), &kt, 8);
        uint32_t refcnt = 1;
        kv.val.resize(4);
        std::memcpy(kv.val.data(), &refcnt, 4);
        ops.push_back(FsTreeEditor::InsertOp(std::move(kv)));
      }
      // ④ 익스텐트. **봉인 볼륨은 fs-tree 가 아니라 fext 트리에 넣는다** — 대신
      //    내용마다 파일 데이터 해시(FILE_INFO)가 fs-tree 에 붙는다.
      if (v.sealed()) {
        AppendDataHashOps(ops, new_id, data, bs);
      } else {
        uint64_t logical = 0;
        for (const auto& [st, len] : runs) {
          LeafEditor::KV kv;
          uint64_t kt = (new_id & kJObjIdMask) |
                        (static_cast<uint64_t>(kJTypeFileExtent) << kJObjTypeShift);
          kv.key.resize(16);
          std::memcpy(kv.key.data(), &kt, 8);
          std::memcpy(kv.key.data() + 8, &logical, 8);
          JFileExtentVal fe{};
          fe.len_and_flags = len * bs | (enc ? kFextFlagCryptoIdIsTweak : 0);
          fe.phys_block_num = st;
          fe.crypto_id = enc ? st : 0;
          kv.val.resize(sizeof fe);
          std::memcpy(kv.val.data(), &fe, sizeof fe);
          ops.push_back(FsTreeEditor::InsertOp(std::move(kv)));
          logical += len * bs;
        }
      }
      // ⑤ 부모 nchildren++ (내용을 담고 만드는 경로라 새 항목은 늘 일반 파일이다 —
      //    dir_nlink 는 안 움직인다)
      ops.push_back(ChildCountOp(parent, +1, 0));

      auto alloc = [&]() -> int64_t {
        auto b = sm.Allocate(1);
        if (b.empty()) throw std::runtime_error("트리 노드용 여유 블록 없음");
        return b[0];
      };
      FsTreeEditor ted = MakeFsTreeEditor(c, v, cp->sb.o.xid + 1);
      SealIfNeeded(ted, v);
      auto plan = ted.Apply(v.sb().root_tree_oid, v.fstree_root_paddr(),
                            std::move(ops), cp->sb.next_oid, alloc);

      // ⑥ extentref 트리(물리, 다중 노드 가능)에 구간마다 한 줄 — CoW.
      // 물리 트리라 노드가 옮겨가면 부모 포인터까지 갈아끼워야 한다(FsTreeEditor physical).
      std::vector<std::pair<uint64_t, uint64_t>> deferred;
      {
        std::vector<FsTreeEditor::Op> erops;
        for (const auto& [st, len] : runs) {
          LeafEditor::KV kv;
          uint64_t kt = (st & kJObjIdMask) |
                        (static_cast<uint64_t>(kJTypeExtent) << kJObjTypeShift);
          kv.key.resize(8);
          std::memcpy(kv.key.data(), &kt, 8);
          kv.val.assign(20, 0);
          // 하위 60비트 = 블록 수, 상위 4비트 = kind. **NEW는 1** (0이면 fsck 거부)
          uint64_t len_and_kind =
              (kObjKindNew << kPhysExtKindShift) | (len & kPhysExtLenMask);
          uint64_t owner = new_id;
          uint32_t refcnt = 1;
          std::memcpy(kv.val.data(), &len_and_kind, 8);
          std::memcpy(kv.val.data() + 8, &owner, 8);
          std::memcpy(kv.val.data() + 16, &refcnt, 4);
          erops.push_back(FsTreeEditor::InsertOp(std::move(kv)));
        }
        const int64_t er_root = static_cast<int64_t>(v.sb().extentref_tree_oid);
        FsTreeEditor eed(c, [](uint64_t o) { return static_cast<int64_t>(o); },
                         FsKeyLess, cp->sb.o.xid + 1, /*physical=*/true);
        auto eplan = eed.Apply(static_cast<uint64_t>(er_root), er_root,
                               std::move(erops), 0, alloc);
        apsb.extentref_tree_oid = static_cast<uint64_t>(eplan.new_root_paddr);
        for (int64_t fp : eplan.freed) deferred.push_back({static_cast<uint64_t>(fp), 1});
        er_alloc = eplan.allocated_nodes;
      }

      // ⑥' 봉인 볼륨: 파일 익스텐트는 **fext 트리**(물리, 고정 KV)에 산다.
      //     편집기가 고정 KV 를 못 다뤄서 한 노드로 유지하며 통째로 다시 쓴다.
      if (v.sealed()) {
        std::vector<int64_t> old_blocks;
        const int64_t fext_root = static_cast<int64_t>(v.sb().fext_tree_oid);
        auto recs = ReadFextRecords(c, fext_root, &old_blocks);
        uint64_t logical = 0;
        for (const auto& [st, len] : runs) {
          recs.push_back(FextRec{new_id, logical, len * bs, st});
          logical += len * bs;
        }
        std::sort(recs.begin(), recs.end());
        uint64_t fext_nodes = 0;
        const int64_t np =
            BuildFextTree(c, recs, cp->sb.o.xid + 1, alloc, &fext_nodes);
        apsb.fext_tree_oid = static_cast<uint64_t>(np);
        er_alloc += fext_nodes;
        for (int64_t fp : old_blocks)
          deferred.push_back({static_cast<uint64_t>(fp), 1});
      }

      apsb.next_obj_id = new_id + 1;
      apsb.num_files += 1;
      AccountVolumeBlocks(apsb, nblocks + er_alloc, deferred.size());

      auto ores = CommitFsTreePlan(c, *cp, sm, v.fs_oid(), v.apsb_paddr(),
                                   apsb, plan, deferred);
      dev.Sync();
      uint64_t nxid = CommitCheckpointFull(c, *cp, sm, plan.next_oid,
                                           ores.new_nx_omap_oid);
      dev.Sync();
  r.delta.kind = FsDelta::kContent;
  r.delta.id = new_id;
  r.delta.private_id = new_id;
  r.delta.size = data.size();
  r.delta.reset_extents = true;   // 새로 만든 파일이라 익스텐트는 이게 전부
  {
    uint64_t loff = 0;
    for (const auto& [st, len] : runs) {
      r.delta.extents.push_back(ExtentRec{loff, len * bs, static_cast<int64_t>(st),
                                          enc ? st : 0});
      loff += len * bs;
    }
  }
  // 새 이름이 디렉터리에 생긴 것도 함께 반영해야 한다 — 마운트가 두 번 적용한다.
  r.delta.parent = parent;
  r.delta.name = name;
      r.delta.mode = 0x81a4;
      r.delta.owner = r.delta.group = 99;
  r.delta.create_time = r.delta.mod_time = r.delta.change_time =
      r.delta.access_time = ts;
  r.new_id = new_id;
  r.xid = nxid;
  r.nodes_written = plan.mapped.size();
  r.blocks = nblocks;
  r.start_block = start;
  return r;
}

// 이미 있는 파일 끝에 데이터를 이어 붙인다. WriteRange 가 보통 파일은 증분으로 쓰고,
// 압축·클론·봉인 파일은 검증된 whole-file 교체 경계로 보낸다. 별도 append 트랜잭션을
// 유지하면 파일 종류 검증과 fext/FILE_INFO·클론 분리 규칙이 쉽게 갈라진다.
WriteOps::Result WriteOps::AppendData(const std::string& path,
                                      const std::vector<uint8_t>& data) {
  if (data.empty()) return {};
  Ctx x = Open(/*allow_snapshots=*/true, /*allow_sealed=*/true);
  Volume& v = *x.v;
  const auto id = v.LookupPath(path);
  if (!id) throw std::runtime_error("경로 없음: " + path);
  const auto inode = v.inodes().find(*id);
  if (inode == v.inodes().end()) throw std::runtime_error("아이노드 없음");
  const uint64_t eof = inode->second.has_dstream ? inode->second.size : 0;
  x = Ctx{};
  return WriteRange(path, eof, data);
}

namespace {

// extentref(물리 익스텐트) 트리에 가할 참조수 변화 하나.
struct RefDelta {
  uint64_t start;  // 물리 블록
  uint64_t len;    // 블록 수
  int delta;       // +1 = 이 구간을 새로 참조 / -1 = 참조를 뗌
};

struct ErOps {
  std::vector<FsTreeEditor::Op> ops;
  std::vector<std::pair<uint64_t, uint64_t>> freed;  // 참조가 0이 된 구간
  uint64_t unretained_blocks = 0;  // live와 모든 snapshot이 모두 놓은 블록 수
};

std::vector<uint8_t> ErKey(uint64_t phys) {
  std::vector<uint8_t> key(8);
  uint64_t kt = (phys & kJObjIdMask) |
                (static_cast<uint64_t>(kJTypeExtent) << kJObjTypeShift);
  std::memcpy(key.data(), &kt, 8);
  return key;
}

std::vector<uint8_t> ErVal(uint64_t len, uint64_t owner, uint32_t refcnt,
                           uint64_t kind) {
  std::vector<uint8_t> val(20, 0);
  uint64_t lk = (kind << kPhysExtKindShift) | (len & kPhysExtLenMask);
  std::memcpy(val.data(), &lk, 8);
  std::memcpy(val.data() + 8, &owner, 8);
  std::memcpy(val.data() + 16, &refcnt, 4);
  return val;
}

// 참조수 변화를 **레코드 단위로 모아서** 한 번에 반영한다.
//
// 하나씩 고치면 안 되는 이유가 둘이다: ①한 레코드에 두 구간이 걸리면 편집기가
// 같은 키를 두 번 보고 던진다 ②한 구간이 여러 레코드에 걸칠 수 있다(클론을
// 끊고 나면 원본 파일의 익스텐트 하나가 레코드 셋을 가로지른다).
// 그래서 걸치는 레코드를 다 찾아 경계마다 쪼개고, 조각마다 최종 참조수를 계산해
// 같은 값이면 도로 합친다. 0이 된 조각은 레코드를 지우고 반납 목록에 담는다.
//
// **owner 는 그대로 둔다** — 참조가 늘어도 macOS 는 원래 소유자를 유지한다
// (실측: 클론을 끊어도 공유 구간 owner 가 원본 inode 그대로였다).
ErOps BuildErOps(Volume& v, const std::vector<RefDelta>& deltas,
                 const std::vector<std::pair<uint64_t, uint64_t>>& new_runs,
                 uint64_t new_owner) {
  ErOps out;

  // 건드릴 레코드를 전부 모은다 (시작 주소로 유일하게 식별)
  std::map<uint64_t, Volume::PhysExtent> recs;
  for (const RefDelta& d : deltas)
    for (const auto& pe : v.ExtentRefsOverlapping(d.start, d.len))
      recs.emplace(pe.start, pe);
  for (const RefDelta& d : deltas) {
    // 걸치는 레코드들이 구간을 빈틈없이 덮는지 확인 — 못 덮으면 회계가 조용히 샌다
    uint64_t want = d.start;
    for (const auto& [k, pe] : recs) {
      if (pe.start + pe.len <= want || pe.start >= d.start + d.len) continue;
      if (pe.start > want)
        throw std::runtime_error("물리 익스텐트 항목이 없는 구간: " +
                                 std::to_string(want));
      want = pe.start + pe.len;
    }
    if (want < d.start + d.len)
      throw std::runtime_error("물리 익스텐트 항목이 없는 구간: " +
                               std::to_string(want));
  }

  for (const auto& [k, pe] : recs) {
    // 이 레코드 안의 경계점 모으기
    std::vector<uint64_t> bounds{pe.start, pe.start + pe.len};
    for (const RefDelta& d : deltas) {
      for (uint64_t b : {d.start, d.start + d.len})
        if (b > pe.start && b < pe.start + pe.len) bounds.push_back(b);
    }
    std::sort(bounds.begin(), bounds.end());
    bounds.erase(std::unique(bounds.begin(), bounds.end()), bounds.end());

    // 조각마다 최종 참조수 → 같은 값이면 합친다
    struct Piece { uint64_t start, len; int64_t rc; };
    std::vector<Piece> pieces;
    for (size_t i = 0; i + 1 < bounds.size(); i++) {
      int64_t rc = pe.refcnt;
      for (const RefDelta& d : deltas)
        if (bounds[i] >= d.start && bounds[i + 1] <= d.start + d.len)
          rc += d.delta;
      if (rc < 0) throw std::runtime_error("물리 익스텐트 참조수가 음수");
      if (!pieces.empty() && pieces.back().rc == rc &&
          pieces.back().start + pieces.back().len == bounds[i])
        pieces.back().len += bounds[i + 1] - bounds[i];
      else
        pieces.push_back({bounds[i], bounds[i + 1] - bounds[i], rc});
    }

    // 안 바뀌었으면 건드리지 않는다
    if (pieces.size() == 1 && pieces[0].rc == pe.refcnt) continue;

    for (const Piece& p : pieces)
      if (p.rc == 0) {
        if (p.len > UINT64_MAX - out.unretained_blocks)
          throw std::runtime_error("extentref 해제 블록 수 overflow");
        out.freed.push_back({p.start, p.len});
        out.unretained_blocks += p.len;
      }

    std::vector<Piece> live;
    for (const Piece& p : pieces)
      if (p.rc > 0) live.push_back(p);

    // 원본 키(pe.start)는 정확히 한 번만 — 남는 조각이 거기서 시작하면 Mutate,
    // 아니면 Erase 하고 나머지를 Insert 한다.
    size_t first_insert = 0;
    if (!live.empty() && live[0].start == pe.start) {
      auto val = ErVal(live[0].len, pe.owner,
                       static_cast<uint32_t>(live[0].rc), pe.kind);
      out.ops.push_back(FsTreeEditor::MutateOp(
          ErKey(pe.start), [val](std::vector<uint8_t>& t) { t = val; }));
      first_insert = 1;
    } else {
      out.ops.push_back(FsTreeEditor::EraseOp(pe.start));
    }
    for (size_t i = first_insert; i < live.size(); i++) {
      LeafEditor::KV kv;
      kv.key = ErKey(live[i].start);
      kv.val = ErVal(live[i].len, pe.owner, static_cast<uint32_t>(live[i].rc),
                     pe.kind);
      out.ops.push_back(FsTreeEditor::InsertOp(std::move(kv)));
    }
  }

  // 새로 잡은 구간은 처음 참조라 새 레코드 (소유자 = 쓴 파일)
  for (const auto& [st, len] : new_runs) {
    LeafEditor::KV kv;
    kv.key = ErKey(st);
    kv.val = ErVal(len, new_owner, 1, kObjKindNew);
    out.ops.push_back(FsTreeEditor::InsertOp(std::move(kv)));
  }
  return out;
}

std::vector<ExtentRefDeltaRecord> ReadExtentDelta(Volume& v) {
  std::vector<ExtentRefDeltaRecord> out;
  for (const auto& record : v.ExtentRefs())
    out.push_back({record.start, record.len, record.owner, record.refcnt,
                   record.kind});
  return out;
}

struct SnapshotExtentState {
  std::vector<ExtentOwnership> base;
  std::vector<ExtentOwnership> current;
  std::vector<ExtentRefDeltaRecord> live_delta;
};

SnapshotExtentState ReadSnapshotExtentState(Container& c,
                                            const CheckpointInfo& cp,
                                            Volume& live) {
  SnapshotExtentState state;
  for (const auto& snapshot : live.ListSnapshots()) {
    Volume historical(c, cp.sb, live.sb().fs_index);
    if (live.has_vek()) historical.CopyVekFrom(live);
    historical.UseSnapshot(snapshot);
    state.base = ApplyExtentRefDeltaTree(state.base,
                                         ReadExtentDelta(historical));
  }
  state.live_delta = ReadExtentDelta(live);
  state.current = ApplyExtentRefDeltaTree(state.base, state.live_delta);
  return state;
}

std::vector<std::pair<uint64_t, uint64_t>> ReleasedOwnership(
    const std::vector<ExtentOwnership>& before,
    const std::vector<ExtentOwnership>& after) {
  std::vector<std::pair<uint64_t, uint64_t>> out;
  size_t j = 0;
  for (const auto& old : before) {
    uint64_t cursor = old.start;
    const uint64_t end = old.start + old.len;
    while (j < after.size() && after[j].start + after[j].len <= cursor) j++;
    size_t k = j;
    while (k < after.size() && after[k].start < end) {
      if (after[k].start > cursor)
        out.push_back({cursor, std::min(end, after[k].start) - cursor});
      cursor = std::max(cursor, after[k].start + after[k].len);
      if (cursor >= end) break;
      k++;
    }
    if (cursor < end) out.push_back({cursor, end - cursor});
  }
  std::vector<std::pair<uint64_t, uint64_t>> merged;
  for (const auto& range : out) {
    if (!merged.empty() && merged.back().first + merged.back().second == range.first)
      merged.back().second += range.second;
    else
      merged.push_back(range);
  }
  return merged;
}

uint64_t UnretainedBlockCount(
    const std::vector<std::pair<uint64_t, uint64_t>>& released,
    const std::vector<ExtentOwnership>& retained) {
  uint64_t total = 0;
  size_t first = 0;
  for (const auto& [start, len] : released) {
    if (!len || start > UINT64_MAX - len)
      throw std::runtime_error("extentref 해제 범위가 잘못됨");
    uint64_t cursor = start;
    const uint64_t end = start + len;
    while (first < retained.size() &&
           retained[first].start + retained[first].len <= cursor)
      ++first;
    for (size_t i = first; i < retained.size() && retained[i].start < end;
         ++i) {
      if (retained[i].start > cursor) {
        const uint64_t gap = std::min(end, retained[i].start) - cursor;
        if (gap > UINT64_MAX - total)
          throw std::runtime_error("extentref 해제 블록 수 overflow");
        total += gap;
      }
      cursor = std::max(cursor, retained[i].start + retained[i].len);
      if (cursor >= end) break;
    }
    if (cursor < end) {
      if (end - cursor > UINT64_MAX - total)
        throw std::runtime_error("extentref 해제 블록 수 overflow");
      total += end - cursor;
    }
  }
  return total;
}

ErOps BuildSnapshotErOps(Container& c, const CheckpointInfo& cp, Volume& live,
                         const std::vector<RefDelta>& deltas,
                         const std::vector<std::pair<uint64_t, uint64_t>>& new_runs,
                         uint64_t new_owner) {
  const SnapshotExtentState state = ReadSnapshotExtentState(c, cp, live);
  std::vector<ExtentRefMutationDelta> mutation;
  mutation.reserve(deltas.size());
  for (const auto& delta : deltas)
    mutation.push_back({delta.start, delta.len, delta.delta});
  std::vector<ExtentOwnership> additions;
  additions.reserve(new_runs.size());
  for (const auto& [start, len] : new_runs)
    additions.push_back({start, len, new_owner, 1});
  const auto target = ApplyExtentRefMutation(state.current, mutation, additions);
  const auto desired = PlanExtentRefDelta(state.base, target);

  std::map<uint64_t, ExtentRefDeltaRecord> old_by_start, new_by_start;
  for (const auto& record : state.live_delta) old_by_start.emplace(record.start, record);
  for (const auto& record : desired) new_by_start.emplace(record.start, record);

  ErOps out;
  for (const auto& [start, old] : old_by_start) {
    const auto found = new_by_start.find(start);
    if (found == new_by_start.end()) {
      out.ops.push_back(FsTreeEditor::EraseOp(start));
      continue;
    }
    const auto& now = found->second;
    const uint64_t disk_owner =
        now.kind == kObjKindUpdate ? UINT64_MAX : now.owner;
    if (old.len == now.len && old.owner == disk_owner &&
        old.refcnt == now.refcnt && old.kind == now.kind)
      continue;
    auto value =
        EncodeExtentRefValue(now.len, disk_owner, now.refcnt, now.kind);
    out.ops.push_back(FsTreeEditor::MutateOp(
        ErKey(start), [value](std::vector<uint8_t>& target_value) {
          target_value = value;
        }));
  }
  for (const auto& [start, record] : new_by_start) {
    if (old_by_start.contains(start)) continue;
    LeafEditor::KV kv;
    kv.key = ErKey(start);
    kv.val = EncodeExtentRefValue(
        record.len,
        record.kind == kObjKindUpdate ? UINT64_MAX : record.owner,
        record.refcnt, record.kind);
    out.ops.push_back(FsTreeEditor::InsertOp(std::move(kv)));
  }
  out.freed = ReleasedOwnership(state.current, target);
  // fs_alloc_count는 live와 active snapshot의 합집합을 센다. live가 놓았어도
  // historical snapshot이 계속 소유하는 범위는 물리 해제/FQ에는 넣되 차감하지 않는다.
  out.unretained_blocks = UnretainedBlockCount(out.freed, state.base);
  return out;
}

}  // namespace

WriteOps::Result WriteOps::ReplaceFile(const std::string& path,
                                       const std::vector<uint8_t>& data) {
  return ReplaceFile(path, ReplaceContent{data.size(), /*keep_old=*/false,
                                          /*overlay_off=*/0, &data});
}

WriteOps::Result WriteOps::ReplaceFile(const std::string& path,
                                       const ReplaceContent& content) {
  FileDevice& dev = *dev_;
  Ctx x = Open(/*allow_snapshots=*/true, /*allow_sealed=*/true);
  Container& c = *x.c;
  const CheckpointInfo* cp = x.cp;
  Volume& v = *x.v;
  Result r;

  auto idopt = v.LookupPath(path);
  if (!idopt) throw std::runtime_error("경로 없음: " + path);
  const uint64_t id = *idopt;
  const InodeInfo& in = ValidateExistingRegularFile(
      v, path, id, /*allow_compressed=*/true, /*allow_clone=*/true);
  const uint64_t priv = in.private_id;

  // ── 압축(decmpfs) 파일 갈아 끼우기 ───────────────────────────────────────────
  // macOS 는 압축 파일에 쓰면 **압축을 풀어 평범한 파일로 만든다** (실측: 전후
  // 레코드를 떠서 확인했다 — UF_COMPRESSED 가 꺼지고 dstream_id·file_extent 가 생기며
  // com.apple.decmpfs 가 사라진다). 다시 압축하지는 않는다. 우리도 같은 규약을 따른다:
  // 내용 속성을 걷어내고 새 내용을 평범한 데이터 스트림으로 쓴다.
  //
  // **`in.has_dstream` 을 믿으면 안 된다.** 읽기 경로가 압축 파일에도 true 로 세워
  // 두기 때문에(volume.cpp 의 압축 후처리) 그대로 쓰면 없는 dstream_id 를 지우려 들고
  // 새로 만들지 않는다.
  const bool compressed = (in.bsd_flags & kBsdFlagCompressed) != 0;
  struct DeadStream { uint64_t oid; };
  std::vector<DeadStream> dead_streams;   // 걷어낼 압축 내용 스트림
  std::vector<std::string> dead_xattrs;   // 걷어낼 내용 속성 이름
  if (compressed) {
    if (v.encrypted())
      throw std::system_error(ENOTSUP, std::generic_category(),
                              "암호화 볼륨의 압축 파일 변경은 미지원: " + path);
    if (!v.ListSnapshots().empty())
      throw std::system_error(
          ENOTSUP, std::generic_category(),
          "스냅샷 있는 볼륨의 압축 파일 변경은 미지원: " + path);
    for (const auto& [name, xsize] : v.XattrList(id)) {
      (void)xsize;
      if (!IsCompressedContentXattr(name)) continue;
      dead_xattrs.push_back(name);
      auto place = v.XattrInfo(id, name);
      if (place && place->streamed && place->stream_id)
        dead_streams.push_back({place->stream_id});
    }
  }
  // ── 클론 끊기 ────────────────────────────────────────────────────────────────
  // 클론(cp -c)은 **두 inode 가 하나의 dstream 을 가리키는 것**이다(dstream_id refcnt>1).
  // 한쪽에 쓰면 상대가 같이 바뀌면 안 되므로 스트림을 갈라야 한다.
  //
  // macOS 실측(전후 레코드 대조): 쓴 쪽 inode 의 **private_id 가 새 id 로 바뀌고**,
  // 옛 dstream_id 의 refcnt 가 1 줄고, 새 dstream_id(refcnt=1)가 생기며,
  // internal_flags 의 WAS_CLONED(0x10)가 꺼진다(WAS_EVER_CLONED 0x400 은 남는다).
  // macOS 는 필요한 앞부분만 새 블록에 복사하고 꼬리는 계속 공유하지만, 우리는
  // **전부 새 블록에 쓴다** — 공간을 더 쓰는 대신 규칙이 하나뿐이라 확실하다.
  // 옛 블록은 상대가 아직 보므로 **해제하지 않는다**: extentref 참조수만 1 줄어들고,
  // BuildErOps 가 0 이 된 조각만 반납하므로 회계는 그대로 맞는다.
  const bool cloned = v.DstreamRefcnt(priv) > 1;
  if (cloned && !v.ListSnapshots().empty())
    throw std::system_error(ENOTSUP, std::generic_category(),
                            "스냅샷 있는 볼륨의 클론 끊기는 미지원: " + path);
  const bool had_dstream = in.has_dstream && !compressed && !cloned;
  // 봉인 볼륨에서 아직 못 다루는 조합은 **데이터를 쓰기 전에** 막는다.
  // 압축 파일은 해시가 리소스 포크 스트림에 걸리고, 클론은 스트림을 나눠 쓴다 —
  // 둘 다 파일 데이터 해시를 어디에 어떻게 다시 다는지가 다르다.
  if (v.sealed() && (compressed || cloned))
    throw std::system_error(
        ENOTSUP, std::generic_category(),
        "봉인 볼륨의 압축·클론 파일 내용 변경은 미지원 — 데이터 해시가 걸리는 "
        "스트림이 다르다: " + path);
  // 암호화된 봉인 볼륨은 형식상 없다 (`apfs_checkseal` 도 "Sealing of encrypted
  // volumes is not supported" 라고 말한다). 섞이면 평문이 아니라 암호문을 해시하게 된다.
  if (v.sealed() && v.encrypted())
    throw std::system_error(ENOTSUP, std::generic_category(),
                            "암호화된 봉인 볼륨은 미지원");

  const uint32_t bs = c.block_size();
  const uint64_t nblocks = (content.size + bs - 1) / bs;
  // 옛 내용을 밑바탕으로 깔 때 어디까지가 옛 내용인지. 압축 파일은 읽기 경로가
  // decmpfs 헤더에서 채워 둔 값이라 그대로 믿을 수 있다.
  const uint64_t old_size = content.keep_old ? in.size : 0;
  std::vector<uint8_t> ab(bs);
  c.ReadBlock(v.apsb_paddr(), ab.data());
  ApsbSuperblock apsb;
  std::memcpy(&apsb, ab.data(), sizeof apsb);
  // 클론을 끊으면 이 inode 만의 스트림 id 를 새로 발급한다 (inode 와 같은 oid 공간).
  const uint64_t stream = cloned ? apsb.next_obj_id++ : priv;
  Spaceman sm(c, cp->sb);
  const bool snapshot_txn = OldestSnapshotXid(c, *cp) != 0;
  const bool snapshot_extentrefs = !v.ListSnapshots().empty();
  // Existing encrypted data-block tweaks and snapshot CoW publication are the
  // same transaction here. Truncate/remove keep their narrower refusal below.
  const SnapshotMutationPreflight preflight{
      SnapshotMutationPreflight::Operation::kReplace};
  PreflightSnapshotMutation(c, *cp, sm, &preflight);

  std::vector<RefDelta> deltas;
  // 클론을 끊을 때는 옛 익스텐트를 **건드리지 않는다.** 공유는 dstream_id 참조수로
  // 세지 extentref 참조수로 세지 않는다 — 실측: 클론된 블록의 extentref refcnt 는
  // 그대로 1 이고 owner 도 원래 스트림이다. 여기서 1을 빼면 0이 되어 fsck 가
  // `mismatch between extentref entry reference count (0) and ... (1)` 로 잡는다.
  auto eit = cloned ? v.extents().end() : v.extents().find(priv);
  if (eit != v.extents().end())
    for (const auto& e : eit->second)
      if (e.pbn != 0)
        deltas.push_back({static_cast<uint64_t>(e.pbn),
                          (e.len + bs - 1) / bs, -1});
  // 압축 내용이 들어 있던 스트림 블록도 같은 회계로 반납한다 — 파일 익스텐트와
  // 형태가 같다(스트림 oid 를 obj_id 로 갖는 file_extent 레코드들).
  for (const auto& ds : dead_streams) {
    auto xit = v.extents().find(ds.oid);
    if (xit == v.extents().end()) continue;
    for (const auto& e : xit->second)
      if (e.pbn != 0)
        deltas.push_back({static_cast<uint64_t>(e.pbn),
                          (e.len + bs - 1) / bs, -1});
  }
  const auto runs = nblocks ? sm.AllocateRuns(nblocks)
                            : std::vector<std::pair<uint64_t, uint64_t>>{};
  if (nblocks && runs.empty())
    throw std::system_error(
        ENOSPC, std::generic_category(),
        "여유 블록 " + std::to_string(nblocks) + "개가 부족");

  ErOps er;
  if (snapshot_extentrefs)
    er = BuildSnapshotErOps(c, *cp, v, deltas, runs, id);

  std::optional<Container::WriteBatch> batch;
  if (snapshot_txn) batch.emplace(c.BeginWriteBatch());

  const bool enc = v.encrypted() && v.has_vek();
  // 옛 내용은 **여기서 그때그때 읽는다**. 새 블록은 방금 할당한 것이고 옛 블록은
  // 아직 참조수가 살아 있어(반납은 커밋 때 적용된다) 할당기가 내주지 않는다 —
  // 그래서 쓰는 동안에도 옛 내용은 제자리에 온전하다. 이 불변식이 깨지면 여기서
  // 읽는 값이 오염되므로, 반납 시점을 앞당기지 말 것.
  // 옛 내용은 **창(window) 단위로** 읽는다. 블록마다 ReadRange 를 부르면 조각난 파일에서
  // 익스텐트 목록을 블록 수만큼 훑게 된다(O(블록수 × 익스텐트)). 쓰는 순서가 단조 증가라
  // 창 하나면 충분하다.
  constexpr uint64_t kOldWindow = 1u << 20;
  std::vector<uint8_t> win;
  uint64_t win_off = 0, win_len = 0;
  auto old_bytes = [&](uint64_t off, size_t n, uint8_t* out) {
    while (n) {
      if (off < win_off || off >= win_off + win_len) {
        if (win.empty()) win.resize(kOldWindow);
        win_off = off;
        win_len = std::min<uint64_t>(kOldWindow, old_size - off);
        v.ReadRange(id, win_off, static_cast<size_t>(win_len), win.data());
      }
      const size_t take =
          static_cast<size_t>(std::min<uint64_t>(n, win_off + win_len - off));
      std::memcpy(out, win.data() + (off - win_off), take);
      off += take;
      out += take;
      n -= take;
    }
  };

  // 봉인 볼륨: **최종 논리 내용이 여기서 만들어진다**(옛 내용 + 덧씌움). 그러니 쓰는
  // 김에 16 KiB 조각 해시를 같이 뜬다 — 파일을 다시 읽을 필요가 없고, 부분 덧씌움
  // (WriteRange·Append·Truncate 가 여기로 온다)도 자연히 맞는다.
  std::vector<FsTreeEditor::Op> hash_ops;
  std::vector<uint8_t> chunk_buf;
  uint64_t chunk_start = 0;
  const auto flush_chunk = [&]() {
    if (chunk_buf.empty()) return;
    uint8_t h[kSealedHashSize];
    crypto::Sha256(chunk_buf.data(), chunk_buf.size(), h);
    LeafEditor::KV kv;
    kv.key.resize(16);
    const uint64_t kt = (stream & kJObjIdMask) |
                        (static_cast<uint64_t>(kJTypeFileInfo) << kJObjTypeShift);
    const uint64_t info =
        (static_cast<uint64_t>(kFileInfoDataHash) << kFileInfoTypeShift) |
        (chunk_start & kFileInfoLbaMask);
    std::memcpy(kv.key.data(), &kt, 8);
    std::memcpy(kv.key.data() + 8, &info, 8);
    kv.val.assign(kFileDataHashOff + kSealedHashSize, 0);
    const uint16_t hashed_len = static_cast<uint16_t>(chunk_buf.size() / bs);
    std::memcpy(kv.val.data(), &hashed_len, 2);
    kv.val[2] = kSealedHashSize;
    std::memcpy(kv.val.data() + kFileDataHashOff, h, kSealedHashSize);
    hash_ops.push_back(FsTreeEditor::InsertOp(std::move(kv)));
    chunk_buf.clear();
  };

  uint64_t written = 0;
  for (const auto& [st, len] : runs)
    for (uint64_t i = 0; i < len; i++, written++) {
      std::vector<uint8_t> blk(bs, 0);
      const uint64_t off = written * bs;
      const size_t span =
          static_cast<size_t>(std::min<uint64_t>(bs, content.size - off));
      if (content.keep_old && off < old_size) {
        const size_t n =
            static_cast<size_t>(std::min<uint64_t>(span, old_size - off));
        old_bytes(off, n, blk.data());
      }
      if (content.overlay && !content.overlay->empty()) {
        const uint64_t os = content.overlay_off;
        const uint64_t oe = os + content.overlay->size();
        const uint64_t s = std::max(os, off), e = std::min(oe, off + span);
        if (s < e)
          std::memcpy(blk.data() + (s - off), content.overlay->data() + (s - os),
                      static_cast<size_t>(e - s));
      }
      if (v.sealed()) {
        // **암호화 전** 평문을 모은다. 조각이 차면(16 KiB) 해시를 뜬다.
        if (chunk_buf.empty()) chunk_start = off;
        chunk_buf.insert(chunk_buf.end(), blk.begin(), blk.end());
        if (chunk_buf.size() >= kSealedHashChunk) flush_chunk();
      }
      if (enc) v.EncryptData(st, i, blk.data());
      c.WriteBlock(static_cast<int64_t>(st + i), blk.data());
    }
  if (v.sealed()) flush_chunk();

  const uint64_t alloced = nblocks * bs;
  std::vector<FsTreeEditor::Op> ops;
  std::vector<uint8_t> ikey(8);
  uint64_t ik = (id & kJObjIdMask) |
                (static_cast<uint64_t>(kJTypeInode) << kJObjTypeShift);
  std::memcpy(ikey.data(), &ik, 8);
  const uint64_t timestamp = NowNs();
  ops.push_back(FsTreeEditor::MutateOp(
      ikey, [size = content.size, alloced, enc, timestamp,
             compressed, stream, priv](std::vector<uint8_t>& val) {
        val = SetInodeDstream(val, size, alloced,
                              enc ? kCryptoSwId : 0, timestamp);
        if (stream != priv) {
          // 클론을 끊었다: 이 inode 만의 스트림을 가리키고 WAS_CLONED 를 내린다.
          JInodeVal iv;
          std::memcpy(&iv, val.data(), sizeof iv);
          iv.private_id = stream;
          iv.internal_flags &= ~kInodeWasCloned;
          std::memcpy(val.data(), &iv, sizeof iv);
        }
        if (!compressed) return;
        // 압축을 풀었으니 그 표시를 전부 내린다 (실측한 macOS 의 결과와 같은 상태).
        JInodeVal iv;
        std::memcpy(&iv, val.data(), sizeof iv);
        iv.bsd_flags &= ~kBsdFlagCompressed;
        iv.internal_flags &= ~(kInodeHasUncompressedSize | kInodeHasRsrcFork);
        iv.internal_flags |= kInodeNoRsrcFork;  // 리소스 포크째 걷어낸다
        std::memcpy(val.data(), &iv, sizeof iv);
      }));

  // 압축 내용 속성과 그 스트림 레코드를 걷어낸다. macOS 는 빈 리소스 포크를 남기지만
  // 그건 우리가 스트림을 0으로 줄일 수 있어야 하는 모양이라, 아예 없애고 inode 에
  // "리소스 포크 없음"을 적는다 — fsck 가 채점한다.
  for (const std::string& name : dead_xattrs) {
    const std::vector<uint8_t> xkey = XattrKey(id, name);
    ops.push_back(FsTreeEditor::EraseOp(
        id, [xkey](const std::vector<uint8_t>& k, const std::vector<uint8_t>&) {
          return k == xkey;
        }));
  }
  for (const auto& ds : dead_streams)
    ops.push_back(FsTreeEditor::EraseOp(ds.oid));  // dstream_id + file_extent

  if (v.sealed()) {
    // 봉인 볼륨: 익스텐트는 fs-tree 에 없다(fext 트리에 있다). 대신 **옛 데이터 해시**를
    // 지우고 새로 넣는다. 옛 것을 안 지우면 새 내용 위에 낡은 해시가 남아 어긋난다.
    ops.push_back(FsTreeEditor::EraseOp(
        priv, [](const std::vector<uint8_t>& key, const std::vector<uint8_t>&) {
          return KeyType(key) == kJTypeFileInfo;
        }));
    if (stream != priv)
      ops.push_back(FsTreeEditor::EraseOp(
          stream, [](const std::vector<uint8_t>& key, const std::vector<uint8_t>&) {
            return KeyType(key) == kJTypeFileInfo;
          }));
  }
  if (had_dstream && !v.sealed()) {
    ops.push_back(FsTreeEditor::EraseOp(
        priv, [](const std::vector<uint8_t>& key, const std::vector<uint8_t>&) {
          return KeyType(key) == kJTypeFileExtent;
        }));
  } else if (!had_dstream) {
    LeafEditor::KV kv;
    uint64_t dk = (stream & kJObjIdMask) |
                  (static_cast<uint64_t>(kJTypeDstreamId) << kJObjTypeShift);
    kv.key.resize(8);
    std::memcpy(kv.key.data(), &dk, 8);
    uint32_t refcnt = 1;
    kv.val.resize(4);
    std::memcpy(kv.val.data(), &refcnt, 4);
    ops.push_back(FsTreeEditor::InsertOp(std::move(kv)));
  }
  if (cloned) {
    // 옛 스트림은 **상대 클론이 아직 쓴다** — 익스텐트를 지우지 않고 참조수만 줄인다.
    std::vector<uint8_t> dkey(8);
    const uint64_t dk = (priv & kJObjIdMask) |
                        (static_cast<uint64_t>(kJTypeDstreamId) << kJObjTypeShift);
    std::memcpy(dkey.data(), &dk, 8);
    ops.push_back(FsTreeEditor::MutateOp(dkey, [](std::vector<uint8_t>& val) {
      if (val.size() < 4) throw std::runtime_error("dstream_id 값이 짧음");
      uint32_t rc;
      std::memcpy(&rc, val.data(), 4);
      if (rc < 2) throw std::runtime_error("클론이 아닌 스트림의 참조수 감소");
      rc -= 1;
      std::memcpy(val.data(), &rc, 4);
    }));
  }

  if (v.sealed())
    for (auto& op : hash_ops) ops.push_back(std::move(op));
  uint64_t logical = 0;
  for (const auto& [st, len] : runs) {
    if (v.sealed()) break;  // 봉인 볼륨의 익스텐트는 아래 fext 트리로 간다
    LeafEditor::KV kv;
    uint64_t ek = (stream & kJObjIdMask) |
                  (static_cast<uint64_t>(kJTypeFileExtent) << kJObjTypeShift);
    kv.key.resize(16);
    std::memcpy(kv.key.data(), &ek, 8);
    std::memcpy(kv.key.data() + 8, &logical, 8);
    JFileExtentVal fe{};
    fe.len_and_flags = len * bs | (enc ? kFextFlagCryptoIdIsTweak : 0);
    fe.phys_block_num = st;
    fe.crypto_id = enc ? st : 0;
    kv.val.resize(sizeof fe);
    std::memcpy(kv.val.data(), &fe, sizeof fe);
    ops.push_back(FsTreeEditor::InsertOp(std::move(kv)));
    logical += len * bs;
  }

  auto alloc = [&]() -> int64_t {
    auto b = sm.Allocate(1);
    if (b.empty())
      throw std::system_error(ENOSPC, std::generic_category(),
                              "트리 노드용 여유 블록 없음");
    return b[0];
  };
  FsTreeEditor ted = MakeFsTreeEditor(c, v, cp->sb.o.xid + 1);
  SealIfNeeded(ted, v);
  auto plan = ted.Apply(v.sb().root_tree_oid, v.fstree_root_paddr(),
                        std::move(ops), cp->sb.next_oid, alloc);
  // 봉인 볼륨: 이 스트림의 옛 익스텐트를 fext 트리에서 걷어내고 새 것을 넣는다.
  uint64_t fext_alloc = 0;
  std::vector<std::pair<uint64_t, uint64_t>> fext_freed;
  if (v.sealed()) {
    std::vector<int64_t> old_blocks;
    auto recs =
        ReadFextRecords(c, static_cast<int64_t>(v.sb().fext_tree_oid), &old_blocks);
    recs.erase(std::remove_if(recs.begin(), recs.end(),
                              [&](const FextRec& fr) {
                                return fr.stream_id == priv ||
                                       fr.stream_id == stream;
                              }),
               recs.end());
    uint64_t lg = 0;
    for (const auto& [st, len] : runs) {
      recs.push_back(FextRec{stream, lg, len * bs, st});
      lg += len * bs;
    }
    std::sort(recs.begin(), recs.end());
    uint64_t nodes = 0;
    const int64_t np = BuildFextTree(c, recs, cp->sb.o.xid + 1, alloc, &nodes);
    apsb.fext_tree_oid = static_cast<uint64_t>(np);
    fext_alloc = nodes;
    for (int64_t fp : old_blocks)
      fext_freed.push_back({static_cast<uint64_t>(fp), 1});
  }

  if (!snapshot_extentrefs) er = BuildErOps(v, deltas, runs, id);
  std::vector<std::pair<uint64_t, uint64_t>> deferred = er.freed;
  deferred.insert(deferred.end(), fext_freed.begin(), fext_freed.end());
  uint64_t er_alloc = fext_alloc, er_meta_freed = 0;
  if (!er.ops.empty()) {
    const int64_t er_root = static_cast<int64_t>(v.sb().extentref_tree_oid);
    FsTreeEditor eed(c, [](uint64_t oid) { return static_cast<int64_t>(oid); },
                     FsKeyLess, cp->sb.o.xid + 1, true);
    auto eplan = eed.Apply(static_cast<uint64_t>(er_root), er_root,
                           std::move(er.ops), 0, alloc);
    apsb.extentref_tree_oid = static_cast<uint64_t>(eplan.new_root_paddr);
    for (int64_t fp : eplan.freed) {
      deferred.push_back({static_cast<uint64_t>(fp), 1});
    }
    er_meta_freed = eplan.freed.size();
    er_alloc += eplan.allocated_nodes;  // fext 노드 몫(위 fext_alloc)에 더한다
  }

  // 봉인 볼륨은 fext 트리 노드도 fs_alloc_count 에 잡힌다 — 새로 쓴 fext 노드
  // (er_alloc 에 포함)와 걷어낸 옛 fext 노드(fext_freed)를 둘 다 회계에 넣어야
  // 노드 수가 바뀔 때 apsb.fs_alloc_count 가 어긋나지 않는다(fsck 가 문다).
  AccountVolumeBlocks(apsb, nblocks + er_alloc,
                      er_meta_freed + er.unretained_blocks + fext_freed.size());
  auto ores = CommitFsTreePlan(c, *cp, sm, v.fs_oid(), v.apsb_paddr(),
                               apsb, plan, deferred, {}, nullptr, snapshot_txn);
  if (batch) batch->FlushPhase();
  dev.Sync();
  const uint64_t nxid = CommitCheckpointFull(
      c, *cp, sm, plan.next_oid, ores.new_nx_omap_oid,
      batch ? &*batch : nullptr);
  if (batch) batch->Flush();
  dev.Sync();

  r.delta.kind = FsDelta::kContent;
  r.delta.id = id;
  r.delta.private_id = priv;
  r.delta.size = content.size;
  r.delta.mod_time = r.delta.change_time = timestamp;
  r.delta.reset_extents = true;
  // 클론을 끊으면 이 inode 만의 스트림 id 를 새로 발급한다(위 `stream`). FsDelta 는
  // 한 inode 의 변화만 실어 나르므로 "옛 스트림은 상대 클론 것으로 남고 owner 가
  // 하나 늘었다" 를 표현할 수 없다. 그대로 두면 상주 트리가 옛 priv 의 익스텐트를
  // 새 내용으로 덮어써서, 손대지도 않은 원본과 하드링크가 클론의 내용으로 읽힌다
  // (디스크는 멀쩡한데 마운트만 틀리게 보인다). NG_VERIFY_CACHE=1 이 이걸
  // "익스텐트 소유자 수 10 != 11" 로 잡는다. 델타로 못 나르니 다시 읽게 한다.
  if (cloned) r.reload = true;
  logical = 0;
  for (const auto& [st, len] : runs) {
    r.delta.extents.push_back(
        ExtentRec{logical, len * bs, static_cast<int64_t>(st), enc ? st : 0});
    logical += len * bs;
  }
  r.new_id = id;
  r.xid = nxid;
  r.nodes_written = plan.mapped.size();
  r.splits = plan.splits;
  r.blocks = nblocks;
  r.start_block = runs.empty() ? 0 : static_cast<int64_t>(runs.front().first);
  return r;
}

WriteOps::Result WriteOps::TruncateFile(const std::string& path,
                                        uint64_t new_size) {
  Ctx x = Open(/*allow_snapshots=*/true, /*allow_sealed=*/true);
  Container& c = *x.c;
  const CheckpointInfo* cp = x.cp;
  Volume& v = *x.v;
  const auto id = v.LookupPath(path);
  if (!id) throw std::runtime_error("경로 없음: " + path);
  // 압축 파일은 자르는 것도 풀어서 다시 쓰는 것과 같다 (WriteRange 와 같은 이유).
  // 늘리는 truncate 도 같은 길이다 — ReplaceFile 이 블록을 0 으로 시작해 옛 내용을
  // 그 위에 깔므로 옛 끝 너머는 저절로 0이 된다. macOS 도 압축을 풀고 늘린다(실측:
  // ditto 압축 파일을 ftruncate 로 키우면 decmpfs 가 사라지고 실데이터+구멍이 된다).
  // **다른 점 하나**: macOS 는 뒤를 구멍으로, 클론은 앞부분을 계속 공유한 채 남기지만
  // 우리는 전부 새 블록에 쓴다 — 압축·클론을 푸는 경로의 원래 규칙 그대로다.
  uint64_t old_size = 0;
  if (NeedsWholeFileReplace(v, *id, &old_size)) {
    x = Ctx{};  // 아래 ReplaceFile 이 볼륨을 다시 연다
    return ReplaceFile(path, ReplaceContent{new_size, /*keep_old=*/true});
  }
  const InodeInfo& inode = ValidateExistingRegularFile(v, path, *id);
  if (inode.nlink_or_children > 1)
    throw std::system_error(ENOTSUP, std::generic_category(),
                            "하드링크가 있는 파일 truncate는 미지원: " + path);
  // 거부 대상은 **스냅샷이 있는** 암호화 볼륨뿐이다. 평범한 암호화 볼륨의 truncate 는
  // 네이티브 왕복까지 검증된 경로다 (tests/enc-write-check.sh).
  if (v.encrypted() && !v.ListSnapshots().empty())
    throw std::system_error(
        ENOTSUP, std::generic_category(),
        "snapshot이 있는 암호화 볼륨 truncate는 native format contract가 없어 미지원");
  if (new_size == inode.size) {
    Result result;
    result.new_id = *id;
    result.xid = cp->sb.o.xid;
    return result;
  }
  const uint32_t bs = c.block_size();
  // 암호화 볼륨이면 익스텐트 값에 IS_TWEAK 플래그를 달고 crypto_id 를 물리 시작
  // 블록으로 둬야 한다(다른 쓰기 경로와 같은 규약). 부분 블록을 옮길 땐 옛 트윅으로
  // 복호한 뒤 새 물리 위치의 트윅으로 다시 암호화한다.
  const bool enc = v.encrypted() && v.has_vek();
  const auto dstream = v.LocateDstreamSize(*id);
  if (!dstream && inode.has_dstream)
    throw std::runtime_error("DSTREAM을 찾지 못함");
  const bool grow = new_size > inode.size;
  const uint64_t new_blocks = new_size / bs + (new_size % bs != 0);
  if (new_blocks > UINT64_MAX / bs)
    throw std::system_error(EIO, std::generic_category(),
                            "truncate 할당 크기가 넘침");
  const uint64_t rounded_new_size = new_blocks * bs;
  const auto eit = v.extents().find(inode.private_id);
  const std::vector<ExtentRec> extents =
      eit == v.extents().end() ? std::vector<ExtentRec>{} : eit->second;

  std::vector<FsTreeEditor::Op> ops;
  std::vector<RefDelta> deltas;
  std::vector<ExtentRec> kept;
  uint64_t freed_blocks = 0;
  uint64_t allocated_blocks = 0;
  std::vector<std::pair<uint64_t, uint64_t>> new_runs;
  auto extent_key = [&](uint64_t logical) {
    std::vector<uint8_t> key(16);
    const uint64_t kt = (inode.private_id & kJObjIdMask) |
                        (static_cast<uint64_t>(kJTypeFileExtent)
                         << kJObjTypeShift);
    std::memcpy(key.data(), &kt, 8);
    std::memcpy(key.data() + 8, &logical, 8);
    return key;
  };
  for (const auto& e : extents)
    if (!e.len || e.logical > UINT64_MAX - e.len || e.pbn < 0)
      throw std::runtime_error("truncate 대상 익스텐트가 잘못됨");

  if (!grow) for (const auto& e : extents) {
    const uint64_t old_blocks = (e.len + bs - 1) / bs;
    uint64_t keep_len = 0;
    if (e.logical < new_size) {
      const uint64_t prefix = new_size - e.logical;
      uint64_t keep_blocks = prefix / bs;
      if (prefix % bs) {
        if (keep_blocks == UINT64_MAX)
          throw std::runtime_error("truncate prefix 범위가 잘못됨");
        keep_blocks++;
      }
      if (keep_blocks > UINT64_MAX / bs)
        throw std::runtime_error("truncate prefix 범위가 잘못됨");
      keep_len = std::min(e.len, keep_blocks * bs);
    }
    const uint64_t keep_blocks = (keep_len + bs - 1) / bs;
    if (keep_len) kept.push_back({e.logical, keep_len, e.pbn, e.crypto_id});
    if (keep_len == e.len) continue;

    if (!keep_len) {
      ops.push_back(FsTreeEditor::EraseOp(
          inode.private_id, [logical = e.logical](
                                const std::vector<uint8_t>& key,
                                const std::vector<uint8_t>&) {
            if (KeyType(key) != kJTypeFileExtent || key.size() < 16) return false;
            uint64_t found = 0;
            std::memcpy(&found, key.data() + 8, 8);
            return found == logical;
          }));
    } else {
      JFileExtentVal fe{};
      // 물리 블록은 그대로라 crypto_id(=옛 트윅 기준)는 유효하다. 플래그만 보존한다 —
      // 빠뜨리면 macOS 가 crypto_id 를 트윅이 아니라 크립토-상태 id 로 읽어 어긋난다.
      fe.len_and_flags = keep_len | (enc ? kFextFlagCryptoIdIsTweak : 0);
      fe.phys_block_num = static_cast<uint64_t>(e.pbn);
      fe.crypto_id = e.crypto_id;
      std::vector<uint8_t> value(sizeof fe);
      std::memcpy(value.data(), &fe, sizeof fe);
      ops.push_back(FsTreeEditor::MutateOp(
          extent_key(e.logical), [value](std::vector<uint8_t>& target) {
            target = value;
          }));
    }

    if (e.pbn != 0 && keep_blocks < old_blocks) {
      const uint64_t removed = old_blocks - keep_blocks;
      if (static_cast<uint64_t>(e.pbn) > UINT64_MAX - keep_blocks)
        throw std::runtime_error("truncate 물리 익스텐트 범위가 넘침");
      deltas.push_back({static_cast<uint64_t>(e.pbn) + keep_blocks, removed,
                        -1});
      freed_blocks += removed;
    }
  }
  if (!grow && (!dstream || freed_blocks > dstream->alloced_size / bs))
    throw std::runtime_error("truncate DSTREAM 할당량이 익스텐트와 맞지 않음");
  if (freed_blocks > UINT64_MAX / bs)
    throw std::runtime_error("truncate 해제 블록 수가 넘침");
  const uint64_t new_alloced =
      grow ? rounded_new_size : dstream->alloced_size - freed_blocks * bs;

  std::vector<uint8_t> ab(bs);
  c.ReadBlock(v.apsb_paddr(), ab.data());
  ApsbSuperblock apsb;
  std::memcpy(&apsb, ab.data(), sizeof apsb);
  Spaceman sm(c, cp->sb);
  const bool snapshot_txn = OldestSnapshotXid(c, *cp) != 0;
  const bool snapshot_extentrefs = !v.ListSnapshots().empty();
  const SnapshotMutationPreflight preflight{
      SnapshotMutationPreflight::Operation::kTruncate};
  PreflightSnapshotMutation(c, *cp, sm, &preflight);
  if (grow && sm.counted_free() == 0)
    throw std::system_error(ENOSPC, std::generic_category(),
                            "truncate 메타데이터 CoW 공간이 부족함");

  if (grow) {
    const uint64_t old_blocks = inode.size / bs + (inode.size % bs != 0);
    const uint64_t old_alloced = old_blocks * bs;
    if ((dstream && dstream->alloced_size != old_alloced) ||
        (!dstream && inode.size != 0))
      throw std::system_error(
          ENOTSUP, std::generic_category(),
          "선할당 또는 비정상 DSTREAM 파일의 확장 truncate는 미지원");

    // 축소했다 다시 늘릴 때 마지막 물리 블록의 예전 EOF 뒤 바이트가
    // 다시 보이면 안 된다. 부분 블록 하나만 CoW로 복사해 꼬리를 0으로 지운다.
    const uint64_t tail_bytes = inode.size % bs;
    const uint64_t tail_logical = inode.size - tail_bytes;
    size_t tail_index = extents.size();
    if (tail_bytes) {
      for (size_t i = 0; i < extents.size(); i++)
        if (extents[i].logical <= tail_logical &&
            tail_logical < extents[i].logical + extents[i].len) {
          tail_index = i;
          break;
        }
    }

    for (size_t i = 0; i < extents.size(); i++) {
      const auto& e = extents[i];
      if (e.logical + e.len > old_alloced)
        throw std::system_error(EIO, std::generic_category(),
                                "truncate 익스텐트가 DSTREAM 할당량을 넘음");
      if (i != tail_index || !tail_bytes || e.pbn == 0) {
        kept.push_back(e);
        continue;
      }
      if (e.logical % bs || e.len % bs || tail_logical < e.logical)
        throw std::system_error(EIO, std::generic_category(),
                                "truncate 마지막 익스텐트 정렬이 잘못됨");
      const uint64_t prefix_blocks = (tail_logical - e.logical) / bs;
      const uint64_t extent_blocks = e.len / bs;
      if (prefix_blocks >= extent_blocks)
        throw std::system_error(EIO, std::generic_category(),
                                "truncate 마지막 익스텐트 범위가 잘못됨");
      if (e.logical + e.len != old_alloced)
        throw std::system_error(EIO, std::generic_category(),
                                "truncate 마지막 익스텐트가 EOF 블록에서 끝나지 않음");
      const auto runs = sm.AllocateRuns(1);
      if (runs.empty())
        throw std::system_error(ENOSPC, std::generic_category(),
                                "truncate 마지막 블록 CoW 공간이 부족함");
      new_runs = runs;
      allocated_blocks = 1;

      JFileExtentVal replacement_value{};
      // 새 물리 블록으로 옮긴 EOF 블록 — 트윅 기준이 새 물리 주소다.
      replacement_value.len_and_flags = bs | (enc ? kFextFlagCryptoIdIsTweak : 0);
      replacement_value.phys_block_num = runs.front().first;
      replacement_value.crypto_id = enc ? runs.front().first : 0;
      std::vector<uint8_t> replacement_bytes(sizeof replacement_value);
      std::memcpy(replacement_bytes.data(), &replacement_value,
                  sizeof replacement_value);

      if (prefix_blocks) {
        JFileExtentVal prefix{};
        // 앞 조각은 옛 물리 블록을 그대로 쓴다 — crypto_id·트윅 플래그를 보존한다.
        prefix.len_and_flags = prefix_blocks * bs | (enc ? kFextFlagCryptoIdIsTweak : 0);
        prefix.phys_block_num = static_cast<uint64_t>(e.pbn);
        prefix.crypto_id = e.crypto_id;
        std::vector<uint8_t> value(sizeof prefix);
        std::memcpy(value.data(), &prefix, sizeof prefix);
        ops.push_back(FsTreeEditor::MutateOp(
            extent_key(e.logical), [value](std::vector<uint8_t>& target) {
              target = value;
            }));
        kept.push_back({e.logical, prefix_blocks * bs, e.pbn, e.crypto_id});
        LeafEditor::KV replacement;
        replacement.key = extent_key(tail_logical);
        replacement.val = replacement_bytes;
        ops.push_back(FsTreeEditor::InsertOp(std::move(replacement)));
      } else {
        ops.push_back(FsTreeEditor::MutateOp(
            extent_key(tail_logical),
            [replacement_bytes](std::vector<uint8_t>& target) {
              target = replacement_bytes;
            }));
      }
      kept.push_back({tail_logical, bs,
                      static_cast<int64_t>(runs.front().first),
                      enc ? runs.front().first : 0});
      deltas.push_back({static_cast<uint64_t>(e.pbn) + prefix_blocks, 1, -1});
    }

    const uint64_t hole_logical = old_alloced;
    if (rounded_new_size > hole_logical) {
      LeafEditor::KV hole;
      hole.key = extent_key(hole_logical);
      JFileExtentVal value{};
      value.len_and_flags = rounded_new_size - hole_logical;
      hole.val.resize(sizeof value);
      std::memcpy(hole.val.data(), &value, sizeof value);
      ops.push_back(FsTreeEditor::InsertOp(std::move(hole)));
      kept.push_back({hole_logical, rounded_new_size - hole_logical, 0, 0});
    }
    if (!inode.has_dstream) {
      LeafEditor::KV dstream_id;
      const uint64_t dk = (inode.private_id & kJObjIdMask) |
                          (static_cast<uint64_t>(kJTypeDstreamId)
                           << kJObjTypeShift);
      dstream_id.key.resize(8);
      std::memcpy(dstream_id.key.data(), &dk, 8);
      const uint32_t refcnt = 1;
      dstream_id.val.resize(4);
      std::memcpy(dstream_id.val.data(), &refcnt, 4);
      ops.push_back(FsTreeEditor::InsertOp(std::move(dstream_id)));
    }
  }

  ErOps er = snapshot_extentrefs
                 ? BuildSnapshotErOps(c, *cp, v, deltas, new_runs,
                                      inode.private_id)
                 : BuildErOps(v, deltas, new_runs, inode.private_id);
  std::vector<std::pair<uint64_t, uint64_t>> deferred = er.freed;

  const uint64_t timestamp = NowNs();
  std::vector<uint8_t> ikey(8);
  const uint64_t ik = (static_cast<uint64_t>(*id) & kJObjIdMask) |
                      (static_cast<uint64_t>(kJTypeInode) << kJObjTypeShift);
  std::memcpy(ikey.data(), &ik, 8);
  // 구멍 바이트 수는 결과 익스텐트에서 센다 — 늘리면 붙고 줄이면 사라진다.
  const uint64_t sparse_bytes = SparseBytesOf(kept);
  ops.push_back(FsTreeEditor::MutateOp(
      ikey, [new_size, new_alloced, sparse_bytes,
             timestamp](std::vector<uint8_t>& value) {
        value = SetInodeDstream(value, new_size, new_alloced, 0, timestamp);
        value = SetInodeSparseBytes(value, sparse_bytes);
      }));

  std::optional<Container::WriteBatch> batch;
  if (snapshot_txn) batch.emplace(c.BeginWriteBatch());
  if (grow && allocated_blocks) {
    const ExtentRec* source = nullptr;
    for (const auto& e : extents)
      if (e.logical <= inode.size - inode.size % bs &&
          inode.size - inode.size % bs < e.logical + e.len) {
        source = &e;
        break;
      }
    if (!source || source->pbn <= 0)
      throw std::system_error(EIO, std::generic_category(),
                              "truncate 마지막 물리 블록을 찾지 못함");
    std::vector<uint8_t> block(bs);
    const uint64_t index = (inode.size - inode.size % bs - source->logical) / bs;
    c.ReadBlock(source->pbn + static_cast<int64_t>(index), block.data());
    // 암호화 볼륨이면 읽은 블록은 옛 트윅으로 암호화돼 있다. 평문으로 되돌려 꼬리를
    // 지우고, 새 물리 위치의 트윅으로 다시 암호화해야 한다 — 안 그러면 이 블록(파일의
    // 첫 4KiB 가 될 수 있다)이 복호 쓰레기가 된다.
    if (enc) v.DecryptData(source->crypto_id, index, block.data());
    std::fill(block.begin() + static_cast<size_t>(inode.size % bs), block.end(), 0);
    if (enc) v.EncryptData(new_runs.front().first, 0, block.data());
    c.WriteBlock(static_cast<int64_t>(new_runs.front().first), block.data());
  }
  auto alloc = [&]() -> int64_t {
    auto blocks = sm.Allocate(1);
    if (blocks.empty())
      throw std::system_error(ENOSPC, std::generic_category(),
                              "트리 노드용 여유 블록 없음");
    return blocks[0];
  };
  FsTreeEditor ted = MakeFsTreeEditor(c, v, cp->sb.o.xid + 1);
  auto plan = ted.Apply(v.sb().root_tree_oid, v.fstree_root_paddr(),
                        std::move(ops), cp->sb.next_oid, alloc);

  uint64_t er_alloc = 0, er_meta_freed = 0;
  if (!er.ops.empty()) {
    const int64_t er_root = static_cast<int64_t>(v.sb().extentref_tree_oid);
    FsTreeEditor eed(c, [](uint64_t oid) { return static_cast<int64_t>(oid); },
                     FsKeyLess, cp->sb.o.xid + 1, true);
    auto eplan = eed.Apply(static_cast<uint64_t>(er_root), er_root,
                           std::move(er.ops), 0, alloc);
    apsb.extentref_tree_oid = static_cast<uint64_t>(eplan.new_root_paddr);
    for (int64_t p : eplan.freed)
      deferred.push_back({static_cast<uint64_t>(p), 1});
    er_meta_freed = eplan.freed.size();
    er_alloc = eplan.allocated_nodes;
  }

  AccountVolumeBlocks(apsb, allocated_blocks + er_alloc,
                      er_meta_freed + er.unretained_blocks);
  auto ores = CommitFsTreePlan(c, *cp, sm, v.fs_oid(), v.apsb_paddr(),
                               apsb, plan, deferred, {}, nullptr, snapshot_txn);
  if (batch) batch->FlushPhase();
  dev_->Sync();
  const uint64_t nxid = CommitCheckpointFull(
      c, *cp, sm, plan.next_oid, ores.new_nx_omap_oid,
      batch ? &*batch : nullptr);
  if (batch) batch->Flush();
  dev_->Sync();

  Result result;
  result.delta.kind = FsDelta::kContent;
  result.delta.id = *id;
  result.delta.private_id = inode.private_id;
  result.delta.size = new_size;
  result.delta.mod_time = result.delta.change_time = timestamp;
  result.delta.reset_extents = true;
  result.delta.extents = std::move(kept);
  result.new_id = *id;
  result.xid = nxid;
  result.nodes_written = plan.mapped.size();
  result.splits = plan.splits;
  result.blocks = grow ? allocated_blocks : freed_blocks;
  if (!new_runs.empty())
    result.start_block = static_cast<int64_t>(new_runs.front().first);
  return result;
}

// 파일 중간 고치기. 겹치는 익스텐트를 **앞/가운데/뒤**로 쪼개 가운데만 새 블록으로
// 갈아 끼운다. 제자리로 덮지 않는 이유는 ops.h 에 적어 뒀다 (스냅샷·클론 공유 + 옛
// 체크포인트가 아직 그 내용을 본다).
//
// 익스텐트 하나 E=[논리 eb, el블록, 물리 P, 트윅 C]가 [o0,o1] 만큼 겹칠 때:
//   앞  eb..o0-1     → 원본 레코드를 줄인다 (P·C 그대로)
//   가운데 o0..o1     → 새 블록 R (옛 내용 읽어 겹치는 바이트만 덮음)
//   뒤  o1+1..eb+el-1 → 새 레코드, 물리 P+t·트윅 C+t (t=o1+1-eb)
// 트윅이 (crypto_id + 익스텐트 안 index)라서 뒤 조각의 C를 t만큼 밀면 **안 건드린
// 물리 블록의 트윅이 그대로 유지된다** — 쪼개도 복호가 안 깨지는 건 이 덕분이다.
WriteOps::Result WriteOps::WriteRange(const std::string& path, uint64_t offset,
                                      const std::vector<uint8_t>& data) {
  FileDevice& dev = *dev_;
  Ctx x = Open(/*allow_snapshots=*/true, /*allow_sealed=*/true);
  Container& c = *x.c;
  const CheckpointInfo* cp = x.cp;
  Volume& v = *x.v;
  Result r;

  auto idopt = v.LookupPath(path);
  if (!idopt) throw std::runtime_error("경로 없음: " + path);
  const uint64_t id = *idopt;
  // 압축 파일의 부분 쓰기는 **풀어서 통째로 다시 쓰는 것**과 같다 — 압축본의 일부만
  // 고칠 수는 없다. 내용을 메모리로 펴서 고친 뒤 검증된 ReplaceFile 경로에 넘긴다.
  // 클론도 압축과 같다 — 일부만 고칠 수 없으니 내용을 펴서 통째로 다시 쓴다
  // (ReplaceFile 이 스트림을 갈라 준다).
  // 옛 크기 너머로 써도 된다 — ReplaceFile 은 블록을 0 으로 시작해 그 위에 옛 내용과
  // 덮을 조각을 얹으므로, 사이의 빈 구간이 저절로 0 으로 채워진다. 다만 이 경로의
  // 결과는 **구멍 없는(dense) 파일**이다. macOS 는 스파스로 남기지만 내용은 같고,
  // 압축·클론을 푸는 경로는 원래부터 "전부 새 블록에 쓴다" 는 규칙이다.
  uint64_t shared_old = 0;
  if (NeedsWholeFileReplace(v, id, &shared_old)) {
    if (offset > UINT64_MAX - data.size())
      throw std::system_error(EFBIG, std::generic_category(),
                              "쓰기 끝이 범위를 넘음: " + path);
    x = Ctx{};  // 아래 ReplaceFile 이 볼륨을 다시 연다
    return ReplaceFile(
        path, ReplaceContent{std::max(shared_old, offset + data.size()),
                             /*keep_old=*/true, offset, &data});
  }
  const InodeInfo& in = ValidateExistingRegularFile(v, path, id);
  const uint32_t bs = c.block_size();
  const uint64_t write_size = static_cast<uint64_t>(data.size());
  if (offset > UINT64_MAX - write_size)
    throw std::system_error(EFBIG, std::generic_category(),
                            "쓰기 끝이 범위를 넘음: " + path);
  // 파일을 늘리는 쓰기인가. **EOF 를 넘겨서도 쓸 수 있다** — 그러면 옛 끝과 쓰는
  // 자리 사이가 구멍이 된다(POSIX pwrite 그대로). macOS 실측: 구멍은 옛
  // `alloced_size`(=논리 크기를 블록으로 올림) 에서 시작해 쓰는 블록 앞까지고,
  // inode 는 SPARSE(0x200) 비트를 단다.
  const bool grow = offset + write_size > in.size;
  // **스냅샷이 있는 볼륨에서는 "기존 범위 또는 정확한 EOF" 만** 받는다 —
  // docs/APFS_SNAPSHOT_RW_STAGES.md 가 네이티브 증거와 함께 열거하는 계약이고,
  // 구멍을 만드는 쓰기와 EOF 를 걸치는 쓰기는 거기 없다. 증거 없이 넓히지 않는다.
  // 여기서 막아야 블록을 한 개도 잡기 전이다.
  if (!v.ListSnapshots().empty() && grow && offset != in.size)
    throw std::system_error(
        ENOTSUP, std::generic_category(),
        "snapshot이 있는 볼륨에서는 기존 범위 또는 정확한 EOF 에만 쓸 수 있다: " + path);
  if (!in.has_dstream && !grow)
    throw std::runtime_error("내용이 없는 파일 — WriteNewFile 을 쓸 것");
  if (data.empty()) {
    r.new_id = id;
    r.xid = cp->sb.o.xid;
    return r;
  }
  if (grow && in.nlink_or_children > 1)
    throw std::system_error(ENOTSUP, std::generic_category(),
                            "하드링크가 있는 파일 이어쓰기는 미지원: " + path);

  const uint64_t new_size = grow ? offset + write_size : in.size;
  const uint64_t old_blocks = in.size / bs + (in.size % bs != 0);
  const uint64_t new_blocks = new_size / bs + (new_size % bs != 0);
  if (new_blocks > UINT64_MAX / bs)
    throw std::system_error(EIO, std::generic_category(),
                            "파일 할당 크기가 넘침");
  if (grow && in.has_dstream) {
    const auto dstream = v.LocateDstreamSize(id);
    if (!dstream) throw std::runtime_error("DSTREAM을 찾지 못함");
    if (dstream->alloced_size != old_blocks * bs)
      throw std::system_error(
          ENOTSUP, std::generic_category(),
          "EOF 뒤 선할당 또는 sparse 파일 이어쓰기는 미지원: " + path);
  }

  const uint64_t priv = in.private_id;
  auto eit = v.extents().find(priv);
  if (eit == v.extents().end() && in.has_dstream)
    throw std::runtime_error("익스텐트가 없음");
  const std::vector<ExtentRec> exts =
      eit == v.extents().end() ? std::vector<ExtentRec>{} : eit->second;

  const uint64_t c0 = offset / bs;
  const uint64_t c1 = (offset + write_size - 1) / bs;

  struct Piece {
    uint64_t e_blk, e_len;   // 익스텐트 시작 논리 블록 / 블록 수
    int64_t e_phys;          // 0이면 구멍
    uint64_t e_crypto;
    uint64_t o0, o1;         // 겹치는 논리 블록 범위
    bool has_record;         // false면 EOF 뒤에 새로 생기는 구간
  };
  std::vector<Piece> pieces;
  // 이미 매핑된 논리 블록은 [0, old_blocks) 다. 그 안에 걸치는 부분은 기존 익스텐트를
  // 쪼개고, 그 밖은 새로 잡는다. 둘 사이가 벌어지면 그게 구멍이다.
  const uint64_t existing_c1 = c1 < old_blocks ? c1 : (old_blocks ? old_blocks - 1 : 0);
  const bool touches_existing = old_blocks > 0 && c0 < old_blocks;
  auto touched = [&](const ExtentRec& e) {
    const uint64_t eb = e.logical / bs, el = (e.len + bs - 1) / bs;
    return touches_existing && el != 0 && eb + el > c0 && eb <= existing_c1;
  };
  if (touches_existing) {
    for (const auto& e : exts) {
      if (!touched(e)) continue;
      const uint64_t eb = e.logical / bs;
      const uint64_t el = (e.len + bs - 1) / bs;
      pieces.push_back({eb, el, e.pbn, e.crypto_id, std::max(eb, c0),
                        std::min(eb + el - 1, existing_c1), true});
    }
  }
  // 새 블록이 필요한 구간. **어디서부터 잡을지는 16KiB 정렬이 정한다** — macOS 실측:
  // 데이터는 언제나 align_down(offset, 16384) 부터 잡히고, 그 앞이 구멍이 된다.
  // 그래서 16KiB 미만의 틈은 구멍이 아니라 0으로 채운 진짜 블록이 된다
  // (오프셋 4096·8192·12288 은 구멍 없음, 16384 부터 구멍 — 전부 실측).
  // ⚠️이걸 안 맞추면 우리만 더 스파스해져 같은 파일의 `du`·`ls -s` 가 갈린다.
  const uint64_t hole_align = std::max<uint64_t>(bs, 16384);
  const uint64_t aligned0 = (offset / hole_align) * (hole_align / bs);
  const uint64_t fresh0 = std::max(aligned0, old_blocks);
  if (c1 >= fresh0)
    pieces.push_back({fresh0, c1 - fresh0 + 1, 0, 0, fresh0, c1, false});
  // 옛 끝과 데이터가 시작하는 자리 사이 — 블록을 안 잡고 구멍 레코드만 남긴다.
  const uint64_t hole_blocks = fresh0 > old_blocks ? fresh0 - old_blocks : 0;
  {
    uint64_t want = std::min(c0, fresh0);
    for (const auto& p : pieces) {
      if (p.o0 != want)
        throw std::runtime_error("익스텐트 사이 빈 구간 — 미지원");
      want = p.o1 + 1;
    }
    if (want != c1 + 1) throw std::runtime_error("쓰기 범위 끝이 안 덮임");
  }

  const bool enc = v.encrypted() && v.has_vek();
  std::vector<uint8_t> ab(bs);
  c.ReadBlock(v.apsb_paddr(), ab.data());
  ApsbSuperblock apsb;
  std::memcpy(&apsb, ab.data(), sizeof apsb);

  const uint64_t timestamp = NowNs();

  Spaceman sm(c, cp->sb);
  const bool snapshot_txn = OldestSnapshotXid(c, *cp) != 0;
  const bool snapshot_extentrefs = !v.ListSnapshots().empty();
  // Existing encrypted read/replace tweaks and snapshot CoW publication stay
  // in this one transaction. EOF growth remains closed until its encrypted
  // snapshot crash/native contract is covered separately.
  if (snapshot_extentrefs && enc && grow)
    throw std::system_error(
        ENOTSUP, std::generic_category(),
        "snapshot-bearing encrypted append/grow is not proven safe");
  const SnapshotMutationPreflight preflight{
      SnapshotMutationPreflight::Operation::kWrite};
  PreflightSnapshotMutation(c, *cp, sm, &preflight);

  // Validate the complete snapshot delta chain before opening the write batch.
  // The later call includes this mutation's exact target and new allocations;
  // this first pass makes malformed historical state fail before any staging.
  if (snapshot_extentrefs)
    (void)BuildSnapshotErOps(c, *cp, v, {}, {}, priv);
  std::optional<Container::WriteBatch> batch;
  if (snapshot_txn) batch.emplace(c.BeginWriteBatch());
  std::vector<FsTreeEditor::Op> ops;
  std::vector<RefDelta> deltas;                        // extentref 참조수 증감
  std::vector<std::pair<uint64_t, uint64_t>> new_runs; // 새로 잡은 구간
  uint64_t alloced = 0;
  std::vector<ExtentRec> newexts;   // 바뀐 뒤의 **전체** 익스텐트 목록

  auto ext_key = [&](uint64_t logical) {
    std::vector<uint8_t> key(16);
    uint64_t kt = (priv & kJObjIdMask) |
                  (static_cast<uint64_t>(kJTypeFileExtent) << kJObjTypeShift);
    std::memcpy(key.data(), &kt, 8);
    std::memcpy(key.data() + 8, &logical, 8);
    return key;
  };
  auto ext_val = [&](uint64_t len_bytes, uint64_t phys, uint64_t crypto) {
    JFileExtentVal fe{};
    fe.len_and_flags = len_bytes | (enc ? kFextFlagCryptoIdIsTweak : 0);
    fe.phys_block_num = phys;
    fe.crypto_id = enc ? crypto : 0;
    std::vector<uint8_t> val(sizeof fe);
    std::memcpy(val.data(), &fe, sizeof fe);
    return val;
  };
  auto put_extent = [&](uint64_t logical, uint64_t len_bytes, int64_t phys,
                        uint64_t crypto, bool can_reuse_orig) {
    auto val = ext_val(len_bytes, static_cast<uint64_t>(phys), crypto);
    if (can_reuse_orig) {
      ops.push_back(FsTreeEditor::MutateOp(
          ext_key(logical), [val](std::vector<uint8_t>& t) { t = val; }));
    } else {
      LeafEditor::KV kv;
      kv.key = ext_key(logical);
      kv.val = val;
      ops.push_back(FsTreeEditor::InsertOp(std::move(kv)));
    }
    newexts.push_back(ExtentRec{logical, len_bytes, phys, crypto});
  };

  // 안 건드리는 익스텐트는 그대로 둔다.
  for (const auto& e : exts)
    if (!touched(e)) newexts.push_back(e);

  // 구멍 레코드 — 옛 끝(블록 올림)부터 쓰는 블록 앞까지. 블록은 안 잡는다.
  // 암호화 볼륨에서도 **플래그와 crypto_id 는 0** 이다(TruncateFile 의 구멍과 같다) —
  // 복호할 블록이 없으니 트윅도 없다.
  if (hole_blocks) {
    JFileExtentVal fe{};
    fe.len_and_flags = hole_blocks * bs;
    LeafEditor::KV kv;
    kv.key = ext_key(old_blocks * bs);
    kv.val.resize(sizeof fe);
    std::memcpy(kv.val.data(), &fe, sizeof fe);
    ops.push_back(FsTreeEditor::InsertOp(std::move(kv)));
    newexts.push_back(ExtentRec{old_blocks * bs, hole_blocks * bs, 0, 0});
  }

  for (const auto& p : pieces) {
    const uint64_t m = p.o1 - p.o0 + 1;
    const auto runs = sm.AllocateRuns(m);
    if (runs.empty())
      throw std::system_error(
          ENOSPC, std::generic_category(),
          "여유 블록 " + std::to_string(m) + "개가 부족");
    alloced += m;
    for (const auto& rn : runs) new_runs.push_back(rn);

    // ① 새 블록 채우기 — 옛 내용을 읽어 겹치는 바이트만 덮는다.
    {
      uint64_t k = 0;
      for (const auto& [st, len] : runs)
        for (uint64_t i = 0; i < len; i++, k++) {
          const uint64_t lb = p.o0 + k;  // 파일 논리 블록
          std::vector<uint8_t> blk(bs, 0);
          if (p.e_phys != 0) {
            const uint64_t src = static_cast<uint64_t>(p.e_phys) + (lb - p.e_blk);
            c.ReadBlock(static_cast<int64_t>(src), blk.data());
            if (enc) v.DecryptData(p.e_crypto, lb - p.e_blk, blk.data());
          }
          const uint64_t bstart = lb * bs;
          const uint64_t ws = std::max<uint64_t>(offset, bstart);
          const uint64_t we = std::min<uint64_t>(offset + data.size(), bstart + bs);
          if (ws < we)
            std::memcpy(blk.data() + (ws - bstart), data.data() + (ws - offset),
                        static_cast<size_t>(we - ws));
          if (enc) v.EncryptData(st, i, blk.data());
          c.WriteBlock(static_cast<int64_t>(st + i), blk.data());
        }
    }

    // ② 앞조각 / 가운데(새 구간들) / 뒤조각.
    //    평문 모드에서 원본 키(e_logical)는 정확히 한 번만 쓴다 — 편집기가
    //    Mutate 는 있어야/Insert 는 없어야 한다고 던진다.
    const uint64_t e_logical = p.e_blk * bs;
    bool used_orig = false;
    if (p.o0 > p.e_blk) {
      const uint64_t hb = p.o0 - p.e_blk;
      put_extent(e_logical, hb * bs, p.e_phys, p.e_crypto, true);
      used_orig = true;
    }
    {
      uint64_t k = 0;
      for (const auto& [st, len] : runs) {
        const uint64_t lg = (p.o0 + k) * bs;
        put_extent(lg, len * bs, static_cast<int64_t>(st), enc ? st : 0,
                   p.has_record && !used_orig && lg == e_logical);
        if (p.has_record && !used_orig && lg == e_logical) used_orig = true;
        k += len;
      }
    }
    if (p.o1 < p.e_blk + p.e_len - 1) {
      const uint64_t t = p.o1 + 1 - p.e_blk;
      const uint64_t tb = p.e_blk + p.e_len - 1 - p.o1;
      const int64_t tphys = p.e_phys ? p.e_phys + static_cast<int64_t>(t) : 0;
      put_extent((p.o1 + 1) * bs, tb * bs, tphys, enc ? p.e_crypto + t : 0, false);
    }

    // ③ 교체한 옛 물리 구간의 참조를 뗀다.
    if (p.has_record && p.e_phys != 0)
      deltas.push_back(
          {static_cast<uint64_t>(p.e_phys) + (p.o0 - p.e_blk), m, -1});
  }

  std::vector<uint8_t> ikey(8);
  uint64_t kt = (id & kJObjIdMask) |
                (static_cast<uint64_t>(kJTypeInode) << kJObjTypeShift);
  std::memcpy(ikey.data(), &kt, 8);
  // 구멍 바이트 수는 바뀐 뒤의 전체 익스텐트에서 센다 — 구멍을 메우면 줄어든다.
  const uint64_t sparse_bytes = SparseBytesOf(newexts);
  if (grow) {
    const uint64_t new_alloced = new_blocks * bs;
    ops.push_back(FsTreeEditor::MutateOp(
        ikey, [new_size, new_alloced, enc, timestamp,
               sparse_bytes](std::vector<uint8_t>& t) {
          t = SetInodeDstream(t, new_size, new_alloced,
                              enc ? kCryptoSwId : 0, timestamp);
          t = SetInodeSparseBytes(t, sparse_bytes);
        }));
    if (!in.has_dstream) {
      LeafEditor::KV kv;
      uint64_t dk = (priv & kJObjIdMask) |
                    (static_cast<uint64_t>(kJTypeDstreamId) << kJObjTypeShift);
      kv.key.resize(8);
      std::memcpy(kv.key.data(), &dk, 8);
      uint32_t refcnt = 1;
      kv.val.resize(4);
      std::memcpy(kv.val.data(), &refcnt, 4);
      ops.push_back(FsTreeEditor::InsertOp(std::move(kv)));
    }
  } else {
    ops.push_back(FsTreeEditor::MutateOp(
        ikey, [timestamp, sparse_bytes](std::vector<uint8_t>& t) {
          if (t.size() < sizeof(JInodeVal))
            throw std::runtime_error("inode 값이 짧음");
          JInodeVal iv;
          std::memcpy(&iv, t.data(), sizeof iv);
          iv.mod_time = iv.change_time = timestamp;
          std::memcpy(t.data(), &iv, sizeof iv);
          t = SetInodeSparseBytes(t, sparse_bytes);
        }));
  }

  auto alloc = [&]() -> int64_t {
    auto b = sm.Allocate(1);
    if (b.empty())
      throw std::system_error(ENOSPC, std::generic_category(),
                              "트리 노드용 여유 블록 없음");
    return b[0];
  };
  FsTreeEditor ted = MakeFsTreeEditor(c, v, cp->sb.o.xid + 1);
  auto plan = ted.Apply(v.sb().root_tree_oid, v.fstree_root_paddr(),
                        std::move(ops), cp->sb.next_oid, alloc);

  std::vector<std::pair<uint64_t, uint64_t>> deferred;
  uint64_t er_alloc = 0, er_meta_freed = 0, data_freed = 0;
  {
    ErOps er = snapshot_extentrefs
                   ? BuildSnapshotErOps(c, *cp, v, deltas, new_runs, priv)
                   : BuildErOps(v, deltas, new_runs, id);
    for (const auto& [st, len] : er.freed)
      deferred.push_back({st, len});
    data_freed = er.unretained_blocks;
    const int64_t er_root = static_cast<int64_t>(v.sb().extentref_tree_oid);
    FsTreeEditor eed(c, [](uint64_t o) { return static_cast<int64_t>(o); },
                     FsKeyLess, cp->sb.o.xid + 1, /*physical=*/true);
    auto eplan = eed.Apply(static_cast<uint64_t>(er_root), er_root,
                           std::move(er.ops), 0, alloc);
    apsb.extentref_tree_oid = static_cast<uint64_t>(eplan.new_root_paddr);
    for (int64_t fp : eplan.freed) {
      deferred.push_back({static_cast<uint64_t>(fp), 1});
    }
    er_meta_freed = eplan.freed.size();
    er_alloc = eplan.allocated_nodes;
  }

  AccountVolumeBlocks(apsb, alloced + er_alloc,
                      er_meta_freed + data_freed);

  auto ores = CommitFsTreePlan(c, *cp, sm, v.fs_oid(), v.apsb_paddr(),
                               apsb, plan, deferred, {}, nullptr, snapshot_txn);
  if (batch) batch->FlushPhase();
  dev.Sync();
  uint64_t nxid =
      CommitCheckpointFull(c, *cp, sm, plan.next_oid, ores.new_nx_omap_oid,
                           batch ? &*batch : nullptr);
  if (batch) batch->Flush();
  dev.Sync();

  std::sort(newexts.begin(), newexts.end(),
            [](const ExtentRec& a, const ExtentRec& b) {
              return a.logical < b.logical;
            });
  r.delta.kind = FsDelta::kContent;
  r.delta.id = id;
  r.delta.private_id = priv;
  r.delta.size = new_size;
  r.delta.mod_time = r.delta.change_time = timestamp;
  r.delta.reset_extents = true;
  r.delta.extents = std::move(newexts);
  r.new_id = id;
  r.xid = nxid;
  r.nodes_written = plan.mapped.size();
  r.splits = plan.splits;
  r.blocks = alloced;
  if (grow && !new_runs.empty())
    r.start_block = static_cast<int64_t>(new_runs.front().first);
  return r;
}
WriteOps::Result WriteOps::CreateSnapshot(const std::string& name) {
  FileDevice& dev = *dev_;
  Ctx x = Open(/*allow_snapshots=*/true, /*allow_sealed=*/true);
  Container& c = *x.c;
  const CheckpointInfo* cp = x.cp;
  Volume& v = *x.v;
  Result r;
  if (name.empty() || name.size() > 250)
    throw std::runtime_error("스냅샷 이름 길이가 부적절");
  const auto existing_snapshots = v.ListSnapshots();
  for (const auto& s : existing_snapshots)
    if (s.name == name) throw std::runtime_error("같은 이름의 스냅샷이 이미 있음");
  (void)PreflightCheckpointFull(c, *cp);
  PreflightLifecycleReaper(c, *cp);

  const uint32_t bs = c.block_size();
  const uint64_t new_xid = cp->sb.o.xid + 1;
  std::vector<uint8_t> ab(bs);
  c.ReadBlock(v.apsb_paddr(), ab.data());
  ApsbSuperblock apsb;
  std::memcpy(&apsb, ab.data(), sizeof apsb);

  const uint32_t storage = apsb.snap_meta_tree_type & kObjStorageMask;
  if (storage != kObjPhysical)
    throw std::system_error(ENOTSUP, std::generic_category(),
                            "snapshot metadata tree is not physical");

  const SnapshotIndexState index =
      ReadSnapshotIndexState(c, apsb, existing_snapshots);
  const OmapSnapshotTree& snapshot_tree = index.tree;
  PreflightOmapSnapshotTreeWrite(bs, snapshot_tree.entries.size() + 1);

  Spaceman sm(c, cp->sb);
  SetLifecycleSnapshotHorizon(
      c, *cp, sm, fs_index_, 0,
      SnapshotLifecycleFreeBound(
          c, *cp, apsb, index.omap.snapshot_tree_oid != 0));
  // 이 연산이 직접 잡는 블록은 CommitFsTreePlan 의 회계에 안 잡히므로 따로 센다
  // (안 세면 fsck 가 "apfs_fs_alloc_count is not valid" 로 잡는다 — 실측).
  uint64_t extra_alloc = 0, extra_free = 0;
  auto alloc = [&]() -> int64_t {
    auto b = sm.Allocate(1);
    if (b.empty()) throw std::runtime_error("여유 블록 없음");
    extra_alloc++;
    return b[0];
  };
  // ① 지금 APSB 를 물리 오브젝트로 한 벌 떠 둔다. **옛 블록 전체를 복사**해야 한다 —
  //    우리 구조체는 976B 인데 실제 APSB 엔 1128B까지 내용이 있다(미모델링 필드 보존).
  const int64_t sb_copy = alloc();
  std::vector<uint8_t> snapblk = ab;
  const bool defer_sb_write = true;  // 새 omap 주소를 알아야 해서 커밋 뒤에 쓴다
  {
    ObjPhys o;
    std::memcpy(&o, snapblk.data(), sizeof o);
    // ⚠️ **물리 오브젝트여야 한다** — oid==paddr, type=0x4000000d.
    //    원본 정체성(oid 0x402, type 0xd)을 그대로 두면 fsck 가
    //    "invalid o_oid / invalid o_type (expected 0x4000000d)" 로 잡는다(실측).
    o.oid = static_cast<uint64_t>(sb_copy);
    o.xid = new_xid;
    o.type = kObjTypeFs | kObjPhysical;
    std::memcpy(snapblk.data(), &o, sizeof o);
    // ⚠️ **omap_oid 는 0 으로 비운다.** 스냅샷은 볼륨의 살아 있는 omap 을 xid 상한
    //    조회로 쓴다 — 그게 스냅샷의 원리다. 사본에 옛 omap_phys 주소를 남기면 그
    //    블록은 이 트랜잭션에서 CoW 되며 반납되므로 스냅샷이 죽은 주소를 가리킨다
    //    (fsck: 스냅샷 fsroot 참조수가 0 으로 계산됨. 우리 리더는 옛 블록 내용이
    //    아직 안 덮여서 우연히 읽혔다 — 조용히 틀리던 자리다).
    ApsbSuperblock sa;
    std::memcpy(&sa, snapblk.data(), sizeof sa);
    sa.omap_oid = 0;
    sa.num_snapshots = 0;
    sa.snap_meta_tree_oid = 0;
    // ⚠️**타입은 지우지 않는다.** oid 만 비운다. 애플의 스냅샷 사본도 그렇다(게스트의
    //   봉인 System 볼륨 실측: oid 0, type 0x40000002). `apfs_checkseal -s` 가 이
    //   필드를 `apfs_sanity_check_tree_type` 으로 검사하는데, 규칙은 역어셈블로 읽었다:
    //   **하위 16비트가 2(BTREE)여야 하고 ephemeral(비트31)이면 안 된다.** 0 은 그래서
    //   걸린다 — `Container corruption detected by apfs_sanity_check_tree_type:101!`
    //   fsck 는 이 필드를 안 봐서 **봉인 볼륨에 스냅샷을 뜨기 전까지 안 드러났다.**
    std::memcpy(snapblk.data(), &sa, sizeof sa);
    if (!defer_sb_write) {
      SealBlock(snapblk.data(), bs);
      c.WriteBlock(sb_copy, snapblk.data());
    }
  }

  // Apple File System Reference의 APSB 계약 그대로, 현재 extentref 트리를 snapshot
  // metadata/APSB로 옮기고 live에는 새 빈 physical tree를 둔다. extentref는 상태별
  // 완전 목록이 아니라 snapshot 사이 ownership delta chain이므로 방향을 바꾸면
  // 이후 UPDATE 레코드가 기준으로 삼을 이전 ownership을 잃는다.
  const uint64_t snap_erefs = apsb.extentref_tree_oid;
  {
    std::vector<uint8_t> ob(bs);
    c.ReadBlock(static_cast<int64_t>(snap_erefs), ob.data());
    BTNodePhys oh;
    std::vector<LeafEditor::KV> dummy;
    if (!ParseVarKvNode(ob.data(), bs, oh, dummy))
      throw std::runtime_error("extentref 루트를 못 읽음");
    BTreeInfo obi;
    std::memcpy(&obi, ob.data() + bs - sizeof obi, sizeof obi);
    ObjPhys oo;
    std::memcpy(&oo, ob.data(), sizeof oo);

    const int64_t ep = alloc();
    // Native fsck excludes each snapshot-owned extentref tree from the live
    // APSB fs_alloc_count; the snapshot APSB and OMAP snapshot tree are counted.
    extra_alloc--;
    std::vector<uint8_t> node(bs, 0);
    if (!BuildVarKvNode(node.data(), bs, kBtnodeRoot | kBtnodeLeaf, 0,
                        static_cast<uint64_t>(ep), new_xid, oo.type, oo.subtype,
                        {}, &obi, 0, 1))
      throw std::runtime_error("빈 extentref 트리 작성 실패");
    c.WriteBlock(ep, node.data());
    apsb.extentref_tree_oid = static_cast<uint64_t>(ep);
  }

  // ①' 봉인 볼륨: **fext 트리는 스냅샷이 옛 것을 가져가고 라이브가 사본으로 옮긴다.**
  // extentref 와 방향이 같지만 이유가 다르다 — extentref 는 스냅샷 사이의 ownership
  // **델타**라 라이브가 빈 트리로 시작하면 되지만, fext 는 **그 시점의 완전한 상태**라
  // 라이브가 내용을 그대로 들고 가야 한다.
  // 안 하면 두 APSB 가 같은 블록을 가리켜 `fsck_apfs` 가
  // `Overlapping object: (oid : 0x118) (type : 2) (subtype : 31)` 로 문다(실측).
  // 애플도 그렇게 한다: 게스트의 봉인 System 볼륨은 라이브 fext=299263,
  // 스냅샷 사본 fext=296614 로 **서로 다르다**(스냅샷 쪽이 옛 자리다).
  if (v.sealed()) {
    if (!apsb.fext_tree_oid)
      throw std::runtime_error("봉인 볼륨인데 fext 트리가 없음");
    auto recs = ReadFextRecords(c, static_cast<int64_t>(apsb.fext_tree_oid), nullptr);
    uint64_t nodes = 0;
    const int64_t np = BuildFextTree(c, recs, new_xid, alloc, &nodes);
    apsb.fext_tree_oid = static_cast<uint64_t>(np);
  }

  // ② snap_meta 트리에 레코드 둘. 물리 트리라 FsTreeEditor 의 physical 모드를 쓴다.
  const int64_t sm_root = static_cast<int64_t>(apsb.snap_meta_tree_oid);
  {
    std::vector<FsTreeEditor::Op> ops;
    // SNAP_METADATA: 키 obj_id = 스냅샷 xid
    {
      LeafEditor::KV kv;
      kv.key.resize(8);
      uint64_t kt = (new_xid & kJObjIdMask) |
                    (static_cast<uint64_t>(kJTypeSnapMetadata) << kJObjTypeShift);
      std::memcpy(kv.key.data(), &kt, 8);
      JSnapMetadataVal sv{};
      sv.extentref_tree_oid = snap_erefs;
      sv.sblock_oid = static_cast<uint64_t>(sb_copy);
      sv.create_time = 0x18c9eca63563ef83ULL;  // 임의 ns (fsck 는 값 검사 안 함)
      sv.change_time = sv.create_time;
      sv.inum = apsb.next_obj_id;  // 스냅샷이 oid 하나를 가져간다
      sv.extentref_tree_type = apsb.extentref_tree_type;
      sv.flags = 0;
      sv.name_len = static_cast<uint16_t>(name.size() + 1);  // NUL 포함
      kv.val.resize(sizeof sv + name.size() + 1, 0);
      std::memcpy(kv.val.data(), &sv, sizeof sv);
      std::memcpy(kv.val.data() + sizeof sv, name.data(), name.size());
      ops.push_back(FsTreeEditor::InsertOp(std::move(kv)));
    }
    // SNAP_NAME: 이름 → xid 역색인.
    // ⚠️ 키의 obj_id 는 **~0** 이다. 0 으로 두면 fsck 가
    // "snapshot name (id 0): invalid hdr.obj_id" 로 잡는다(실측으로 확정).
    // 그래서 이름 레코드들끼리 한 덩어리로 모여 이름 순으로 정렬된다.
    {
      LeafEditor::KV kv;
      kv.key.resize(8 + 2 + name.size() + 1, 0);
      uint64_t kt = (~0ULL & kJObjIdMask) |
                    (static_cast<uint64_t>(kJTypeSnapName) << kJObjTypeShift);
      std::memcpy(kv.key.data(), &kt, 8);
      uint16_t nl = static_cast<uint16_t>(name.size() + 1);
      std::memcpy(kv.key.data() + 8, &nl, 2);
      std::memcpy(kv.key.data() + 10, name.data(), name.size());
      kv.val.resize(8);
      std::memcpy(kv.val.data(), &new_xid, 8);
      ops.push_back(FsTreeEditor::InsertOp(std::move(kv)));
    }
    FsTreeEditor sed(c, [](uint64_t o) { return static_cast<int64_t>(o); },
                     FsKeyLess, new_xid, /*physical=*/true);
    auto splan = sed.Apply(static_cast<uint64_t>(sm_root), sm_root, std::move(ops),
                           0, alloc);
    apsb.snap_meta_tree_oid = static_cast<uint64_t>(splan.new_root_paddr);
    for (int64_t fp : splan.freed) {
      sm.Free(static_cast<uint64_t>(fp), 1);
      extra_free++;
    }
  }
  // ③ omap 스냅샷 트리에 이 xid 를 등록한다. **fsck 가 요구한다** —
  //    "no omap_snap tree entry found for snap_meta entry with xid N".
  //    이게 omap 에 "이 xid 아래 매핑은 살려 둬라"고 표시하는 자리다.
  OmapSnapUpdate snapupdate;
  {
    auto entries = snapshot_tree.entries;
    entries.push_back({new_xid, OmapSnapshot{}});
    const int64_t tp =
        WriteOmapSnapshotTree(c, snapshot_tree, entries, new_xid, alloc);
    if (snapshot_tree.root_paddr) {
      sm.Free(static_cast<uint64_t>(snapshot_tree.root_paddr), 1);
      extra_free++;
    }
    snapupdate.active = true;
    snapupdate.tree_paddr = tp;
    snapupdate.count = static_cast<uint32_t>(entries.size());
    snapupdate.most_recent = new_xid;
    for (const auto& entry : entries) snapupdate.active_xids.push_back(entry.first);
  }

  apsb.num_snapshots++;
  apsb.next_obj_id++;  // 위 inum 이 소비한 몫
  apsb.fs_alloc_count = static_cast<uint64_t>(
      static_cast<int64_t>(apsb.fs_alloc_count) +
      static_cast<int64_t>(extra_alloc) - static_cast<int64_t>(extra_free));
  apsb.total_blocks_alloced += extra_alloc;
  apsb.total_blocks_freed += extra_free;

  // Snapshot lifecycle changes only physical metadata. Sending an empty op list
  // through FsTreeEditor still CoWs the fsroot and replaces its OMAP key; doing
  // that on snapshot #2 removes the mapping required by snapshot #1.
  FsTreeInsertPlan plan;
  plan.next_oid = cp->sb.next_oid;
  uint64_t new_vol_omap = 0;
  auto ores = CommitFsTreePlan(c, *cp, sm, v.fs_oid(), v.apsb_paddr(),
                               apsb, plan, {}, snapupdate, &new_vol_omap);
  // snapshot APSB omap_oid=0 means that readers use the live volume OMAP with
  // xid capped at this snapshot. Pinning the then-current omap_phys works for a
  // single snapshot but fsck rejects older snapshots after later OMAP CoW.
  {
    ApsbSuperblock sa;
    std::memcpy(&sa, snapblk.data(), sizeof sa);
    sa.omap_oid = new_vol_omap;
    // 사본은 생성 직전 live extentref tree를 소유한다. live APSB는 위에서 만든
    // 새 빈 tree를 가리킨다.
    sa.extentref_tree_oid = snap_erefs;
    std::memcpy(snapblk.data(), &sa, sizeof sa);
    SealBlock(snapblk.data(), bs);
    c.WriteBlock(sb_copy, snapblk.data());
  }
  dev.Sync();
  uint64_t nxid =
      CommitCheckpointFull(c, *cp, sm, plan.next_oid, ores.new_nx_omap_oid);
  dev.Sync();

  r.delta.kind = FsDelta::kNone;
  r.reload = true;
  r.xid = nxid;
  r.new_id = new_xid;
  r.nodes_written = plan.mapped.size();
  return r;
}

WriteOps::Result WriteOps::DeleteSnapshot(const std::string& selector) {
  if (selector.empty())
    throw std::runtime_error("스냅샷 선택자가 비어 있음");
  Ctx x = Open(/*allow_snapshots=*/true);
  Container& c = *x.c;
  const CheckpointInfo* cp = x.cp;
  Volume& v = *x.v;
  const auto snapshots = v.ListSnapshots();
  const Volume::SnapshotInfo* target = nullptr;
  std::string value = selector;
  const bool xid_selector = value.rfind("xid:", 0) == 0;
  const bool name_selector = value.rfind("name:", 0) == 0;
  if (xid_selector)
    value.erase(0, 4);
  else if (name_selector)
    value.erase(0, 5);
  if (value.empty()) throw std::runtime_error("스냅샷 선택자가 비어 있음");
  uint64_t xid = 0;
  const bool decimal = std::all_of(value.begin(), value.end(),
                                   [](unsigned char ch) {
                                     return ch >= '0' && ch <= '9';
                                   });
  if (xid_selector && !decimal)
    throw std::runtime_error("snapshot xid must be decimal: " + value);
  bool numeric = !name_selector && decimal;
  if (numeric) {
    size_t used = 0;
    try {
      xid = std::stoull(value, &used, 10);
    } catch (...) {
      throw std::runtime_error("snapshot xid is out of range: " + value);
    }
    if (used != value.size() || xid == 0)
      throw std::runtime_error("invalid snapshot xid: " + value);
  }
  for (const auto& snapshot : snapshots) {
    if ((numeric && snapshot.xid == xid) ||
        (!numeric && snapshot.name == value)) {
      target = &snapshot;
      break;
    }
  }
  if (!target) throw std::runtime_error("그런 스냅샷이 없음: " + value);
  (void)PreflightCheckpointFull(c, *cp);
  PreflightLifecycleReaper(c, *cp);

  const uint32_t bs = c.block_size();
  std::vector<uint8_t> apsb_block(bs);
  c.ReadBlock(v.apsb_paddr(), apsb_block.data());
  ApsbSuperblock apsb{};
  std::memcpy(&apsb, apsb_block.data(), sizeof apsb);
  if ((apsb.snap_meta_tree_type & kObjStorageMask) != kObjPhysical)
    throw std::system_error(ENOTSUP, std::generic_category(),
                            "snapshot metadata tree is not physical");
  const SnapshotIndexState index =
      ReadSnapshotIndexState(c, apsb, snapshots);
  PreflightOmapSnapshotTreeWrite(bs, index.tree.entries.size() - 1);

  // Stage-3 safe deletion supports the topology created by CreateSnapshot:
  // every snapshot and live state share one fsroot mapping and each snapshot
  // owns a private, empty physical extentref root. Native snapshots with OMAP
  // history or extent ownership transfer need the stage-1/2 integration and
  // are refused before allocation rather than guessed at.
  const int64_t live_root = v.fstree_root_paddr();
  if (v.encrypted())
    throw std::system_error(
        ENOTSUP, std::generic_category(),
        "encrypted snapshot deletion requires stage-1/2 reachability integration");
  for (const auto& snapshot : snapshots) {
    Volume state(c, cp->sb, fs_index_);
    state.UseSnapshot(snapshot);
    state.LoadTree();
    if (state.fstree_root_paddr() != live_root)
      throw std::system_error(
          ENOTSUP, std::generic_category(),
          "snapshot deletion with distinct OMAP history requires stage-1/2 integration");
  }
  for (const auto& snapshot : snapshots) {
    if (snapshot.xid == target->xid) continue;
    if (snapshot.sblock_oid == target->sblock_oid ||
        snapshot.extentref_tree_oid == target->extentref_tree_oid)
      throw std::runtime_error("active snapshots share target physical metadata");
  }
  std::vector<uint8_t> target_apsb_block(bs);
  c.ReadBlock(static_cast<int64_t>(target->sblock_oid),
              target_apsb_block.data());
  ApsbSuperblock target_apsb{};
  std::memcpy(&target_apsb, target_apsb_block.data(), sizeof target_apsb);
  if (!VerifyBlockChecksum(target_apsb_block.data(), bs) ||
      target_apsb.o.oid != target->sblock_oid ||
      target_apsb.o.xid != target->xid ||
      target_apsb.snap_meta_tree_oid != 0 ||
      target_apsb.extentref_tree_oid != target->extentref_tree_oid)
    throw std::system_error(
        ENOTSUP, std::generic_category(),
        "snapshot APSB topology requires stage-1/2 reachability integration");
  BTree extentref(
      c, static_cast<int64_t>(target->extentref_tree_oid),
      [](uint64_t oid) { return static_cast<int64_t>(oid); });
  const auto extentref_blocks = extentref.CollectBlocks();
  if (extentref_blocks.size() != 1)
    throw std::system_error(
        ENOTSUP, std::generic_category(),
        "non-empty snapshot extentref ownership requires stage-1/2 integration");
  std::vector<uint8_t> extentref_root(bs);
  c.ReadBlock(extentref_blocks[0], extentref_root.data());
  BTNodePhys extentref_header{};
  BTreeInfo extentref_info{};
  std::memcpy(&extentref_header, extentref_root.data(), sizeof extentref_header);
  std::memcpy(&extentref_info, extentref_root.data() + bs - sizeof extentref_info,
              sizeof extentref_info);
  if (!(extentref_header.flags & kBtnodeRoot) ||
      !(extentref_header.flags & kBtnodeLeaf) || extentref_header.nkeys != 0 ||
      extentref_info.key_count != 0 || extentref_info.node_count != 1)
    throw std::system_error(
        ENOTSUP, std::generic_category(),
        "snapshot extentref records require stage-1/2 ownership transfer");

  Spaceman sm(c, cp->sb);
  SetLifecycleSnapshotHorizon(
      c, *cp, sm, fs_index_, target->xid,
      SnapshotLifecycleFreeBound(c, *cp, apsb, index.omap.snapshot_tree_oid != 0) +
          2);
  uint64_t extra_alloc = 0, extra_free = 0;
  auto alloc = [&]() -> int64_t {
    auto blocks = sm.Allocate(1);
    if (blocks.empty()) throw std::runtime_error("snapshot deletion out of space");
    extra_alloc++;
    return blocks[0];
  };

  std::vector<FsTreeEditor::Op> metadata_ops;
  metadata_ops.push_back(FsTreeEditor::EraseOp(
      target->xid,
      [](const std::vector<uint8_t>& key, const std::vector<uint8_t>&) {
        return KeyType(key) == kJTypeSnapMetadata;
      }));
  metadata_ops.push_back(FsTreeEditor::EraseOp(
      kJObjIdMask,
      [target_xid = target->xid](const std::vector<uint8_t>& key,
                                 const std::vector<uint8_t>& val) {
        if (KeyType(key) != kJTypeSnapName || val.size() != sizeof(uint64_t))
          return false;
        uint64_t xid = 0;
        std::memcpy(&xid, val.data(), sizeof xid);
        return xid == target_xid;
      }));
  FsTreeEditor metadata_editor(
      c, [](uint64_t oid) { return static_cast<int64_t>(oid); }, FsKeyLess,
      cp->sb.o.xid + 1, /*physical=*/true);
  auto metadata_plan = metadata_editor.Apply(
      apsb.snap_meta_tree_oid, static_cast<int64_t>(apsb.snap_meta_tree_oid),
      std::move(metadata_ops), 0, alloc);
  if (metadata_plan.erased != 2)
    throw std::runtime_error("snapshot metadata deletion did not remove two records");
  apsb.snap_meta_tree_oid =
      static_cast<uint64_t>(metadata_plan.new_root_paddr);
  for (int64_t block : metadata_plan.freed) {
    sm.Free(static_cast<uint64_t>(block), 1);
    extra_free++;
  }

  auto entries = index.tree.entries;
  entries.erase(std::remove_if(entries.begin(), entries.end(),
                               [&](const auto& entry) {
                                 return entry.first == target->xid;
                               }),
                entries.end());
  const int64_t new_snapshot_tree =
      WriteOmapSnapshotTree(c, index.tree, entries, cp->sb.o.xid + 1, alloc);
  sm.Free(static_cast<uint64_t>(index.tree.root_paddr), 1);
  extra_free++;

  // Reachability checks above prove these two blocks are target-private. The
  // extentref root was excluded from live fs_alloc_count when created.
  sm.Free(target->sblock_oid, 1);
  extra_free++;
  sm.Free(target->extentref_tree_oid, 1);

  apsb.num_snapshots--;
  apsb.fs_alloc_count = static_cast<uint64_t>(
      static_cast<int64_t>(apsb.fs_alloc_count) +
      static_cast<int64_t>(extra_alloc) - static_cast<int64_t>(extra_free));
  apsb.total_blocks_alloced += extra_alloc;
  apsb.total_blocks_freed += extra_free;
  OmapSnapUpdate update;
  update.active = true;
  update.tree_paddr = new_snapshot_tree;
  update.count = static_cast<uint32_t>(entries.size());
  update.most_recent = entries.empty() ? 0 : entries.back().first;
  for (const auto& entry : entries) update.active_xids.push_back(entry.first);
  FsTreeInsertPlan plan;
  plan.next_oid = cp->sb.next_oid;
  auto result = CommitFsTreePlan(c, *cp, sm, v.fs_oid(), v.apsb_paddr(),
                                 apsb, plan, {}, update);
  dev_->Sync();
  Result out;
  out.xid = CommitCheckpointFull(c, *cp, sm, plan.next_oid,
                                 result.new_nx_omap_oid);
  dev_->Sync();
  out.new_id = target->xid;
  out.erased = metadata_plan.erased;
  out.reload = true;
  return out;
}

// chmod/chown/utimens. inode 레코드의 해당 필드만 고치는 한 트랜잭션이다.
// (마운트가 이걸 부르기 전에는 성공만 돌려주고 디스크는 안 바뀌었다 — 조용한 거짓말)
// 인라인 상한 — macOS 실측식 (ops.h 참고).
size_t WriteOps::MaxInlineXattr(const std::string& name) {
  const size_t key_len = 10 + name.size() + 1;
  if (key_len + 4 >= 3936) return 0;
  return std::min<size_t>(3800, 3936 - key_len - 4);
}

// 확장 속성 이름으로 성립하는가. macOS 는 127바이트를 넘으면 ENAMETOOLONG 이다(실측).
static void CheckXattrName(const std::string& name) {
  if (name.empty())
    throw std::system_error(EINVAL, std::generic_category(), "속성 이름이 비었음");
  if (name.size() > 127)
    throw std::system_error(ENAMETOOLONG, std::generic_category(),
                            "속성 이름이 너무 김 (127바이트까지): " + name);
  if (name.find('\0') != std::string::npos)
    throw std::system_error(EINVAL, std::generic_category(),
                            "속성 이름에 NUL 은 안 된다");
}

// 확장 속성 쓰기·삭제는 한 트랜잭션 골격을 쓴다. remove 면 data 는 무시한다.
//
// **데이터 스트림 저장** — 2026-08-19 에 macOS 26 이 만든 이미지를 떠서 확정한 계약:
//
//   값 = flags(2) · xdata_len(2)=48 · stream_id(8) · JDstream(40)
//   · 스트림은 obj_id = stream_id 인 **file_extent 레코드만** 갖는다.
//     dstream_id 레코드도 inode 도 **없다**(파일의 데이터 스트림과 다른 점).
//   · extentref 소유자는 보통 속성이면 stream_id, **리소스 포크면 파일 inode** 다.
//   · flags 는 보통 0x11, 리소스 포크는 0x01 (kXattrStreamUser 주석 참고).
//   · JDstream.total_bytes_written 은 보통 0, 리소스 포크는 **누적**(옛값 + 이번 크기).
//   · `com.apple.ResourceFork` 는 **크기와 무관하게 언제나** 스트림이다 — 100바이트도,
//     0바이트도. 0바이트면 stream_id 만 잡고 블록·익스텐트는 없다.
//   · 리소스 포크가 붙으면 inode internal_flags 가 NO_RSRC_FORK(0x8000) →
//     HAS_RSRC_FORK(0x4000), 떼면 도로 NO_RSRC_FORK. 빈 포크면 둘 다 없는 0 이다.
//     **이 플래그가 없으면 커널이 리소스 포크를 아예 안 본다** — 이미지에 직접 지은
//     decmpfs 리소스 포크 픽스처가 안 읽히던 원인이 이것이었다.
WriteOps::Result WriteOps::XattrTxn(const std::string& path,
                                    const std::string& name,
                                    const std::vector<uint8_t>* data) {
  FileDevice& dev = *dev_;
  // **스냅샷 있는 컨테이너에서는 거부한다.** 허용된 mutation 집합은
  // docs/APFS_SNAPSHOT_RW_STAGES.md 가 네이티브 증거와 함께 열거하는 계약이고,
  // xattr 은 거기 없다. 증거 없이 집합을 넓히지 않는다 — Open 이 막아 준다.
  Ctx x = Open(/*allow_snapshots=*/false);
  Container& c = *x.c;
  const CheckpointInfo* cp = x.cp;
  Volume& v = *x.v;
  Result r;

  CheckXattrName(name);
  auto idopt = v.LookupPath(path);
  if (!idopt)
    throw std::system_error(ENOENT, std::generic_category(), "경로 없음: " + path);
  const uint64_t id = *idopt;
  auto iit = v.inodes().find(id);
  if (iit == v.inodes().end()) throw std::runtime_error("아이노드 없음");

  // 압축 파일의 decmpfs·리소스 포크는 **내용 그 자체**다. 확장 속성이라는 문으로
  // 들어와 파일 내용을 갈아치우는 셈이라, 내용 변경 경로와 같은 이유로 거부한다.
  if ((iit->second.bsd_flags & kBsdFlagCompressed) &&
      (name == "com.apple.decmpfs" || name == "com.apple.ResourceFork"))
    throw std::system_error(
        ENOTSUP, std::generic_category(),
        "압축(decmpfs) 파일의 내용 속성은 변경 미지원: " + name);

  // 이미 있는 속성인가, 있다면 스트림 저장인가.
  const auto info = v.XattrInfo(id, name);
  const bool exists = info.has_value();
  const bool old_streamed = exists && info->streamed;
  const uint64_t old_stream_id = old_streamed ? info->stream_id : 0;
  if (!data && !exists)
    throw std::system_error(ENODATA, std::generic_category(),
                            "그런 확장 속성이 없음: " + name);
  // 리소스 포크는 macOS 가 크기와 무관하게 스트림으로 쓴다. 나머지는 인라인 상한을
  // 넘을 때만 스트림이다 — 그 선을 macOS 와 정확히 같은 자리에 긋는다.
  const bool is_rsrc = (name == kXattrResourceForkName);
  const bool want_stream =
      data && (is_rsrc || data->size() > MaxInlineXattr(name));

  const uint32_t bs = c.block_size();
  std::vector<uint8_t> ab(bs);
  c.ReadBlock(v.apsb_paddr(), ab.data());
  ApsbSuperblock apsb;
  std::memcpy(&apsb, ab.data(), sizeof apsb);

  Spaceman sm(c, cp->sb);
  // 여기 오면 스냅샷은 없다(Open 이 막았다). snapshot_txn 은 그래서 늘 false 이고,
  // 배치·프리플라이트 갈래는 두지 않는다.

  // ── 옛 스트림 블록은 반납 대상으로 모아 둔다(참조수 −1) ────────────────────
  std::vector<RefDelta> ref_deltas;
  if (old_streamed) {
    auto eit = v.extents().find(old_stream_id);
    if (eit != v.extents().end())
      for (const auto& e : eit->second) {
        if (e.pbn == 0) continue;  // 구멍
        ref_deltas.push_back({static_cast<uint64_t>(e.pbn),
                              (e.len + bs - 1) / bs, -1});
      }
  }

  // ── 새 스트림을 먼저 써 둔다(트리 편집 전에 데이터가 자리를 잡아야 한다) ────
  std::vector<std::pair<uint64_t, uint64_t>> runs;
  uint64_t stream_id = 0, new_blocks = 0;
  const bool enc = v.encrypted() && v.has_vek();
  if (want_stream) {
    new_blocks = (data->size() + bs - 1) / bs;
    if (new_blocks) {
      runs = sm.AllocateRuns(new_blocks);
      if (runs.empty())
        throw std::system_error(ENOSPC, std::generic_category(),
                                "여유 블록 " + std::to_string(new_blocks) +
                                    "개가 부족: " + name);
      uint64_t written = 0;
      for (const auto& [st, len] : runs)
        for (uint64_t i = 0; i < len; i++) {
          std::vector<uint8_t> blk(bs, 0);
          const size_t off = static_cast<size_t>(written) * bs;
          if (off < data->size())
            std::memcpy(blk.data(), data->data() + off,
                        std::min<size_t>(bs, data->size() - off));
          if (enc) v.EncryptData(st, i, blk.data());
          c.WriteBlock(static_cast<int64_t>(st + i), blk.data());
          written++;
        }
    }
    // 스트림 id 는 옛 스트림 것을 그대로 쓴다(macOS 도 그렇다). 없으면 새로 발급.
    stream_id = old_streamed ? old_stream_id : apsb.next_obj_id++;
  }

  std::vector<FsTreeEditor::Op> ops;
  const std::vector<uint8_t> xkey = XattrKey(id, name);
  // 옛 스트림의 file_extent 레코드는 어느 갈래에서든 먼저 걷어낸다. 같은 stream_id 를
  // 다시 쓸 때도 지운 뒤 새로 넣어야 "이미 있는 키" 로 막히지 않는다 —
  // 편집기는 한 리프 안에서 연산을 **들어온 순서대로** 적용한다.
  if (old_streamed)
    ops.push_back(FsTreeEditor::EraseOp(
        old_stream_id,
        [](const std::vector<uint8_t>& k, const std::vector<uint8_t>&) {
          return KeyType(k) == kJTypeFileExtent;
        }));
  if (data && want_stream) {
    // 값: flags · xdata_len(48) · stream_id · JDstream
    const uint64_t alloced = new_blocks * bs;
    auto build = [&](uint64_t prev_written) {
      std::vector<uint8_t> val(4 + 8 + sizeof(JDstream), 0);
      const uint16_t flags = static_cast<uint16_t>(
          kXattrDataStream | (is_rsrc ? 0 : kXattrStreamUser));
      const uint16_t xlen = static_cast<uint16_t>(8 + sizeof(JDstream));
      JDstream ds{};
      ds.size = data->size();
      ds.alloced_size = alloced;
      ds.default_crypto_id = (enc && new_blocks) ? kCryptoSwId : 0;
      // 리소스 포크만 이 카운터를 누적한다(실측: 20000 뒤 30000 → 50000).
      ds.total_bytes_written = is_rsrc ? prev_written + data->size() : 0;
      ds.total_bytes_read = 0;
      std::memcpy(val.data(), &flags, 2);
      std::memcpy(val.data() + 2, &xlen, 2);
      std::memcpy(val.data() + 4, &stream_id, 8);
      std::memcpy(val.data() + 12, &ds, sizeof ds);
      return val;
    };
    if (exists) {
      ops.push_back(FsTreeEditor::MutateOp(
          xkey, [build](std::vector<uint8_t>& old) {
            // 옛 값이 스트림이면 total_bytes_written 을 이어받는다.
            uint64_t prev = 0;
            if (old.size() >= 4 + 8 + sizeof(JDstream)) {
              uint16_t of;
              std::memcpy(&of, old.data(), 2);
              if (of & kXattrDataStream) {
                JDstream ods;
                std::memcpy(&ods, old.data() + 12, sizeof ods);
                prev = ods.total_bytes_written;
              }
            }
            old = build(prev);
          }));
    } else {
      LeafEditor::KV kv;
      kv.key = xkey;
      kv.val = build(0);
      ops.push_back(FsTreeEditor::InsertOp(std::move(kv)));
    }
    // 스트림의 file_extent — 구간마다 하나 (obj_id = stream_id)
    uint64_t logical = 0;
    for (const auto& [st, len] : runs) {
      LeafEditor::KV kv;
      const uint64_t kt = (stream_id & kJObjIdMask) |
                          (static_cast<uint64_t>(kJTypeFileExtent)
                           << kJObjTypeShift);
      kv.key.resize(16);
      std::memcpy(kv.key.data(), &kt, 8);
      std::memcpy(kv.key.data() + 8, &logical, 8);
      JFileExtentVal fe{};
      fe.len_and_flags = len * bs | (enc ? kFextFlagCryptoIdIsTweak : 0);
      fe.phys_block_num = st;
      fe.crypto_id = enc ? st : 0;
      kv.val.resize(sizeof fe);
      std::memcpy(kv.val.data(), &fe, sizeof fe);
      ops.push_back(FsTreeEditor::InsertOp(std::move(kv)));
      logical += len * bs;
    }
  } else if (data) {
    std::vector<uint8_t> val(4 + data->size());
    const uint16_t flags = kXattrDataEmbedded;
    const uint16_t xlen = static_cast<uint16_t>(data->size());
    std::memcpy(val.data(), &flags, 2);
    std::memcpy(val.data() + 2, &xlen, 2);
    if (!data->empty()) std::memcpy(val.data() + 4, data->data(), data->size());
    if (exists) {
      // **옛 값의 FILE_SYSTEM_OWNED 비트는 이어받는다.** 심볼릭 링크 대상이 담기는
      // `com.apple.fs.symlink` 이 flags=0x6 인데, 이걸 잃으면 macOS 가 그 속성을
      // 사용자 확장 속성으로 노출한다(`xattr -l` 에 보이고 `ls` 에 @ 가 붙는다).
      ops.push_back(FsTreeEditor::MutateOp(
          xkey, [val](std::vector<uint8_t>& old) mutable {
            if (old.size() >= 2) {
              uint16_t of;
              std::memcpy(&of, old.data(), 2);
              if (of & kXattrFileSystemOwned) {
                uint16_t nf = kXattrDataEmbedded | kXattrFileSystemOwned;
                std::memcpy(val.data(), &nf, 2);
              }
            }
            old = val;
          }));
    } else {
      LeafEditor::KV kv;
      kv.key = xkey;
      kv.val = std::move(val);
      ops.push_back(FsTreeEditor::InsertOp(std::move(kv)));
    }
  } else {
    // 같은 obj_id 밑의 xattr 중 이름이 맞는 것 하나만 지운다.
    FsTreeEditor::Op op;
    op.kind = FsTreeEditor::Kind::EraseByOid;
    op.oid = id;
    op.pred = [xkey](const std::vector<uint8_t>& k, const std::vector<uint8_t>&) {
      return k == xkey;
    };
    ops.push_back(std::move(op));
  }
  {
    // macOS 는 xattr 을 건드리면 아이노드의 change_time 만 올린다 (전후 바이트 대조).
    // 예외가 리소스 포크다: 붙으면 HAS_RSRC_FORK, 떼면 NO_RSRC_FORK 로 바꾼다.
    std::vector<uint8_t> ikey(8);
    const uint64_t kt = (id & kJObjIdMask) |
                        (static_cast<uint64_t>(kJTypeInode) << kJObjTypeShift);
    std::memcpy(ikey.data(), &kt, 8);
    const uint64_t timestamp = NowNs();
    // 0 = 빈 리소스 포크(플래그 둘 다 없음), 1 = 있음, 2 = 없앰, -1 = 안 건드림
    const int rsrc_state = !is_rsrc ? -1 : (!data ? 2 : (data->empty() ? 0 : 1));
    ops.push_back(FsTreeEditor::MutateOp(
        ikey, [timestamp, rsrc_state](std::vector<uint8_t>& val) {
      if (val.size() < sizeof(JInodeVal))
        throw std::runtime_error("inode 값이 짧음");
      JInodeVal iv;
      std::memcpy(&iv, val.data(), sizeof iv);
      iv.change_time = timestamp;
      if (rsrc_state >= 0) {
        iv.internal_flags &= ~(kInodeHasRsrcFork | kInodeNoRsrcFork);
        if (rsrc_state == 1) iv.internal_flags |= kInodeHasRsrcFork;
        if (rsrc_state == 2) iv.internal_flags |= kInodeNoRsrcFork;
      }
      std::memcpy(val.data(), &iv, sizeof iv);
    }));
  }

  auto alloc = [&]() -> int64_t {
    auto b = sm.Allocate(1);
    if (b.empty())
      throw std::system_error(ENOSPC, std::generic_category(),
                              "트리 노드용 여유 블록 없음");
    return b[0];
  };
  FsTreeEditor ted = MakeFsTreeEditor(c, v, cp->sb.o.xid + 1);
  auto plan = ted.Apply(v.sb().root_tree_oid, v.fstree_root_paddr(),
                        std::move(ops), cp->sb.next_oid, alloc);
  if (!data && plan.erased == 0)
    throw std::system_error(ENODATA, std::generic_category(),
                            "그런 확장 속성이 없음: " + name);

  // ── extentref(물리 트리) — 옛 구간 반납 + 새 구간 등록을 한 번에 ──────────
  // 소유자는 macOS 규약: 보통 속성이면 스트림 id, 리소스 포크면 **파일 inode**.
  std::vector<std::pair<uint64_t, uint64_t>> deferred;
  uint64_t er_alloc = 0, data_freed = 0;
  if (!ref_deltas.empty() || !runs.empty()) {
    ErOps er = BuildErOps(v, ref_deltas, runs, is_rsrc ? id : stream_id);
    deferred = er.freed;
    data_freed = er.unretained_blocks;
    const int64_t er_root = static_cast<int64_t>(v.sb().extentref_tree_oid);
    FsTreeEditor eed(c, [](uint64_t o) { return static_cast<int64_t>(o); },
                     FsKeyLess, cp->sb.o.xid + 1, /*physical=*/true);
    auto eplan = eed.Apply(static_cast<uint64_t>(er_root), er_root,
                           std::move(er.ops), 0, alloc);
    apsb.extentref_tree_oid = static_cast<uint64_t>(eplan.new_root_paddr);
    for (int64_t fp : eplan.freed)
      deferred.push_back({static_cast<uint64_t>(fp), 1});
    er_alloc = eplan.allocated_nodes;
    AccountVolumeBlocks(apsb, new_blocks + er_alloc,
                        data_freed + eplan.freed.size());
  }

  auto ores = CommitFsTreePlan(c, *cp, sm, v.fs_oid(), v.apsb_paddr(),
                               apsb, plan, deferred, {}, nullptr,
                               /*snapshot_txn=*/false);
  dev.Sync();
  uint64_t nxid = CommitCheckpointFull(c, *cp, sm, plan.next_oid,
                                       ores.new_nx_omap_oid, nullptr);
  dev.Sync();

  // 상주 캐시엔 xattr 이 없다(읽기 경로가 LoadTree 로 다시 채운다) — reload 로 알린다.
  r.delta.kind = FsDelta::kNone;
  r.new_id = id;
  r.xid = nxid;
  r.nodes_written = plan.mapped.size();
  r.reload = true;
  return r;
}

WriteOps::Result WriteOps::SetXattr(const std::string& path,
                                    const std::string& name,
                                    const std::vector<uint8_t>& data) {
  return XattrTxn(path, name, &data);
}

WriteOps::Result WriteOps::RemoveXattr(const std::string& path,
                                       const std::string& name) {
  return XattrTxn(path, name, nullptr);
}

WriteOps::Result WriteOps::SetAttrs(const std::string& path,
                                    const AttrChange& ch) {
  FileDevice& dev = *dev_;
  Ctx x = Open(/*allow_snapshots=*/true, /*allow_sealed=*/true);
  Container& c = *x.c;
  const CheckpointInfo* cp = x.cp;
  Volume& v = *x.v;
  Result r;

  auto idopt = v.LookupPath(path);
  if (!idopt) throw std::runtime_error("경로 없음: " + path);
  const uint64_t id = *idopt;
  if (!v.inodes().contains(id)) throw std::runtime_error("아이노드 없음");

  const uint32_t bs = c.block_size();
  std::vector<uint8_t> ab(bs);
  c.ReadBlock(v.apsb_paddr(), ab.data());
  ApsbSuperblock apsb;
  std::memcpy(&apsb, ab.data(), sizeof apsb);

  Spaceman sm(c, cp->sb);
  const bool snapshot_txn = OldestSnapshotXid(c, *cp) != 0;
  const bool snapshot_extentrefs = !v.ListSnapshots().empty();
  if (snapshot_extentrefs && v.encrypted())
    throw std::system_error(
        ENOTSUP, std::generic_category(),
        "snapshot-bearing encrypted attrs are not proven safe");
  const SnapshotMutationPreflight preflight{
      SnapshotMutationPreflight::Operation::kAttrs};
  PreflightSnapshotMutation(c, *cp, sm, &preflight);
  std::vector<FsTreeEditor::Op> ops;
  const uint64_t timestamp = NowNs();
  {
    std::vector<uint8_t> ikey(8);
    const uint64_t kt = (id & kJObjIdMask) |
                        (static_cast<uint64_t>(kJTypeInode) << kJObjTypeShift);
    std::memcpy(ikey.data(), &kt, 8);
    // UF_COMPRESSED 를 세우면 아이노드가 **원본 크기를 따로 들고 있어야** 한다
    // (macOS 실측: internal_flags 에 HAS_UNCOMPRESSED_SIZE, uncompressed_size 에 값).
    // 값은 com.apple.decmpfs 헤더가 말하는 크기다. 압축을 풀면 macOS 는 둘 다 끈다.
    bool set_usize = false;
    uint64_t usize = 0;
    if (ch.set_bsd_flags) {
      if (ch.bsd_flags & kBsdFlagCompressed) {
        auto xa = v.ReadXattrData(id, "com.apple.decmpfs");
        DecmpfsHeader h;
        if (xa && ParseDecmpfsHeader(xa->data(), xa->size(), &h)) {
          set_usize = true;
          usize = h.size;
        }
      } else {
        set_usize = true;  // 압축 해제 — 0 으로 되돌리고 비트를 끈다
      }
    }
    ops.push_back(FsTreeEditor::MutateOp(
        ikey, [ch, timestamp, set_usize, usize](std::vector<uint8_t>& val) {
      if (val.size() < sizeof(JInodeVal))
        throw std::runtime_error("inode 값이 짧음");
      JInodeVal iv;
      std::memcpy(&iv, val.data(), sizeof iv);
      if (ch.set_mode)
        iv.mode = static_cast<uint16_t>((iv.mode & 0xF000) | (ch.mode & 0x0FFF));
      if (ch.set_owner) iv.owner = ch.owner;
      if (ch.set_group) iv.group = ch.group;
      if (ch.set_bsd_flags) iv.bsd_flags = ch.bsd_flags;
      if (ch.set_mtime) iv.mod_time = ch.mtime_ns;
      if (ch.set_atime) iv.access_time = ch.atime_ns;
      if (set_usize) {
        iv.uncompressed_size = usize;
        if (usize)
          iv.internal_flags |= kInodeHasUncompressedSize;
        else
          iv.internal_flags &= ~kInodeHasUncompressedSize;
      }
      iv.change_time = timestamp;
      std::memcpy(val.data(), &iv, sizeof iv);
    }));
  }

  std::optional<Container::WriteBatch> batch;
  if (snapshot_txn) batch.emplace(c.BeginWriteBatch());
  auto alloc = [&]() -> int64_t {
    auto b = sm.Allocate(1);
    if (b.empty())
      throw std::system_error(ENOSPC, std::generic_category(),
                              "트리 노드용 여유 블록 없음");
    return b[0];
  };
  FsTreeEditor ted = MakeFsTreeEditor(c, v, cp->sb.o.xid + 1);
  SealIfNeeded(ted, v);
  auto plan = ted.Apply(v.sb().root_tree_oid, v.fstree_root_paddr(),
                        std::move(ops), cp->sb.next_oid, alloc);
  auto ores = CommitFsTreePlan(c, *cp, sm, v.fs_oid(), v.apsb_paddr(),
                               apsb, plan, {}, {}, nullptr, snapshot_txn);
  if (batch) batch->FlushPhase();
  dev.Sync();
  uint64_t nxid = CommitCheckpointFull(
      c, *cp, sm, plan.next_oid, ores.new_nx_omap_oid,
      batch ? &*batch : nullptr);
  if (batch) batch->Flush();
  dev.Sync();

  // 메모리 상태는 이 연산으로 크기·이름·부모가 안 바뀌므로 델타가 필요 없다.
  r.delta.kind = FsDelta::kNone;
  r.new_id = id;
  r.xid = nxid;
  r.nodes_written = plan.mapped.size();
  r.reload = true;
  return r;
}

WriteOps::Result WriteOps::Rename(const std::string& oldp, const std::string& newp) {
  FileDevice& dev = *dev_;
  Ctx x = Open(/*allow_snapshots=*/true, /*allow_sealed=*/true);
  Container& c = *x.c;
  const CheckpointInfo* cp = x.cp;
  Volume& v = *x.v;
  Result r;
      // nxwrite rename <img> <옛경로> <새경로> — 같은 디렉터리 안 개명도, 다른
      // 디렉터리로 옮기기도 된다. 트리 모양과 무관하게 FsTreeEditor 한 경로로 처리한다
      // (단일 노드 트리도 ROOT|LEAF 로 그대로 다뤄진다).
      (void)0;
      if (oldp == "/")
        throw std::system_error(EBUSY, std::generic_category(),
                                "루트 디렉터리는 이름을 바꿀 수 없음");
      auto id = v.LookupPath(oldp);
      if (!id)
        throw std::system_error(ENOENT, std::generic_category(),
                                "경로 없음: " + oldp);
      auto replaced = v.LookupPath(newp);

      auto slash = newp.rfind('/');
      if (slash == std::string::npos || newp.size() == slash + 1)
        throw std::runtime_error("새 경로 형식 오류");
      std::string newdir = (slash == 0) ? "/" : newp.substr(0, slash);
      std::string newname = newp.substr(slash + 1);
      if (newname.size() > 250) throw std::runtime_error("이름이 너무 김");
      if (!uniname::IsCreatable(newname))
        throw std::runtime_error(
            "파일명으로 성립하지 않는 이름 (빈 이름 · '/' · NUL 은 안 된다): " + newname);

      uint64_t newparent = kRootDirInode;
      if (newdir != "/") {
        auto np = v.LookupPath(newdir);
        if (!np)
          throw std::system_error(ENOENT, std::generic_category(),
                                  "대상 디렉터리 없음: " + newdir);
        newparent = *np;
      }
      auto pit = v.inodes().find(newparent);
      if (pit == v.inodes().end() || (pit->second.mode & 0xf000) != 0x4000)
        throw std::system_error(ENOTDIR, std::generic_category(),
                                "대상이 디렉터리가 아님: " + newdir);
      if (replaced && *replaced == *id) {
        // 같은 inode의 **실제 drec**가 대상 철자로 이미 있으면 POSIX no-op이다(같은
        // 경로 또는 서로 다른 하드링크 이름). 대소문자/정규화 조회가 원본 drec를 대신
        // 찾아 준 것뿐이면 대상은 없는 것이므로 정상 rename으로 저장 철자를 바꾼다.
        bool exact_destination = false;
        auto children = v.children().find(newparent);
        if (children != v.children().end())
          for (const auto& entry : children->second)
            if (entry.file_id == *id && entry.name == newname) {
              exact_destination = true;
              break;
            }
        if (exact_destination) return r;
        replaced.reset();
      }

      const auto& info = v.inodes().at(*id);
      const uint16_t source_type = info.mode & 0xf000;
      const bool source_is_dir = source_type == 0x4000;
      // 정규 파일·디렉터리·심볼릭 링크는 옮긴다. 나머지(장치·FIFO·소켓)는 우리가
      // 만들지도 못하는 종류라 계속 거부한다.
      if (!source_is_dir && source_type != 0x8000 && source_type != 0xa000)
        throw std::system_error(ENOTSUP, std::generic_category(),
                                "특수 파일 rename은 미지원");
      if (!source_is_dir && info.nlink_or_children > 1)
        throw std::system_error(ENOTSUP, std::generic_category(),
                                "하드링크 source rename은 미지원");
      const uint64_t oldparent = info.parent;
      if (source_is_dir) {
        for (uint64_t p = newparent; p != kRootDirInode; ) {
          if (p == *id)
            throw std::system_error(EINVAL, std::generic_category(),
                                    "디렉터리를 자기 하위로 옮길 수 없음");
          auto it = v.inodes().find(p);
          if (it == v.inodes().end() || it->second.parent == p) break;
          p = it->second.parent;
        }
      }
      const InodeInfo* replaced_info = nullptr;
      std::string replaced_name;
      bool replaced_is_dir = false, replaced_is_symlink = false;
      bool replaced_keep_inode = false;  // 하드링크 이름 하나만 뗀다
      bool replaced_shared_stream = false;  // 클론 — 블록은 상대가 아직 본다
      std::vector<uint64_t> replaced_streams;
      if (replaced) {
        auto rit = v.inodes().find(*replaced);
        if (rit == v.inodes().end()) throw std::runtime_error("대상 아이노드 없음");
        replaced_info = &rit->second;
        const uint16_t target_type = replaced_info->mode & 0xf000;
        replaced_is_dir = target_type == 0x4000;
        replaced_is_symlink = target_type == 0xa000;
        if (source_is_dir != replaced_is_dir)
          throw std::system_error(replaced_is_dir ? EISDIR : ENOTDIR,
                                  std::generic_category(),
                                  "rename 대상 종류가 다름");
        // 디렉터리 위 rename 은 **대상이 비어 있을 때만** — POSIX 규약 그대로다.
        if (replaced_is_dir) {
          auto ch = v.children().find(*replaced);
          if (ch != v.children().end() && !ch->second.empty())
            throw std::system_error(ENOTEMPTY, std::generic_category(),
                                    "비어 있지 않은 디렉터리 위 rename: " + newp);
        } else if (target_type != 0x8000 && !replaced_is_symlink) {
          throw std::system_error(ENOTSUP, std::generic_category(),
                                  "특수 파일 위 rename은 미지원");
        }
        // 하드링크가 여럿이면 이름 하나만 떼고 inode 는 남긴다(Remove 와 같은 규칙).
        replaced_keep_inode = !replaced_is_dir && replaced_info->nlink_or_children > 1;
        // 클론이면 inode 는 지우되 블록은 참조수만 줄인다 — 상대가 아직 본다.
        replaced_shared_stream =
            !replaced_is_dir &&
            v.DstreamRefcnt(replaced_info->private_id) > 1;
        if (!replaced_keep_inode)
          replaced_streams = StreamedXattrIds(v, *replaced);
        // 덮어쓰는 이름이 걸린 디렉터리는 **경로에서** 얻은 newparent 다 — 아이노드에
        // 저장된 parent 가 아니다. 대상이 교차 디렉터리 하드링크면 저장된 parent 는
        // 다른 이름의 디렉터리를 가리켜, 그걸 쓰면 엉뚱한 drec·sibling·자식수를
        // 건드린다(Remove 와 같은 규칙).
        replaced_name = StoredDrecName(v, newparent, *replaced, newname);
      }
      // 옛 drec에서 종류(DT_*)를 가져온다 — 개명해도 그대로여야 한다
      uint16_t dt = kDtReg;
      auto och = v.children().find(oldparent);
      if (och != v.children().end())
        for (const auto& e : och->second)
          if (e.file_id == *id) { dt = e.dt; break; }

      const uint32_t bs = c.block_size();
      std::vector<uint8_t> ab(bs);
      c.ReadBlock(v.apsb_paddr(), ab.data());
      ApsbSuperblock apsb;
      std::memcpy(&apsb, ab.data(), sizeof apsb);
      uint64_t ts = NowNs();

      std::vector<FsTreeEditor::Op> ops;
      // ① 옛 drec 제거 (이름 해시를 되짚지 않고 값의 file_id로 고른다)
      std::string oldname = StoredDrecName(v, oldparent, *id,
                                          oldp.substr(oldp.rfind('/') + 1));
      ops.push_back(FsTreeEditor::EraseOp(
          oldparent, DrecNamedPred(v.hashed_drec(), oldname)));
      if (replaced) {
        // 덮어쓰는 이름은 Remove 와 **같은 규칙**으로 뗀다 — 하드링크면 이름만,
        // 클론이면 참조수만, 아니면 통째로(확장 속성 스트림까지).
        AppendNameRemovalOps(
            v,
            NameRemoval{*replaced, replaced_info->private_id,
                        newparent, replaced_name,
                        replaced_keep_inode, replaced_shared_stream,
                        replaced_streams},
            ops);
      }
      // ② 새 drec 삽입
      {
        LeafEditor::KV kv;
        uint64_t kt = (newparent & kJObjIdMask) |
                      (static_cast<uint64_t>(kJTypeDirRec) << kJObjTypeShift);
        uint32_t nlh = (NameHash(newname, v.case_insensitive()) << 10) |
                       (static_cast<uint32_t>(newname.size() + 1) & 0x3ff);
        kv.key.resize(12 + newname.size() + 1, 0);
        std::memcpy(kv.key.data(), &kt, 8);
        std::memcpy(kv.key.data() + 8, &nlh, 4);
        std::memcpy(kv.key.data() + 12, newname.data(), newname.size());
        JDrecVal dv{};
        dv.file_id = *id;
        dv.date_added = ts;
        dv.flags = dt;
        kv.val.resize(sizeof(JDrecVal));
        std::memcpy(kv.val.data(), &dv, sizeof dv);
        ops.push_back(FsTreeEditor::InsertOp(std::move(kv)));
      }
      // ③ inode: NAME 확장필드 교체 + parent_id 갱신 (다른 확장필드는 보존)
      {
        std::vector<uint8_t> ikey(8);
        uint64_t k = (*id & kJObjIdMask) |
                     (static_cast<uint64_t>(kJTypeInode) << kJObjTypeShift);
        std::memcpy(ikey.data(), &k, 8);
        ops.push_back(FsTreeEditor::MutateOp(
            ikey, [newname, newparent, ts](std::vector<uint8_t>& val) {
              auto nv = ReplaceInodeName(val, newname);
              std::memcpy(nv.data() + offsetof(JInodeVal, parent_id), &newparent, 8);
              std::memcpy(nv.data() + offsetof(JInodeVal, change_time), &ts, 8);
              val = std::move(nv);
            }));
      }
      // ④ 부모 자식수. 기존 이름 위 교체면 대상 이름 하나가 사라진다.
      //    규격 볼륨이면 **디렉터리를 옮기거나 덮어쓸 때만** dir_nlink 가 같이 움직인다.
      //    (위에서 source_is_dir != replaced_is_dir 를 이미 막았으므로 덮어쓰기에서
      //     둘은 늘 같은 종류다.)
      {
        std::map<uint64_t, int> parent_delta;
        std::map<uint64_t, int> nlink_delta;
        const bool conformance = v.dir_nlink_conformance();
        if (oldparent != newparent) {
          parent_delta[oldparent]--;
          parent_delta[newparent]++;
          if (conformance && source_is_dir) {
            nlink_delta[oldparent]--;
            nlink_delta[newparent]++;
          }
        }
        if (replaced) {
          // 대상 이름은 newparent 에 걸려 있다(위 replaced_name 과 같은 이유).
          parent_delta[newparent]--;
          if (conformance && replaced_is_dir) nlink_delta[newparent]--;
        }
        for (const auto& [dir, delta] : parent_delta) {
          const int nl = nlink_delta.count(dir) ? nlink_delta[dir] : 0;
          if (delta == 0 && nl == 0) continue;
          ops.push_back(ChildCountOp(dir, delta, nl));
        }
      }

      Spaceman sm(c, cp->sb);
      const bool snapshot_txn = OldestSnapshotXid(c, *cp) != 0;
      const bool snapshot_extentrefs = !v.ListSnapshots().empty();
      if (snapshot_extentrefs && v.encrypted())
        throw std::system_error(
            ENOTSUP, std::generic_category(),
            "snapshot-bearing encrypted rename is not proven safe");
      const SnapshotMutationPreflight preflight{
          SnapshotMutationPreflight::Operation::kRename};
      PreflightSnapshotMutation(c, *cp, sm, &preflight);
      ErOps er;
      // 하드링크 이름 하나만 떼면 아이노드가 남으므로 아무것도 반납하지 않는다.
      // 클론이면 **데이터 스트림만** 상대가 본다 — 확장 속성 스트림은 안 나눈다.
      bool free_replaced_data = false;
      if (replaced_info && !replaced_keep_inode) {
        std::vector<RefDelta> deltas;
        auto add = [&](uint64_t oid) {
          auto eit = v.extents().find(oid);
          if (eit == v.extents().end()) return;
          for (const auto& e : eit->second)
            if (e.pbn != 0)
              deltas.push_back({static_cast<uint64_t>(e.pbn),
                                (e.len + bs - 1) / bs, -1});
        };
        if (!replaced_shared_stream) add(replaced_info->private_id);
        for (uint64_t sid : replaced_streams) add(sid);
        if (!deltas.empty()) {
          free_replaced_data = true;
          er = snapshot_extentrefs
                   ? BuildSnapshotErOps(c, *cp, v, deltas, {}, 0)
                   : BuildErOps(v, deltas, {}, 0);
        }
      }
      std::optional<Container::WriteBatch> batch;
      if (snapshot_txn) batch.emplace(c.BeginWriteBatch());
      auto alloc = [&]() -> int64_t {
        auto b = sm.Allocate(1);
        if (b.empty()) throw std::runtime_error("트리 노드용 여유 블록 없음");
        return b[0];
      };
      FsTreeEditor ted = MakeFsTreeEditor(c, v, cp->sb.o.xid + 1);
      SealIfNeeded(ted, v);
      auto plan = ted.Apply(v.sb().root_tree_oid, v.fstree_root_paddr(),
                            std::move(ops), cp->sb.next_oid, alloc);
      if (plan.erased == 0) throw std::runtime_error("옛 디렉터리 엔트리를 못 찾음");
      // 봉인 볼륨: **덮어쓴 대상**의 익스텐트는 fext 트리에 있으므로 거기서도 지운다.
      // 옮기는 쪽은 스트림이 그대로라 건드리지 않는다. 클론(공유 스트림)이면 상대가
      // 아직 보고 있으므로 역시 그대로 둔다.
      uint64_t fext_alloc = 0;
      std::vector<std::pair<uint64_t, uint64_t>> fext_freed;
      if (v.sealed() && replaced_info && !replaced_keep_inode &&
          !replaced_shared_stream) {
        std::vector<int64_t> old_blocks;
        auto recs = ReadFextRecords(
            c, static_cast<int64_t>(v.sb().fext_tree_oid), &old_blocks);
        const uint64_t gone = replaced_info->private_id;
        const size_t before = recs.size();
        recs.erase(std::remove_if(recs.begin(), recs.end(),
                                  [&](const FextRec& fr) {
                                    return fr.stream_id == gone;
                                  }),
                   recs.end());
        if (before != recs.size()) {
          uint64_t nodes = 0;
          const int64_t np =
              BuildFextTree(c, recs, cp->sb.o.xid + 1, alloc, &nodes);
          apsb.fext_tree_oid = static_cast<uint64_t>(np);
          fext_alloc = nodes;
          for (int64_t fp : old_blocks)
            fext_freed.push_back({static_cast<uint64_t>(fp), 1});
        }
      }

      std::vector<std::pair<uint64_t, uint64_t>> deferred = fext_freed;
      uint64_t data_freed = 0, er_alloc = fext_alloc, er_meta_freed = 0;
      if (free_replaced_data) {
        for (const auto& [st, len] : er.freed)
          deferred.push_back({st, len});
        data_freed = er.unretained_blocks;
        if (!er.ops.empty()) {
          const int64_t er_root = static_cast<int64_t>(v.sb().extentref_tree_oid);
          FsTreeEditor eed(c, [](uint64_t o) { return static_cast<int64_t>(o); },
                           FsKeyLess, cp->sb.o.xid + 1, true);
          auto eplan = eed.Apply(static_cast<uint64_t>(er_root), er_root,
                                 std::move(er.ops), 0, alloc);
          apsb.extentref_tree_oid = static_cast<uint64_t>(eplan.new_root_paddr);
          for (int64_t fp : eplan.freed) {
            deferred.push_back({static_cast<uint64_t>(fp), 1});
          }
          er_meta_freed = eplan.freed.size();
          er_alloc += eplan.allocated_nodes;  // fext 노드 몫(fext_alloc)에 더한다
        }
        // 봉인 볼륨의 옛 fext 노드도 fs_alloc_count 에서 빠져야 한다(fext_freed).
        AccountVolumeBlocks(apsb, er_alloc,
                            er_meta_freed + data_freed + fext_freed.size());
      }
      if (replaced_info && !replaced_keep_inode) {
        // 사라진 아이노드를 종류에 맞는 칸에서 뺀다 — fsck 의 inode count 검사가 본다.
        if (replaced_is_dir) {
          if (apsb.num_directories > 0) apsb.num_directories--;
        } else if (replaced_is_symlink) {
          if (apsb.num_symlinks > 0) apsb.num_symlinks--;
        } else if (apsb.num_files > 0) {
          apsb.num_files--;
        }
      }
      auto ores =
          CommitFsTreePlan(c, *cp, sm, v.fs_oid(), v.apsb_paddr(), apsb,
                           plan, deferred, {}, nullptr, snapshot_txn);
      if (batch) batch->FlushPhase();
      dev.Sync();
      uint64_t nxid = CommitCheckpointFull(
          c, *cp, sm, plan.next_oid, ores.new_nx_omap_oid,
          batch ? &*batch : nullptr);
      if (batch) batch->Flush();
      dev.Sync();
  {
    const auto oslash = oldp.rfind('/');
    const auto& oi = v.inodes().at(*id);
    r.delta.kind = FsDelta::kRename;
    r.delta.id = *id;
    r.delta.private_id = oi.private_id;
    r.delta.parent = oi.parent;
    r.delta.name = (oslash == std::string::npos) ? oldp : oldp.substr(oslash + 1);
    r.delta.new_parent = newparent;
  r.delta.new_name = newname;
  r.delta.is_dir = (oi.mode & 0xf000) == 0x4000;
  r.delta.change_time = ts;
  }
  r.xid = nxid;
  r.nodes_written = plan.mapped.size();
  r.reload = replaced.has_value();
  return r;
}

namespace {

struct RemoveCheck {
  uint64_t id;
  uint64_t private_id;
  bool target_is_dir;
  bool target_is_symlink;
  bool unlink_one_name;
  bool shared_stream;  // 클론 — inode 만 지우고 스트림은 참조수만 줄인다
  // 데이터 스트림으로 저장된 확장 속성의 stream_id 들. 그 익스텐트도 같이 반납해야
  // 한다 — 아이노드 obj_id 를 통째로 지우는 것만으로는 안 지워진다(키가 다르다).
  std::vector<uint64_t> xattr_streams;
};

// 삭제가 실제로 못 다루는 것만 막는다. 내용 변경 경로가 쓰는
// ValidateExistingRegularFile 을 여기 쓰면 안 된다 — 그건 "내용을 옮길 수 있는가" 를
// 묻느라 압축·리소스 포크·스트림 xattr·심볼릭 링크를 전부 거부하는데, 삭제는 내용을
// 해석할 필요가 없다. 아이노드가 가진 블록을 빠짐없이 반납하기만 하면 된다.
void ValidateRemovableInode(const Volume& v, const std::string& path,
                            const InodeInfo& info) {
  const uint16_t kind = info.mode & 0xf000;
  if (kind != 0x8000 && kind != 0xa000)
    throw std::system_error(ENOTSUP, std::generic_category(),
                            "정규 파일·심볼릭 링크만 삭제 가능: " + path);
  (void)v;
}

RemoveCheck CheckRemove(const Volume& v, const std::string& path,
                        bool is_rmdir) {
  auto id = v.LookupPath(path);
  if (!id)
    throw std::system_error(ENOENT, std::generic_category(),
                            "경로 없음: " + path);
  const auto& info = v.inodes().at(*id);
  const bool target_is_dir = (info.mode & 0xf000) == 0x4000;
  if (is_rmdir) {
    if (!target_is_dir)
      throw std::system_error(ENOTDIR, std::generic_category(),
                              "디렉터리가 아님: " + path);
    auto ch = v.children().find(*id);
    if (ch != v.children().end() && !ch->second.empty())
      throw std::system_error(ENOTEMPTY, std::generic_category(),
                              "비어 있지 않은 디렉터리: " + path);
  } else if (target_is_dir) {
    throw std::system_error(EISDIR, std::generic_category(),
                            "디렉터리는 rmdir 로 지울 것: " + path);
  }

  if (!is_rmdir) ValidateRemovableInode(v, path, info);

  const uint64_t priv = info.private_id;
  const bool unlink_one_name = !is_rmdir && info.nlink_or_children > 1;
  // 클론(cp -c)은 두 inode 가 한 스트림을 가리킨다. 지울 때는 블록을 반납하지 않고
  // dstream_id 참조수만 줄인다 — macOS 가 그렇게 한다(원본을 지워도 같다).
  const bool shared_stream =
      !is_rmdir && !unlink_one_name && v.DstreamRefcnt(priv) > 1;
  std::vector<uint64_t> streams;
  if (!unlink_one_name) streams = StreamedXattrIds(v, *id);
  return {*id,
          priv,
          target_is_dir,
          (info.mode & 0xf000) == 0xa000,
          unlink_one_name,
          shared_stream,
          std::move(streams)};
}

}  // namespace

void WriteOps::ValidateRemove(const Volume& volume, const std::string& path,
                              bool is_rmdir) {
  (void)CheckRemove(volume, path, is_rmdir);
}

WriteOps::Result WriteOps::Remove(const std::string& path, bool is_rmdir) {
  FileDevice& dev = *dev_;
  Ctx x = Open(/*allow_snapshots=*/true, /*allow_sealed=*/true);
  Container& c = *x.c;
  const CheckpointInfo* cp = x.cp;
  Volume& v = *x.v;
  Result r;
  const RemoveCheck check = CheckRemove(v, path, is_rmdir);
      const uint64_t id = check.id;
      const auto& info = v.inodes().at(id);
      const bool target_is_dir = check.target_is_dir;
      const uint64_t priv = check.private_id;
      // 하드링크 이름 하나만 떼는 경우에는 inode와 데이터 스트림을 보존한다.
      // 클론/공유 스트림은 CheckRemove가 쓰기 전에 거부한다.
      const bool unlink_one_name = check.unlink_one_name;
      // 거부 대상은 **스냅샷이 있는** 암호화 볼륨뿐이다. 평범한 암호화 볼륨의 삭제는
      // 네이티브 왕복까지 검증된 경로다 (tests/enc-write-check.sh).
      if (v.encrypted() && !v.ListSnapshots().empty())
        throw std::system_error(
            ENOTSUP, std::generic_category(),
            "snapshot이 있는 암호화 볼륨 remove는 native format contract가 없어 미지원");
      // 아이노드가 사라지는가 (하드링크 이름 하나만 떼는 경우가 아닌가).
      const bool drop_inode = !unlink_one_name;

      const uint32_t bs = c.block_size();
      // 익스텐트 → 해제할 물리 블록 + extentref에서 지울 phys 목록
      struct FreeRange { uint64_t start, blocks; };
      std::vector<FreeRange> frees;
      uint64_t total_blk = 0;
      auto add_extents = [&](uint64_t oid) {
        auto eit = v.extents().find(oid);
        if (eit == v.extents().end()) return;
        for (const auto& e : eit->second) {
          if (e.pbn == 0) continue;  // 구멍
          uint64_t blocks = (e.len + bs - 1) / bs;
          frees.push_back({static_cast<uint64_t>(e.pbn), blocks});
          total_blk += blocks;
        }
      };
      if (drop_inode) {
        // 클론이면 **데이터 스트림만** 상대가 아직 본다 — 그건 안 반납한다.
        if (!check.shared_stream) add_extents(priv);
        // 확장 속성 스트림은 클론이 나눠 쓰지 않는다(dstream_id 참조수는 데이터
        // 스트림만 센다). 여기서 안 반납하면 레코드는 지우고 블록만 남아 샌다.
        for (uint64_t sid : check.xattr_streams) add_extents(sid);
      }

      // fs-tree: 이 파일 레코드 + 부모의 drec 제거
      int64_t root_paddr = v.fstree_root_paddr();
      // 지울 이름이 걸린 디렉터리는 **경로에서** 얻는다 — 아이노드에 저장된 parent_id
      // 가 아니다. 하드링크는 한 아이노드가 여러 디렉터리에 이름으로 걸리는데 parent_id
      // 는 그중 하나만 가리키므로, 다른 디렉터리의 이름을 지울 때 저장값을 쓰면 엉뚱한
      // 디렉터리의 drec·sibling·자식수를 건드린다. nlink==1 파일과 디렉터리는 둘이 늘
      // 같아, 달라지는 건 교차 디렉터리 하드링크뿐이다.
      const size_t leaf_slash = path.rfind('/');
      const std::string leaf_name = path.substr(leaf_slash + 1);
      uint64_t name_parent = kRootDirInode;
      if (leaf_slash != 0) {
        auto pp = v.LookupPath(path.substr(0, leaf_slash));
        if (!pp)
          throw std::system_error(ENOENT, std::generic_category(),
                                  "상위 디렉터리 없음: " + path);
        name_parent = *pp;
      }
      // 트리 모양과 무관하게 한 경로(M3.8). 파일 레코드는 obj_id로 연속 정렬돼 있으니
      // obj_id 통째로 지우고, drec은 키에 든 이름으로 골라낸다(file_id로 고르면 하드링크
      // 형제까지 지워진다). 빈 리프는 부모에서 라우팅 엔트리를 빼고 걷어낸다.
      const std::string sname = StoredDrecName(v, name_parent, id, leaf_name);
      std::vector<FsTreeEditor::Op> ops;
      AppendNameRemovalOps(v,
                           NameRemoval{id, priv, name_parent, sname,
                                       unlink_one_name, check.shared_stream,
                                       check.xattr_streams},
                           ops);
      // 부모 nchildren-- (지운 것이 디렉터리면 규격 볼륨의 dir_nlink 도 내린다)
      ops.push_back(ChildCountOp(
          name_parent, -1, (is_rmdir && v.dir_nlink_conformance()) ? -1 : 0));

      std::vector<uint8_t> ab(bs);
      c.ReadBlock(v.apsb_paddr(), ab.data());
      ApsbSuperblock apsb;
      std::memcpy(&apsb, ab.data(), sizeof apsb);
      if (drop_inode) {
        if (is_rmdir) {
          if (apsb.num_directories > 0) apsb.num_directories -= 1;
        } else if (check.target_is_symlink) {
          // 심볼릭 링크는 만들 때 num_symlinks 로 셌다 — 지울 때도 같은 칸이어야
          // fsck 의 "inode count" 검사가 맞는다.
          if (apsb.num_symlinks > 0) apsb.num_symlinks -= 1;
        } else if (apsb.num_files > 0) {
          apsb.num_files -= 1;
        }
      }

      Spaceman sm(c, cp->sb);
      const bool snapshot_txn = OldestSnapshotXid(c, *cp) != 0;
      const bool snapshot_extentrefs = !v.ListSnapshots().empty();
      const SnapshotMutationPreflight preflight{
          SnapshotMutationPreflight::Operation::kRemove};
      PreflightSnapshotMutation(c, *cp, sm, &preflight);

      // extentref 상태를 먼저 완전히 해석한다. malformed snapshot chain이나
      // refcount underflow는 fs-tree Apply보다 앞에서 닫아야 첫 디스크 쓰기가 없다.
      ErOps er;
      uint64_t data_freed = 0;
      if (!frees.empty()) {
        std::vector<RefDelta> deltas;
        for (const auto& range : frees)
          deltas.push_back({range.start, range.blocks, -1});
        er = snapshot_extentrefs
                 ? BuildSnapshotErOps(c, *cp, v, deltas, {}, 0)
                 : BuildErOps(v, deltas, {}, 0);
        data_freed = er.unretained_blocks;
      }
      std::optional<Container::WriteBatch> batch;
      if (snapshot_txn) batch.emplace(c.BeginWriteBatch());
      auto alloc = [&]() -> int64_t {
        auto b = sm.Allocate(1);
        if (b.empty()) throw std::runtime_error("트리 노드용 여유 블록 없음");
        return b[0];
      };
      FsTreeEditor ted = MakeFsTreeEditor(c, v, cp->sb.o.xid + 1);
      SealIfNeeded(ted, v);
      auto plan = ted.Apply(v.sb().root_tree_oid, root_paddr, std::move(ops),
                            cp->sb.next_oid, alloc);
      if (plan.erased == 0) throw std::runtime_error("삭제할 레코드를 못 찾음");
      // 봉인 볼륨: 익스텐트는 fext 트리에 있으므로 거기서도 지운다. 파일 데이터 해시
      // (FILE_INFO)는 스트림 id 가 곧 아이노드 obj_id 라 위 EraseOp 가 같이 지웠다.
      uint64_t fext_alloc = 0;
      std::vector<std::pair<uint64_t, uint64_t>> fext_freed;
      if (v.sealed() && drop_inode) {
        std::vector<int64_t> old_blocks;
        auto recs = ReadFextRecords(
            c, static_cast<int64_t>(v.sb().fext_tree_oid), &old_blocks);
        const size_t before = recs.size();
        recs.erase(std::remove_if(recs.begin(), recs.end(),
                                  [&](const FextRec& fr) {
                                    return fr.stream_id == priv;
                                  }),
                   recs.end());
        if (before != recs.size()) {
          uint64_t nodes = 0;
          const int64_t np =
              BuildFextTree(c, recs, cp->sb.o.xid + 1, alloc, &nodes);
          apsb.fext_tree_oid = static_cast<uint64_t>(np);
          fext_alloc = nodes;
          for (int64_t fp : old_blocks)
            fext_freed.push_back({static_cast<uint64_t>(fp), 1});
        }
      }

      // extentref 레코드 제거 — **CoW**, 물리 트리라 부모 포인터까지 갈아끼운다.
      // (다중 노드 extentref 도 이 경로로 다뤄진다)
      std::vector<std::pair<uint64_t, uint64_t>> deferred = er.freed;
      deferred.insert(deferred.end(), fext_freed.begin(), fext_freed.end());
      uint64_t er_meta_alloc = fext_alloc, er_meta_freed = 0;
      if (!frees.empty()) {
        const int64_t er_root = static_cast<int64_t>(v.sb().extentref_tree_oid);
        FsTreeEditor eed(c, [](uint64_t o) { return static_cast<int64_t>(o); },
                         FsKeyLess, cp->sb.o.xid + 1, /*physical=*/true);
        auto eplan = eed.Apply(static_cast<uint64_t>(er_root), er_root,
                               std::move(er.ops), 0, alloc);
        apsb.extentref_tree_oid = static_cast<uint64_t>(eplan.new_root_paddr);
        for (int64_t fp : eplan.freed)
          deferred.push_back({static_cast<uint64_t>(fp), 1});
        er_meta_freed = eplan.freed.size();
        er_meta_alloc += eplan.allocated_nodes;  // fext 노드 몫(fext_alloc)에 더한다
      }
      // 데이터 블록 해제는 커밋 단계(④, 모든 할당 이후)까지 미룬다. 여기서 풀면 이후
      // 할당이 그 블록을 재사용해 메타데이터를 덮어쓰고, 커밋 전 크래시로 옛 체크포인트에
      // 돌아가면 롤백된 파일 내용이 깨진다 — delete 크래시 스윕이 실제로 잡아낸 버그.
      // 봉인 볼륨의 옛 fext 노드도 fs_alloc_count 에서 빠져야 한다(fext_freed).
      AccountVolumeBlocks(apsb, er_meta_alloc,
                          er_meta_freed + data_freed + fext_freed.size());

      auto ores = CommitFsTreePlan(c, *cp, sm, v.fs_oid(), v.apsb_paddr(),
                                   apsb, plan, deferred, {}, nullptr,
                                   snapshot_txn);
      if (batch) batch->FlushPhase();
      dev.Sync();
      uint64_t nxid = CommitCheckpointFull(
          c, *cp, sm, plan.next_oid, ores.new_nx_omap_oid,
          batch ? &*batch : nullptr);
      if (batch) batch->Flush();
      dev.Sync();
  {
    const auto slash = path.rfind('/');
    r.delta.kind = FsDelta::kRemove;
    r.delta.id = id;
    r.delta.private_id = info.private_id;
    r.delta.parent = name_parent;
    r.delta.name = (slash == std::string::npos) ? path : path.substr(slash + 1);
    r.delta.is_dir = target_is_dir;
  }
  r.xid = nxid;
  r.nodes_written = plan.mapped.size();
  r.erased = plan.erased;
  r.dropped_nodes = plan.dropped_nodes;
  r.blocks = total_blk;
  r.omap_splits = ores.splits;
  // A hardlink-name removal keeps the inode, which kRemove cannot represent.
  r.reload = unlink_one_name;
  return r;
}

}  // namespace apfs
