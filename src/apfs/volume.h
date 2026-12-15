#pragma once
#include <cstdio>
#include <cstring>
#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include "apfs/btree.h"
#include "apfs/container.h"
#include "apfs/omap.h"
#include "apfs/types.h"

namespace apfs {

struct DirEntry {
  std::string name;
  uint64_t file_id;
  uint16_t dt;  // kDtDir/kDtReg/kDtLnk ...
};

struct InodeInfo {
  uint64_t parent = 0;
  uint64_t private_id = 0;
  uint16_t mode = 0;
  uint32_t bsd_flags = 0;
  uint64_t internal_flags = 0;
  int32_t nlink_or_children = 0;
  bool has_dstream = false;
  uint64_t size = 0;      // dstream 논리 크기
  uint32_t owner = 0;
  uint32_t group = 0;
  uint64_t mod_time = 0;  // ns since epoch (stat용)
  uint64_t create_time = 0;
  uint64_t change_time = 0;
  uint64_t access_time = 0;
};

struct ExtentRec {
  uint64_t logical;    // 파일 안 바이트 오프셋
  uint64_t len;        // 바이트
  int64_t pbn;         // 물리 블록 번호, 0이면 구멍
  uint64_t crypto_id;  // 암호화 볼륨의 데이터 트윅 기준값
};

// 쓰기 트랜잭션이 메모리 상태에 남긴 변화. 마운트가 **파일시스템을 통째로 다시 읽지
// 않고** 이만큼만 반영하기 위한 것이다 (전체 재로드는 볼륨의 파일 수에 정비례해 비싸다).
struct FsDelta {
  enum Kind { kNone, kCreate, kRemove, kRename, kContent };
  Kind kind = kNone;
  uint64_t id = 0;
  uint64_t private_id = 0;
  uint64_t parent = 0;         // kCreate/kRemove: 담긴 디렉터리
  std::string name;
  uint64_t new_parent = 0;     // kRename
  std::string new_name;
  bool is_dir = false;
  uint16_t mode = 0;
  uint32_t owner = 0;
  uint32_t group = 0;
  uint64_t size = 0;           // kContent: 새 논리 크기
  uint64_t create_time = 0;
  uint64_t mod_time = 0;
  uint64_t change_time = 0;
  uint64_t access_time = 0;
  bool reset_extents = false;  // kContent: 기존 익스텐트를 버리고 새로 시작
  std::vector<ExtentRec> extents;  // kContent: 덧붙는 익스텐트
};

// 체크포인트 슈퍼블록의 fs_oid[i]에서 볼륨을 연다.
// 생성자는 APSB(암호화 볼륨에서도 평문)까지만 읽고,
// LoadTree()가 fs-tree 전체를 인덱스로 적재한다 (암호화 볼륨이면 throw).
class Volume {
 public:
  Volume(Container& c, const NxSuperblock& cpsb, uint32_t fs_index);
  ~Volume();

  const ApsbSuperblock& sb() const { return sb_; }
  std::string name() const;
  bool encrypted() const { return !(sb_.fs_flags & kApfsFsUnencrypted); }
  bool sealed() const { return sb_.incompat_features & kApfsIncompatSealedVolume; }
  // 이 볼륨이 **POSIX 규격 디렉터리 nlink** 를 쓰는가 (`newfs_apfs -x`).
  bool dir_nlink_conformance() const {
    return sb_.incompat_features & kApfsIncompatDirNlinkConformance;
  }
  // 이 아이노드의 POSIX st_nlink. macOS 가 주는 값과 같아야 한다.
  //   디렉터리: 2 + (규격 볼륨이면 하위디렉터리 수, 아니면 자식 수)
  //   그 밖  : 하드링크 수 (최소 1)
  uint32_t LinkCount(uint64_t id) const;
  // 이 볼륨을 **읽기 전용으로만** 다뤄야 하는 이유. 없으면 빈 문자열.
  // 뜻을 모르는 readonly_compat 비트가 서 있으면 그 비트가 무엇을 바꿨는지 모르므로
  // 쓰면 안 된다 — 그런데 읽는 것은 형식이 허용한다.
  std::string read_only_reason() const {
    // POSIX 규격 볼륨(incompat 0x200)은 디렉터리마다 **하위 디렉터리 수**를 아이노드
    // 오프셋 84 에 저장하고 fsck 가 그 값을 검사한다. 2026-08-20 에 쓰기 경로가 그
    // 값을 유지하게 됐다(`ChildCountOp`) — 그전까지 여기서 읽기 전용으로 막았다.
    const uint64_t unknown = sb_.readonly_compat_features & ~kApfsSupportedRoCompat;
    if (!unknown) return {};
    char buf[128];
    std::snprintf(buf, sizeof buf,
                  "뜻을 모르는 readonly_compat 비트 0x%llx 가 서 있어 읽기 전용이다",
                  static_cast<unsigned long long>(unknown));
    return buf;
  }

  // ── 상주 유지 (성능) ──────────────────────────────────────────────────────
  // 쓰기 트랜잭션이 끝나면 체크포인트가 바뀌지만, **파일시스템 전체를 다시 읽을
  // 필요는 없다**. 다시 지어야 하는 건 APSB 위치와 omap 색인뿐이고(30k 파일에서
  // 0.18ms) 비싼 fs-tree 순회(36ms)는 그대로 둘 수 있다. 바뀐 부분은 ApplyDelta 로
  // 반영한다. 정확성은 NG_VERIFY_CACHE=1 이 전체 재로드와 대조해 지킨다.
  void RefreshMetadata(const NxSuperblock& nxsb);
  // 트랜잭션이 바꾼 만큼만 메모리 상태에 반영한다.
  void ApplyDelta(const FsDelta& d);
  // 적재된 맵을 복사한 사본 — **LoadTree 없이**. cpsb 는 사본이 바라볼 체크포인트
  // (APSB·omap 색인은 새로 읽고, 비싼 fs-tree 순회 결과는 이쪽 맵을 물려받는다).
  // 마운트가 커밋마다 읽기 스냅샷을 발행할 때 쓴다 — 전체 재적재면 닫기가 느려진다.
  std::unique_ptr<Volume> Clone(const NxSuperblock& cpsb) const;
  // 메모리 상태가 디스크와 같은지 검사 (검증 모드 전용). 다르면 사유 문자열.
  std::string DiffAgainst(const Volume& fresh) const;

  // ── 스냅샷 ────────────────────────────────────────────────────────────────
  struct SnapshotInfo {
    uint64_t xid = 0;              // 스냅샷이 찍힌 트랜잭션
    std::string name;
    uint64_t sblock_oid = 0;       // 그 시점 APSB 사본 (물리 주소)
    uint64_t extentref_tree_oid = 0;
    uint64_t create_time = 0;
  };
  // 이 볼륨의 스냅샷 목록 (xid 오름차순). LoadTree 전에도 부를 수 있다.
  std::vector<SnapshotInfo> ListSnapshots() const;
  // 이 볼륨을 **그 스냅샷 시점으로** 연다. LoadTree 전에 호출해야 한다.
  // 원리: APSB 를 스냅샷 사본으로 갈고 omap 조회 상한 xid 를 스냅샷 xid 로 낮춘다 —
  // 옛 매핑이 살아 있으므로 그 시점 트리가 그대로 나온다. 읽기 전용이다.
  void UseSnapshot(const SnapshotInfo& s);
  bool is_snapshot() const { return snapshot_xid_ != 0; }

  // 암호화 볼륨의 VEK(32/64바이트)를 주입한다. LoadTree 전에 호출해야 한다.
  void SetVek(std::vector<uint8_t> vek);
  void CopyVekFrom(const Volume& other) { SetVek(other.vek_); }
  bool has_vek() const { return !vek_.empty(); }
  // 메타데이터 블록 제자리 암/복호 (AES-XTS, 트윅=paddr). 쓰기 경로가 쓴다.
  void EncryptMetaBlock(int64_t paddr, uint8_t* block) const;
  void DecryptMetaBlock(int64_t paddr, uint8_t* block) const { DecryptMeta(paddr, block); }
  // 파일 데이터 블록 제자리 암호화 (DecryptData 의 역방향, 트윅=(crypto_id+블록index)).
  void EncryptData(uint64_t crypto_id, uint64_t block_index, uint8_t* block) const;
  // 제자리 복호화. 부분 쓰기(WriteRange)가 옛 블록을 읽어 일부만 덮을 때 쓴다.
  void DecryptData(uint64_t crypto_id, uint64_t block_index, uint8_t* block) const;

  void LoadTree();

  const std::map<uint64_t, InodeInfo>& inodes() const { return inodes_; }
  size_t xattrs_count() const { return xattrs_.size(); }
  // 부모 fsoid → 자식 목록 (이름 바이트 순 정렬)
  const std::map<uint64_t, std::vector<DirEntry>>& children() const {
    return children_;
  }
  // private_id(데이터 스트림 id) → 익스텐트 목록 (logical 오름차순)
  const std::map<uint64_t, std::vector<ExtentRec>>& extents() const {
    return extents_;
  }
  // 이 데이터 스트림을 쓰는 inode 수 (dstream_id 레코드의 refcnt). **>1 이면 클론**
  // — cp -c 는 다른 inode 가 같은 private_id 를 가리킨다. 하드링크는 inode 가
  // 하나뿐이라 여기 안 잡힌다(같은 파일을 여러 이름으로 부르는 것뿐).
  uint32_t DstreamRefcnt(uint64_t private_id) const {
    auto it = dstream_refcnt_.find(private_id);
    return it == dstream_refcnt_.end() ? 0 : it->second;
  }

  // '/'로 구분한 절대 경로를 fsoid로. 정확 일치를 먼저 보고, 대소문자 무시 볼륨이면
  // ASCII 접기로 한 번 더 본다(윈도우가 아무 철자로 보내기 때문).
  // **정규화(NFD/NFC) 무시 비교는 아직 없다** — 한글 등 비ASCII 이름은 저장된 바이트와
  // 정확히 일치해야 한다.
  std::optional<uint64_t> LookupPath(const std::string& path) const;

  // 쓰기용: inode의 dstream 크기 필드 물리 위치. LoadTree 후 호출.
  struct DstreamLoc {
    int64_t leaf_paddr;      // 이 레코드가 든 fs-tree 리프 블록
    size_t size_off;         // 리프 블록 내 JDstream.size(8바이트)의 오프셋
    size_t inode_off;        // 리프 블록 내 JInodeVal 시작 오프셋
    uint64_t cur_size;       // 현재 논리 크기
    uint64_t alloced_size;   // 현재 할당 크기 (익스텐트 합)
    uint64_t internal_flags; // 현재 inode internal_flags
    uint64_t mod_time;       // 현재 mod_time (ns)
  };
  std::optional<DstreamLoc> LocateDstreamSize(uint64_t file_id);

  // 레코드의 물리 위치 (리프 paddr + 값의 블록 내 오프셋/길이).
  struct RecLoc {
    int64_t leaf_paddr;
    size_t val_off;
    size_t val_len;
  };
  // fs-tree의 file_extent 레코드 (private_id, logical).
  std::optional<RecLoc> LocateFileExtent(uint64_t private_id, uint64_t logical);
  // extentref 트리(물리)의 phys 익스텐트 레코드.
  std::optional<RecLoc> LocateExtentRef(uint64_t phys);
  struct PhysExtent {
    uint64_t start = 0;   // 레코드 키 (물리 블록)
    uint64_t len = 0;     // 블록 수
    uint64_t kind = 0;    // len_and_kind 의 상위 4비트
    uint64_t owner = 0;
    int32_t refcnt = 0;
  };
  // 현재 extentref tree의 모든 레코드를 엄격히 parse한다. 잘린 값, 알 수 없는
  // kind, 0 owner/refcount, 겹침은 ownership planner 전에 fail closed한다.
  std::vector<PhysExtent> ExtentRefs();
  // [start, start+len) 에 조금이라도 걸치는 물리 익스텐트 항목 전부 (시작 오름차순).
  // 참조수를 올리고 내릴 때 걸치는 레코드를 한꺼번에 봐야 해서 필요하다 — 하나씩
  // 고치면 같은 레코드를 두 번 건드려 편집기가 던진다.
  std::vector<PhysExtent> ExtentRefsOverlapping(uint64_t start, uint64_t len);
  int64_t apsb_paddr() const { return apsb_paddr_; }
  uint64_t fs_oid() const { return fs_oid_; }
  // drec 키에 이름 해시가 들어가는 볼륨인가 (incompat 0x8). 키에서 이름을
  // 떼낼 때 오프셋이 달라진다: 해시드=12, 아니면=10.
  bool hashed_drec() const { return hashed_drec_; }
  // 대소문자 무시 볼륨인가 (incompat 0x1). 그러면 **이름을 소문자로 접어서** drec 키를
  // 해시하고(실측: macOS가 그렇게 한다), 경로 조회도 대소문자를 무시해야 한다.
  // 윈도우는 M:\BIG.BIN 처럼 아무 대소문자로 요청하므로 이게 없으면 파일을 못 찾는다.
  bool case_insensitive() const {
    return sb_.incompat_features & kApfsIncompatCaseInsensitive;
  }
  // fs-tree 루트 노드의 물리 위치 (LoadTree 후). 단일 노드 트리면 곧 그 노드.
  int64_t fstree_root_paddr();
  // 가상 오브젝트 oid → paddr (LoadTree 후). 다중 레벨 fs-tree 순회·편집용.
  std::optional<int64_t> ResolveVirtual(uint64_t oid) const;
  // 그 oid 를 지금 시점으로 풀 때 고르는 매핑의 **xid**. 봉인 볼륨의 fs-tree 노드는
  // 헤더가 통째로 0(NOHEADER)이라 노드에서 옛 xid 를 못 읽는다 — 편집기가 옛 매핑을
  // 지우려면 이 값이 필요하다.
  std::optional<uint64_t> VirtualXid(uint64_t oid) const;
  uint64_t mounted_xid() const { return xid_; }  // omap 조회 상한

  std::string SymlinkTarget(uint64_t id) const;  // 없으면 빈 문자열
  // (이름, 크기) 목록
  std::vector<std::pair<std::string, uint64_t>> XattrList(uint64_t id) const;
  bool HasStreamedXattr(uint64_t id) const;
  // 속성 하나의 저장 방식. 쓰기 쪽이 "인라인이면 고치고 스트림이면 거부"를 가르는 데
  // 쓴다 — 이름 하나만 보면 되는데 HasStreamedXattr 은 아이노드 전체를 본다.
  struct XattrPlace {
    bool streamed = false;
    uint64_t size = 0;
    uint64_t stream_id = 0;  // streamed 일 때 익스텐트가 달린 obj_id
  };
  std::optional<XattrPlace> XattrInfo(uint64_t id, const std::string& name) const;

  // 하드링크의 이름 하나 — sibling link 레코드가 담은 것 그대로.
  // 이름을 떼려면 drec·sibling link 뿐 아니라 **sibling map 도 지워야** 한다
  // (macOS 가 그렇게 한다 — 안 지우면 레코드가 하나씩 남는다).
  struct Sibling {
    uint64_t sibling_id = 0;
    uint64_t parent = 0;
    std::string name;
  };
  const std::vector<Sibling>* Siblings(uint64_t id) const {
    auto it = siblings_.find(id);
    return it == siblings_.end() ? nullptr : &it->second;
  }
  // 확장 속성 값 바이트. 임베디드면 그대로, 데이터 스트림이면 익스텐트를 읽어 온다.
  // 없으면 빈 optional. (decmpfs·리소스 포크가 스트림으로 저장되는 경우가 흔하다)
  std::optional<std::vector<uint8_t>> ReadXattrData(uint64_t id,
                                                    const std::string& name) const;

  // 파일 내용을 순서대로 sink에 흘린다. 구멍은 0으로 채운다.
  void ReadFile(uint64_t id,
                const std::function<void(const uint8_t*, size_t)>& sink);

  // 파일의 [offset, offset+len) 범위만 out에 읽는다 (마운트의 랜덤 read용).
  // 파일 끝을 넘는 부분은 안 채운다. 실제로 채운 바이트 수를 반환.
  // **봉인 볼륨이면 내용을 넘기기 전에 데이터 해시로 검증한다** (아래 참고).
  size_t ReadRange(uint64_t id, uint64_t offset, size_t len, uint8_t* out);

  // 봉인 볼륨의 fs-tree 해시 앵커 (LoadTree 후). 봉인이 아니면 nullopt.
  // fs-tree 를 **밖에서** 여는 코드(검증기 등)는 이걸 받아 BTree 에 넘겨야 한다 —
  // 안 그러면 NOHEADER 노드에서 "해시 앵커가 없음" 으로 죽는다.
  std::optional<BTree::HashedAnchor> SealedAnchor() const {
    if (!sealed()) return std::nullopt;
    BTree::HashedAnchor a;
    a.root_oid = sb_.root_tree_oid;
    std::memcpy(a.root_hash, sealed_root_hash_, 32);
    return a;
  }

  // 이 파일의 데이터 해시가 걸리는 스트림 id. 0 이면 해시 레코드가 없어야 하는
  // 파일이다(인라인 압축·빈 파일 — 내용이 메타데이터 트리 안이라 노드 해시가 덮는다).
  uint64_t DataHashStreamId(uint64_t id) const;

 private:
  void ParseInode(uint64_t id, std::span<const uint8_t> val);
  void ParseDrec(uint64_t parent_id, std::span<const uint8_t> key,
                 std::span<const uint8_t> val);
  void ParseXattr(uint64_t id, std::span<const uint8_t> key,
                  std::span<const uint8_t> val);

  struct XattrRec {
    uint16_t flags = 0;
    std::vector<uint8_t> inline_data;  // embedded일 때
    uint64_t stream_id = 0;            // stream일 때
    uint64_t stream_size = 0;
  };

  // 암호화 볼륨 블록 복호화 (VEK, AES-XTS). 메타=paddr 트윅, 데이터=crypto_id 트윅.
  void DecryptMeta(int64_t paddr, uint8_t* block) const;

  // 확장 속성 값의 [off, off+len) 만 읽는다. 임베디드면 잘라 주고, 데이터 스트림이면
  // 익스텐트에서 그 구간만 읽는다. **GB 급 리소스 포크를 통째로 안 올리려는 것**이다.
  bool ReadXattrRange(uint64_t id, const std::string& name, uint64_t off,
                      size_t len, uint8_t* out) const;
  // 이 컨테이너가 담을 수 있는 바이트 수 (통째로 펴는 경로의 상한).
  uint64_t MediumBytes() const;
  // 확장 속성 값의 바이트 수 (값 자체는 안 읽는다).
  bool XattrSize(uint64_t id, const std::string& name, uint64_t* out) const;

  // 검증 없이 논리 내용을 읽는 원래 경로. 봉인 볼륨에서는 **검증된 청크를 만드는
  // 데만** 쓰고, 바깥으로는 ReadRange 가 검증을 마친 바이트만 내보낸다.
  size_t ReadRangeUnverified(uint64_t id, uint64_t offset, size_t len,
                             uint8_t* out);
  // 봉인 볼륨: [start, start+16KiB) 논리 청크를 만들어 저장된 SHA-256 과 대조한다.
  // buf 에는 해시 대상 그대로(꼬리 0패딩 포함)를 남기고, **파일 안에 실제로 있는**
  // 바이트 수를 반환한다. 레코드가 없거나 어긋나면 던진다 — fail-closed 다.
  size_t VerifiedChunk(uint64_t id, uint64_t start, std::vector<uint8_t>& buf);

  // 압축 파일의 머리 정보. 청크 경로가 매번 xattr 을 다시 파싱하지 않도록 캐시한다.
  struct CompInfo {
    std::vector<uint8_t> xattr;  // com.apple.decmpfs 값
    uint32_t type = 0;
    uint64_t size = 0;       // 원본 바이트 수
    uint64_t rsrc_size = 0;  // 리소스 포크 바이트 수 (rsrc 일 때만)
    bool rsrc = false;       // 리소스 포크형(4·8·12·14)인가
  };
  const CompInfo& CompressedInfo(uint64_t id) const;
  mutable uint64_t comp_info_id_ = 0;
  mutable CompInfo comp_info_;

  // decmpfs 압축 파일의 원본 내용. 한 파일 캐시를 둔다 — 마운트에서 순차 읽기가
  // 지배적이라 이 정도로 O(n²) 재해제를 막을 수 있다.
  // **인라인 타입(1·3·7·9·11·13) 전용이다.** 리소스 포크형은 아래 청크 경로로 간다.
  const std::vector<uint8_t>& CompressedContent(uint64_t id) const;
  mutable uint64_t decmp_cache_id_ = 0;
  mutable std::vector<uint8_t> decmp_cache_;

  // 리소스 포크형 압축 파일의 청크(64KB) 하나. 파일을 통째로 펴지 않으므로 dyld 공유
  // 캐시 같은 GB 급 파일도 읽힌다. 캐시가 한 칸이라 순차 읽기는 청크당 한 번만 푼다.
  const std::vector<uint8_t>& CompressedChunk(uint64_t id, uint64_t index) const;
  mutable uint64_t chunk_cache_id_ = 0;
  mutable uint64_t chunk_cache_index_ = 0;
  mutable std::vector<uint8_t> chunk_cache_;
  // 캐시 채움·사용을 병행 읽기로부터 지킨다 (마운트가 멀티스레드로 읽는다).
  // 참조를 돌려주는 구조라, 잠금은 캐시를 **쓰는 동안** 유지해야 한다 — 사용처 참고.
  mutable std::mutex decmp_mtx_;

  // 봉인 볼륨의 루트 해시(무결성 메타에 적힌 앵커). LoadTree 가 채운다 —
  // 데이터 해시를 조회할 때 fs-tree 를 다시 열어야 해서 앵커가 계속 필요하다.
  uint8_t sealed_root_hash_[32] = {};

  Container* c_;
  uint64_t xid_;  // 체크포인트 xid — omap 조회 상한
  uint32_t fs_index_ = 0;  // 컨테이너 안 볼륨 인덱스 (상주 갱신에 필요)
  uint64_t fs_oid_ = 0;    // NXSB가 신뢰하는 이 볼륨의 omap 키
  ApsbSuperblock sb_{};
  std::optional<OmapIndex> omap_;
  std::vector<uint8_t> vek_;  // 비었으면 평문 볼륨
  int64_t apsb_paddr_ = 0;    // 이 볼륨 슈퍼블록의 물리 위치
  bool hashed_drec_ = false;
  bool loaded_ = false;
  uint64_t snapshot_xid_ = 0;   // 0 이 아니면 스냅샷 시점으로 열린 볼륨
  uint64_t live_omap_oid_ = 0;  // 스냅샷 APSB 가 omap 을 안 들고 있을 때 쓸 현재 omap

  std::map<uint64_t, InodeInfo> inodes_;
  std::map<uint64_t, std::vector<DirEntry>> children_;
  std::map<uint64_t, std::vector<ExtentRec>> extents_;  // private_id 기준
  std::map<uint64_t, uint32_t> dstream_refcnt_;         // private_id → 쓰는 inode 수
  std::map<uint64_t, std::map<std::string, XattrRec>> xattrs_;
  std::map<uint64_t, std::vector<Sibling>> siblings_;
};

}  // namespace apfs
