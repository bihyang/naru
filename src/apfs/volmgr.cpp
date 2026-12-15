#include "apfs/volmgr.h"

#include <chrono>
#include <cstring>
#include <functional>
#include <set>
#include <stdexcept>
#include <system_error>
#include <vector>

#include "apfs/container.h"
#include "apfs/format.h"
#include "apfs/omap_write.h"
#include "apfs/ops.h"
#include "apfs/spaceman.h"
#include "apfs/types.h"
#include "apfs/volume.h"
#include "ng_clock.h"

namespace apfs {
namespace {

uint64_t NowNanos() { return ng::NowNanos(); }

// 볼륨 목록 변경 한 건의 트랜잭션 골격. 순서가 전부다 (volmgr.h 참고).
struct Txn {
  Container c;
  CheckpointInfo cp;
  Spaceman sm;
  uint64_t new_xid;
  std::set<uint64_t> to_free;  // 옛 블록 — **할당이 다 끝난 뒤에** 반납한다

  Txn(FileDevice& dev, uint64_t base)
      : c(Container::Open(dev, base)),
        cp(*[&] {
          auto found = c.FindLatestCheckpoint();
          if (!found) throw std::runtime_error("체크포인트 없음");
          return found;
        }()),
        sm(c, cp.sb),
        new_xid(cp.sb.o.xid + 1) {
    // 볼륨 목록 변경은 허용된 snapshot-bearing mutation 집합에 없다.
    RefuseSnapshotBearingContainer(c, cp);
  }

  int64_t Alloc() {
    auto b = sm.Allocate(1);
    if (b.empty())
      throw std::system_error(ENOSPC, std::generic_category(), "여유 블록 없음");
    return b[0];
  }

  // 컨테이너 omap 을 고치고 새 omap_phys 자리를 돌려준다.
  uint64_t RewriteContainerOmap(
      const std::vector<std::pair<OmapKey, OmapVal>>& upserts,
      const std::vector<OmapKey>& removals) {
    const uint32_t bs = c.block_size();
    std::vector<uint8_t> cop(bs);
    c.ReadBlock(static_cast<int64_t>(cp.sb.omap_oid), cop.data());
    OmapPhys com;
    std::memcpy(&com, cop.data(), sizeof com);

    OmapTreeWriter w(c, new_xid);
    auto res = w.Apply(static_cast<int64_t>(com.tree_oid), upserts, removals,
                       [this] { return Alloc(); });
    const int64_t np = Alloc();
    com.o.oid = static_cast<uint64_t>(np);
    com.o.xid = new_xid;
    com.tree_oid = static_cast<uint64_t>(res.new_root_paddr);
    std::memcpy(cop.data(), &com, sizeof com);
    SealBlock(cop.data(), bs);
    c.WriteBlock(np, cop.data());

    for (int64_t p : res.freed) to_free.insert(static_cast<uint64_t>(p));
    to_free.insert(cp.sb.omap_oid);
    return static_cast<uint64_t>(np);
  }

  // 반납 → 비트맵/cib CoW → 체크포인트 커밋. 이 순서가 아니면 fsck 가 잡는다.
  uint64_t Commit(uint64_t new_omap, uint64_t next_oid,
                  const std::function<void(NxSuperblock&)>& patch) {
    for (auto it = to_free.begin(); it != to_free.end();) {
      const uint64_t start = *it;
      uint64_t count = 1;
      auto next = std::next(it);
      while (next != to_free.end() && *next == start + count) {
        count++;
        ++next;
      }
      sm.Free(start, count);
      it = next;
    }
    sm.CommitMetadataCoW(new_xid);
    c.device().Sync();
    const uint64_t xid =
        CommitCheckpointFull(c, cp, sm, next_oid, new_omap, nullptr, &patch);
    c.device().Sync();
    return xid;
  }
};

}  // namespace

VolumeChange AddVolume(FileDevice& dev, uint64_t base, const std::string& name,
                       bool case_sensitive, uint32_t owner, uint32_t group) {
  if (name.empty() || name.size() > 250)
    throw std::system_error(EINVAL, std::generic_category(), "볼륨 이름 길이 오류");
  Txn t(dev, base);
  const NxSuperblock& nx = t.cp.sb;
  const uint32_t bs = t.c.block_size();

  uint32_t slot = kNxMaxFileSystems;
  for (uint32_t i = 0; i < nx.max_file_systems && i < kNxMaxFileSystems; i++)
    if (!nx.fs_oid[i]) { slot = i; break; }
  if (slot == kNxMaxFileSystems)
    throw std::system_error(
        ENOSPC, std::generic_category(),
        "빈 볼륨 슬롯이 없음 (max_file_systems=" +
            std::to_string(nx.max_file_systems) + ", 포맷 때 정해진다)");

  EmptyVolumeLayout L;
  L.fstree = static_cast<uint64_t>(t.Alloc());
  L.vom_tree = static_cast<uint64_t>(t.Alloc());
  L.vom_phys = static_cast<uint64_t>(t.Alloc());
  L.extref = static_cast<uint64_t>(t.Alloc());
  L.snapmeta = static_cast<uint64_t>(t.Alloc());
  const uint64_t apsb_paddr = static_cast<uint64_t>(t.Alloc());

  // 가상 oid 둘(APSB·fs-tree)은 컨테이너 oid 공간에서 발급한다.
  uint64_t next_oid = nx.next_oid;
  L.apsb_oid = next_oid++;
  L.fstree_oid = next_oid++;

  // 볼륨 UUID 는 컨테이너 UUID 에 슬롯·oid 를 섞어 만든다 — 두 볼륨이 겹치면
  // macOS 가 하나만 보여 준다.
  uint8_t uuid[16];
  std::memcpy(uuid, nx.uuid, 16);
  uuid[0] ^= static_cast<uint8_t>(0xA0 + slot);
  uuid[15] ^= static_cast<uint8_t>(L.apsb_oid);

  auto images = BuildEmptyVolumeBlocks(L, bs, t.new_xid, NowNanos(), name,
                                       case_sensitive, owner, group, uuid, slot);
  const uint64_t paddrs[6] = {L.fstree, L.vom_tree, L.vom_phys,
                              L.extref, L.snapmeta, apsb_paddr};
  for (int i = 0; i < 6; i++)
    t.c.WriteBlock(static_cast<int64_t>(paddrs[i]), images[i].data());

  const uint64_t new_omap = t.RewriteContainerOmap(
      {{{L.apsb_oid, t.new_xid}, {0, bs, apsb_paddr}}}, {});
  const uint64_t apsb_oid = L.apsb_oid;
  const uint64_t xid = t.Commit(new_omap, next_oid, [slot, apsb_oid](NxSuperblock& n) {
    n.fs_oid[slot] = apsb_oid;
  });
  return {xid, slot, apsb_oid};
}

VolumeChange RemoveVolume(FileDevice& dev, uint64_t base, uint32_t fs_index) {
  Txn t(dev, base);
  const NxSuperblock& nx = t.cp.sb;
  if (fs_index >= kNxMaxFileSystems || !nx.fs_oid[fs_index])
    throw std::system_error(EINVAL, std::generic_category(), "그 자리에 볼륨이 없음");
  uint32_t live = 0;
  for (uint32_t i = 0; i < kNxMaxFileSystems; i++) if (nx.fs_oid[i]) live++;
  if (live <= 1)
    throw std::system_error(ENOTSUP, std::generic_category(),
                            "마지막 볼륨은 지우지 않는다");

  Volume v(t.c, nx, fs_index);
  v.LoadTree();
  // **빈 볼륨만** 지운다. 파일이 남았으면 익스텐트·extentref 까지 풀어야 하는데
  // 그건 파일 삭제 경로가 할 일이다 — 여기서 대신 하지 않는다.
  if (v.sb().num_files || v.sb().num_directories || v.sb().num_symlinks ||
      v.sb().num_other_fsobjects)
    throw std::system_error(ENOTEMPTY, std::generic_category(),
                            "빈 볼륨만 지울 수 있다");
  if (!v.ListSnapshots().empty())
    throw std::system_error(ENOTSUP, std::generic_category(),
                            "스냅샷이 있는 볼륨은 지우지 않는다");

  const uint64_t fs_oid = nx.fs_oid[fs_index];
  const uint32_t bs = t.c.block_size();
  std::vector<uint8_t> ob(bs);
  t.c.ReadBlock(static_cast<int64_t>(v.sb().omap_oid), ob.data());
  OmapPhys om;
  std::memcpy(&om, ob.data(), sizeof om);
  // 빈 볼륨이라 트리는 전부 루트 한 장씩이다 — 여섯 블록이 전부다.
  for (uint64_t p : {static_cast<uint64_t>(v.apsb_paddr()), v.sb().omap_oid,
                     om.tree_oid, static_cast<uint64_t>(v.fstree_root_paddr()),
                     v.sb().extentref_tree_oid, v.sb().snap_meta_tree_oid})
    t.to_free.insert(p);

  const uint64_t new_omap =
      t.RewriteContainerOmap({}, {{fs_oid, v.sb().o.xid}});
  const uint64_t xid = t.Commit(new_omap, nx.next_oid, [fs_index](NxSuperblock& n) {
    n.fs_oid[fs_index] = 0;
  });
  return {xid, fs_index, fs_oid};
}

namespace {
// APSB 필드를 고쳐 CoW 로 옮기고 커밋한다. 한도·역할이 같은 경로를 쓴다.
VolumeChange PatchApsb(FileDevice& dev, uint64_t base, uint32_t fs_index,
                       const std::function<void(ApsbSuperblock&)>& edit) {
  Txn t(dev, base);
  const NxSuperblock& nx = t.cp.sb;
  if (fs_index >= kNxMaxFileSystems || !nx.fs_oid[fs_index])
    throw std::system_error(EINVAL, std::generic_category(), "그 자리에 볼륨이 없음");
  Volume v(t.c, nx, fs_index);
  const uint32_t bs = t.c.block_size();
  std::vector<uint8_t> ab(bs);
  t.c.ReadBlock(v.apsb_paddr(), ab.data());
  ApsbSuperblock a;
  std::memcpy(&a, ab.data(), sizeof a);
  edit(a);
  a.o.xid = t.new_xid;
  const int64_t np = t.Alloc();
  std::memcpy(ab.data(), &a, sizeof a);
  SealBlock(ab.data(), bs);
  t.c.WriteBlock(np, ab.data());
  t.to_free.insert(static_cast<uint64_t>(v.apsb_paddr()));
  const uint64_t new_omap = t.RewriteContainerOmap(
      {{{nx.fs_oid[fs_index], t.new_xid}, {0, bs, static_cast<uint64_t>(np)}}},
      {{nx.fs_oid[fs_index], v.sb().o.xid}});
  const uint64_t xid = t.Commit(new_omap, nx.next_oid, [](NxSuperblock&) {});
  return {xid, fs_index, nx.fs_oid[fs_index]};
}
}  // namespace

VolumeChange SetVolumeRole(FileDevice& dev, uint64_t base, uint32_t fs_index,
                           uint16_t role) {
  return PatchApsb(dev, base, fs_index,
                   [role](ApsbSuperblock& a) { a.role = role; });
}

VolumeChange SetVolumeLimits(FileDevice& dev, uint64_t base, uint32_t fs_index,
                             uint64_t reserve_blocks, uint64_t quota_blocks) {
  Txn t(dev, base);
  const NxSuperblock& nx = t.cp.sb;
  if (fs_index >= kNxMaxFileSystems || !nx.fs_oid[fs_index])
    throw std::system_error(EINVAL, std::generic_category(), "그 자리에 볼륨이 없음");
  if (quota_blocks && reserve_blocks > quota_blocks)
    throw std::system_error(EINVAL, std::generic_category(),
                            "예약이 상한보다 클 수 없다");
  if (quota_blocks > nx.block_count || reserve_blocks > nx.block_count)
    throw std::system_error(EINVAL, std::generic_category(), "컨테이너보다 큰 값");

  Volume v(t.c, nx, fs_index);
  const uint32_t bs = t.c.block_size();

  // APSB 도 CoW 로 옮긴다 — 옛 체크포인트가 아직 옛 자리를 본다.
  std::vector<uint8_t> ab(bs);
  t.c.ReadBlock(v.apsb_paddr(), ab.data());
  ApsbSuperblock a;
  std::memcpy(&a, ab.data(), sizeof a);
  a.fs_reserve_block_count = reserve_blocks;
  a.fs_quota_block_count = quota_blocks;
  a.o.xid = t.new_xid;
  const int64_t np = t.Alloc();
  std::memcpy(ab.data(), &a, sizeof a);
  SealBlock(ab.data(), bs);
  t.c.WriteBlock(np, ab.data());
  t.to_free.insert(static_cast<uint64_t>(v.apsb_paddr()));

  const uint64_t new_omap = t.RewriteContainerOmap(
      {{{nx.fs_oid[fs_index], t.new_xid}, {0, bs, static_cast<uint64_t>(np)}}},
      {{nx.fs_oid[fs_index], v.sb().o.xid}});
  const uint64_t xid = t.Commit(new_omap, nx.next_oid, [](NxSuperblock&) {});
  return {xid, fs_index, nx.fs_oid[fs_index]};
}

}  // namespace apfs
