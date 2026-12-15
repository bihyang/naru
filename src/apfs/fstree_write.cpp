#include "apfs/fstree_write.h"

#include "apfs/crypto.h"

#include <algorithm>
#include <cstring>
#include <map>
#include <cstdio>
#include <stdexcept>

namespace apfs {

namespace {

uint64_t ChildOid(const LeafEditor::KV& r) {
  if (r.val.size() < 8) throw std::runtime_error("논리프 값이 8바이트 미만");
  uint64_t o;
  std::memcpy(&o, r.val.data(), 8);
  return o;
}

LeafEditor::KV MakeRouting(const std::vector<uint8_t>& key, uint64_t oid) {
  LeafEditor::KV kv;
  kv.key = key;
  kv.val.assign(8, 0);
  std::memcpy(kv.val.data(), &oid, 8);
  return kv;
}

// fs-tree 키의 obj_id (앞 8바이트의 하위 60비트). 키의 1차 정렬 기준이라, 한 obj_id의
// 레코드들은 트리에서 연속이다 — EraseByOid 가 이 성질에 기댄다.
uint64_t KeyOid(const std::vector<uint8_t>& k) {
  uint64_t v = 0;
  std::memcpy(&v, k.data(), 8);
  return v & kJObjIdMask;
}

}  // namespace

bool FsTreeEditor::Fits(const std::vector<KV>& rr, bool with_info) const {
  std::vector<uint8_t> tmp(bs_);
  // 타입·oid는 크기에 영향이 없다 — 들어가는지만 본다.
  return BuildVarKvNode(tmp.data(), bs_, 0, 0, 0, 0, 0, 0, rr,
                        with_info ? &info_ : nullptr, 0, 0);
}

std::vector<std::vector<FsTreeEditor::KV>> FsTreeEditor::SplitRecords(
    const std::vector<KV>& rr) const {
  // 2조각부터 시작해 전 조각이 들어갈 때까지 조각 수를 늘린다. 원래 유효했던 노드에
  // 레코드 몇 개를 더한 것이라 보통 2조각이면 끝난다.
  for (size_t k = 2; k <= rr.size(); k++) {
    const size_t per = (rr.size() + k - 1) / k;
    std::vector<std::vector<KV>> pieces;
    bool ok = true;
    for (size_t s = 0; s < rr.size(); s += per) {
      std::vector<KV> pc(rr.begin() + s,
                         rr.begin() + std::min(rr.size(), s + per));
      if (!Fits(pc, false)) {
        ok = false;
        break;
      }
      pieces.push_back(std::move(pc));
    }
    if (ok && pieces.size() >= 2) return pieces;
  }
  throw std::runtime_error("노드 분할 실패 — 단일 레코드가 블록보다 큼");
}

int64_t FsTreeEditor::WriteNode(uint64_t oid, uint16_t flags, uint16_t level,
                                  uint32_t type, const std::vector<KV>& rr,
                                  bool with_info, uint8_t* out_hash) {
  const int64_t p = (*alloc_)();
  // 물리 트리는 oid 가 곧 자기 paddr 이다 (fsck 가 이걸 본다)
  const uint64_t use_oid = physical_ ? static_cast<uint64_t>(p) : oid;
  if (sealed_) flags |= kBtnodeNoheader | kBtnodeHashed;
  std::vector<uint8_t> buf(bs_);
  if (!BuildVarKvNode(buf.data(), bs_, flags, level, use_oid, new_xid_, type,
                      subtype_, rr, with_info ? &info_ : nullptr,
                      plan_.key_count, plan_.node_count))
    throw std::runtime_error("노드 작성 실패 (분할 판정이 어긋남)");
  if (sealed_) {
    // NOHEADER = obj_phys 자리를 비우는 것이 정의다. **지운 뒤에** 해시를 뜬다
    // (해시 대상은 블록 4096 전체) — 순서가 바뀌면 사슬이 통째로 어긋난다.
    std::memset(buf.data(), 0, sizeof(ObjPhys));
    uint8_t h[32];
    crypto::Sha256(buf.data(), bs_, h);
    if (out_hash) std::memcpy(out_hash, h, 32);
  }
  if (encrypt_) encrypt_(p, buf.data());  // 암호화 볼륨: 쓰기 직전 제자리 (트윅=paddr)
  c_->WriteBlock(p, buf.data());
  plan_.allocated_nodes++;
  if (!physical_) plan_.mapped.push_back({oid, p});  // omap 등록은 가상만
  return p;
}

// 옛 omap 매핑의 xid. 보통 노드는 헤더에서 읽으면 되지만 **봉인 노드는 헤더가 통째로
// 0**이라 omap 이 유일한 출처다. 병합·루트 접기도 옛 매핑을 지우므로 여기를 지나야 한다
// (처음엔 하강 입구만 고쳤다가 `omap 제거 대상 키 없음 (xid 0)` 으로 걸렸다).
uint64_t FsTreeEditor::OldXid(uint64_t oid, uint64_t header_xid) const {
  return sealed_ && sealed_xid_ ? sealed_xid_(oid) : header_xid;
}

// 봉인 트리의 논리프 값은 {상대 oid 8B, 자식 해시 32B} 다. 상대의 기준은 루트 oid.
uint64_t FsTreeEditor::ChildOidOf(const KV& r) const {
  const uint64_t o = ChildOid(r);
  return sealed_ ? o + base_oid_ : o;
}

FsTreeEditor::KV FsTreeEditor::MakeRoutingOf(const std::vector<uint8_t>& key,
                                             uint64_t oid,
                                             const uint8_t* hash) const {
  if (!sealed_) return MakeRouting(key, oid);
  KV kv;
  kv.key = key;
  kv.val.assign(40, 0);
  const uint64_t rel = oid - base_oid_;
  std::memcpy(kv.val.data(), &rel, 8);
  if (hash) std::memcpy(kv.val.data() + 8, hash, 32);
  return kv;
}

FsTreeEditor::SubResult FsTreeEditor::Descend(uint64_t oid, int64_t paddr,
                                                  std::vector<Op> incoming,
                                                  int depth) {
  if (depth > 16) throw std::runtime_error("fs-tree 깊이 초과 (루프?)");
  std::vector<uint8_t> blk(bs_);
  c_->ReadBlock(paddr, blk.data());
  if (decrypt_) decrypt_(paddr, blk.data());  // 암호화 볼륨: 읽은 직후 제자리 복호
  BTNodePhys h;
  std::vector<KV> recs;
  if (!ParseVarKvNode(blk.data(), bs_, h, recs)) {
    BTNodePhys bad{};
    std::memcpy(&bad, blk.data(), sizeof bad);
    throw std::runtime_error(
        "fs-tree 노드 파싱 실패 (고정 KV?) oid=" + std::to_string(oid) +
        " paddr=" + std::to_string(paddr) + " depth=" + std::to_string(depth) +
        " 실제oid=" + std::to_string(bad.o.oid) +
        " type=0x" + [&] { char b[16]; snprintf(b, sizeof b, "%x", bad.o.type); return std::string(b); }() +
        " flags=0x" + [&] { char b[16]; snprintf(b, sizeof b, "%x", bad.flags); return std::string(b); }() +
        " nkeys=" + std::to_string(bad.nkeys));
  }
  bool leaf = h.flags & kBtnodeLeaf;
  const bool root = h.flags & kBtnodeRoot;

  // 이 노드는 어차피 새 paddr로 CoW된다 — 옛 자리는 반납, 옛 매핑은 제거 대상.
  plan_.freed.push_back(paddr);
  // 봉인 노드는 헤더가 통째로 0이라 **노드에서 옛 xid 를 못 읽는다** — omap 이 출처다.
  if (!physical_) plan_.remapped.push_back({oid, OldXid(oid, h.o.xid)});

  if (leaf) {
    for (auto& op : incoming) {
      if (op.kind == Kind::EraseByOid) {
        // 이 리프엔 매치가 없을 수 있다 — 한 obj_id 범위가 여러 리프에 걸치므로 정상
        for (size_t i = recs.size(); i-- > 0;) {
          if (KeyOid(recs[i].key) != op.oid) continue;
          if (op.pred && !op.pred(recs[i].key, recs[i].val)) continue;
          recs.erase(recs.begin() + i);
          plan_.key_count--;
          plan_.erased++;
        }
        continue;
      }
      size_t i = 0;
      while (i < recs.size() && less_(recs[i].key, op.key)) i++;
      const bool hit = i < recs.size() && !less_(op.key, recs[i].key);
      if (op.kind == Kind::Mutate) {
        if (!hit) throw std::runtime_error("수정할 키가 트리에 없음");
        op.mut(recs[i].val);
        // 수정이 값을 키울 수 있다(rename의 긴 이름). longest_val은 "여태 저장된 최장"
        // 의미라 커질 때만 따라가면 된다 — Apply의 사전 갱신은 op.val이 빈 Mutate를 못 본다.
        info_.longest_val = std::max<uint32_t>(
            info_.longest_val, static_cast<uint32_t>(recs[i].val.size()));
      } else {
        if (hit) throw std::runtime_error("이미 있는 키 — 삽입 거부");
        recs.insert(recs.begin() + i, KV{std::move(op.key), std::move(op.val)});
        plan_.key_count++;
      }
    }
    if (recs.empty()) {
      if (root) {
        // 트리의 마지막 레코드까지 지웠다. 트리 자체는 남아 있어야 하므로
        // (APSB·extentref 가 루트 oid 를 가리킨다) **빈 ROOT|LEAF** 로 다시 쓴다.
        // 새 볼륨에서 익스텐트 있는 파일 하나를 지우면 extentref 트리가 이렇게 된다.
        SubResult out;
        out.paddr = WriteNode(oid, kBtnodeRoot | kBtnodeLeaf, 0, root_type_,
                              recs, true, sealed_ ? out.hash.data() : nullptr);
        return out;
      }
      plan_.dropped_nodes++;
      plan_.node_count--;
      return SubResult{0, {}, {}, true, {}, {}};  // 부모가 라우팅 엔트리를 지운다
    }
  } else {
    // 연산을 자식 슬롯별로 배분.
    //  - 키 하나짜리 연산: key가 recs[i+1].key 미만인 마지막 i (한 자식)
    //  - EraseByOid: obj_id 구간이 걸치는 자식 **전부** (한 obj_id가 리프를 넘길 수 있다)
    std::map<size_t, std::vector<Op>> byslot;
    for (auto& op : incoming) {
      if (op.kind == Kind::EraseByOid) {
        for (size_t i = 0; i < recs.size(); i++) {
          const uint64_t lo = KeyOid(recs[i].key);
          const uint64_t hi =
              (i + 1 < recs.size()) ? KeyOid(recs[i + 1].key) : UINT64_MAX;
          // 경계 obj_id는 양쪽 자식에 걸칠 수 있으므로 hi도 포함해서 본다
          if (op.oid >= lo && op.oid <= hi) byslot[i].push_back(op);
        }
        continue;
      }
      size_t i = 0;
      while (i + 1 < recs.size() && !less_(op.key, recs[i + 1].key)) i++;
      byslot[i].push_back(std::move(op));
    }
    // 자식마다 **지금 유효한 paddr** 을 들고 간다. 병합이 형제를 읽어야 하는데
    // `resolve_` 는 **이 트랜잭션 이전** 매핑이라, 방금 고쳐 쓴 자식에 쓰면 낡은
    // 내용을 읽는다 — 처음에 그렇게 했다가 방금 지운 파일이 되살아났다.
    std::vector<int64_t> cur(recs.size(), 0);
    std::vector<char> visited(recs.size(), 0);
    bool split_here = false;  // 분할이 있었으면 이 판에서는 병합하지 않는다
    // 뒤 슬롯부터 처리해야 형제 삽입·삭제로 앞 인덱스가 밀리지 않는다
    for (auto it = byslot.rbegin(); it != byslot.rend(); ++it) {
      const size_t i = it->first;
      const uint64_t coid = ChildOidOf(recs[i]);
      SubResult sr = Descend(coid, resolve_(coid), std::move(it->second),
                             depth + 1);
      if (sr.dead) {
        recs.erase(recs.begin() + i);  // 자식이 사라졌다
        cur.erase(cur.begin() + i);
        visited.erase(visited.begin() + i);
        continue;
      }
      cur[i] = sr.paddr;
      visited[i] = 1;
      if (!sr.siblings.empty()) split_here = true;
      recs[i].key = sr.first_key;  // 라우팅 키 갱신 (안 바뀌었으면 무해)
      if (physical_) {  // 물리 트리: 자식이 옮겨갔으니 포인터도 갈아끼운다
        uint64_t np = static_cast<uint64_t>(sr.paddr);
        std::memcpy(recs[i].val.data(), &np, 8);
      }
      if (sealed_) {
        // 봉인 트리: 자식 내용이 바뀌었으니 **부모가 든 해시도 갈아야** 한다.
        if (recs[i].val.size() < 40)
          throw std::runtime_error("봉인 트리 라우팅 값이 40바이트 미만");
        std::memcpy(recs[i].val.data() + 8, sr.hash.data(), 32);
      }
      size_t at = i + 1;
      for (size_t si = 0; si < sr.siblings.size(); si++) {
        auto& sib = sr.siblings[si];
        recs.insert(recs.begin() + at,
                    MakeRoutingOf(sib.first, sib.second,
                                  sealed_ && si < sr.sibling_hashes.size()
                                      ? sr.sibling_hashes[si].data()
                                      : nullptr));
        cur.insert(cur.begin() + at, 0);
        visited.insert(visited.begin() + at, 0);
        at++;
      }
    }

    // ── 언더플로 병합 ──────────────────────────────────────────────────────────
    // 지우기만 반복하면 리프가 성기게 남는다. B-트리로서 유효하고 fsck 도 채우기
    // 비율은 안 보지만, 트리는 커진 채로 남고 하강이 매번 빈 노드를 헛짚는다.
    // 붙어 있는 자식 둘이 한 노드에 들어가면 합친다 — 들어갈 때만.
    //
    // 지키는 것 둘. 어느 하나만 틀려도 파일이 조용히 사라진다(실제로 그랬다):
    //  ① 읽을 때는 **지금 유효한 paddr**(cur)을 쓴다. resolve_ 는 옛 매핑이다.
    //  ② 같은 oid 를 이 트랜잭션에서 두 번 쓰게 되므로, 앞서 등록한 매핑과 그때 잡은
    //     자리를 걷어내고 다시 등록한다. 안 그러면 omap 에 같은 키가 둘이 된다.
    // **지우기가 있었던 판에서만** 합친다. 병합은 삭제로 성겨진 트리를 되돌리는
    // 일이고, 삽입만 하는 판에서 끼어들면 분할로 갓 생긴 형제(아직 omap 에 없는 oid)와
    // 얽힌다 — 실제로 `omap 엔트리 != 노드 수` 로 잡혔다.
    for (size_t i = 0; plan_.erased && !split_here && i + 1 < recs.size();) {
      const uint64_t a_oid = ChildOidOf(recs[i]), b_oid = ChildOidOf(recs[i + 1]);
      const int64_t a_paddr = cur[i] ? cur[i] : resolve_(a_oid);
      const int64_t b_paddr = cur[i + 1] ? cur[i + 1] : resolve_(b_oid);
      std::vector<uint8_t> ab(bs_), bb(bs_);
      c_->ReadBlock(a_paddr, ab.data());
      c_->ReadBlock(b_paddr, bb.data());
      if (decrypt_) { decrypt_(a_paddr, ab.data()); decrypt_(b_paddr, bb.data()); }
      BTNodePhys ah, bh;
      std::vector<KV> ar, br;
      // **리프끼리만 합친다.** 내부 노드를 합치면 그 아래 자식들의 매핑까지 함께
      // 따져야 하는데, 거기서 옛 매핑이 하나 남아 `omap 엔트리 != 노드 수` 로 잡혔다.
      // 리프 병합만으로도 층은 내려간다(루트 접기가 이어받는다).
      if (!ParseVarKvNode(ab.data(), bs_, ah, ar) ||
          !ParseVarKvNode(bb.data(), bs_, bh, br) || ah.level != bh.level ||
          !(ah.flags & kBtnodeLeaf)) {
        i++;
        continue;
      }
      std::vector<KV> merged = std::move(ar);
      merged.insert(merged.end(), std::make_move_iterator(br.begin()),
                    std::make_move_iterator(br.end()));
      if (merged.empty() || !Fits(merged, false)) { i++; continue; }

      // 이 판에서 이미 쓴 노드였다면 그 등록과 자리를 물린다.
      //
      // ⚠️ **되감기의 기준은 `plan_.mapped` 가 아니라 그 판에서 쓴 paddr(cur)이다.**
      // `mapped` 는 **가상 트리만** 채운다(물리 트리는 oid == paddr 이라 omap 이 없다).
      // oid 로 `mapped` 를 뒤져 반납하면 물리 트리에서는 아무것도 못 찾고 조용히 넘어가,
      // 방금 쓴 중간 노드 자리가 그대로 샌다 — extentref 전량 삭제 경로에서 블록 2개가
      // 남아 fsck 가 `overallocation` 으로 잡았다(실측).
      //
      // ⚠️ **할당 수(`allocated_nodes`)는 줄이지 않는다.** 그 자리는 진짜로 잡았다가
      // 진짜로 반납한 것이라 할당·반납 양쪽에 한 번씩 들어가야 회계가 0으로 맞는다.
      // 줄이면 반납만 남아 반납이 할당을 앞질러 `APSB allocation counter underflow` 다.
      const auto unwind = [&](uint64_t o, int64_t written) {
        plan_.freed.push_back(written);
        if (physical_) return;  // 물리 트리엔 물릴 등록이 없다
        for (auto m = plan_.mapped.begin(); m != plan_.mapped.end(); ++m)
          if (m->first == o) {
            plan_.mapped.erase(m);
            return;
          }
      };
      if (visited[i]) unwind(a_oid, a_paddr);
      else {
        plan_.freed.push_back(a_paddr);
        if (!physical_) plan_.remapped.push_back({a_oid, OldXid(a_oid, ah.o.xid)});
      }
      if (visited[i + 1]) unwind(b_oid, b_paddr);
      else {
        plan_.freed.push_back(b_paddr);
        if (!physical_) plan_.remapped.push_back({b_oid, OldXid(b_oid, bh.o.xid)});
      }
      plan_.dropped_nodes++;
      plan_.node_count--;

      uint8_t mhash[32];
      const int64_t np = WriteNode(a_oid, ah.flags, ah.level, ah.o.type, merged,
                                   false, sealed_ ? mhash : nullptr);
      recs[i].key = merged.front().key;
      if (physical_) {
        const uint64_t v = static_cast<uint64_t>(np);
        std::memcpy(recs[i].val.data(), &v, 8);
      }
      // 봉인 트리: 합친 노드의 **해시도 부모 값에 박아야** 한다. 이걸 빼면 사슬이
      // 끊겨 `apfs_checkseal` 이 `hash mismatch!` 로 문다 — 삭제를 반복해 병합이
      // 일어날 때만 드러나므로 단순한 삭제 검사로는 안 잡힌다(실측으로 잡았다).
      if (sealed_) {
        if (recs[i].val.size() < 40)
          throw std::runtime_error("봉인 트리 라우팅 값이 40바이트 미만");
        std::memcpy(recs[i].val.data() + 8, mhash, 32);
      }
      cur[i] = np;
      visited[i] = 1;
      recs.erase(recs.begin() + i + 1);
      cur.erase(cur.begin() + i + 1);
      visited.erase(visited.begin() + i + 1);
      // 같은 자리에서 한 번 더 시도한다 (셋이 하나로 합쳐질 수 있다)
    }
    if (recs.empty()) {
      if (root) {
        // 자식이 전부 사라졌다 → 루트를 빈 리프로 접는다 (레벨 0으로 내려간다).
        SubResult out;
        out.paddr = WriteNode(oid, kBtnodeRoot | kBtnodeLeaf, 0, root_type_,
                              recs, true, sealed_ ? out.hash.data() : nullptr);
        return out;
      }
      plan_.dropped_nodes++;
      plan_.node_count--;
      return SubResult{0, {}, {}, true, {}, {}};
    }
  }

  uint32_t this_type = h.o.type;
  const uint16_t child_flags = leaf ? kBtnodeLeaf : 0;
  uint16_t level = h.level;
  uint16_t flags = h.flags;

  // ── 루트 접기 ────────────────────────────────────────────────────────────────
  // 자식이 하나만 남은 내부 루트는 **한 층이 낭비**다. 그 자식의 내용을 루트가 받아
  // 층을 하나 내린다. 병합이 생기고 나서야 도달할 수 있는 모양이다 — 병합 없이는
  // 자식 수가 1까지 줄지를 않는다(실측: 195개를 지워도 자식 3개에서 멈췄다).
  //
  // 루트 oid 는 APSB·extentref 가 가리키므로 **반드시 유지**한다.
  while (root && !leaf && recs.size() == 1) {
    const uint64_t coid = ChildOidOf(recs[0]);
    const int64_t cpaddr = physical_ ? static_cast<int64_t>(coid) : resolve_(coid);
    // 방금 이 판에서 쓴 자식이면 그 새 자리를 봐야 한다 (resolve_ 는 옛 매핑이다).
    int64_t use = cpaddr;
    for (const auto& m : plan_.mapped)
      if (m.first == coid) { use = m.second; break; }
    std::vector<uint8_t> cb(bs_);
    c_->ReadBlock(use, cb.data());
    if (decrypt_) decrypt_(use, cb.data());
    BTNodePhys ch;
    std::vector<KV> crecs;
    if (!ParseVarKvNode(cb.data(), bs_, ch, crecs)) break;
    // 루트는 BTreeInfo 를 물고 있어 자식보다 자리가 좁다 — 안 들어가면 접지 않는다.
    if (crecs.empty() || !Fits(crecs, true)) break;
    // 병합의 되감기와 같은 규칙이다 — 자리는 반납하되 **할당 수는 줄이지 않는다**.
    bool touched = false;
    for (auto m = plan_.mapped.begin(); m != plan_.mapped.end(); ++m)
      if (m->first == coid) {
        plan_.freed.push_back(m->second);
        plan_.mapped.erase(m);
        touched = true;
        break;
      }
    if (!touched) {
      plan_.freed.push_back(cpaddr);
      if (!physical_) plan_.remapped.push_back({coid, OldXid(coid, ch.o.xid)});
    }
    plan_.dropped_nodes++;
    plan_.node_count--;
    recs = std::move(crecs);
    level = ch.level;
    // ⚠️ **타입은 자식 것을 따라가면 안 된다.** 자식은 BTREE_NODE(0x3)이고 루트는
    // BTREE(0x2)다 — 그대로 받으면 fsck 가 `invalid o_type (0x3, expected 0x2)` 로
    // 거부하고 macOS 가 볼륨을 안 띄운다(실측).
    this_type = root_type_;
    leaf = (ch.flags & kBtnodeLeaf) != 0;
    flags = static_cast<uint16_t>(kBtnodeRoot | (leaf ? kBtnodeLeaf : 0));
  }

  if (root) {
    if (Fits(recs, true)) {
      SubResult out;
      out.paddr = WriteNode(oid, flags, level, this_type, recs, true,
                            sealed_ ? out.hash.data() : nullptr);
      out.first_key = recs.front().key;
      return out;
    }
    // 루트 분할: 내용을 새 자식들로 내리고 루트는 레벨이 하나 오른다.
    // (루트 oid는 APSB가 가리키므로 반드시 유지)
    auto pieces = SplitRecords(recs);
    plan_.node_count += pieces.size();
    plan_.splits += pieces.size();
    plan_.grew_level = true;
    std::vector<KV> rr;
    for (auto& pc : pieces) {
      const uint64_t coid = next_oid_++;
      uint8_t chash[32];
      const int64_t cpaddr = WriteNode(coid, child_flags, level, node_type_, pc,
                                       false, sealed_ ? chash : nullptr);
      // ⚠️ **물리 트리의 라우팅 값은 paddr 이다**(가상 트리만 oid → omap 으로 푼다).
      // 여기에 가짜 oid 를 넣으면 다음 하강이 엉뚱한 블록으로 간다 — extentref 는
      // next_oid 가 0에서 시작해 1·2 같은 값이 들어가고, 블록 1은 체크포인트 맵이다.
      rr.push_back(MakeRoutingOf(pc.front().key,
                                 physical_ ? static_cast<uint64_t>(cpaddr) : coid,
                                 sealed_ ? chash : nullptr));
    }
    if (!Fits(rr, true))
      throw std::runtime_error("새 루트에 라우팅 엔트리가 안 들어감");
    SubResult out;
    out.paddr = WriteNode(oid, kBtnodeRoot, static_cast<uint16_t>(level + 1),
                          root_type_, rr, true,
                          sealed_ ? out.hash.data() : nullptr);
    out.first_key = rr.front().key;
    return out;
  }

  if (Fits(recs, false)) {
    SubResult out;
    out.paddr = WriteNode(oid, flags, level, this_type, recs, false,
                          sealed_ ? out.hash.data() : nullptr);
    out.first_key = recs.front().key;
    return out;
  }
  // 비루트 분할: 첫 조각이 oid를 잇고, 나머지는 새 oid로 형제가 된다.
  auto pieces = SplitRecords(recs);
  plan_.node_count += pieces.size() - 1;
  plan_.splits += pieces.size() - 1;
  SubResult out;
  out.paddr = WriteNode(oid, flags, level, this_type, pieces[0], false,
                        sealed_ ? out.hash.data() : nullptr);
  out.first_key = pieces[0].front().key;
  for (size_t i = 1; i < pieces.size(); i++) {
    const uint64_t noid = next_oid_++;
    std::array<uint8_t, 32> shash{};
    const int64_t sp = WriteNode(noid, flags, level, this_type, pieces[i], false,
                                 sealed_ ? shash.data() : nullptr);
    if (sealed_) out.sibling_hashes.push_back(shash);
    // 물리 트리면 부모가 들 값은 paddr (위 루트 분할의 주석 참조)
    out.siblings.push_back(
        {pieces[i].front().key, physical_ ? static_cast<uint64_t>(sp) : noid});
  }
  return out;
}

FsTreeInsertPlan FsTreeEditor::Apply(uint64_t root_oid, int64_t root_paddr,
                                       std::vector<Op> ops, uint64_t next_oid,
                                       const Alloc& alloc) {
  plan_ = FsTreeInsertPlan{};
  alloc_ = &alloc;
  next_oid_ = next_oid;

  std::vector<uint8_t> rb(bs_);
  c_->ReadBlock(root_paddr, rb.data());
  if (decrypt_) decrypt_(root_paddr, rb.data());  // 암호화 볼륨의 루트도 복호해야 한다
  BTNodePhys rh;
  std::memcpy(&rh, rb.data(), sizeof rh);
  if (!(rh.flags & kBtnodeRoot))
    throw std::runtime_error("루트에 ROOT 플래그가 없음");
  std::memcpy(&info_, rb.data() + bs_ - sizeof(BTreeInfo), sizeof(BTreeInfo));
  root_type_ = rh.o.type;
  node_type_ = (root_type_ & 0xffff0000u) | kObjTypeBtreeNode;
  subtype_ = rh.o.subtype;
  if (sealed_) {
    // 봉인 노드의 헤더는 0이라 타입을 거기서 읽을 수 없다. 어차피 쓸 때 다시 지우므로
    // 디스크에 남지는 않지만, 빌더가 넣을 값은 정해 줘야 한다.
    root_type_ = kObjVirtual | kObjTypeBtree;
    node_type_ = kObjVirtual | kObjTypeBtreeNode;
    subtype_ = kObjTypeFsTree;
  }
  plan_.key_count = info_.key_count;
  plan_.node_count = info_.node_count;

  // 새 레코드로 최장 키/값 갱신 (삽입만 하므로 최댓값은 단조 증가)
  for (const auto& op : ops) {
    info_.longest_key = std::max<uint32_t>(info_.longest_key,
                                           static_cast<uint32_t>(op.key.size()));
    info_.longest_val = std::max<uint32_t>(info_.longest_val,
                                           static_cast<uint32_t>(op.val.size()));
  }

  const SubResult rootres = Descend(root_oid, root_paddr, std::move(ops), 0);
  plan_.new_root_paddr = rootres.paddr;
  plan_.sealed = sealed_;
  if (sealed_) std::memcpy(plan_.root_hash, rootres.hash.data(), 32);
  plan_.next_oid = next_oid_;
  return plan_;
}

}  // namespace apfs
