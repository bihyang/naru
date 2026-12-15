// apfsutil — APFS 이미지/디바이스 읽기 CLI
//   info   <img>            컨테이너·볼륨 요약 (암호화 여부 포함)
//   tree   <img> [옵션]     전체 트리 (탭 구분: 종류, 크기, 경로)
//   cat    <img> <경로> [옵션]   파일 내용을 stdout으로
//   xattrs <img> <경로> [옵션]   확장 속성 이름·크기
//   xattrget <img> <경로> --name <이름> [--raw]   확장 속성 값 (진단용)
//   snapshots <img> [옵션]  스냅샷 목록 (xid·이름·APSB 사본 위치)
// 옵션: --vol N, --password-stdin (FileVault 볼륨 잠금 해제),
//       --snapshot <이름|xid> (그 스냅샷 시점으로 읽기 — tree·cat·xattrs 에 적용)
#include <algorithm>
#include <cerrno>
#include <cinttypes>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <optional>
#include <set>
#include <vector>
#include <stdexcept>
#include <memory>
#include <string>

#include "apfs/container.h"
#include "apfs/crypto.h"
#include "apfs/device.h"
#include "apfs/gpt.h"
#include "apfs/fusion.h"
#include "apfs/raid.h"
#include "apfs/keybag.h"
#include "apfs/omap.h"
#include "apfs/volume.h"

#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#endif

using namespace apfs;

namespace {

uint64_t g_base = 0;
uint64_t g_limit = 0;  // sealverify 가 볼 파일 수 상한 (0 = 전부)

Container OpenContainer(FileDevice& dev) {
  g_base = 0;
  if (!Container::LooksLikeContainer(dev, 0)) {
    auto part = FindApfsPartitionOffset(dev);
    if (!part) {
      const char* hint = PartitionHintMessage(HintForMissingApfs(dev));
      throw std::runtime_error(std::string("APFS 컨테이너를 찾지 못함") +
                               (*hint ? std::string(" — ") + hint : ""));
    }
    g_base = *part;
  }
  return Container::Open(dev, g_base);
}

NxSuperblock LatestSb(Container& c) {
  auto cp = c.FindLatestCheckpoint();
  if (!cp) throw std::runtime_error("유효한 체크포인트가 없음");
  return cp->sb;
}

bool g_show_nlink = false;  // tree 에 nlink 열을 하나 더 (기본 꺼짐)

void PrintTree(Volume& v, uint64_t dir, const std::string& prefix,
               std::set<uint64_t>& visited) {
  if (!visited.insert(dir).second) return;
  auto it = v.children().find(dir);
  if (it == v.children().end()) return;
  for (const auto& e : it->second) {
    std::string path = prefix.empty() ? e.name : prefix + "/" + e.name;
    // --nlink 는 **옵트인 열**이다. 안 주면 예전 출력 그대로라 기존 사용처가 안 깨진다.
    const std::string nl =
        g_show_nlink
            ? "\t" + std::to_string(v.LinkCount(e.file_id))
            : std::string();
    if (e.dt == kDtDir) {
      printf("D\t-%s\t%s/\n", nl.c_str(), path.c_str());
      PrintTree(v, e.file_id, path, visited);
    } else if (e.dt == kDtLnk) {
      printf("L\t-%s\t%s -> %s\n", nl.c_str(), path.c_str(),
             v.SymlinkTarget(e.file_id).c_str());
    } else {
      uint64_t size = 0;
      auto ino = v.inodes().find(e.file_id);
      if (ino != v.inodes().end()) size = ino->second.size;
      printf("F\t%" PRIu64 "%s\t%s\n", size, nl.c_str(), path.c_str());
    }
  }
}

std::string g_xattr_name;
std::string g_snapshot;
bool g_raw = false;
// cat 범위 읽기. --len 이 없으면 파일 전체를 흘린다 (기존 동작).
uint64_t g_cat_offset = 0;
std::optional<uint64_t> g_cat_len;

// --snapshot 이 주어졌으면 그 스냅샷 시점으로 볼륨을 돌린다 (LoadTree 전에).
void ApplySnapshot(Volume& v) {
  if (g_snapshot.empty()) return;
  auto snaps = v.ListSnapshots();
  for (const auto& s : snaps) {
    if (s.name == g_snapshot || std::to_string(s.xid) == g_snapshot) {
      v.UseSnapshot(s);
      return;
    }
  }
  throw std::runtime_error("그런 스냅샷이 없음: " + g_snapshot +
                           " (apfsutil snapshots 로 목록을 보세요)");
}

int Usage() {
  fprintf(stderr,
          "사용법: apfsutil <info|tree|cat|xattrs|xattrget|snapshots|firmlinks|sealinfo|sealverify|partitions> <이미지> "
          "[경로] [--vol N] [--password-stdin] "
          "[--name 속성이름] [--raw]\n"
          "        [--snapshot <이름|xid>]  그 스냅샷 시점으로 읽기 (tree·cat 등)\n"
          "        [--offset N --len M]     cat 을 그 범위만"
          " (압축 파일도 청크 단위로만 푼다)\n"
          "        [--nlink]                tree 에 nlink 열 추가\n");
  return 1;
}

}  // namespace

int main(int argc, char** argv) {
  if (argc < 3) return Usage();
  std::string cmd = argv[1], image = argv[2];
  std::string path, password;
  struct PasswordWipe {
    std::string& value;
    ~PasswordWipe() { crypto::SecureErase(value); }
  } password_wipe{password};
  bool password_stdin = false;
  uint32_t vol = 0;
  for (int i = 3; i < argc; i++) {
    if (!strncmp(argv[i], "--password=", 11)) {
      fprintf(stderr,
              "apfsutil: 평문 --password는 지원하지 않음; --password-stdin을 사용하세요\n");
      return 1;
    } else if (!strcmp(argv[i], "--vol")) {
      if (i + 1 >= argc) {
        fprintf(stderr, "apfsutil: --vol 값이 필요함\n");
        return 1;
      }
      char* end = nullptr;
      errno = 0;
      const unsigned long parsed = std::strtoul(argv[++i], &end, 10);
      if (!argv[i][0] || end == argv[i] || *end || errno == ERANGE ||
          parsed >= static_cast<unsigned long>(kNxMaxFileSystems)) {
        fprintf(stderr, "apfsutil: --vol은 0..%d 범위여야 함\n",
                kNxMaxFileSystems - 1);
        return 1;
      }
      vol = static_cast<uint32_t>(parsed);
    }
    else if (!strcmp(argv[i], "--password")) {
      fprintf(stderr,
              "apfsutil: 평문 --password는 지원하지 않음; --password-stdin을 사용하세요\n");
      return 1;
    } else if (!strcmp(argv[i], "--password-stdin")) {
      if (password_stdin) {
        fprintf(stderr, "apfsutil: --password-stdin은 한 번만 지정할 수 있음\n");
        return 1;
      }
      password_stdin = true;
    } else if (!strcmp(argv[i], "--snapshot") && i + 1 < argc)
      g_snapshot = argv[++i];
    else if (!strcmp(argv[i], "--name") && i + 1 < argc)
      g_xattr_name = argv[++i];
    else if (!strcmp(argv[i], "--raw"))
      g_raw = true;
    else if (!strcmp(argv[i], "--nlink"))
      g_show_nlink = true;
    else if (!strcmp(argv[i], "--limit") && i + 1 < argc)
      g_limit = std::strtoull(argv[++i], nullptr, 10);
    else if ((!strcmp(argv[i], "--offset") || !strcmp(argv[i], "--len")) &&
             i + 1 < argc) {
      const bool is_off = argv[i][2] == 'o';
      char* end = nullptr;
      errno = 0;
      const unsigned long long parsed = std::strtoull(argv[++i], &end, 10);
      if (!argv[i][0] || end == argv[i] || *end || errno == ERANGE) {
        fprintf(stderr, "apfsutil: %s 값이 숫자가 아님\n", argv[i - 1]);
        return 1;
      }
      if (is_off)
        g_cat_offset = parsed;
      else
        g_cat_len = parsed;
    }
    else if (argv[i][0] == '-') {
      fprintf(stderr, "apfsutil: 알 수 없는 옵션: %s\n", argv[i]);
      return 1;
    } else
      path = argv[i];
  }
  if (password_stdin) {
    char input[1027]{};
    struct InputWipe {
      char* value;
      size_t size;
      ~InputWipe() { crypto::SecureErase(value, size); }
    } input_wipe{input, sizeof input};
    if (!std::fgets(input, sizeof input, stdin)) {
      fprintf(stderr, "apfsutil: --password-stdin 읽기 실패\n");
      return 1;
    }
    size_t n = std::strlen(input);
    while (n && (input[n - 1] == '\n' || input[n - 1] == '\r')) n--;
    if (n > 1024) {
      fprintf(stderr, "apfsutil: 암호는 최대 1024바이트\n");
      return 1;
    }
    password.assign(input, n);
  }
  // 암호화 볼륨이면 VEK를 풀어 주입한다 (평문 볼륨은 무시).
  auto unlock = [&](Container& c, const NxSuperblock& sb, Volume& v) {
    if (!v.encrypted()) return;
    if (!password_stdin)
      throw std::runtime_error("암호화 볼륨입니다. --password-stdin을 사용하세요");
    KeyManager km(c, sb);
    std::string err;
    auto vek = km.UnlockVek(v.sb().vol_uuid, password, &err);
    if (!vek) throw std::runtime_error("잠금 해제 실패: " + err);
    v.SetVek(std::move(*vek));
  };

  try {
    std::unique_ptr<FileDevice> owned = OpenFusionSpec(image);
    if (!owned) owned = OpenRaidSpec(image);
    if (!owned) owned = std::make_unique<FileDevice>(image);
    FileDevice& dev = *owned;
    Container c = OpenContainer(dev);
    NxSuperblock sb = LatestSb(c);

    if (cmd == "partitions") {
      // GPT 파티션 범위. 포맷을 파티션 **안에만** 하려면 이 숫자가 필요한데,
      // 사람이 계산하면 그 자체가 사고 원인이라 여기서 읽어 준다 (읽기 전용).
      FileDevice probe(image);
      const auto parts = ListPartitionExtents(probe);
      for (size_t i = 0; i < parts.size(); i++)
        printf("%zu\t%" PRIu64 "\t%" PRIu64 "\t%" PRIu64 "\n", i, parts[i].start,
               parts[i].end, parts[i].end - parts[i].start);
      return 0;
    }
    if (cmd == "info") {
      printf("container_offset=%" PRIu64 " block_size=%u block_count=%" PRIu64
             " xid=%" PRIu64 "\n",
             g_base, sb.block_size, sb.block_count, sb.o.xid);
      for (uint32_t i = 0; i < sb.max_file_systems && i < kNxMaxFileSystems; i++) {
        if (!sb.fs_oid[i]) continue;
        Volume v(c, sb, i);
        const auto& a = v.sb();
        printf("vol=%u name=%s encrypted=%s sealed=%s case_insensitive=%s "
               "files=%" PRIu64 " dirs=%" PRIu64 " symlinks=%" PRIu64
               " fs_alloc_count=%" PRIu64
               " total_blocks_alloced=%" PRIu64
               " total_blocks_freed=%" PRIu64
               " incompat=0x%" PRIx64 " fs_flags=0x%" PRIx64 "\n",
               i, v.name().c_str(), v.encrypted() ? "yes" : "no",
               v.sealed() ? "yes" : "no",
               (a.incompat_features & kApfsIncompatCaseInsensitive) ? "yes" : "no",
               a.num_files, a.num_directories, a.num_symlinks,
               a.fs_alloc_count, a.total_blocks_alloced, a.total_blocks_freed,
               a.incompat_features, a.fs_flags);
      }
      return 0;
    }

    Volume v(c, sb, vol);
    unlock(c, sb, v);
    if (cmd == "snapshots") {
      auto snaps = v.ListSnapshots();
      printf("count=%zu (APSB num_snapshots=%" PRIu64 ")\n", snaps.size(),
             v.sb().num_snapshots);
      std::vector<uint8_t> omap_block(c.block_size());
      c.ReadBlock(static_cast<int64_t>(v.sb().omap_oid), omap_block.data());
      OmapPhys omap{};
      std::memcpy(&omap, omap_block.data(), sizeof omap);
      printf("OMAP snap_count=%u most_recent_snap=%" PRIu64
             " snapshot_tree=%" PRIu64 " tree=%" PRIu64 "\n",
             omap.snap_count, omap.most_recent_snap, omap.snapshot_tree_oid,
             omap.tree_oid);
      for (const auto& s : snaps)
        printf("xid=%" PRIu64 "\tsblock=%" PRIu64 "\textentref=%" PRIu64
               "\tname=%s\n",
               s.xid, s.sblock_oid, s.extentref_tree_oid, s.name.c_str());
      return 0;
    }
    if (cmd == "tree") {
      ApplySnapshot(v);
      v.LoadTree();
      std::set<uint64_t> visited;
      PrintTree(v, kRootDirInode, "", visited);
      return 0;
    }
    if (cmd == "cat") {
      if (path.empty()) return Usage();
      ApplySnapshot(v);
      v.LoadTree();
      auto id = v.LookupPath(path);
      if (!id) {
        fprintf(stderr, "경로 없음: %s\n", path.c_str());
        return 2;
      }
#ifdef _WIN32
      _setmode(_fileno(stdout), _O_BINARY);  // 텍스트 모드는 \n마다 \r을 끼워 넣는다
#endif
      if (g_cat_len) {
        // 범위 읽기. 압축 파일이면 청크 단위로만 풀리므로 GB 급 파일에서 한 조각만
        // 꺼내는 데도 메모리가 청크 하나 몫이다 (마운트의 랜덤 read 와 같은 경로).
        constexpr uint64_t kStep = 1u << 20;
        std::vector<uint8_t> buf(static_cast<size_t>(std::min(*g_cat_len, kStep)));
        for (uint64_t done = 0; done < *g_cat_len;) {
          const size_t want =
              static_cast<size_t>(std::min<uint64_t>(buf.size(), *g_cat_len - done));
          const size_t got = v.ReadRange(*id, g_cat_offset + done, want, buf.data());
          if (!got) break;  // 파일 끝
          if (fwrite(buf.data(), 1, got, stdout) != got)
            throw std::runtime_error("stdout 쓰기 실패");
          done += got;
        }
        return 0;
      }
      v.ReadFile(*id, [](const uint8_t* p, size_t n) {
        if (fwrite(p, 1, n, stdout) != n) throw std::runtime_error("stdout 쓰기 실패");
      });
      return 0;
    }
    if (cmd == "sealinfo") {
      // 봉인 볼륨 진단: 앵커(루트 해시·루트 위치)를 찍고 **트리 전체를 해시 사슬로
      // 검증**한다. 검사(tests/sealed-volume-check.sh)가 이 출력으로 변조 실험을 한다 —
      // 여기 찍힌 root_paddr 의 바이트를 뒤집으면 순회가 해시 불일치로 죽어야 한다.
      printf("sealed=%s incompat=0x%" PRIx64 "\n", v.sealed() ? "yes" : "no",
             v.sb().incompat_features);
      if (!v.sealed()) return 0;
      printf("integrity_meta_oid=%" PRIu64 " fext_tree_oid=%" PRIu64 "\n",
             v.sb().integrity_meta_oid, v.sb().fext_tree_oid);
      OmapIndex vom(c, static_cast<int64_t>(v.sb().omap_oid));
      auto rp = vom.Resolve(v.sb().root_tree_oid, sb.o.xid);
      printf("root_oid=%" PRIu64 " root_paddr=%" PRId64 "\n",
             v.sb().root_tree_oid, rp ? *rp : -1);
      auto imp = vom.Resolve(v.sb().integrity_meta_oid, sb.o.xid);
      if (imp) {
        std::vector<uint8_t> im(c.block_size());
        c.ReadBlock(*imp, im.data());
        uint32_t ht, off;
        std::memcpy(&ht, im.data() + 40, 4);
        std::memcpy(&off, im.data() + 44, 4);
        printf("hash_type=%u root_hash=", ht);
        for (int i = 0; i < 32; i++) printf("%02x", im[off + i]);
        printf("\n");
      }
      // 전체 순회 = 전체 검증 (해시 사슬이 Load 마다 대조된다)
      ApplySnapshot(v);
      v.LoadTree();
      printf("verified=yes files=%" PRIu64 "\n", v.sb().num_files);
      return 0;
    }
    if (cmd == "sealverify") {
      // 봉인 볼륨의 **파일 데이터**를 전부 검증한다. sealinfo 가 메타데이터 트리의
      // 해시 사슬을 보는 것과 짝이다 — 데이터는 그 사슬 밖이고, fs-tree 의 FILE_INFO
      // 해시 레코드가 지킨다(형식은 types.h). 읽기 경로가 그 대조를 하므로 여기서는
      // 파일을 다 읽어 보면 된다: 하나라도 어긋나면 읽기가 던진다.
      if (!v.sealed()) {
        fprintf(stderr, "봉인 볼륨이 아닙니다\n");
        return 2;
      }
      const uint64_t limit = g_limit ? g_limit : UINT64_MAX;
      ApplySnapshot(v);
      v.LoadTree();
      uint64_t files = 0, bytes = 0, nohash = 0, empty = 0;
      for (const auto& [id, in] : v.inodes()) {
        if ((in.mode & 0xf000) != 0x8000) continue;  // 일반 파일만
        if (files >= limit) break;
        files++;
        if (in.size == 0) { empty++; continue; }
        if (v.DataHashStreamId(id) == 0) nohash++;
        v.ReadFile(id, [&](const uint8_t*, size_t n) { bytes += n; });
      }
      printf("sealverify: 파일 %" PRIu64 "개 · %.1f MiB 검증 · 빈 파일 %" PRIu64
             " · 해시 없는 파일(인라인 압축) %" PRIu64 "\n",
             files, bytes / 1048576.0, empty, nohash);
      return 0;
    }
    if (cmd == "firmlinks") {
      // Catalina 이후 시스템은 System 볼륨과 Data 볼륨을 한 컨테이너에 두고
      // **`/usr/share/firmlinks`** 한 장으로 이어 붙인다. 형식은 이 맥의 실제 파일을
      // 떠서 확정했다: 줄마다 `<시스템 절대경로>\t<데이터 상대경로>`.
      //
      // ⚠️ **합쳐서 보여 주지는 않는다.** macOS 자신도 그냥 마운트로는 안 합친다 —
      // System 볼륨을 붙여 firmlink 지점을 봐도 비어 있다(실측). 이어 붙이기는 부팅
      // 과정이 하는 일이라, 우리가 흉내 내면 채점할 오라클이 없다. 그래서 여기서는
      // **무엇이 어디로 이어지는지 읽어서 보여 주기만** 한다.
      ApplySnapshot(v);
      v.LoadTree();
      printf("role=0x%x %s\n", v.sb().role,
             (v.sb().role & kVolRoleSystem)   ? "(System)"
             : (v.sb().role & kVolRoleData)   ? "(Data)"
             : (v.sb().role & kVolRoleRecovery) ? "(Recovery)"
             : (v.sb().role & kVolRolePreboot)  ? "(Preboot)"
             : (v.sb().role & kVolRoleVm)       ? "(VM)"
                                                : "(없음)");
      auto id = v.LookupPath("/usr/share/firmlinks");
      if (!id) {
        printf("firmlinks 파일 없음\n");
        return 0;
      }
      std::string text;
      v.ReadFile(*id, [&text](const uint8_t* p, size_t n) {
        text.append(reinterpret_cast<const char*>(p), n);
      });
      size_t at = 0, lines = 0;
      while (at < text.size()) {
        size_t eol = text.find('\n', at);
        if (eol == std::string::npos) eol = text.size();
        const std::string line = text.substr(at, eol - at);
        at = eol + 1;
        if (line.empty()) continue;
        const size_t tab = line.find('\t');
        if (tab == std::string::npos) {
          fprintf(stderr, "firmlinks: 탭이 없는 줄 — %s\n", line.c_str());
          return 1;
        }
        printf("%s\t→\t%s\n", line.substr(0, tab).c_str(),
               line.substr(tab + 1).c_str());
        lines++;
      }
      printf("항목 %zu개\n", lines);
      return 0;
    }
    if (cmd == "xattrs") {
      if (path.empty()) return Usage();
      ApplySnapshot(v);
      v.LoadTree();
      auto id = v.LookupPath(path);
      if (!id) {
        fprintf(stderr, "경로 없음: %s\n", path.c_str());
        return 2;
      }
      // 3번째 칸은 저장 방식이다. 인라인/스트림의 경계는 macOS 와 정확히 같은
      // 자리여야 해서(넘으면 데이터 스트림) 검사가 이걸 대조한다.
      for (const auto& [name, size] : v.XattrList(*id)) {
        const auto place = v.XattrInfo(*id, name);
        printf("%s\t%" PRIu64 "\t%s\n", name.c_str(), size,
               (place && place->streamed) ? "stream" : "inline");
      }
      return 0;
    }

    if (cmd == "xattrget") {
      // 확장 속성 값을 stdout 으로 (기본 16진, --raw 면 바이트 그대로).
      // decmpfs·리소스 포크의 실제 바이트를 떠 보는 진단용.
      if (path.empty() || g_xattr_name.empty()) return Usage();
      ApplySnapshot(v);
      v.LoadTree();
      auto id = v.LookupPath(path);
      if (!id) {
        fprintf(stderr, "경로 없음: %s\n", path.c_str());
        return 2;
      }
      auto data = v.ReadXattrData(*id, g_xattr_name);
      if (!data) {
        fprintf(stderr, "확장 속성 없음: %s\n", g_xattr_name.c_str());
        return 2;
      }
      if (g_raw) {
#ifdef _WIN32
        _setmode(_fileno(stdout), _O_BINARY);  // 텍스트 모드는 \n마다 \r을 끼워 넣는다
#endif
        fwrite(data->data(), 1, data->size(), stdout);
      } else {
        printf("size=%zu\n", data->size());
        for (size_t i = 0; i < data->size(); i++) {
          if (i % 32 == 0) printf("%08zx  ", i);
          printf("%02x", (*data)[i]);
          if (i % 32 == 31 || i + 1 == data->size()) printf("\n");
          else if (i % 4 == 3) printf(" ");
        }
      }
      return 0;
    }
    return Usage();
  } catch (const std::exception& e) {
    fprintf(stderr, "apfsutil: %s\n", e.what());
    return 3;
  }
}
