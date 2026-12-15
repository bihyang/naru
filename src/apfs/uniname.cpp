#include "apfs/uniname.h"

#include <algorithm>

#include "apfs/uniname_table.h"

namespace apfs::uniname {

namespace {

// 한글 음절 분해 상수 (유니코드 표준 3.12 — 표가 아니라 계산식이다)
constexpr uint32_t kSBase = 0xAC00, kLBase = 0x1100, kVBase = 0x1161,
                   kTBase = 0x11A7;
constexpr uint32_t kTCount = 28, kNCount = 588, kSCount = 11172;

bool IsHangulSyllable(uint32_t c) { return c >= kSBase && c < kSBase + kSCount; }
// 표에서 정준 분해를 찾는다 (없으면 nullptr). 표는 코드포인트 오름차순.
const DecompEntry* FindDecomp(uint32_t c) {
  int lo = 0, hi = kDecompCount - 1;
  while (lo <= hi) {
    const int mid = (lo + hi) / 2;
    if (kDecomp[mid].cp == c) return &kDecomp[mid];
    if (kDecomp[mid].cp < c) lo = mid + 1; else hi = mid - 1;
  }
  return nullptr;
}

// 소문자 매핑 (없으면 nullptr)
const LowerEntry* FindLower(uint32_t c) {
  int lo = 0, hi = kLowerCount - 1;
  while (lo <= hi) {
    const int mid = (lo + hi) / 2;
    if (kLower[mid].cp == c) return &kLower[mid];
    if (kLower[mid].cp < c) lo = mid + 1; else hi = mid - 1;
  }
  return nullptr;
}

// 정준 결합 클래스 (0 = 기본 문자)
uint32_t CombClass(uint32_t c) {
  int lo = 0, hi = kCombCount - 1;
  while (lo <= hi) {
    const int mid = (lo + hi) / 2;
    if (kComb[mid].cp == c) return kComb[mid].cls;
    if (kComb[mid].cp < c) lo = mid + 1; else hi = mid - 1;
  }
  return 0;
}

}  // namespace

std::vector<uint32_t> ToCodepoints(const std::string& s) {
  std::vector<uint32_t> out;
  const unsigned char* p = reinterpret_cast<const unsigned char*>(s.data());
  const size_t n = s.size();
  for (size_t i = 0; i < n;) {
    const unsigned char c = p[i];
    uint32_t cp;
    size_t len;
    if (c < 0x80) { cp = c; len = 1; }
    else if ((c & 0xE0) == 0xC0) { cp = c & 0x1F; len = 2; }
    else if ((c & 0xF0) == 0xE0) { cp = c & 0x0F; len = 3; }
    else if ((c & 0xF8) == 0xF0) { cp = c & 0x07; len = 4; }
    else { out.push_back(c); i++; continue; }  // 잘못된 선행 바이트
    if (i + len > n) { out.push_back(c); i++; continue; }
    bool ok = true;
    for (size_t k = 1; k < len; k++) {
      if ((p[i + k] & 0xC0) != 0x80) { ok = false; break; }
      cp = (cp << 6) | (p[i + k] & 0x3F);
    }
    if (!ok) { out.push_back(c); i++; continue; }
    out.push_back(cp);
    i += len;
  }
  return out;
}

std::vector<uint32_t> ToNfd(const std::vector<uint32_t>& cps) {
  std::vector<uint32_t> out;
  out.reserve(cps.size() + cps.size() / 2);
  for (uint32_t c : cps) {
    if (IsHangulSyllable(c)) {  // 한글은 표가 아니라 계산식
      const uint32_t s = c - kSBase;
      out.push_back(kLBase + s / kNCount);              // 초성
      out.push_back(kVBase + (s % kNCount) / kTCount);  // 중성
      const uint32_t t = s % kTCount;
      if (t != 0) out.push_back(kTBase + t);            // 종성 (없으면 생략)
      continue;
    }
    if (const DecompEntry* e = FindDecomp(c)) {
      for (uint32_t i = 0; i < e->len; i++) out.push_back(e->to[i]);
      continue;
    }
    out.push_back(c);
  }
  // 정준 순서 재배열: 결합 문자들이 연속으로 붙으면 클래스 오름차순으로 안정 정렬한다.
  // (é + ̣ 처럼 결합 부호가 둘 이상일 때만 실제로 자리가 바뀐다)
  for (size_t i = 0; i + 1 < out.size(); i++) {
    if (CombClass(out[i]) == 0) continue;
    size_t j = i;
    while (j + 1 < out.size() && CombClass(out[j + 1]) != 0) j++;
    std::stable_sort(out.begin() + i, out.begin() + j + 1,
                     [](uint32_t a, uint32_t b) { return CombClass(a) < CombClass(b); });
    i = j;
  }
  return out;
}

uint32_t ToLowerOne(uint32_t cp) {
  if (cp >= 'A' && cp <= 'Z') return cp - 'A' + 'a';
  const LowerEntry* e = FindLower(cp);
  // 여러 코드포인트로 풀리는 접기(ß→ss 같은)는 한 단위 비교에 못 쓰므로 그대로 둔다.
  return (e && e->len == 1) ? e->to[0] : cp;
}

std::vector<uint32_t> Normalize(const std::string& name, bool fold_case) {
  // **순서가 중요하다: 소문자로 접은 뒤 NFD.** macOS 가 만든 Greek/Latin 이름의 drec
  // 키로 확정했다 (ASCII 만 접으면 Ω→ω 가 안 돼 macOS 가 파일을 못 연다 — 실측).
  auto cps = ToCodepoints(name);
  if (fold_case) {
    std::vector<uint32_t> folded;
    folded.reserve(cps.size());
    for (uint32_t c : cps) {
      if (const LowerEntry* e = FindLower(c)) {
        for (uint32_t i = 0; i < e->len; i++) folded.push_back(e->to[i]);
      } else {
        folded.push_back(c);
      }
    }
    cps.swap(folded);
  }
  return ToNfd(cps);
}

bool Equal(const std::string& a, const std::string& b, bool normalize,
           bool fold_case) {
  if (a == b) return true;                    // 흔한 경우를 먼저
  if (!normalize && !fold_case) return false;
  if (!normalize) {
    // 정규화 없이 대소문자만
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); i++) {
      char x = a[i], y = b[i];
      if (x >= 'A' && x <= 'Z') x = static_cast<char>(x - 'A' + 'a');
      if (y >= 'A' && y <= 'Z') y = static_cast<char>(y - 'A' + 'a');
      if (x != y) return false;
    }
    return true;
  }
  return Normalize(a, fold_case) == Normalize(b, fold_case);
}

bool IsCreatable(const std::string& name) {
  // 이제 전 유니코드 정준 분해표가 있으므로 원칙적으로 다 만들 수 있다.
  // 남는 조건은 파일명으로서 성립하는가뿐: 빈 이름·'/'·NUL 은 안 된다.
  if (name.empty()) return false;
  for (uint32_t c : ToCodepoints(name))
    if (c == 0 || c == '/') return false;
  return true;
}

}  // namespace apfs::uniname
