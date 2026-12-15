// ng_clock.h — 쓰기 경로가 "지금 몇 시인가"를 묻는 단 한 곳.
//
// 왜 한 곳으로 모으는가. 윈도우에는 `fsck_apfs` 가 없어서 윈도우가 쓴 것을 윈도우가
// 채점할 수단이 없었다. 그런데 우리 작성기에서 실제로 비결정적인 값은 **타임스탬프
// 하나뿐**이다 — UUID 는 이미 고정 상수이고(`format.cpp`), 나머지는 전부 입력의 함수다.
// 33MB 이미지를 두 번 만들어 대조하면 8192블록 중 2블록·76바이트만 달랐고 그 전부가
// 나노초 시각과 거기 딸린 Fletcher 체크섬이었다.
//
// 그래서 시계만 고정하면 같은 작업이 **비트 단위로 같은 이미지**를 만든다. 그러면
// 맥이 애플 오라클(`fsck_apfs` · 네이티브 마운트)로 통과시킨 이미지를 윈도우가 그대로
// 재현했는지 sha256 하나로 물을 수 있다. 판정자는 여전히 애플이고 윈도우는 동일성만
// 증명한다 — 자기 채점이 아니다. `tools/win-golden.sh` 와 `tools/win-grade.ps1` 참고.
//
// `NG_FIXED_TIME` = 유닉스 에폭 기준 초. 없거나 형식이 틀리면 진짜 시계를 쓴다(평소 동작).
// 표준 이름 `SOURCE_DATE_EPOCH` 를 일부러 안 쓴다 — 그건 재현 빌드용으로 셸에 이미 떠
// 있는 경우가 있어서, 실디스크에 쓰는 사용자의 mtime 을 조용히 과거로 바꿀 수 있다.
#ifndef NG_CLOCK_H_
#define NG_CLOCK_H_

#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <cstring>

namespace ng {

// NG_FIXED_TIME 이 유효하면 그 초, 아니면 -1. 프로세스당 한 번만 읽는다.
inline int64_t FixedTimeSeconds() {
  static const int64_t cached = []() -> int64_t {
    const char* text = std::getenv("NG_FIXED_TIME");
    if (text == nullptr || *text == '\0') return -1;
    // 부호·공백·소수점·접미사를 전부 거부한다. 조용히 0으로 읽히면 재현이 아니라
    // "1970년으로 고정" 이 되고, 그건 채점 결과를 거짓으로 만든다.
    for (const char* p = text; *p != '\0'; ++p)
      if (*p < '0' || *p > '9') return -1;
    if (std::strlen(text) > 11) return -1;  // 나노초로 올려도 64비트를 안 넘는 범위
    return static_cast<int64_t>(std::strtoll(text, nullptr, 10));
  }();
  return cached;
}

// 유닉스 에폭 기준 나노초 (APFS 타임스탬프의 단위).
inline uint64_t NowNanos() {
  const int64_t fixed = FixedTimeSeconds();
  if (fixed >= 0) return static_cast<uint64_t>(fixed) * 1000000000ull;
  return static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::nanoseconds>(
          std::chrono::system_clock::now().time_since_epoch()).count());
}

// 유닉스 에폭 기준 초. HFS+ 는 여기에 2082844800 을 더해 1904 기준으로 쓴다.
inline uint64_t NowSeconds() {
  const int64_t fixed = FixedTimeSeconds();
  if (fixed >= 0) return static_cast<uint64_t>(fixed);
  return static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::seconds>(
          std::chrono::system_clock::now().time_since_epoch()).count());
}

}  // namespace ng

#endif  // NG_CLOCK_H_
