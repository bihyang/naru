#pragma once
#include <cstdint>
#include <string>
#include <vector>

namespace apfs::uniname {

// APFS 파일명 정규화.
//
// **실측 확정**: 해시드 drec 볼륨에서 APFS는 이름을 **NFD(정준 분해)로 정규화한 뒤
// UTF-32 코드포인트로** crc32c 한다. macOS가 만든 두 파일로 대조해 확정했다 —
// `인사.txt`(NFC로 저장)도, `한글-자소.txt`(자모로 저장)도 **NFD 해시에서만** 맞았다.
// 저장되는 이름 바이트는 준 그대로이고, 해시만 정규형을 쓴다.
//
// 그래서 윈도우가 NFC로 보내도 디스크에 NFD로 저장돼 있으면 찾아야 한다.
//
// **대소문자 무시 볼륨은 소문자로 접은 뒤 NFD** 한다 — 순서가 중요하다. ASCII 만 접으면
// Ω→ω 가 안 돼 macOS 가 그 파일을 못 연다(실측). 접기도 전 유니코드 표를 쓴다.
//
// **지원 범위**: 전 유니코드. 한글은 계산식으로, 나머지는 `uniname_table.h`(파이썬
// unicodedata 로 생성)로 분해한다. 결합 부호가 여럿이면 결합 클래스로 정준 재배열까지 한다.
// 파이썬 unicodedata 와 413개 표본(무작위·경계) 전수 대조로 확인했다.

// UTF-8 → 코드포인트. 잘못된 바이트열은 그 바이트를 그대로 한 코드포인트로 둔다.
std::vector<uint32_t> ToCodepoints(const std::string& s);

// 한글 음절(U+AC00..U+D7A3)을 자모로 분해한다. 그 밖의 코드포인트는 그대로.
std::vector<uint32_t> ToNfd(const std::vector<uint32_t>& cps);

// 해시·비교용 정규형: NFD + (fold_case면 ASCII 소문자 접기).
std::vector<uint32_t> Normalize(const std::string& name, bool fold_case);

// 두 이름이 같은가 (정규화·대소문자 규칙 적용).
bool Equal(const std::string& a, const std::string& b, bool normalize,
           bool fold_case);

// 코드포인트 하나를 소문자로 (표에 없으면 그대로). HFS+ 카탈로그 키 비교가 쓴다.
uint32_t ToLowerOne(uint32_t cp);

// 파일명으로 성립하는가 (빈 이름·'/'·NUL 이 아닌가). 이제 해시는 전 유니코드를 다루므로
// 문자 종류로 막을 이유는 없다.
bool IsCreatable(const std::string& name);

}  // namespace apfs::uniname
