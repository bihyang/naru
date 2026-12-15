#pragma once
#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace apfs {

// **임의의 크기 상한은 없다.** 리소스 포크형(4·8·12·14)은 `DecmpfsDecodeChunkAt` 으로
// 청크 하나씩만 풀고(볼륨 읽기 경로가 그 길을 쓴다), 인라인 타입은 **형식 자체가
// 청크 하나(64KB)로 못박혀 있다** — 아래 kDecmpfsChunk 설명 참고. 그래서 통째로 펴는
// 자리에서도 한 번에 잡는 메모리가 64KB 를 넘지 않는다.

// decmpfs 청크 크기. 리소스 포크형은 원본을 이 단위로 끊어 각각 따로 압축하고,
// **인라인 타입(1·3·7·9·11·13)은 이 청크 하나가 전부다** — 원본이 이보다 크면 인라인으로
// 담을 수 없다. 실측으로 확정했다(2026-08-19): 우리가 지은 타입 13·타입 3 파일을 macOS
// 커널에게 읽히면 65536 까지는 원문 그대로 주고 65537 부터는 0바이트(오류)를 낸다.
// 야생 표본도 이 규칙 안에 있다 — 이 맥의 인라인 파일 1,336개가 전부 15바이트 이하.
constexpr size_t kDecmpfsChunk = 65536;

// ── decmpfs (macOS 투명 압축) 해제 ────────────────────────────────────────────
//
// 압축 파일은 inode 의 BSD 플래그에 UF_COMPRESSED 가 서고, 데이터스트림 대신
// **확장 속성**에 내용이 들어간다:
//   · `com.apple.decmpfs`     — 16바이트 헤더(+ 타입에 따라 압축 데이터 본문)
//   · `com.apple.ResourceFork`— 큰 파일의 압축 데이터 (64KB 청크로 쪼갬)
// 두 xattr 자체가 임베디드가 아니라 데이터 스트림으로 저장되는 경우가 흔하다
// (실측: 우리 코퍼스의 압축 파일 전부).
//
// 헤더(실측 확정): magic "fpmc" · uint32 type · uint64 uncompressed_size
//
// **타입(실측)**: 요즘 macOS 는 **LZVN(7·8)만 쓴다** — 시스템 압축 파일 3000개를
// 훑어 전부 타입 8이었다. zlib(3·4)은 옛 파일·옛 백업에서 나온다.
//   1  = 무압축, decmpfs xattr 안에 그대로
//   3  = zlib,  decmpfs xattr 안에   (첫 바이트 0xFF 면 뒤는 무압축 원시 데이터)
//   4  = zlib,  리소스 포크          (HFS 리소스 포크 헤더 + 블록 표)
//   7  = LZVN,  decmpfs xattr 안에   (첫 바이트 0x06 이면 뒤는 무압축 원시 데이터)
//   8  = LZVN,  리소스 포크          (uint32 오프셋 표)
//   10 = 무압축, 리소스 포크        (8과 같은 오프셋 표, 청크마다 마커 0xCC + 원문)
//   11 = LZFSE, decmpfs xattr 안에
//   12 = LZFSE, 리소스 포크          (8과 같은 오프셋 표)
//   13 = LZBITMAP, decmpfs xattr 안에
//   14 = LZBITMAP, 리소스 포크        (8과 같은 오프셋 표)
//
// **타입 10 형식은 2026-08-19 에 확정했다.** 야생 표본이 0개라 오라클을 지었다 —
// 실제 볼륨에 우리가 지은 파일을 놓고 macOS 커널이 읽어 주는지로 채점했다.
// 청크마다 `0xCC` + 원문이고(타입 9 와 같은 마커), 마커가 없으면 커널이 안 읽는다.
// ⚠️**9·10 은 LZBITMAP 이 아니라 무압축**이다(9=xattr, 10=리소스 포크). 예전 기록이
// 9/10 을 LZBITMAP 이라 적었는데 틀렸다 — LZBITMAP 은 13·14 다 (2026-08-19 정정).
// 이 맥(macOS 26) 실측 분포: 타입 3=8, 4=1,470, 8=135,843, 9=1,409, 14=236.
//
// **리소스 포크 오프셋 표(타입 8·12, 실측 확정)**: `uint32 off[n+1]`, n = 64KB 청크 수,
// off[0] == (n+1)*4, 오프셋은 리소스 포크 시작 기준 절대값, 청크 i = [off[i], off[i+1]).
// 마지막 off 는 리소스 포크 전체 크기와 같다. (edge.bin 65537바이트 = 2청크에서
// [12, 510, 512] 로 확인했고, 청크1 = `06 5a` 가 원시 마커 규약을 확정해 줬다.)
//
// **안전 규약**: 해제 결과가 헤더가 선언한 크기와 **정확히** 같지 않으면 실패시킨다.
// 디코더가 틀렸을 때 조용히 잘못된 내용을 내주느니 못 읽는 편이 낫다.

constexpr uint32_t kDecmpfsMagic = 0x636d7066;  // "fpmc" (LE로 읽었을 때)

struct DecmpfsHeader {
  uint32_t type = 0;
  uint64_t size = 0;   // 원본 바이트 수
};

// decmpfs xattr 앞 16바이트를 해석한다. 매직이 안 맞으면 false.
bool ParseDecmpfsHeader(const uint8_t* xattr, size_t len, DecmpfsHeader* out);

// 이 타입이 리소스 포크를 필요로 하는가 (4·8·10·12·14).
bool DecmpfsNeedsResourceFork(uint32_t type);

// 리소스 포크의 임의 구간을 읽어 주는 콜백. 성공하면 true.
// 통째로 넘기지 않는 이유는 하나다 — GB 급 파일을 메모리에 올리지 않으려는 것.
using DecmpfsRsrcReader =
    std::function<bool(uint64_t off, size_t len, uint8_t* out)>;

// 리소스 포크형(4·8·12·14) 압축 파일의 **청크 하나**만 푼다.
// 청크 지도(오프셋 표/블록 표)에서 그 항목만 짚어 읽으므로 파일이 아무리 커도
// 메모리는 청크 하나 몫이다. `out` 은 kDecmpfsChunk 바이트 이상, 실제 길이는 out_len.
// 인라인 타입에는 쓸 수 없다(청크 개념이 없다 — DecmpfsDecompress 를 쓸 것).
bool DecmpfsDecodeChunkAt(const std::vector<uint8_t>& xattr, uint64_t rsrc_size,
                          const DecmpfsRsrcReader& read, uint64_t chunk_index,
                          uint8_t* out, size_t* out_len, std::string* err);

// 우리가 쓰는 코덱이 압축 입력 1바이트로 낼 수 있는 최대 바이트 수의 상한.
// 실측 근거: DEFLATE 1032:1 · LZVN 271:1(2바이트 lrg_m → 271바이트) ·
// LZFSE 약 1570:1(최대 매치 2359, 토큰 최소 ~12비트) · LZBITMAP 993:1(블록 최소
// 33바이트 → 32768). 4096 은 그 전부를 여유 있게 덮는다. 선언 크기가 이보다 크면
// **어떤 입력으로도 낼 수 없는 값**이라 거짓이다.
constexpr uint64_t kMaxDecmpfsExpansion = 4096;

// 전체 해제. rsrc 는 리소스 포크가 필요 없는 타입이면 비워도 된다.
// 실패하면 false 와 함께 err 에 이유를 담는다 (부분 결과는 신뢰하지 말 것).
// 선언 크기는 **가진 압축 입력 × kMaxDecmpfsExpansion** 을 넘을 수 없다 — 비신뢰 값
// 하나로 거대한 할당을 시도하지 않으려는 것이고, 실제 파일은 여기 안 걸린다.
bool DecmpfsDecompress(const std::vector<uint8_t>& xattr,
                       const std::vector<uint8_t>& rsrc,
                       std::vector<uint8_t>& out, std::string* err);

// ── 코덱 (단독 테스트 가능하게 노출) ──────────────────────────────────────────
// 전부 "정확히 expect_len 바이트를 낸다"를 성공 조건으로 삼는다.

// LZVN 스트림 해제. Apple LZFSE 참조 구현(Apache-2.0)이 정의하는 옵코드 체계를
// 스펙으로 삼아 새로 작성했다 (코드 이식이 아니다).
bool LzvnDecode(const uint8_t* src, size_t src_len, uint8_t* dst, size_t dst_cap,
                size_t* out_len);

// LZFSE 블록 스트림 해제 (bvx1·bvx2·bvxn·bvx- 를 'bvx$' 까지). **정확히 dst_cap
// 바이트를 낸다** — 스트림이 블록마다 원본 길이를 말하므로 총량이 어긋나면 실패다.
// 인라인 decmpfs 는 청크 하나(64KB)까지라, 그보다 긴 LZFSE 벡터를 단독으로 채점하려면
// 이 문이 필요하다(예전엔 타입 11 헤더를 껍데기로 씌워 돌렸는데 그건 형식 위반이다).
bool LzfseDecode(const uint8_t* src, size_t src_len, uint8_t* dst, size_t dst_cap,
                 size_t* out_len);

// LZBITMAP(ZBM) 스트림 해제. 애플이 공개한 적 없는 자체 코덱이라 libcompression 의
// `lzbitmap_decode` 를 역어셈블해 문법을 읽어냈다 (코드 이식이 아니다).
// 형식과 검증 기록은 docs/lzbitmap.md.
bool LzbitmapDecode(const uint8_t* src, size_t src_len, uint8_t* dst, size_t dst_cap,
                    size_t* out_len);

// raw DEFLATE (RFC 1951) 해제. zlib 래퍼(RFC 1950)가 붙어 있으면 벗겨 준다.
bool Inflate(const uint8_t* src, size_t src_len, uint8_t* dst, size_t dst_cap,
             size_t* out_len);

}  // namespace apfs
