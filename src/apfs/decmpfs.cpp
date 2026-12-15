#include "apfs/decmpfs.h"

#include <algorithm>
#include <bit>
#include <cstring>

namespace apfs {

namespace {
uint16_t Rd16(const uint8_t* p) {
  return static_cast<uint16_t>(p[0] | (p[1] << 8));
}
uint32_t Rd32(const uint8_t* p) {
  return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
         (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}
uint32_t Rd32be(const uint8_t* p) {
  return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
         (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
}
constexpr size_t kChunk = kDecmpfsChunk;  // decmpfs 청크 크기
}  // namespace

// ── LZVN ─────────────────────────────────────────────────────────────────────
// 옵코드 요약 (opc = 첫 바이트):
//   0xE0        lrg_l : 리터럴 L = src[1] + 16          (2 + L 바이트)
//   0xE1–0xEF   sml_l : 리터럴 L = opc & 0xF            (1 + L 바이트)
//   0xF0        lrg_m : 매치 M = src[1] + 16, 거리 재사용 (2 바이트)
//   0xF1–0xFF   sml_m : 매치 M = opc & 0xF, 거리 재사용   (1 바이트)
//   0xA0–0xBF   med_d : L=(opc>>3)&3, M=((opc&7)<<2|(b&3))+3, D=b>>2  (3 + L, b=16비트)
//   xxxxx111    lrg_d : L=opc>>6, M=((opc>>3)&7)+3, D=16비트          (3 + L)
//   xxxxx110    pre_d : L=opc>>6, M=((opc>>3)&7)+3, 거리 재사용        (1 + L)
//                       단 0x06=스트림 끝, 0x0E·0x16=nop (L=0 자리는 예약)
//   그 외        sml_d : L=opc>>6, M=((opc>>3)&7)+3, D=((opc&7)<<8)|src[1] (2 + L)
// 매치는 겹침 복사를 허용한다 (D < M 이면 런이 늘어난다).
bool LzvnDecode(const uint8_t* src, size_t n, uint8_t* dst, size_t cap,
                size_t* out_len) {
  size_t i = 0, o = 0;
  uint64_t dist = 0;  // 직전 매치 거리

  auto lit = [&](size_t L) -> bool {
    if (i + L > n || o + L > cap) return false;
    std::memcpy(dst + o, src + i, L);
    i += L;
    o += L;
    return true;
  };
  auto match = [&](size_t M) -> bool {
    if (dist == 0 || dist > o || o + M > cap) return false;
    for (size_t k = 0; k < M; k++, o++) dst[o] = dst[o - dist];
    return true;
  };

  while (i < n) {
    const uint8_t opc = src[i];

    if (opc == 0x06) break;                     // 스트림 끝
    if (opc == 0x0E || opc == 0x16) { i++; continue; }  // nop

    if ((opc & 0xF0) == 0xE0) {                 // 리터럴만
      size_t L;
      if (opc == 0xE0) {
        if (i + 2 > n) return false;
        L = src[i + 1] + 16u;
        i += 2;
      } else {
        L = opc & 0x0F;
        i += 1;
      }
      if (!lit(L)) return false;
      continue;                                  // 거리는 보존된다
    }

    if ((opc & 0xF0) == 0xF0) {                 // 매치만 (거리 재사용)
      size_t M;
      if (opc == 0xF0) {
        if (i + 2 > n) return false;
        M = src[i + 1] + 16u;
        i += 2;
      } else {
        M = opc & 0x0F;
        i += 1;
      }
      if (!match(M)) return false;
      continue;
    }

    size_t L, M;
    if ((opc & 0xE0) == 0xA0) {                 // med_d
      if (i + 3 > n) return false;
      const uint16_t b = Rd16(src + i + 1);
      L = (opc >> 3) & 0x3;
      M = static_cast<size_t>(((opc & 0x7) << 2) | (b & 0x3)) + 3;
      dist = b >> 2;
      i += 3;
    } else if ((opc & 0x7) == 0x7) {            // lrg_d
      if (i + 3 > n) return false;
      L = opc >> 6;
      M = static_cast<size_t>((opc >> 3) & 0x7) + 3;
      dist = Rd16(src + i + 1);
      i += 3;
    } else if ((opc & 0x7) == 0x6) {            // pre_d (거리 재사용)
      if (opc < 0x40) return false;             // 0x06·0x0E·0x16 외 L=0 자리는 미정의
      L = opc >> 6;
      M = static_cast<size_t>((opc >> 3) & 0x7) + 3;
      i += 1;
    } else {                                    // sml_d
      if (i + 2 > n) return false;
      L = opc >> 6;
      M = static_cast<size_t>((opc >> 3) & 0x7) + 3;
      dist = static_cast<uint64_t>((opc & 0x7) << 8) | src[i + 1];
      i += 2;
    }
    if (!lit(L)) return false;
    if (!match(M)) return false;
  }
  *out_len = o;
  return true;
}

// ── LZBITMAP (ZBM) ───────────────────────────────────────────────────────────
// 애플이 macOS 12 / iOS 15 에 넣은 자체 코덱. 스펙도 소스도 공개된 적이 없고 공개
// 구현이 하나도 없다(apfs-fuse 도 "closed source + 벡터 명령" 이라며 포기했다).
// 문법은 libcompression 의 `lzbitmap_decode` 를 역어셈블해 읽어냈고, 애플 인코더를
// 오라클 삼아 실측으로 확인했다. 근거·검증 기록은 docs/lzbitmap.md.
//
// 이름 그대로 **비트맵 코덱**이다. 출력을 8바이트 묶음으로 끊고 묶음마다 바이트 하나를
// 두는데, 그 비트 i 가 서 있으면 출력 i 번째 바이트는 리터럴(절1에서 순서대로)이고
// 서 있지 않으면 매치(현재 거리만큼 앞에서 복사)다. 매치 거리의 하한이 8인 이유가
// 여기 있다 — 묶음 안의 복사원이 전부 이미 확정된 바이트가 되어 8개를 한 번에 편다.
//
// 컨테이너
//   "ZBM" + 플래그1  (플래그: bit3 필수, bit0 → 블록 최대 32768, 아니면 16384)
//   블록 …  종결자(csize=6, rsize=0)
//   블록: csize(u24) rsize(u24) [본문]      csize 는 자기 헤더를 포함한 블록 전체
//   저장 블록: csize == rsize + 6, 뒤가 원문 그대로
//   압축 블록: csize ≥ 33, 헤더 뒤 절 경계 u24 셋 (전부 블록 시작 기준)
//     [15, s1) 절1 리터럴 · [s1, s2) 절2 거리 · [s2, s3) 절3 이스케이프 비트맵
//     [s3, csize-17) 제어 · [csize-17, csize) 꼬리 표 17바이트
//
// 제어는 **니블 스트림을 RLE 로 누른 것**이다. 먼저 바이트를 니블로 펴고(하위 먼저)
// 15 를 이스케이프로 삼아 편다: `V 15 L…` → V 를 4+ΣL 번 (L 이 15면 이어서 더한다).
// 펴고 나면 니블 하나가 8바이트 묶음 하나에 대응한다(묶음 수는 8의 배수로 올림).
//
// 니블 값의 뜻은 **블록마다 다르다**. 꼬리 17바이트에 10비트 항목 12개가 들어 있어
// 니블 3..14 를 (8비트 비트맵, 2비트 클래스)로 옮긴다(클래스 3은 불법). 니블 0·1·2 는
// 이스케이프로, 비트맵을 절3에서 한 바이트 가져오고 클래스는 니블 값 자신이다.
// 클래스는 **이 묶음이 쓸 거리 바이트 수**다: 0 = 직전 거리 유지(처음엔 8),
// 1 = 절2 에서 1바이트, 2 = 절2 에서 2바이트(LE).
bool LzbitmapDecode(const uint8_t* src, size_t n, uint8_t* dst, size_t cap,
                    size_t* out_len) {
  if (n < 4 || std::memcmp(src, "ZBM", 3) != 0) return false;
  const uint8_t flags = src[3];
  if (flags > 0x0F || !(flags & 0x08)) return false;
  const uint32_t kind = flags & 3;
  if (kind > 1) return false;  // 2·3 은 참조 디코더도 거부한다
  const uint32_t block_max = kind ? 32768u : 16384u;

  // 묶음 수는 (rsize+63)/8 을 8의 배수로 내림한 값 — 벡터 루프가 8묶음씩 돌기 때문에
  // 인코더가 뒤를 채워 둔다. 32768 기준 상한이 4096 이다.
  uint8_t groups[4096];
  uint8_t bitmap[16], klass[16];

  size_t off = 4, o = 0;
  for (;;) {
    if (off + 6 > n) return false;
    const uint8_t* b = src + off;
    const uint32_t csize = static_cast<uint32_t>(b[0] | (b[1] << 8) | (b[2] << 16));
    const uint32_t rsize = static_cast<uint32_t>(b[3] | (b[4] << 8) | (b[5] << 16));
    if (csize == 6 && rsize == 0) break;  // 종결자
    if (rsize == 0 || rsize > block_max) return false;
    if (csize < 6 || csize > rsize + 6 || csize > n - off) return false;
    if (rsize > cap - o) return false;

    if (csize == rsize + 6) {  // 저장(무압축) 블록
      std::memcpy(dst + o, b + 6, rsize);
      o += rsize;
      off += csize;
      continue;
    }
    if (csize < 33) return false;

    const uint32_t s1 = static_cast<uint32_t>(b[6] | (b[7] << 8) | (b[8] << 16));
    const uint32_t s2 = static_cast<uint32_t>(b[9] | (b[10] << 8) | (b[11] << 16));
    const uint32_t s3 = static_cast<uint32_t>(b[12] | (b[13] << 8) | (b[14] << 16));
    const uint32_t ctl_end = csize - 17;
    if (s1 < 15 || s2 < s1 || s3 < s2 || s3 > ctl_end) return false;

    // 꼬리 표: 10비트 12항목 → 니블 3..14
    const uint8_t* tail = b + ctl_end;
    bitmap[0] = bitmap[1] = bitmap[2] = 0;
    klass[0] = 0; klass[1] = 1; klass[2] = 2;
    for (uint32_t k = 0; k < 12; k++) {
      const uint32_t bit = 10 * k;
      const uint32_t v =
          static_cast<uint32_t>(tail[bit >> 3] | (tail[(bit >> 3) + 1] << 8)) >>
          (bit & 7);
      bitmap[3 + k] = static_cast<uint8_t>(v & 0xFF);
      klass[3 + k] = static_cast<uint8_t>((v >> 8) & 3);
      if (klass[3 + k] == 3) return false;
    }
    bitmap[15] = 0;
    klass[15] = 0;

    // 제어: 니블로 펴고 RLE 를 푼다
    const size_t ngroups = ((rsize + 63) >> 3) & ~static_cast<size_t>(7);
    if (ngroups > sizeof groups) return false;
    const uint8_t* ctl = b + s3;
    const size_t ctl_nib = static_cast<size_t>(ctl_end - s3) * 2;
    auto nib = [&](size_t i) -> uint8_t {
      return (i & 1) ? static_cast<uint8_t>(ctl[i >> 1] >> 4)
                     : static_cast<uint8_t>(ctl[i >> 1] & 0x0F);
    };
    size_t ci = 0, g = 0;
    while (g < ngroups) {
      if (ci >= ctl_nib) return false;
      const uint8_t v = nib(ci++);
      if (v != 15) {
        groups[g++] = v;
        continue;
      }
      if (g == 0) return false;  // 반복할 앞 니블이 없다
      const uint8_t rep = groups[g - 1];
      size_t add = 3;
      for (;;) {
        if (ci >= ctl_nib) return false;
        const uint8_t l = nib(ci++);
        add += l;
        if (l != 15 || g + add >= ngroups) break;
      }
      for (size_t k = 0; k < add && g < ngroups; k++) groups[g++] = rep;
    }

    // 묶음을 편다
    const uint8_t* lit = b + 15;
    const size_t lit_n = s1 - 15;
    const uint8_t* dists = b + s1;
    const size_t dist_n = s2 - s1;
    const uint8_t* esc = b + s2;
    const size_t esc_n = s3 - s2;
    size_t li = 0, di = 0, ei = 0, dist = 8;
    const size_t end = o + rsize;
    for (size_t i = 0; i < ngroups && o < end; i++) {
      const uint8_t code = groups[i];
      uint8_t mask;
      if (code < 3) {
        if (ei >= esc_n) return false;
        mask = esc[ei++];
      } else {
        mask = bitmap[code];
      }
      const uint8_t cls = klass[code];
      if (cls == 1) {
        if (di >= dist_n) return false;
        dist = dists[di++];
      } else if (cls == 2) {
        if (di + 2 > dist_n) return false;
        dist = static_cast<size_t>(dists[di]) | (static_cast<size_t>(dists[di + 1]) << 8);
        di += 2;
      }
      for (uint32_t k = 0; k < 8 && o < end; k++, o++) {
        if (mask & (1u << k)) {
          if (li >= lit_n) return false;
          dst[o] = lit[li++];
        } else {
          if (dist == 0 || dist > o) return false;
          dst[o] = dst[o - dist];
        }
      }
    }
    if (o != end) return false;
    off += csize;
  }
  *out_len = o;
  return true;
}

// ── DEFLATE (RFC 1951) ───────────────────────────────────────────────────────
// 고정/동적 허프만 + 저장 블록. 의존성 0 원칙이라 직접 구현했다.
namespace {

class BitReader {
 public:
  BitReader(const uint8_t* p, size_t n) : p_(p), n_(n) {}
  // 하위 비트부터 채워 나가는 DEFLATE 규약
  bool Bits(int count, uint32_t* out) {
    while (nbits_ < count) {
      if (pos_ >= n_) return false;
      acc_ |= static_cast<uint64_t>(p_[pos_++]) << nbits_;
      nbits_ += 8;
    }
    *out = static_cast<uint32_t>(acc_ & ((1u << count) - 1));
    acc_ >>= count;
    nbits_ -= count;
    return true;
  }
  void AlignByte() {
    const int drop = nbits_ & 7;
    acc_ >>= drop;
    nbits_ -= drop;
  }
  // 정렬된 상태에서 원시 바이트를 꺼낸다 (저장 블록용)
  bool Raw(uint8_t* dst, size_t len) {
    while (len > 0 && nbits_ >= 8) {
      *dst++ = static_cast<uint8_t>(acc_ & 0xFF);
      acc_ >>= 8;
      nbits_ -= 8;
      len--;
    }
    if (pos_ + len > n_) return false;
    std::memcpy(dst, p_ + pos_, len);
    pos_ += len;
    return true;
  }

 private:
  const uint8_t* p_;
  size_t n_, pos_ = 0;
  uint64_t acc_ = 0;
  int nbits_ = 0;
};

// 정준 허프만 복호기 (코드 길이 배열 → 심볼).
class Huffman {
 public:
  bool Build(const uint8_t* lengths, int n) {
    count_.assign(16, 0);
    symbol_.assign(n, 0);
    for (int i = 0; i < n; i++) count_[lengths[i]]++;
    count_[0] = 0;
    int left = 1;
    for (int len = 1; len <= 15; len++) {
      left <<= 1;
      left -= count_[len];
      if (left < 0) return false;  // 과다 지정
    }
    std::vector<int> offs(16, 0);
    for (int len = 1; len < 15; len++) offs[len + 1] = offs[len] + count_[len];
    for (int i = 0; i < n; i++)
      if (lengths[i]) symbol_[offs[lengths[i]]++] = i;
    return true;
  }
  bool Decode(BitReader& br, int* sym) const {
    int code = 0, first = 0, index = 0;
    for (int len = 1; len <= 15; len++) {
      uint32_t b;
      if (!br.Bits(1, &b)) return false;
      code |= static_cast<int>(b);
      const int cnt = count_[len];
      if (code - first < cnt) {
        *sym = symbol_[index + (code - first)];
        return true;
      }
      index += cnt;
      first = (first + cnt) << 1;
      code <<= 1;
    }
    return false;
  }

 private:
  std::vector<int> count_;
  std::vector<int> symbol_;
};

const uint16_t kLenBase[29] = {3,  4,  5,  6,  7,  8,  9,  10, 11,  13,
                               15, 17, 19, 23, 27, 31, 35, 43, 51,  59,
                               67, 83, 99, 115, 131, 163, 195, 227, 258};
const uint8_t kLenExtra[29] = {0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2,
                               2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0};
const uint16_t kDistBase[30] = {1,    2,    3,    4,    5,    7,     9,    13,
                                17,   25,   33,   49,   65,   97,    129,  193,
                                257,  385,  513,  769,  1025, 1537,  2049, 3073,
                                4097, 6145, 8193, 12289, 16385, 24577};
const uint8_t kDistExtra[30] = {0, 0, 0, 0, 1, 1, 2, 2,  3,  3,  4,  4,  5,  5,  6,
                                6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13};

}  // namespace

bool Inflate(const uint8_t* src, size_t src_len, uint8_t* dst, size_t cap,
             size_t* out_len) {
  // zlib 래퍼(RFC 1950)면 2바이트 헤더를 벗긴다: CMF 하위 4비트가 8(deflate)이고
  // (CMF<<8|FLG) 가 31의 배수. 아니면 raw deflate 로 본다.
  if (src_len >= 2 && (src[0] & 0x0F) == 8 &&
      ((static_cast<uint32_t>(src[0]) << 8) | src[1]) % 31 == 0) {
    src += 2;
    src_len -= 2;
  }
  BitReader br(src, src_len);
  size_t o = 0;
  for (;;) {
    uint32_t final_block, type;
    if (!br.Bits(1, &final_block)) return false;
    if (!br.Bits(2, &type)) return false;

    if (type == 0) {  // 저장(무압축) 블록
      br.AlignByte();
      uint8_t hdr[4];
      if (!br.Raw(hdr, 4)) return false;
      const uint16_t len = Rd16(hdr);
      if (static_cast<uint16_t>(~Rd16(hdr + 2)) != len) return false;
      if (o + len > cap) return false;
      if (!br.Raw(dst + o, len)) return false;
      o += len;
    } else if (type == 1 || type == 2) {
      Huffman lit, dist;
      if (type == 1) {  // 고정 허프만
        uint8_t ll[288], dl[30];
        for (int i = 0; i < 144; i++) ll[i] = 8;
        for (int i = 144; i < 256; i++) ll[i] = 9;
        for (int i = 256; i < 280; i++) ll[i] = 7;
        for (int i = 280; i < 288; i++) ll[i] = 8;
        for (int i = 0; i < 30; i++) dl[i] = 5;
        if (!lit.Build(ll, 288) || !dist.Build(dl, 30)) return false;
      } else {  // 동적 허프만
        uint32_t hlit, hdist, hclen;
        if (!br.Bits(5, &hlit) || !br.Bits(5, &hdist) || !br.Bits(4, &hclen))
          return false;
        const int nlit = static_cast<int>(hlit) + 257;
        const int ndist = static_cast<int>(hdist) + 1;
        const int ncode = static_cast<int>(hclen) + 4;
        // ⚠️ hlit·hdist 가 각각 5비트라 nlit 은 257~288, ndist 는 1~32 까지 나온다 —
        // 합이 320 인데 아래 `lens` 는 318 칸이라 그대로 두면 배열 밖에 쓴다
        // (`i + rep > nlit + ndist` 검사는 320 을 허용한다). RFC 1951 은 리터럴 286·
        // 287 과 거리 코드 30·31 이 "쓰이지 않는다" 고만 적고, zlib 은 그 조합을
        // 명시적으로 거부한다(`inflate.c`: nlen > 286 || ndist > 30 → "too many
        // length or distance symbols"). 같은 자리에서 같이 거부한다.
        if (nlit > 286 || ndist > 30) return false;
        static const int kOrder[19] = {16, 17, 18, 0, 8,  7, 9,  6, 10, 5,
                                       11, 4,  12, 3, 13, 2, 14, 1, 15};
        uint8_t clen[19] = {0};
        for (int i = 0; i < ncode; i++) {
          uint32_t b;
          if (!br.Bits(3, &b)) return false;
          clen[kOrder[i]] = static_cast<uint8_t>(b);
        }
        Huffman cl;
        if (!cl.Build(clen, 19)) return false;
        // 위 거부로 288+30 이면 충분하지만, 형식이 낼 수 있는 최대치(288+32)로 잡아
        // 둔다 — 상한은 매체가 아니라 **입력이 낼 수 있는 양**에 매여야 한다.
        uint8_t lens[288 + 32] = {0};
        int i = 0;
        while (i < nlit + ndist) {
          int sym;
          if (!cl.Decode(br, &sym)) return false;
          if (sym < 16) {
            lens[i++] = static_cast<uint8_t>(sym);
          } else {
            int rep;
            uint8_t val = 0;
            uint32_t b;
            if (sym == 16) {
              if (i == 0) return false;
              val = lens[i - 1];
              if (!br.Bits(2, &b)) return false;
              rep = 3 + static_cast<int>(b);
            } else if (sym == 17) {
              if (!br.Bits(3, &b)) return false;
              rep = 3 + static_cast<int>(b);
            } else {
              if (!br.Bits(7, &b)) return false;
              rep = 11 + static_cast<int>(b);
            }
            if (i + rep > nlit + ndist) return false;
            while (rep-- > 0) lens[i++] = val;
          }
        }
        if (!lit.Build(lens, nlit) || !dist.Build(lens + nlit, ndist)) return false;
      }

      for (;;) {
        int sym;
        if (!lit.Decode(br, &sym)) return false;
        if (sym < 256) {
          if (o >= cap) return false;
          dst[o++] = static_cast<uint8_t>(sym);
        } else if (sym == 256) {
          break;  // 블록 끝
        } else {
          sym -= 257;
          if (sym >= 29) return false;
          uint32_t e;
          if (!br.Bits(kLenExtra[sym], &e)) return false;
          const size_t length = kLenBase[sym] + e;
          int dsym;
          if (!dist.Decode(br, &dsym)) return false;
          if (dsym >= 30) return false;
          if (!br.Bits(kDistExtra[dsym], &e)) return false;
          const size_t d = kDistBase[dsym] + e;
          if (d > o || o + length > cap) return false;
          for (size_t k = 0; k < length; k++, o++) dst[o] = dst[o - d];
        }
      }
    } else {
      return false;  // 예약 타입
    }
    if (final_block) break;
  }
  *out_len = o;
  return true;
}

// ── decmpfs 컨테이너 ─────────────────────────────────────────────────────────

bool ParseDecmpfsHeader(const uint8_t* x, size_t len, DecmpfsHeader* out) {
  if (len < 16) return false;
  if (Rd32(x) != kDecmpfsMagic) return false;
  out->type = Rd32(x + 4);
  std::memcpy(&out->size, x + 8, 8);
  return true;
}

bool DecmpfsNeedsResourceFork(uint32_t t) {
  return t == 4 || t == 8 || t == 10 || t == 12 || t == 14;
}

namespace {

bool DecodeLzfseLzvnBlocks(const uint8_t* src, size_t n, uint8_t* dst,
                           size_t want, std::string* err);

// 청크 하나를 해제한다. 원시 마커(zlib·LZBITMAP 0xFF / LZVN 0x06)를 먼저 본다.
// LZBITMAP 도 0xFF 를 쓴다 — ZBM 스트림은 반드시 'Z'(0x5A)로 시작하니 헷갈릴 일이 없다.
// (실측: dyld 캐시의 안 눌리는 청크와 파일 꼬리 청크가 `ff` + 원문으로 들어 있다.
//  타입 13 인라인도 같다 — `0xFF`+원문을 우리가 지어 macOS 커널이 읽는 것을 확인했고,
//  타입 9 의 마커 `0xCC` 는 타입 13 에서 커널도 우리도 거부한다.)
bool DecodeChunk(uint32_t type, const uint8_t* src, size_t n, uint8_t* dst,
                 size_t want, std::string* err) {
  size_t got = 0;
  if (type == 10) {
    // 무압축 리소스 포크. **청크마다** 마커 0xCC + 원문이다 (타입 9 와 같은 마커).
    // 마커 없이 원문만 두면 커널이 안 읽는다 — 우리가 지은 파일로 확인했다.
    if (n < 1 || src[0] != 0xCC) {
      *err = "타입 10 청크에 0xCC 마커가 없음";
      return false;
    }
    if (n - 1 != want) {
      *err = "타입 10 청크 길이 불일치: " + std::to_string(n - 1) + " != " +
             std::to_string(want);
      return false;
    }
    std::memcpy(dst, src + 1, want);
    return true;
  }
  const bool zlib = (type == 3 || type == 4);
  const bool lzbitmap = (type == 13 || type == 14);
  const bool has_raw_marker = zlib || lzbitmap || type == 7 || type == 8;
  const uint8_t raw_marker = (zlib || lzbitmap) ? 0xFF : 0x06;
  if (has_raw_marker && n > 0 && src[0] == raw_marker) {  // 압축 안 된 채로 저장된 청크
    if (n - 1 != want) {
      *err = "원시 청크 길이 불일치";
      return false;
    }
    std::memcpy(dst, src + 1, want);
    return true;
  }
  bool ok;
  if (zlib) {
    ok = Inflate(src, n, dst, want, &got);
  } else if (type == 7 || type == 8) {
    ok = LzvnDecode(src, n, dst, want, &got);
  } else if (lzbitmap) {
    ok = LzbitmapDecode(src, n, dst, want, &got);
  } else if (type == 11 || type == 12) {
    // 리소스포크 청크도 인라인과 같은 LZFSE 블록 스트림이다.
    std::string sub;
    if (!DecodeLzfseLzvnBlocks(src, n, dst, want, &sub)) {
      *err = sub;
      return false;
    }
    return true;
  } else {
    *err = "미지원 압축 타입 " + std::to_string(type);
    return false;
  }
  if (!ok) {
    *err = "청크 해제 실패 (타입 " + std::to_string(type) + ")";
    return false;
  }
  if (got != want) {
    *err = "청크 크기 불일치: " + std::to_string(got) + " != " +
           std::to_string(want);
    return false;
  }
  return true;
}


// ── LZFSE 엔트로피 블록 (bvx2) ───────────────────────────────────────────────
// 형식은 macOS libcompression 을 인코더 오라클 삼아 실측으로 확정했다.
// 자세한 근거와 검증 방법은 docs/lzfse-bvx2.md 에 있다.
namespace {

constexpr int kLSym = 20, kMSym = 20, kDSym = 64, kLitSym = 256;
constexpr int kLSt = 64, kMSt = 64, kDSt = 256, kLitSt = 1024;

// 값 심볼의 추가 비트. base 는 base[i+1] = base[i] + (1<<extra[i]) 로 따라온다.
// 최댓값이 각각 315 / 2359 / 262139 로 알려진 상한과 일치한다.
const uint8_t kLExtra[kLSym] = {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0, 2,3,5,8};
const uint8_t kMExtra[kMSym] = {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0, 3,5,8,11};

struct FseSym { int8_t k; uint8_t sym; int16_t delta; };
struct FseVal { int8_t total_bits; int8_t value_bits; int16_t delta; int32_t vbase; };

// 뒤에서 앞으로 읽는 비트 스트림. 새 바이트를 아래에 넣고 기존 비트를 위로 민다.
class RevBits {
 public:
  RevBits(const uint8_t* base, size_t end, int pad)
      : p_(base), pos_(end) {
    Fill();
    if (pad > 0) Pull(pad);
  }
  uint32_t Pull(int k) {
    if (k <= 0) return 0;
    Fill();
    if (n_ < k) { bad_ = true; return 0; }
    n_ -= k;
    const uint32_t v = static_cast<uint32_t>((acc_ >> n_) & ((1ull << k) - 1));
    acc_ &= (1ull << n_) - 1;
    return v;
  }
  bool bad() const { return bad_; }

 private:
  void Fill() {
    while (n_ <= 56 && pos_ > 0) {
      acc_ = (acc_ << 8) | p_[--pos_];
      n_ += 8;
    }
  }
  const uint8_t* p_;
  size_t pos_;
  uint64_t acc_ = 0;
  int n_ = 0;
  bool bad_ = false;
};

int Log2Floor(uint32_t v) { return static_cast<int>(std::bit_width(v)) - 1; }

bool InitSymTable(int nstates, const uint16_t* freq, int nsym,
                  std::vector<FseSym>& t) {
  t.assign(nstates, FseSym{});
  int i = 0;
  for (int sym = 0; sym < nsym; sym++) {
    const int f = freq[sym];
    if (!f) continue;
    if (f > nstates || i > nstates - f) return false;
    const int k = Log2Floor(nstates) - Log2Floor(f);
    const int j0 = ((2 * nstates) >> k) - f;
    for (int j = 0; j < f; j++, i++) {
      t[i].sym = static_cast<uint8_t>(sym);
      if (j < j0) {
        t[i].k = static_cast<int8_t>(k);
        t[i].delta = static_cast<int16_t>(((f + j) << k) - nstates);
      } else {
        t[i].k = static_cast<int8_t>(k - 1);
        t[i].delta = static_cast<int16_t>((j - j0) << (k - 1));
      }
    }
  }
  return i == nstates;
}

bool InitValTable(int nstates, const uint16_t* freq, int nsym,
                  const uint8_t* extra, std::vector<FseVal>& t) {
  std::vector<int32_t> base(nsym);
  base[0] = 0;
  for (int i = 1; i < nsym; i++) base[i] = base[i - 1] + (1 << extra[i - 1]);
  t.assign(nstates, FseVal{});
  int i = 0;
  for (int sym = 0; sym < nsym; sym++) {
    const int f = freq[sym];
    if (!f) continue;
    if (f > nstates || i > nstates - f) return false;
    const int k = Log2Floor(nstates) - Log2Floor(f);
    const int j0 = ((2 * nstates) >> k) - f;
    for (int j = 0; j < f; j++, i++) {
      t[i].value_bits = static_cast<int8_t>(extra[sym]);
      t[i].vbase = base[sym];
      if (j < j0) {
        t[i].total_bits = static_cast<int8_t>(k + extra[sym]);
        t[i].delta = static_cast<int16_t>(((f + j) << k) - nstates);
      } else {
        t[i].total_bits = static_cast<int8_t>((k - 1) + extra[sym]);
        t[i].delta = static_cast<int16_t>((j - j0) << (k - 1));
      }
    }
  }
  return i == nstates;
}

// frequency table: 14비트를 엿보고 하위 5비트로 표를 찾는다 (LSB first).
bool ReadFreqTable(const uint8_t* p, size_t nbytes, uint16_t* out, int nsym) {
  static const uint8_t kNb[32] = {2,3,2,5,2,3,2,8,2,3,2,5,2,3,2,14,
                                  2,3,2,5,2,3,2,8,2,3,2,5,2,3,2,14};
  static const int8_t kVal[32] = {0,2,1,4,0,3,1,-1,0,2,1,5,0,3,1,-1,
                                  0,2,1,6,0,3,1,-1,0,2,1,7,0,3,1,-1};
  size_t bit = 0;
  const size_t limit = nbytes * 8;
  for (int i = 0; i < nsym; i++) {
    if (bit + 2 > limit) return false;
    uint32_t acc = 0;
    const size_t byte = bit >> 3;
    for (int b = 0; b < 4; b++)
      if (byte + b < nbytes) acc |= static_cast<uint32_t>(p[byte + b]) << (8 * b);
    const uint32_t bits = (acc >> (bit & 7)) & 0x3FFF;
    const uint32_t idx = bits & 31;
    const int nb = kNb[idx];
    int v;
    if (nb == 8) v = 8 + static_cast<int>((bits >> 4) & 0xF);
    else if (nb == 14) v = 24 + static_cast<int>((bits >> 4) & 0x3FF);
    else v = kVal[idx];
    if (v < 0) return false;
    out[i] = static_cast<uint16_t>(v);
    bit += nb;
    if (bit > limit) return false;
  }
  return true;
}

}  // namespace

// bvx2/bvx1 블록 하나를 푼다. src 는 블록 시작.
// 두 형식은 **같은 스트림에 헤더만 다르다**: bvx2 는 필드를 비트로 팩하고 빈도표를
// 가변 부호로 누른 것, bvx1 은 같은 것을 평문 구조체(772바이트 — 4정렬 패딩 포함,
// lzfse 레퍼런스 lzfse_compressed_block_header_v1)로 담은 것. bvx1 배치는 우리가
// bvx2 표본을 v1 로 재조립한 것을 **애플 디코더가 원문으로 풀어 줘서** 확정했다
// (2026-08-19). v1 의 literal_bits/lmd_bits 는 음수(int32, 팩값-7)로 적힌다.
// **매치는 앞 블록의 출력까지 거슬러 참조할 수 있으므로** 전체 출력 버퍼(dst)와 현재
// 위치(o0)를 받는다. 블록 안으로 제한하면 큰 파일(다중 블록)에서 매치가 깨진다.
static size_t DecodeLzfseBlock(const uint8_t* src, size_t n, uint8_t* dst,
                               size_t o0, size_t cap, size_t* produced,
                               std::string* err) {
  constexpr size_t kV1Header = 772;
  const bool is_v1 = n >= 4 && std::memcmp(src, "bvx1", 4) == 0;
  uint32_t n_raw, n_lit, lit_pay, n_match, lmd_pay, hsz;
  int lit_bits, lmd_bits;
  uint16_t lit_state[4], l_state, m_state, d_state;
  uint16_t freq[kLSym + kMSym + kDSym + kLitSym];
  if (is_v1) {
    if (n < kV1Header) { *err = "LZFSE bvx1 헤더가 잘림"; return 0; }
    n_raw = Rd32(src + 4);
    n_lit = Rd32(src + 12);
    n_match = Rd32(src + 16);
    lit_pay = Rd32(src + 20);
    lmd_pay = Rd32(src + 24);
    // 팩 표현(0..7)으로 되돌린다 — 아래 RevBits 가 그 표현을 쓴다.
    lit_bits = static_cast<int32_t>(Rd32(src + 28)) + 7;
    lmd_bits = static_cast<int32_t>(Rd32(src + 40)) + 7;
    hsz = kV1Header;
    for (int i = 0; i < 4; i++)
      std::memcpy(&lit_state[i], src + 32 + 2 * i, 2);
    std::memcpy(&l_state, src + 44, 2);
    std::memcpy(&m_state, src + 46, 2);
    std::memcpy(&d_state, src + 48, 2);
    std::memcpy(freq, src + 50, sizeof freq);  // 평문 u16 × 360 (l·m·d·literal)
    if (lit_bits < 0 || lit_bits > 15 || lmd_bits < 0 || lmd_bits > 15) {
      *err = "LZFSE bvx1 비트 필드가 범위 밖";
      return 0;
    }
  } else {
    if (n < 32) { *err = "LZFSE bvx2 헤더가 잘림"; return 0; }
    n_raw = Rd32(src + 4);
    uint64_t v0, v1, v2;
    std::memcpy(&v0, src + 8, 8);
    std::memcpy(&v1, src + 16, 8);
    std::memcpy(&v2, src + 24, 8);
    n_lit = static_cast<uint32_t>(v0 & 0xFFFFF);
    lit_pay = static_cast<uint32_t>((v0 >> 20) & 0xFFFFF);
    n_match = static_cast<uint32_t>((v0 >> 40) & 0xFFFFF);
    lit_bits = static_cast<int>((v0 >> 60) & 0xF);
    lmd_pay = static_cast<uint32_t>((v1 >> 40) & 0xFFFFF);
    lmd_bits = static_cast<int>((v1 >> 60) & 0xF);
    hsz = static_cast<uint32_t>(v2 & 0xFFFFFFFFu);
    for (int i = 0; i < 4; i++)
      lit_state[i] = static_cast<uint16_t>((v1 >> (10 * i)) & 0x3FF);
    l_state = static_cast<uint16_t>((v2 >> 32) & 0x3FF);
    m_state = static_cast<uint16_t>((v2 >> 42) & 0x3FF);
    d_state = static_cast<uint16_t>((v2 >> 52) & 0x3FF);
  }

  if (hsz < 32 || hsz > n || lit_pay > n - hsz || lmd_pay > n - hsz - lit_pay ||
      n_raw > cap - o0 || (n_lit & 3) != 0 || n_lit > (1u << 20) ||
      n_match > (1u << 20)) {
    *err = "LZFSE 블록 헤더 값이 범위 밖";
    return 0;
  }

  if (!is_v1 && !ReadFreqTable(src + 32, hsz - 32, freq,
                               kLSym + kMSym + kDSym + kLitSym)) {
    *err = "LZFSE 빈도표 해석 실패";
    return 0;
  }
  std::vector<FseSym> tlit;
  std::vector<FseVal> tl, tm, td;
  static uint8_t kDExtra[kDSym];
  for (int i = 0; i < kDSym; i++) kDExtra[i] = static_cast<uint8_t>(i / 4);
  if (!InitSymTable(kLitSt, freq + kLSym + kMSym + kDSym, kLitSym, tlit) ||
      !InitValTable(kLSt, freq, kLSym, kLExtra, tl) ||
      !InitValTable(kMSt, freq + kLSym, kMSym, kMExtra, tm) ||
      !InitValTable(kDSt, freq + kLSym + kMSym, kDSym, kDExtra, td)) {
    *err = "LZFSE FSE 테이블 구성 실패";
    return 0;
  }

  std::vector<uint8_t> lits(n_lit);
  {
    RevBits r(src, hsz + lit_pay, 7 - lit_bits);
    for (uint32_t i = 0; i < n_lit; i += 4)
      for (int s = 0; s < 4; s++) {
        if (lit_state[s] >= kLitSt) { *err = "LZFSE 리터럴 상태 범위 밖"; return 0; }
        const FseSym& e = tlit[lit_state[s]];
        lits[i + s] = e.sym;
        lit_state[s] = static_cast<uint16_t>(e.delta + r.Pull(e.k));
      }
    if (r.bad()) { *err = "LZFSE 리터럴 비트가 모자람"; return 0; }
  }

  RevBits r(src, hsz + lit_pay + lmd_pay, 7 - lmd_bits);
  size_t o = o0, li = 0;   // o 는 **전체 출력** 기준
  uint32_t dist = 0;
  for (uint32_t i = 0; i < n_match; i++) {
    if (l_state >= kLSt || m_state >= kMSt || d_state >= kDSt) {
      *err = "LZFSE LMD 상태 범위 밖";
      return 0;
    }
    const FseVal& el = tl[l_state];
    uint32_t b = r.Pull(el.total_bits);
    l_state = static_cast<uint16_t>(el.delta + (b >> el.value_bits));
    const uint32_t lv = el.vbase + (b & ((1u << el.value_bits) - 1));
    const FseVal& em = tm[m_state];
    b = r.Pull(em.total_bits);
    m_state = static_cast<uint16_t>(em.delta + (b >> em.value_bits));
    const uint32_t mv = em.vbase + (b & ((1u << em.value_bits) - 1));
    const FseVal& ed = td[d_state];
    b = r.Pull(ed.total_bits);
    d_state = static_cast<uint16_t>(ed.delta + (b >> ed.value_bits));
    const uint32_t dv = ed.vbase + (b & ((1u << ed.value_bits) - 1));
    if (dv) dist = dv;
    if (r.bad()) { *err = "LZFSE LMD 비트가 모자람"; return 0; }
    if (lv > n_lit - li || lv > n_raw - (o - o0)) { *err = "LZFSE 리터럴 초과"; return 0; }
    for (uint32_t k = 0; k < lv; k++) dst[o++] = lits[li++];
    if (!dist || dist > o || mv > n_raw - (o - o0)) { *err = "LZFSE 매치 범위 오류"; return 0; }
    for (uint32_t k = 0; k < mv; k++, o++) dst[o] = dst[o - dist];
  }
  // 남는 리터럴 꼬리. n_lit 는 4의 배수로 패딩되므로 n_raw 까지만 낸다.
  while (li < n_lit && o - o0 < n_raw) dst[o++] = lits[li++];
  if (o - o0 != n_raw) { *err = "LZFSE 블록 출력 크기 불일치"; return 0; }
  *produced = o - o0;
  return hsz + lit_pay + lmd_pay;
}

bool DecodeLzfseLzvnBlocks(const uint8_t* src, size_t n, uint8_t* dst,
                           size_t want, std::string* err) {
  size_t i = 0, o = 0;
  for (;;) {
    if (n - i < 4) break;
    if (std::memcmp(src + i, "bvx$", 4) == 0) {
      if (i + 4 != n || o != want) {
        *err = "LZFSE 스트림 끝의 크기/후행 데이터가 이상함";
        return false;
      }
      return true;
    }
    if (std::memcmp(src + i, "bvx2", 4) == 0) {
      size_t made = 0;
      const size_t used =
          DecodeLzfseBlock(src + i, n - i, dst, o, want, &made, err);
      if (!used) return false;
      i += used;
      o += made;
      continue;
    }
    if (std::memcmp(src + i, "bvx1", 4) == 0) {
      size_t made = 0;
      const size_t used = DecodeLzfseBlock(src + i, n - i, dst, o, want, &made, err);
      if (!used) return false;
      i += used;
      o += made;
      continue;
    }
    if (std::memcmp(src + i, "bvx-", 4) == 0) {
      if (n - i < 8) break;
      const size_t raw = Rd32(src + i + 4);
      // raw==0 인 빈 블록도 정상이다 (빈 파일이 'bvx-' 0 + 'bvx$' 로 인코딩된다).
      if (raw > n - i - 8 || raw > want - o) break;
      if (raw) std::memcpy(dst + o, src + i + 8, raw);
      i += 8 + raw;
      o += raw;
      continue;
    }
    if (std::memcmp(src + i, "bvxn", 4) == 0) {
      if (n - i < 12) break;
      const size_t raw = Rd32(src + i + 4);
      const size_t payload = Rd32(src + i + 8);
      if (payload > n - i - 12 || raw > want - o) break;
      if (!raw) { i += 12 + payload; continue; }
      size_t got = 0;
      if (!LzvnDecode(src + i + 12, payload, dst + o, raw, &got) || got != raw) {
        *err = "LZFSE bvxn 안의 LZVN 블록 해제 실패";
        return false;
      }
      i += 12 + payload;
      o += raw;
      continue;
    }
    *err = "LZFSE 스트림에 알 수 없는 블록이 있음";
    return false;
  }
  *err = "LZFSE 스트림 블록이 잘렸거나 끝(bvx$)이 없음";
  return false;
}

}  // namespace

bool LzfseDecode(const uint8_t* src, size_t src_len, uint8_t* dst,
                 size_t dst_cap, size_t* out_len) {
  std::string err;
  if (!DecodeLzfseLzvnBlocks(src, src_len, dst, dst_cap, &err)) return false;
  *out_len = dst_cap;
  return true;
}

bool DecmpfsDecompress(const std::vector<uint8_t>& xattr,
                       const std::vector<uint8_t>& rsrc,
                       std::vector<uint8_t>& out, std::string* err) {
  DecmpfsHeader h;
  if (!ParseDecmpfsHeader(xattr.data(), xattr.size(), &h)) {
    *err = "decmpfs 헤더가 아님";
    return false;
  }
  if (h.size > static_cast<uint64_t>(SIZE_MAX)) {
    *err = "decmpfs 선언 크기가 이 플랫폼의 주소 공간을 넘음";
    return false;
  }
  // 인라인은 청크 하나가 전부다 (형식 규칙 — macOS 커널이 65537 부터 거부하는 것을
  // 우리가 지은 파일로 확인했다). 이걸 안 막으면 macOS 가 못 읽는 파일을 우리만 읽어
  // 내용이 갈린다.
  if (!DecmpfsNeedsResourceFork(h.type) && h.size > kDecmpfsChunk) {
    *err = "인라인 압축 타입 " + std::to_string(h.type) + " 인데 선언 크기(" +
           std::to_string(h.size) + ")가 청크 하나를 넘음";
    return false;
  }
  // 가진 압축 입력이 최대로 부풀어도 못 미치는 크기를 선언했다면 거짓이다.
  // 통째로 펴는 경로라 이걸 안 막으면 비신뢰 값 하나로 거대한 할당을 시도하게 된다.
  // (작은 파일에서 상수항에 발목잡히지 않게 1MiB 는 늘 허용한다.)
  const uint64_t have = xattr.size() + rsrc.size();
  const uint64_t ceiling =
      have > UINT64_MAX / kMaxDecmpfsExpansion
          ? UINT64_MAX
          : std::max<uint64_t>(1ull << 20, have * kMaxDecmpfsExpansion);
  if (h.size > ceiling) {
    *err = "decmpfs 선언 크기(" + std::to_string(h.size) +
           ")를 압축 입력 " + std::to_string(have) + "바이트로는 낼 수 없음";
    return false;
  }
  if (h.type != 1 && h.type != 3 && h.type != 4 && h.type != 7 && h.type != 8 &&
      h.type != 9 && h.type != 10 && h.type != 11 && h.type != 12 &&
      h.type != 13 && h.type != 14) {
    *err = "미지원 압축 타입 " + std::to_string(h.type);
    return false;
  }
  out.assign(static_cast<size_t>(h.size), 0);
  if (h.size == 0 && h.type != 11) return true;

  // ── xattr 본문에 들어 있는 타입 (1·3·7·11): 청크 하나로 본다
  if (!DecmpfsNeedsResourceFork(h.type)) {
    const uint8_t* body = xattr.data() + 16;
    const size_t blen = xattr.size() - 16;
    if (h.type == 1) {  // 무압축
      if (blen < out.size()) {
        *err = "무압축(타입1) 본문이 모자람";
        return false;
      }
      std::memcpy(out.data(), body, out.size());
      return true;
    }
    if (h.type == 9) {
      // ⚠️타입 9 는 **LZBITMAP 이 아니라 "무압축(xattr)"** 이다. LZBITMAP 은 13(xattr)·
      // 14(리소스 포크)다 — 예전 주석이 9/10 을 LZBITMAP 이라 적었는데 틀렸다
      // (2026-08-19 정정, apfs-fuse 의 알고리즘 표와 실측으로 확인).
      // 본문은 **마커 1바이트 + 내용**이다. 마커는 0xCC 이고 zlib(0xFF)·LZVN(0x06) 과
      // 다르다. 이 맥(macOS 26) 전수 조사에서 타입 9 는 1,409개가 **전부** 0xCC 였고
      // 길이도 예외 없이 크기+1 이었다.
      if (blen < 1 || body[0] != 0xCC) {
        *err = "LZBITMAP(타입 9) 압축 페이로드는 미지원";
        return false;
      }
      if (blen - 1 != out.size()) {
        *err = "타입 9 원시 청크 길이 불일치";
        return false;
      }
      std::memcpy(out.data(), body + 1, out.size());
      return true;
    }
    if (h.type == 11)
      return DecodeLzfseLzvnBlocks(body, blen, out.data(), out.size(), err);
    return DecodeChunk(h.type, body, blen, out.data(), out.size(), err);
  }

  // ── 리소스 포크 타입
  const size_t nchunks = static_cast<size_t>((h.size + kChunk - 1) / kChunk);

  // uint32 오프셋 표 (타입 8·10·12·14 — 실측 확정)
  if (h.type == 8 || h.type == 10 || h.type == 12 || h.type == 14) {
    if (nchunks > (SIZE_MAX / 4) - 1) {
      *err = "청크 오프셋 표 크기 오버플로";
      return false;
    }
    const size_t tbl = (nchunks + 1) * 4;
    if (rsrc.size() < tbl) {
      *err = "리소스 포크가 오프셋 표보다 작음";
      return false;
    }
    std::vector<uint32_t> off(nchunks + 1);
    for (size_t i = 0; i <= nchunks; i++) off[i] = Rd32(rsrc.data() + i * 4);
    if (off[0] != tbl) {
      *err = "오프셋 표 시작값이 표 크기와 다름";
      return false;
    }
    for (size_t i = 0; i < nchunks; i++) {
      if (off[i] > off[i + 1] || off[i + 1] > rsrc.size()) {
        *err = "오프셋 표가 리소스 포크 범위를 벗어남";
        return false;
      }
      const size_t want =
          std::min<size_t>(kChunk, out.size() - i * kChunk);
      if (!DecodeChunk(h.type, rsrc.data() + off[i], off[i + 1] - off[i],
                       out.data() + i * kChunk, want, err))
        return false;
    }
    return true;
  }

  // 타입 4 (zlib): HFS 리소스 포크 헤더 + 블록 표.
  // 헤더 16바이트(빅엔디언): data_off, map_off, data_len, map_len.
  // data_off 위치에 uint32(BE) 길이가 오고, 그 다음이 블록 표:
  //   uint32(LE) 블록수, 이어서 블록수 × (uint32 off, uint32 len) — off 는 표 시작 기준.
  if (rsrc.size() < 16) {
    *err = "리소스 포크가 헤더보다 작음";
    return false;
  }
  const uint32_t data_off = Rd32be(rsrc.data());
  if (static_cast<size_t>(data_off) + 4 > rsrc.size()) {
    *err = "리소스 포크 data_off 가 범위 밖";
    return false;
  }
  const size_t tbl_start = static_cast<size_t>(data_off) + 4;
  if (tbl_start + 4 > rsrc.size()) {
    *err = "블록 표 시작이 범위 밖";
    return false;
  }
  const uint32_t nblk = Rd32(rsrc.data() + tbl_start);
  if (nblk != nchunks) {
    *err = "블록 수(" + std::to_string(nblk) + ")가 기대(" +
           std::to_string(nchunks) + ")와 다름";
    return false;
  }
  if (tbl_start > rsrc.size() - 4 ||
      static_cast<size_t>(nblk) > (rsrc.size() - tbl_start - 4) / 8) {
    *err = "블록 표가 범위 밖";
    return false;
  }
  for (size_t i = 0; i < nblk; i++) {
    const uint32_t boff = Rd32(rsrc.data() + tbl_start + 4 + i * 8);
    const uint32_t blen = Rd32(rsrc.data() + tbl_start + 8 + i * 8);
    if (boff > rsrc.size() - tbl_start) {
      *err = "블록 오프셋이 리소스 포크 범위를 벗어남";
      return false;
    }
    const size_t abs = tbl_start + boff;
    if (blen > rsrc.size() - abs) {
      *err = "블록이 리소스 포크 범위를 벗어남";
      return false;
    }
    const size_t want = std::min<size_t>(kChunk, out.size() - i * kChunk);
    if (!DecodeChunk(h.type, rsrc.data() + abs, blen, out.data() + i * kChunk,
                     want, err))
      return false;
  }
  return true;
}


// ── 청크 단위 읽기 ───────────────────────────────────────────────────────────
// 리소스 포크형은 원본을 64KB 로 끊어 각각 따로 압축하고, 어디 있는지는 표가 말한다.
// 그러니 **표에서 그 항목 하나만 짚으면** 파일이 3GB 든 30GB 든 메모리는 청크 하나
// 몫이다. 지도를 통째로 만들지 않는 것도 같은 이유다 — 적대적 선언 크기 하나로
// 수천만 항목짜리 벡터를 잡게 두지 않는다.
bool DecmpfsDecodeChunkAt(const std::vector<uint8_t>& xattr, uint64_t rsrc_size,
                          const DecmpfsRsrcReader& read, uint64_t chunk_index,
                          uint8_t* out, size_t* out_len, std::string* err) {
  DecmpfsHeader h;
  if (!ParseDecmpfsHeader(xattr.data(), xattr.size(), &h)) {
    *err = "decmpfs 헤더가 아님";
    return false;
  }
  if (!DecmpfsNeedsResourceFork(h.type)) {
    *err = "타입 " + std::to_string(h.type) + " 은 청크 단위로 풀 수 없다";
    return false;
  }
  if (h.size == 0) {
    *err = "빈 파일에는 청크가 없다";
    return false;
  }
  const uint64_t nchunks = (h.size + kChunk - 1) / kChunk;
  if (chunk_index >= nchunks) {
    *err = "청크 번호가 범위 밖";
    return false;
  }
  const size_t want = static_cast<size_t>(
      std::min<uint64_t>(kChunk, h.size - chunk_index * kChunk));

  uint64_t cstart = 0, clen = 0;
  uint8_t t[16];
  if (h.type == 4) {
    // HFS 리소스 포크 헤더(16바이트 BE) + 블록 표. 오프셋은 표 시작 기준 상대값.
    if (rsrc_size < 16 || !read(0, 16, t)) {
      *err = "리소스 포크 헤더를 못 읽음";
      return false;
    }
    const uint64_t tbl_start = static_cast<uint64_t>(Rd32be(t)) + 4;
    if (tbl_start > rsrc_size - 4) {
      *err = "블록 표 시작이 범위 밖";
      return false;
    }
    if (!read(tbl_start, 4, t)) {
      *err = "블록 수를 못 읽음";
      return false;
    }
    if (Rd32(t) != nchunks) {
      *err = "블록 수(" + std::to_string(Rd32(t)) + ")가 기대(" +
             std::to_string(nchunks) + ")와 다름";
      return false;
    }
    const uint64_t ent = tbl_start + 4 + chunk_index * 8;
    if (ent > rsrc_size - 8 || !read(ent, 8, t)) {
      *err = "블록 표 항목이 범위 밖";
      return false;
    }
    cstart = tbl_start + Rd32(t);
    clen = Rd32(t + 4);
  } else {
    // 타입 8·12·14: uint32 LE 오프셋 표, 청크 i = [off[i], off[i+1]), 절대값.
    if (nchunks > (UINT64_MAX / 4) - 1) {
      *err = "청크 오프셋 표 크기 오버플로";
      return false;
    }
    const uint64_t tbl = (nchunks + 1) * 4;
    if (rsrc_size < tbl || !read(chunk_index * 4, 8, t)) {
      *err = "오프셋 표를 못 읽음";
      return false;
    }
    const uint64_t a = Rd32(t), b = Rd32(t + 4);
    if (a < tbl || a > b || b > rsrc_size) {
      *err = "오프셋 표가 리소스 포크 범위를 벗어남";
      return false;
    }
    cstart = a;
    clen = b - a;
  }
  if (cstart > rsrc_size || clen > rsrc_size - cstart) {
    *err = "청크가 리소스 포크 범위를 벗어남";
    return false;
  }
  // 청크 하나는 커 봐야 원본 + 마커 몇 바이트다. 적대적 표에 끌려가 거대한 버퍼를
  // 잡지 않도록 넉넉하되 유한한 상한을 둔다.
  if (clen == 0 || clen > 2 * kChunk) {
    *err = "청크 길이가 이상함: " + std::to_string(clen);
    return false;
  }
  std::vector<uint8_t> cbuf(static_cast<size_t>(clen));
  if (!read(cstart, cbuf.size(), cbuf.data())) {
    *err = "청크를 못 읽음";
    return false;
  }
  if (!DecodeChunk(h.type, cbuf.data(), cbuf.size(), out, want, err))
    return false;
  *out_len = want;
  return true;
}

}  // namespace apfs
