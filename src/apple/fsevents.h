#pragma once

#include <cerrno>
#include <string>
#include <string_view>
#include <system_error>

namespace apple::fsevents {

// Apple documents .fseventsd as private, changeable data and provides no
// supported API for a non-macOS filesystem implementation to append it.  The
// only documented on-disk control is an empty .fseventsd/no_log file, which
// disables persistent logging for that volume.
enum class NoLogState {
  kMissing,
  kNotRegular,
  kLinked,
  kNotEmpty,
  kEmptyRegular
};

inline bool IsReservedPath(std::string_view path) {
  constexpr std::string_view root = "/.fseventsd";
  if (path.size() < root.size()) return false;
  for (size_t i = 0; i < root.size(); ++i) {
    const unsigned char c = static_cast<unsigned char>(path[i]);
    const char folded = c >= 'A' && c <= 'Z' ? static_cast<char>(c + 32)
                                             : static_cast<char>(c);
    if (folded != root[i]) return false;
  }
  return path.size() == root.size() || path[root.size()] == '/';
}

// External-writer crash ordering is deliberately binary:
//   * refusal happens before any filesystem transaction starts; or
//   * an existing empty no_log marker makes the filesystem transaction the
//     only durable side effect, so there is no independently ordered event log.
// Never replace this with guessed direct log writes.
inline void RequireExternalMutationSafe(NoLogState state) {
  if (state == NoLogState::kEmptyRegular) return;

  std::string detail;
  switch (state) {
    case NoLogState::kMissing:
      detail = ".fseventsd/no_log가 없음";
      break;
    case NoLogState::kNotRegular:
      detail = ".fseventsd/no_log가 일반 파일이 아님";
      break;
    case NoLogState::kLinked:
      detail = ".fseventsd/no_log에 다른 이름이 연결되어 있음";
      break;
    case NoLogState::kNotEmpty:
      detail = ".fseventsd/no_log가 비어 있지 않음";
      break;
    case NoLogState::kEmptyRegular:
      break;
  }
  throw std::system_error(
      ENOTSUP, std::generic_category(),
      "외부 쓰기 거부: " + detail +
          "; Apple의 비공개 FSEvents 로그를 안전하게 갱신할 계약이 없음");
}

}  // namespace apple::fsevents
