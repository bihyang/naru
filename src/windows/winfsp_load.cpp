// SPDX-License-Identifier: GPL-3.0-or-later
// winfsp-x64.dll 은 WinFsp 설치 폴더에 있어 PATH 에 없다. 지연 로드로 링크해 두고,
// 첫 호출 전에 WinFsp 가 레지스트리에 기록한 설치 경로에서 DLL 을 미리 올린다.
// (WinFsp 의 FspLoad 와 같은 방식)
#include <cstdio>
#include <cstdlib>
#include <string>
#include <windows.h>

namespace {
bool LoadWinFsp() {
  if (GetModuleHandleW(L"winfsp-x64.dll")) return true;
  wchar_t dir[MAX_PATH]{};
  DWORD size = sizeof dir;
  if (RegGetValueW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\WOW6432Node\\WinFsp", L"InstallDir",
                   RRF_RT_REG_SZ, nullptr, dir, &size) != ERROR_SUCCESS)
    return LoadLibraryW(L"winfsp-x64.dll") != nullptr;
  std::wstring path(dir);
  if (!path.empty() && path.back() != L'\\') path += L'\\';
  path += L"bin\\winfsp-x64.dll";
  return LoadLibraryW(path.c_str()) != nullptr;
}

struct WinFspLoader {
  WinFspLoader() {
    if (!LoadWinFsp()) {
      std::fprintf(stderr,
                   "naru-mount: WinFsp를 찾지 못했습니다. https://winfsp.dev 에서 설치하세요.\n");
      std::exit(3);
    }
  }
} loader;
}  // namespace
