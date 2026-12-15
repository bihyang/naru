// SPDX-License-Identifier: GPL-3.0-or-later
// WinFsp 런처(LocalSystem)로 실행될 때 받는 장치를 좁힌다.
#pragma once
#include <windows.h>
#include <winioctl.h>

#include <cctype>
#include <cstdlib>
#include <string>

inline bool RunningAsLocalSystem() {
  HANDLE token = nullptr;
  if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
  BYTE buf[256];
  DWORD len = 0;
  bool system = false;
  if (GetTokenInformation(token, TokenUser, buf, sizeof buf, &len)) {
    BYTE sid[SECURITY_MAX_SID_SIZE];
    DWORD sid_len = sizeof sid;
    if (CreateWellKnownSid(WinLocalSystemSid, nullptr, sid, &sid_len))
      system = EqualSid(reinterpret_cast<TOKEN_USER*>(buf)->User.Sid, sid) != FALSE;
  }
  CloseHandle(token);
  return system;
}

// "\\.\PhysicalDriveN" 이면 N, 아니면 -1.
inline int PhysicalDriveNumber(const std::string& path) {
  const std::string prefix = "\\\\.\\PhysicalDrive";
  if (path.size() <= prefix.size() || path.compare(0, prefix.size(), prefix) != 0) return -1;
  int n = 0;
  for (size_t i = prefix.size(); i < path.size(); ++i) {
    if (!std::isdigit(static_cast<unsigned char>(path[i])) || n > 999) return -1;
    n = n * 10 + (path[i] - '0');
  }
  return n;
}

// Windows 가 설치된 디스크 번호 (모르면 -1).
inline int SystemDiskNumber() {
  wchar_t win[MAX_PATH]{};
  if (!GetWindowsDirectoryW(win, MAX_PATH) || !win[0]) return -1;
  const wchar_t volume[] = {L'\\', L'\\', L'.', L'\\', win[0], L':', 0};
  HANDLE h = CreateFileW(volume, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
                         0, nullptr);
  if (h == INVALID_HANDLE_VALUE) return -1;
  STORAGE_DEVICE_NUMBER number{};
  DWORD got = 0;
  const bool ok = DeviceIoControl(h, IOCTL_STORAGE_GET_DEVICE_NUMBER, nullptr, 0, &number,
                                  sizeof number, &got, nullptr) != FALSE;
  CloseHandle(h);
  return ok ? static_cast<int>(number.DeviceNumber) : -1;
}

// 거부 사유, 허용이면 nullptr.
inline const char* RejectForLauncher(const std::string& device) {
  const int n = PhysicalDriveNumber(device);
  if (n < 0) return "물리 디스크(\\\\.\\PhysicalDriveN)만 열 수 있음";
  const int sys = SystemDiskNumber();
  if (sys < 0) return "Windows 시스템 디스크를 확인하지 못함";
  if (n == sys) return "Windows 시스템 디스크는 열 수 없음";
  return nullptr;
}
