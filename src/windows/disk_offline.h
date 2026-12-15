// SPDX-License-Identifier: GPL-3.0-or-later
// 쓰기 마운트 동안 Windows 가 같은 디스크를 건드리지 않게, 물리 디스크를 임시로
// 오프라인으로 돌린다. Persist=FALSE 라서 재부팅하거나 다시 꽂으면 저절로 풀린다.
// 핸들은 속성만 바꾸고 바로 닫는다 — 들고 있으면 엔진의 쓰기 열기와 공유 위반이 난다.
#pragma once
#include <windows.h>
#include <winioctl.h>

#include <string>

class TemporaryOffline {
 public:
  // 이미 오프라인이거나 오프라인으로 만들었으면 true.
  bool Take(const std::string& device) {
    HANDLE h = Open(device);
    if (h == INVALID_HANDLE_VALUE) return false;
    GET_DISK_ATTRIBUTES get{sizeof get};
    DWORD ret = 0;
    bool ok = DeviceIoControl(h, IOCTL_DISK_GET_DISK_ATTRIBUTES, nullptr, 0, &get, sizeof get,
                              &ret, nullptr) != FALSE;
    if (ok && !(get.Attributes & DISK_ATTRIBUTE_OFFLINE)) {
      ok = Set(h, true);
      if (ok) device_ = device;  // 원래 오프라인이었으면 되돌리지 않는다
    }
    CloseHandle(h);
    return ok;
  }
  void Restore() {
    if (device_.empty()) return;
    HANDLE h = Open(device_);
    if (h != INVALID_HANDLE_VALUE) {
      Set(h, false);
      CloseHandle(h);
    }
    device_.clear();
  }
  ~TemporaryOffline() { Restore(); }

 private:
  static HANDLE Open(const std::string& device) {
    return CreateFileA(device.c_str(), GENERIC_READ | GENERIC_WRITE,
                       FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
  }
  static bool Set(HANDLE h, bool offline) {
    SET_DISK_ATTRIBUTES set{sizeof set};
    set.Persist = FALSE;
    set.Attributes = offline ? DISK_ATTRIBUTE_OFFLINE : 0;
    set.AttributesMask = DISK_ATTRIBUTE_OFFLINE;
    DWORD ret = 0;
    return DeviceIoControl(h, IOCTL_DISK_SET_DISK_ATTRIBUTES, &set, sizeof set, nullptr, 0, &ret,
                           nullptr) != FALSE;
  }
  std::string device_;
};
