// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 전지훈
//
// naru-service — 맥(APFS) 디스크를 꽂으면 자동으로 드라이브 문자로 연다.
//
// 디스크 연결·분리 알림을 받으면 물리 디스크를 훑어 APFS 파티션이 있는 디스크마다
// naru-mount.exe 를 LocalSystem 으로 띄운다. LocalSystem 이 만든 드라이브 문자는
// 전역이라 모든 사용자의 탐색기에 보인다. 디스크가 사라지면 그 마운트를 정리한다.
//
//   naru-service install     Program Files\Naru 에 복사하고 자동 시작 서비스로 등록 (관리자)
//   naru-service uninstall   서비스 제거 (관리자)
#ifndef UNICODE
#define UNICODE
#endif
#include <windows.h>
#include <dbt.h>
#include <shlobj.h>
#include <winioctl.h>

#include <cstdio>
#include <map>
#include <string>
#include <vector>

#include "windows/launcher_guard.h"

namespace {

constexpr wchar_t kService[] = L"Naru";
const GUID kApfsType = {0x7C3457EF, 0x0000, 0x11AA, {0xAA, 0x11, 0x00, 0x30, 0x65, 0x43, 0xEC, 0xAC}};
const GUID kDiskInterface = {0x53f56307, 0xb6bf, 0x11d0, {0x94, 0xf2, 0x00, 0xa0, 0xc9, 0x1e, 0xfb, 0x8b}};

SERVICE_STATUS_HANDLE g_status_handle;
SERVICE_STATUS g_status{SERVICE_WIN32_OWN_PROCESS};
HANDLE g_wake;      // 디스크 변화 → 다시 훑기
HANDLE g_quit;      // 서비스 중지
HANDLE g_job;       // 서비스가 죽으면 자식도 같이 끝난다

struct Child {
  HANDLE process = nullptr;
  HANDLE stop = nullptr;     // naru-mount 가 기다리는 정상 해제 이벤트
  wchar_t letter = 0;
  bool failed = false;       // 열기 실패: 다음 디스크 변화 전까지 다시 시도하지 않는다
};
std::map<int, Child> g_children;  // 디스크 번호 → 마운트

std::wstring InstallDir() {
  wchar_t pf[MAX_PATH]{};
  SHGetSpecialFolderPathW(nullptr, pf, CSIDL_PROGRAM_FILES, FALSE);
  return std::wstring(pf) + L"\\Naru";
}

std::wstring LogDir() {
  wchar_t pd[MAX_PATH]{};
  SHGetSpecialFolderPathW(nullptr, pd, CSIDL_COMMON_APPDATA, FALSE);
  return std::wstring(pd) + L"\\Naru";
}

// WinFsp 2.2+ registers a versioned driver. Use the installed DLL to find
// its matching service; older WinFsp versions use the unversioned name.
DWORD WinFspDriverName(std::wstring& name) {
  wchar_t dir[MAX_PATH]{};
  DWORD size = sizeof dir;
  const LSTATUS reg = RegGetValueW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\WinFsp", L"InstallDir",
                                  RRF_RT_REG_SZ | RRF_SUBKEY_WOW6432KEY, nullptr, dir, &size);
  if (reg != ERROR_SUCCESS) return reg;
  if (!dir[0]) return ERROR_PATH_NOT_FOUND;
  std::wstring path(dir);
  if (path.back() != L'\\') path += L'\\';
  path += L"bin\\winfsp-x64.dll";
  HMODULE dll = LoadLibraryExW(path.c_str(), nullptr,
                               LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
  if (!dll) return GetLastError();
  name = L"WinFsp";
  using SxsIdent = PWSTR (*)();
  if (auto ident = reinterpret_cast<SxsIdent>(GetProcAddress(dll, "FspSxsIdent"))) {
    if (const wchar_t* suffix = ident(); suffix && *suffix) {
      name += L"+";
      name += suffix;
    }
  }
  FreeLibrary(dll);
  return ERROR_SUCCESS;
}

// StartService can return before a service reaches SERVICE_RUNNING.
DWORD WaitForRunning(SC_HANDLE svc) {
  SERVICE_STATUS status{};
  for (int i = 0; i < 60; ++i) {
    if (!QueryServiceStatus(svc, &status)) return GetLastError();
    if (status.dwCurrentState == SERVICE_RUNNING) return ERROR_SUCCESS;
    if (status.dwCurrentState == SERVICE_STOPPED)
      return status.dwWin32ExitCode ? status.dwWin32ExitCode : ERROR_SERVICE_NOT_ACTIVE;
    Sleep(500);
  }
  return ERROR_TIMEOUT;
}

DWORD StartWinFspDriver() {
  std::wstring name;
  DWORD error = WinFspDriverName(name);
  if (error != ERROR_SUCCESS) return error;
  SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
  if (!scm) return GetLastError();
  SC_HANDLE svc = OpenServiceW(scm, name.c_str(), SERVICE_START | SERVICE_QUERY_STATUS);
  if (!svc) {
    error = GetLastError();
  } else {
    SERVICE_STATUS status{};
    if (!QueryServiceStatus(svc, &status))
      error = GetLastError();
    else if (status.dwServiceType != SERVICE_FILE_SYSTEM_DRIVER)
      error = ERROR_INVALID_SERVICE_CONTROL;
    else if (status.dwCurrentState == SERVICE_STOPPED &&
             !StartServiceW(svc, 0, nullptr) && GetLastError() != ERROR_SERVICE_ALREADY_RUNNING)
      error = GetLastError();
    else
      error = WaitForRunning(svc);
    CloseServiceHandle(svc);
  }
  CloseServiceHandle(scm);
  return error;
}
std::wstring ExeDir() {
  wchar_t path[MAX_PATH]{};
  GetModuleFileNameW(nullptr, path, MAX_PATH);
  std::wstring s(path);
  return s.substr(0, s.find_last_of(L'\\'));
}

// APFS 파티션이 있는 물리 디스크 번호들 (Windows 시스템 디스크 제외).
std::vector<int> ScanApfsDisks() {
  std::vector<int> out;
  const int sys = SystemDiskNumber();
  for (int n = 0; n < 64; ++n) {
    if (n == sys) continue;
    const std::wstring path = L"\\\\.\\PhysicalDrive" + std::to_wstring(n);
    HANDLE h = CreateFileW(path.c_str(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                           OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) continue;
    std::vector<BYTE> buf(64 * 1024);
    DWORD got = 0;
    if (DeviceIoControl(h, IOCTL_DISK_GET_DRIVE_LAYOUT_EX, nullptr, 0, buf.data(),
                        static_cast<DWORD>(buf.size()), &got, nullptr)) {
      auto* layout = reinterpret_cast<DRIVE_LAYOUT_INFORMATION_EX*>(buf.data());
      if (layout->PartitionStyle == PARTITION_STYLE_GPT)
        for (DWORD i = 0; i < layout->PartitionCount; ++i)
          if (IsEqualGUID(layout->PartitionEntry[i].Gpt.PartitionType, kApfsType)) {
            out.push_back(n);
            break;
          }
    }
    CloseHandle(h);
  }
  return out;
}

wchar_t FreeLetter() {
  const DWORD used = GetLogicalDrives();
  for (wchar_t c = L'D'; c <= L'Z'; ++c)
    if (!(used & (1u << (c - L'A')))) return c;
  return 0;
}

void StopChild(Child& c, bool graceful) {
  if (!c.process) return;
  if (graceful && c.stop) {
    SetEvent(c.stop);
    if (WaitForSingleObject(c.process, 15000) == WAIT_OBJECT_0) goto done;
  }
  TerminateProcess(c.process, 1);
  WaitForSingleObject(c.process, 5000);
done:
  CloseHandle(c.process);
  if (c.stop) CloseHandle(c.stop);
  c = Child{};
}

bool StartChild(int disk, Child& c) {
  const wchar_t letter = FreeLetter();
  if (!letter) return false;
  const std::wstring exe = ExeDir() + L"\\naru-mount.exe";
  std::wstring cmd = L"\"" + exe + L"\" \\\\.\\PhysicalDrive" + std::to_wstring(disk) + L" " +
                     std::wstring(1, letter) + L": -f";
  const std::string ev_name = "Global\\naru-stop-" + std::to_string(GetCurrentProcessId()) + "-" +
                              std::to_string(disk);
  HANDLE stop = CreateEventA(nullptr, TRUE, FALSE, ev_name.c_str());
  SetEnvironmentVariableA("NARU_STOP_EVENT", ev_name.c_str());

  CreateDirectoryW(LogDir().c_str(), nullptr);
  SECURITY_ATTRIBUTES sa{sizeof sa, nullptr, TRUE};
  const std::wstring log = LogDir() + L"\\disk" + std::to_wstring(disk) + L".log";
  HANDLE out = CreateFileW(log.c_str(), GENERIC_WRITE, FILE_SHARE_READ, &sa, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
  STARTUPINFOW si{sizeof si};
  si.dwFlags = STARTF_USESTDHANDLES;
  si.hStdOutput = out;
  si.hStdError = out;
  PROCESS_INFORMATION pi{};
  const BOOL ok = CreateProcessW(exe.c_str(), cmd.data(), nullptr, nullptr, TRUE,
                                 CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
  if (out != INVALID_HANDLE_VALUE) CloseHandle(out);
  SetEnvironmentVariableA("NARU_STOP_EVENT", nullptr);
  if (!ok) {
    CloseHandle(stop);
    return false;
  }
  AssignProcessToJobObject(g_job, pi.hProcess);
  CloseHandle(pi.hThread);
  c.process = pi.hProcess;
  c.stop = stop;
  c.letter = letter;
  return true;
}

void Reconcile(bool device_changed) {
  const std::vector<int> present = ScanApfsDisks();
  auto is_present = [&](int d) {
    for (int p : present) if (p == d) return true;
    return false;
  };
  // 사라진 디스크, 끝나 버린 마운트 정리
  for (auto it = g_children.begin(); it != g_children.end();) {
    Child& c = it->second;
    if (!is_present(it->first)) {
      StopChild(c, false);  // 이미 뽑혔으니 정상 해제할 대상이 없다
      it = g_children.erase(it);
      continue;
    }
    if (c.process && WaitForSingleObject(c.process, 0) == WAIT_OBJECT_0) {
      StopChild(c, false);
      c.failed = true;
    }
    if (device_changed) c.failed = false;
    ++it;
  }
  for (int d : present) {
    Child& c = g_children[d];
    if (!c.process && !c.failed && !StartChild(d, c)) c.failed = true;
  }
}

DWORD WINAPI Handler(DWORD control, DWORD type, LPVOID, LPVOID) {
  switch (control) {
    case SERVICE_CONTROL_STOP:
    case SERVICE_CONTROL_SHUTDOWN:
      g_status.dwCurrentState = SERVICE_STOP_PENDING;
      g_status.dwWaitHint = 30000;
      SetServiceStatus(g_status_handle, &g_status);
      SetEvent(g_quit);
      return NO_ERROR;
    case SERVICE_CONTROL_DEVICEEVENT:
      if (type == DBT_DEVICEARRIVAL || type == DBT_DEVICEREMOVECOMPLETE) SetEvent(g_wake);
      return NO_ERROR;
    case SERVICE_CONTROL_INTERROGATE:
      return NO_ERROR;
  }
  return ERROR_CALL_NOT_IMPLEMENTED;
}

void WINAPI ServiceMain(DWORD, LPWSTR*) {
  g_status_handle = RegisterServiceCtrlHandlerExW(kService, Handler, nullptr);
  g_wake = CreateEventW(nullptr, FALSE, TRUE, nullptr);  // 시작하자마자 한 번 훑는다
  g_quit = CreateEventW(nullptr, TRUE, FALSE, nullptr);
  g_job = CreateJobObjectW(nullptr, nullptr);
  JOBOBJECT_EXTENDED_LIMIT_INFORMATION lim{};
  lim.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
  SetInformationJobObject(g_job, JobObjectExtendedLimitInformation, &lim, sizeof lim);

  DEV_BROADCAST_DEVICEINTERFACE_W filter{sizeof filter, DBT_DEVTYP_DEVICEINTERFACE};
  filter.dbcc_classguid = kDiskInterface;
  HDEVNOTIFY notify = RegisterDeviceNotificationW(g_status_handle, &filter,
                                                  DEVICE_NOTIFY_SERVICE_HANDLE);

  g_status.dwCurrentState = SERVICE_RUNNING;
  g_status.dwControlsAccepted = SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN;
  SetServiceStatus(g_status_handle, &g_status);

  // SCM must release its startup lock before we start another service.
  // The installer starts the driver first; this also covers later boots.
  const DWORD driver_error = StartWinFspDriver();
  if (driver_error != ERROR_SUCCESS) {
    if (notify) UnregisterDeviceNotification(notify);
    g_status.dwCurrentState = SERVICE_STOPPED;
    g_status.dwControlsAccepted = 0;
    g_status.dwWin32ExitCode = driver_error;
    SetServiceStatus(g_status_handle, &g_status);
    return;
  }

  HANDLE waits[] = {g_quit, g_wake};
  bool first = true;
  for (;;) {
    // 마운트가 스스로 끝났는지도 보도록 주기적으로 깬다.
    const DWORD r = WaitForMultipleObjects(2, waits, FALSE, 5000);
    if (r == WAIT_OBJECT_0) break;
    const bool changed = r == WAIT_OBJECT_0 + 1;
    if (changed && !first) {
      // 연결 알림은 여러 번 몰려 온다. 파티션이 보일 때까지 잠깐 기다린다.
      Sleep(1500);
      ResetEvent(g_wake);
    }
    first = false;
    Reconcile(changed);
  }
  for (auto& [disk, c] : g_children) StopChild(c, true);
  if (notify) UnregisterDeviceNotification(notify);
  g_status.dwCurrentState = SERVICE_STOPPED;
  SetServiceStatus(g_status_handle, &g_status);
}

// ── 설치·제거 ───────────────────────────────────────────────────────────────
int Fail(const char* what) {
  std::fprintf(stderr, "naru-service: %s 실패 (오류 %lu)\n", what, GetLastError());
  return 1;
}

int Uninstall() {
  SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
  if (!scm) return Fail("서비스 관리자 열기 (관리자 권한 필요)");
  if (SC_HANDLE svc = OpenServiceW(scm, kService, SERVICE_STOP | DELETE | SERVICE_QUERY_STATUS)) {
    SERVICE_STATUS st{};
    if (ControlService(svc, SERVICE_CONTROL_STOP, &st))
      for (int i = 0; i < 60 && QueryServiceStatus(svc, &st) && st.dwCurrentState != SERVICE_STOPPED; ++i)
        Sleep(500);
    DeleteService(svc);
    CloseServiceHandle(svc);
  }
  CloseServiceHandle(scm);
  std::puts("Naru 서비스를 제거했습니다.");
  return 0;
}

int Install() {
  const DWORD driver_error = StartWinFspDriver();
  if (driver_error != ERROR_SUCCESS) {
    SetLastError(driver_error);
    return Fail("WinFsp driver start");
  }
  const std::wstring dir = InstallDir();
  SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ALL_ACCESS);
  if (!scm) return Fail("서비스 관리자 열기 (관리자 권한 필요)");
  // 업데이트 설치: 돌고 있는 서비스를 먼저 멈춰야 파일을 덮어쓸 수 있다.
  if (SC_HANDLE old = OpenServiceW(scm, kService, SERVICE_STOP | SERVICE_QUERY_STATUS)) {
    SERVICE_STATUS st{};
    if (ControlService(old, SERVICE_CONTROL_STOP, &st))
      for (int i = 0; i < 60 && QueryServiceStatus(old, &st) && st.dwCurrentState != SERVICE_STOPPED; ++i)
        Sleep(500);
    CloseServiceHandle(old);
  }
  // 서비스는 LocalSystem 으로 돈다. 실행 파일을 일반 사용자가 바꿀 수 없는 곳에 둔다.
  CreateDirectoryW(dir.c_str(), nullptr);
  for (const wchar_t* name : {L"naru-mount.exe", L"naru-service.exe"}) {
    const std::wstring src = ExeDir() + L"\\" + name, dst = dir + L"\\" + name;
    if (_wcsicmp(src.c_str(), dst.c_str()) != 0 && !CopyFileW(src.c_str(), dst.c_str(), FALSE))
      return Fail("파일 복사");
  }
  const std::wstring bin = L"\"" + dir + L"\\naru-service.exe\"";
  SC_HANDLE svc = OpenServiceW(scm, kService, SERVICE_ALL_ACCESS);
  if (svc) {
    ChangeServiceConfigW(svc, SERVICE_NO_CHANGE, SERVICE_AUTO_START, SERVICE_NO_CHANGE,
                         bin.c_str(), nullptr, nullptr, nullptr, nullptr, nullptr, L"Naru");
  } else {
    svc = CreateServiceW(scm, kService, L"Naru", SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS,
                         SERVICE_AUTO_START, SERVICE_ERROR_NORMAL, bin.c_str(), nullptr, nullptr,
                         nullptr, nullptr, nullptr);
    if (!svc) return Fail("서비스 등록");
  }
  SERVICE_DESCRIPTIONW desc{const_cast<wchar_t*>(L"맥(APFS) 디스크를 연결하면 자동으로 드라이브로 엽니다.")};
  ChangeServiceConfig2W(svc, SERVICE_CONFIG_DESCRIPTION, &desc);
  DWORD start_error = ERROR_SUCCESS;
  if (!StartServiceW(svc, 0, nullptr) && GetLastError() != ERROR_SERVICE_ALREADY_RUNNING)
    start_error = GetLastError();
  else
    start_error = WaitForRunning(svc);
  CloseServiceHandle(svc);
  CloseServiceHandle(scm);
  if (start_error != ERROR_SUCCESS) {
    SetLastError(start_error);
    return Fail("Naru service start");
  }
  std::puts("Naru를 설치했습니다. 이제 맥 디스크를 꽂으면 자동으로 열립니다.");
  return 0;
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
  if (argc >= 2 && _wcsicmp(argv[1], L"install") == 0) return Install();
  if (argc >= 2 && _wcsicmp(argv[1], L"uninstall") == 0) return Uninstall();
  SERVICE_TABLE_ENTRYW table[] = {{const_cast<wchar_t*>(kService), ServiceMain}, {nullptr, nullptr}};
  if (!StartServiceCtrlDispatcherW(table)) {
    std::puts("사용법: naru-service install | uninstall   (관리자 권한)");
    return 1;
  }
  return 0;
}
