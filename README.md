# Naru

Windows에서 맥(APFS) 디스크를 **꽂기만 하면 일반 디스크처럼** 열어 주는 무료 오픈소스 도구입니다.
맥에서 쓰던 USB·외장 SSD를 연결하면 탐색기에 드라이브(E: 등)로 바로 나타나고, 읽기와 쓰기가 됩니다.

- 설치 파일 하나로 끝 (필요한 드라이버 [WinFsp](https://winfsp.dev)도 함께 설치)
- 연결하면 자동으로 열리고, 분리하면 자동으로 정리
- 파일 복사·덮어쓰기·이름 바꾸기·삭제, 폴더 만들기
- APFS 압축 파일, 하드링크, 심볼릭 링크 읽기

## 설치

[Releases](../../releases)에서 `NaruSetup-x.y.z.exe`를 받아 실행합니다. 끝입니다.

맥 디스크를 꽂으면 몇 초 뒤(큰 디스크는 10~30초) 탐색기에 나타납니다.

## 제거

설정 → 앱 → **Naru** → 제거. Naru가 함께 설치한 WinFsp도 같이 지워집니다.
(Naru 설치 전에 이미 있던 WinFsp는 다른 프로그램이 쓰고 있을 수 있어 남겨 둡니다.)

## 알아 둘 점

- **뽑기 전에:** 복사가 끝난 뒤에 뽑으세요. 쓰기는 작업마다 바로 디스크에 확정되지만,
  복사 도중에 뽑으면 그 파일은 불완전하게 남을 수 있습니다.
- 다음 볼륨은 안전을 위해 **읽기 전용**으로 열립니다.
  - macOS 시스템(봉인) 볼륨
  - 스냅샷이 있는 디스크 (Time Machine 로컬 스냅샷 등)
  - 암호화(FileVault) 볼륨
- 쓰기 모드로 여는 동안 그 디스크는 Windows 디스크 관리에서 "오프라인"으로 표시됩니다.
  Windows가 같은 디스크를 동시에 건드리지 못하게 하려는 것이며, 분리하거나 재부팅하면 풀립니다.
- 처음 쓰기 모드로 열 때 볼륨에 빈 파일 `/.fseventsd/no_log`를 만듭니다. macOS의 변경 기록(FSEvents)
  형식은 비공개라 Windows에서 정확히 갱신할 수 없어서, Apple이 문서화한 방법으로 그 볼륨의 기록을 끄는
  것입니다. 맥에 다시 연결하면 Spotlight가 볼륨을 새로 색인합니다.
- 문제가 생기면 `C:\ProgramData\Naru\diskN.log`를 확인하세요.

> ⚠️ 아직 초기 버전입니다. 중요한 데이터는 백업해 두세요.

## 명령줄로 쓰기

디스크 이미지를 열거나 옵션을 직접 주고 싶을 때는 `naru-mount`를 씁니다.

```powershell
& "C:\Program Files\Naru\naru-mount.exe" disk.img N: -f
```

| 옵션 | 설명 |
|---|---|
| `--readonly` | 읽기 전용으로 열기 |
| `--rw` | 반드시 읽기/쓰기로 열기 (불가하면 실패) |
| `--vol N` | 컨테이너의 N번째 볼륨 (기본 0) |
| `--password-stdin` | 암호화 볼륨 암호를 표준입력으로 받기 |
| `--snapshot <이름\|xid>` | 스냅샷을 읽기 전용으로 열기 |
| `-f` | 전경 실행 (Ctrl+C로 해제) |

## 빌드

준비물: Visual Studio 2022 Build Tools(C++), CMake, WinFsp(설치 시 **Developer** 기능 포함),
설치 파일까지 만들려면 [Inno Setup 6](https://jrsoftware.org/isinfo.php)

```powershell
cmake -S . -B build -A x64
cmake --build build --config Release
.\installer\build-installer.ps1      # build\installer\NaruSetup-x.y.z.exe
```

| 파일 | 역할 |
|---|---|
| `naru-service.exe` | 디스크 연결을 감지해 자동으로 마운트하는 Windows 서비스 |
| `naru-mount.exe` | APFS 볼륨 하나를 드라이브로 마운트 (WinFsp FUSE) |
| `apfsutil.exe` | 읽기 전용 진단 도구 (정보, 파일 목록, 추출) — 설치 파일에는 넣지 않음 |

Linux/macOS에서도 `naru-mount`는 libfuse/macFUSE로 빌드됩니다.

## 라이선스

[GPL-3.0-or-later](LICENSE). 서드파티 고지는 [NOTICE](NOTICE)를 보세요.
기여 방법은 [CONTRIBUTING.md](CONTRIBUTING.md)에 있습니다.
