# 나루 · Naru

Windows에서 Mac의 APFS 저장장치에 접근하기 위한 오픈소스 도구입니다. 현재 **Windows x64 설치 프리뷰**를 제공합니다.

[프리뷰 설치 파일 및 소스](https://github.com/bihyang/naru/releases/tag/v0.1.0-preview) · [Windows 빌드 및 검증 가이드](docs/WINDOWS.ko.md) · [검증 결과](docs/QA.ko.md)

## 확인한 기능

- Windows 11 Sandbox에서 새 설치 후 WinFsp 드라이버 및 Naru 서비스 자동 시작.
- 비암호화 합성 APFS VHD 연결 후 탐색기 자동 마운트, 파일 읽기 및 쓰기, 정상 분리·재연결 후 기존 파일 3개와 새 파일 1개의 SHA-256 일치.
- Windows 노트북에서 합성 APFS RAW 및 고정 VHD 파일 읽기 전용 검사 통과.

**미검증 범위:** Windows 10에서의 설치, 설치 제거, Windows 재부팅 후 자동 시작, 실제 USB/SSD, 암호화 볼륨. 중요한 원본 대신 합성 이미지나 백업 사본을 사용하세요. Windows에서 초기화·포맷을 제안하면 취소하세요.

## 라이선스

[GPL-3.0-or-later](LICENSE). [제3자 고지](NOTICE)와 [기여 안내](CONTRIBUTING.md)를 참고하세요.
