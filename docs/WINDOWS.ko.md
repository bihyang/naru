# Windows 빌드 및 읽기 테스트

이번 프리뷰는 **소스 배포**입니다. 설치 EXE나 자동 마운트 서비스는 제공하지 않습니다.

1. [소스 프리뷰 릴리스](https://github.com/bihyang/naru/releases/tag/v0.1.0-source-preview)에서 소스 ZIP을 받습니다.
2. Windows x64에서 Visual Studio 2022의 C++ 빌드 도구, CMake, 그리고 [공식 WinFsp](https://winfsp.dev/)의 Developer 구성을 준비합니다. 현재 CMake 구성은 `apfsutil`만 빌드할 때도 WinFsp SDK를 확인합니다.
3. ZIP을 푼 소스 최상위 폴더에서 다음을 실행합니다.

```powershell
cmake -S . -B build -A x64
cmake --build build --config Release --target apfsutil
```

4. 원본 디스크가 아닌 **합성 APFS 이미지 또는 따로 복사한 테스트 이미지**에서 확인합니다.

```powershell
.\build\Release\apfsutil.exe info .\sample.img
.\build\Release\apfsutil.exe tree .\sample.img
```

고정 VHD도 파일로 직접 읽을 수 있습니다. Windows 디스크 관리에서 VHD를 연결하거나 드라이브 문자를 할당할 필요는 없습니다. 실제 SSD에 대해 초기화·포맷·자동 마운트·쓰기 시험을 하지 마세요.

문제 제보에는 Windows 버전, 이미지 종류(RAW/고정 VHD), 사용 명령과 오류 메시지를 넣어주세요. 사적인 파일, 디스크 이미지, 암호는 올리지 마세요.
