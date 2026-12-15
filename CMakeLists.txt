cmake_minimum_required(VERSION 3.16)
project(naru VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(MSVC)
  add_compile_options(/utf-8 /W3 /guard:cf /sdl /GS)
  add_link_options(/DYNAMICBASE /NXCOMPAT /guard:cf)
  # 실행 파일 하나로 배포할 수 있게 CRT를 정적으로 넣는다 (VC++ 재배포 패키지 불필요).
  set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
endif()

file(GLOB APFS_SRC CONFIGURE_DEPENDS src/apfs/*.cpp)
add_library(apfs_core STATIC ${APFS_SRC})
target_include_directories(apfs_core PUBLIC src)

set(NARU_MANIFEST "")
if(WIN32)
  target_compile_definitions(apfs_core PUBLIC NOMINMAX WIN32_LEAN_AND_MEAN _CRT_SECURE_NO_WARNINGS)
  set(NARU_MANIFEST "${CMAKE_CURRENT_SOURCE_DIR}/src/windows/utf8.manifest")
endif()

# 읽기 전용 진단 도구: 컨테이너·볼륨 정보, 파일 목록·추출.
add_executable(apfsutil src/apfsutil.cpp ${NARU_MANIFEST})
target_link_libraries(apfsutil PRIVATE apfs_core)

# 마운트 프런트엔드
if(WIN32)
  set(WINFSP_DIR "$ENV{WINFSP_DIR}" CACHE PATH "WinFsp installation directory")
  if(NOT WINFSP_DIR)
    set(WINFSP_DIR "C:/Program Files (x86)/WinFsp")
  endif()
  if(NOT EXISTS "${WINFSP_DIR}/inc/fuse/fuse.h")
    message(FATAL_ERROR "WinFsp 개발 파일이 없습니다: ${WINFSP_DIR}/inc/fuse/fuse.h\n"
                        "WinFsp 설치 시 'Developer' 기능을 포함하세요.")
  endif()
  add_executable(naru-mount src/naru-mount.cpp ${NARU_MANIFEST})
  target_include_directories(naru-mount PRIVATE "${WINFSP_DIR}/inc/fuse" "${WINFSP_DIR}/inc")
  target_link_libraries(naru-mount PRIVATE apfs_core "${WINFSP_DIR}/lib/winfsp-x64.lib" advapi32)
  # winfsp-x64.dll 은 WinFsp 설치 폴더(bin)에 있다. 지연 로드로 PATH 없이 찾는다.
  target_link_options(naru-mount PRIVATE /DELAYLOAD:winfsp-x64.dll)
  target_link_libraries(naru-mount PRIVATE delayimp)
  target_sources(naru-mount PRIVATE src/windows/winfsp_load.cpp)

  # naru-service — 맥 디스크를 꽂으면 자동으로 마운트하는 서비스
  add_executable(naru-service src/windows/naru-service.cpp ${NARU_MANIFEST})
  target_include_directories(naru-service PRIVATE src)
  target_compile_definitions(naru-service PRIVATE UNICODE _UNICODE NOMINMAX WIN32_LEAN_AND_MEAN)
  target_link_libraries(naru-service PRIVATE advapi32 shell32 user32)
else()
  find_package(PkgConfig REQUIRED)
  pkg_check_modules(FUSE REQUIRED fuse)
  add_executable(naru-mount src/naru-mount.cpp)
  target_include_directories(naru-mount PRIVATE ${FUSE_INCLUDE_DIRS})
  target_compile_options(naru-mount PRIVATE ${FUSE_CFLAGS_OTHER})
  target_link_directories(naru-mount PRIVATE ${FUSE_LIBRARY_DIRS})
  target_link_libraries(naru-mount PRIVATE apfs_core ${FUSE_LIBRARIES})
endif()

install(TARGETS naru-mount apfsutil RUNTIME DESTINATION bin)
if(WIN32)
  install(TARGETS naru-service RUNTIME DESTINATION bin)
endif()
