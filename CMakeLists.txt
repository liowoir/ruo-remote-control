cmake_minimum_required(VERSION 3.22)
project(Flux C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
if(MSVC)
  add_compile_options(/utf-8 /W3 /permissive- /Zi /guard:cf)
  add_compile_definitions(WIN32_LEAN_AND_MEAN NOMINMAX _CRT_SECURE_NO_WARNINGS UNICODE _UNICODE)
  # DEPENDENTLOADFLAG 0x800: our DLLs come from System32 only, never from the folder the exe happens to lie in (Downloads!).
  add_link_options(/DEBUG /OPT:REF /OPT:ICF /guard:cf /DEPENDENTLOADFLAG:0x800)
endif()
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${CMAKE_SOURCE_DIR}/bin)

# Portable protocol core (also compiled by the Android NDK build).
add_library(flux_core STATIC
  core/platform.cpp core/crypto.cpp core/fec.cpp core/stream.cpp core/video.cpp
  core/transport.cpp core/connection.cpp core/host.cpp core/client.cpp core/transfer.cpp core/sysstats.cpp core/trust.cpp
  third_party/monocypher/monocypher.c)
target_include_directories(flux_core PUBLIC core)
if(WIN32)
  target_link_libraries(flux_core PUBLIC ws2_32 iphlpapi bcrypt winmm)
endif()

if(WIN32)
  add_library(flux_win STATIC win/winutil.cpp win/clipboard_sync.cpp win/darkui.cpp win/sysmon.cpp win/ghupdate.cpp win/googleauth.cpp win/trustsync.cpp)
  target_link_libraries(flux_win PUBLIC flux_core ole32 shell32 shlwapi uuid user32 dbghelp advapi32 dwmapi uxtheme comctl32 dxgi gdi32 version winhttp crypt32)
endif()

add_executable(core_test tests/core_test.cpp)
target_link_libraries(core_test flux_core)

if(WIN32)
  # Opus (xiph.org 1.5.2, BSD) for remote audio.
  add_subdirectory(third_party/opus EXCLUDE_FROM_ALL)
  # ViGEmClient (nefarius, MIT) talks to the ViGEmBus driver: remote gamepads become virtual Xbox 360 pads on the host.
  add_library(vigemclient STATIC third_party/ViGEmClient/src/ViGEmClient.cpp)
  target_include_directories(vigemclient PUBLIC third_party/ViGEmClient/include PRIVATE third_party/ViGEmClient/src)
  target_link_libraries(vigemclient PUBLIC setupapi)
  add_subdirectory(app)  # Flux.exe (launcher + host + installer)
endif()
