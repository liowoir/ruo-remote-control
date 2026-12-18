# The version resource follows kFluxVersion (app/main.cpp): the self-update check reads it from the downloaded file.
file(STRINGS main.cpp RRC_VER_LINE REGEX "kFluxVersion = ")
string(REGEX MATCH "([0-9]+)\.([0-9]+)\.([0-9]+)" RRC_VER "${RRC_VER_LINE}")
set(RRC_VER_COMMA "${CMAKE_MATCH_1},${CMAKE_MATCH_2},${CMAKE_MATCH_3},0")
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS main.cpp)
configure_file(version.rc.in ${CMAKE_CURRENT_BINARY_DIR}/version.rc @ONLY)
# Flux.exe: launcher/client + host + installer in one self-contained executable.
add_executable(RRC WIN32
  main.cpp installer.cpp probe.cpp app.rc app.manifest
  ../host/main.cpp ../host/capture.cpp ../host/nvenc.cpp ../host/input.cpp ../host/secureinput.cpp ../host/securedesk.cpp ../host/audio_capture.cpp
  ../host/gamepad.cpp ../host/webgate.cpp
  ../client-win/phone_ctl.cpp ../client-win/client_app.cpp ../client-win/decoder.cpp ../client-win/renderer.cpp ../client-win/resmon_view.cpp ../client-win/audio_out.cpp)
target_link_libraries(RRC flux_core flux_win d3d11 dxgi d2d1 dwrite mfplat mf mfuuid wmcodecdspuuid comctl32 xinput winmm version opus wtsapi32 userenv vigemclient)
# The resource script is UTF-8 (Chinese version strings).
set_source_files_properties(app.rc PROPERTIES COMPILE_FLAGS "/c65001" OBJECT_DEPENDS "${CMAKE_CURRENT_BINARY_DIR}/version.rc;${CMAKE_CURRENT_SOURCE_DIR}/../web/index.html;${CMAKE_CURRENT_SOURCE_DIR}/../web/icon-180.png;${CMAKE_CURRENT_SOURCE_DIR}/../web/icon-512.png")
target_include_directories(RRC PRIVATE ${CMAKE_CURRENT_BINARY_DIR})
