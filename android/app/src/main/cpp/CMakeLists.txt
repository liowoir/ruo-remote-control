cmake_minimum_required(VERSION 3.22)
project(flux_android C CXX)

set(CORE ${CMAKE_CURRENT_SOURCE_DIR}/../../../../../core)
set(TP ${CMAKE_CURRENT_SOURCE_DIR}/../../../../../third_party)

# Opus (xiph.org, BSD) for the host's sound.
set(OPUS_BUILD_PROGRAMS OFF CACHE BOOL "" FORCE)
set(OPUS_BUILD_TESTING OFF CACHE BOOL "" FORCE)
set(OPUS_INSTALL_PKG_CONFIG_MODULE OFF CACHE BOOL "" FORCE)
set(OPUS_INSTALL_CMAKE_CONFIG_MODULE OFF CACHE BOOL "" FORCE)
add_subdirectory(${TP}/opus ${CMAKE_CURRENT_BINARY_DIR}/opus EXCLUDE_FROM_ALL)

add_library(flux SHARED
  flux_jni.cpp
  android_decoder.cpp
  android_audio.cpp
  android_host.cpp
  ${CORE}/platform.cpp ${CORE}/crypto.cpp ${CORE}/fec.cpp ${CORE}/stream.cpp ${CORE}/video.cpp
  ${CORE}/transport.cpp ${CORE}/connection.cpp ${CORE}/host.cpp ${CORE}/client.cpp ${CORE}/transfer.cpp ${CORE}/trust.cpp
  ${TP}/monocypher/monocypher.c)
target_include_directories(flux PRIVATE ${CORE})
target_compile_options(flux PRIVATE -O2 -Wall -Wno-unused-function)
target_link_libraries(flux android log mediandk aaudio opus)
