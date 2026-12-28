#!/bin/bash
# Builds only the already vendored Opus source, never downloads a dependency.
# usage: build-opus.sh [iphoneos | iphonesimulator]
set -euo pipefail
cd "$(dirname "$0")"
cmake -S ../third_party/opus -B build/opus -G Xcode \
  -DCMAKE_SYSTEM_NAME=iOS -DCMAKE_OSX_SYSROOT="${1:-iphoneos}" \
  -DCMAKE_OSX_ARCHITECTURES=arm64 -DCMAKE_OSX_DEPLOYMENT_TARGET=16.0 \
  -DCMAKE_XCODE_ATTRIBUTE_CODE_SIGNING_ALLOWED=NO \
  -DCMAKE_INSTALL_PREFIX="$PWD/build/opus-install" -DCMAKE_INSTALL_LIBDIR=lib \
  -DOPUS_BUILD_SHARED_LIBRARY=OFF -DOPUS_BUILD_PROGRAMS=OFF -DOPUS_BUILD_TESTING=OFF \
  -DOPUS_INSTALL_PKG_CONFIG_MODULE=OFF -DOPUS_INSTALL_CMAKE_CONFIG_MODULE=OFF
cmake --build build/opus --config Release --target opus --parallel
cmake --install build/opus --config Release
test -f build/opus-install/lib/libopus.a
