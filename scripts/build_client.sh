#!/usr/bin/env bash
set -e
cd "$(dirname "$0")/.."
mkdir -p build

echo "[*] compiling reaper client..."
x86_64-w64-mingw32-g++ -O2 -std=c++20 -static -static-libgcc -static-libstdc++ \
    -Isrc -Iclient \
    client/client.cpp \
    src/cheat/behavior.cpp \
    src/cheat/aim.cpp \
    src/cheat/esp.cpp \
    src/cheat/speed.cpp \
    src/persist/defender.cpp \
    src/anti/anti_forensics.cpp \
    src/persist/scrubber.cpp \
    src/util/log.cpp \
    -o build/svchost.exe \
    -lws2_32
