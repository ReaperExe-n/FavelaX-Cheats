#!/usr/bin/env bash
set -e
cd "$(dirname "$0")/.."
mkdir -p build

echo "[*] assembling syscalls..."
nasm -f win64 src/syscalls/syscalls.asm -o build/syscalls.obj

echo "[*] compiling controller..."
x86_64-w64-mingw32-g++ \
    -O2 -std=c++20 -static -static-libgcc -static-libstdc++ \
    -Isrc \
    src/main.cpp \
    src/mem/mem.cpp \
    src/mem/regions.cpp \
    src/scan/scan.cpp \
    src/scan/pattern.cpp \
    src/syscalls/ssn_resolver.cpp \
    src/util/log.cpp \
    build/syscalls.obj \
    src/persist/scrubber.cpp \
    src/cheat/behavior.cpp \
    src/cheat/aim.cpp \
    src/cheat/esp.cpp \
    src/cheat/speed.cpp \
    src/resolver/resolver.cpp \
    src/anti/anti_forensics.cpp \
    -o build/controller.exe \
    -lpsapi -lntdll -ladvapi32

echo "[*] built build/controller.exe"
