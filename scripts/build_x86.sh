#!/usr/bin/env bash
set -e
cd "$(dirname "$0")/.."
mkdir -p build

echo "[*] assembling syscalls (x86)..."
nasm -f win32 src/syscalls/syscalls.asm -o build/syscalls_x86.obj

echo "[*] compiling controller (x86)..."
i686-w64-mingw32-g++ \
    -O2 -std=c++20 -static -m32 \
    -Isrc \
    src/main.cpp \
    src/mem/mem.cpp \
    src/mem/regions.cpp \
    src/scan/scan.cpp \
    src/scan/pattern.cpp \
    src/util/log.cpp \
    build/syscalls_x86.obj \
    -o build/controller_x86.exe \
    -lpsapi -lntdll -ladvapi32

echo "[*] built build/controller_x86.exe"