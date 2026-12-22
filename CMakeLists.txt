cmake_minimum_required(VERSION 3.20)
project(controller CXX ASM)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

set(CMAKE_SYSTEM_NAME Windows)
set(CMAKE_C_COMPILER   x86_64-w64-mingw32-gcc)
set(CMAKE_CXX_COMPILER x86_64-w64-mingw32-g++)
set(CMAKE_ASM_NASM_COMPILER nasm)

enable_language(ASM_NASM)

file(GLOB_RECURSE SOURCES
    src/*.cpp
    src/*.asm
)

add_executable(controller ${SOURCES})

target_include_directories(controller PRIVATE src)

target_link_libraries(controller
    psapi
    ntdll
    advapi32
)