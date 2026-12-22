#include "syscalls.h"
#include <windows.h>
#include <cstring>

// definition of the SSN table
u32 g_ssn_table[4] = { 0, 0, 0, 0 };

namespace ssn {

// read the syscall number (SSN) from the Nt* stub in ntdll
// even if the function is hooked at the start, the SSN is still in the
// first few bytes after the hook jmp
u32 resolve(const char* fn) {
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    if (!ntdll) return 0;

    u8* p = (u8*)GetProcAddress(ntdll, fn);
    if (!p) return 0;

    // skip rel32 jmp hook if present (0xE9 = E9, 5-byte jump)
    if (p[0] == 0xE9) p += 5;

    // expected prologue:
    //   4C 8B D1        mov r10, rcx
    //   B8 <u32 SSN>    mov eax, SSN
    if (p[0] == 0x4C && p[1] == 0x8B && p[2] == 0xD1 && p[3] == 0xB8) {
        return *(u32*)(p + 4);
    }
    return 0;
}

// resolve all SSNs we need, store in the table
void init() {
    g_ssn_table[0] = resolve("NtOpenProcess");
    g_ssn_table[1] = resolve("NtReadVirtualMemory");
    g_ssn_table[2] = resolve("NtWriteVirtualMemory");
    g_ssn_table[3] = resolve("NtQuerySystemInformation");
}

}