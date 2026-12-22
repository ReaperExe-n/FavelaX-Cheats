#include "syscalls.h"
#include <winternl.h>
#include <cstring>

namespace kanha {

uint32_t resolve_ssn(const char* func_name) {
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    if (!ntdll) return 0;
    uint8_t* fn = reinterpret_cast<uint8_t*>(GetProcAddress(ntdll, func_name));
    if (!fn) return 0;

    for (int i = 0; i < 32; ++i) {
        if (fn[i] == 0x4C && fn[i+1] == 0x8B &&
            fn[i+2] == 0xD1 && fn[i+3] == 0xB8) {
            return *reinterpret_cast<uint32_t*>(fn + i + 4);
        }
    }
    return 0;
}

// ---- trampoline allocator --------------------------------------------------
// One RWX page, filled with tiny stubs. Each stub is:
//   4C 8B D1       mov r10, rcx
//   B8 xx xx xx xx mov eax, <ssn>
//   0F 05          syscall
//   C3             ret
// 11 bytes, padded to 16 for alignment.
static uint8_t* g_page = nullptr;
static size_t   g_used = 0;
constexpr size_t kStubSize = 16;

static uintptr_t make_trampoline(uint32_t ssn) {
    if (!g_page) {
        g_page = (uint8_t*)VirtualAlloc(nullptr, 0x1000,
                                        MEM_COMMIT | MEM_RESERVE,
                                        PAGE_EXECUTE_READWRITE);
        if (!g_page) return 0;
        g_used = 0;
    }
    if (g_used + kStubSize > 0x1000) return 0;

    uint8_t* p = g_page + g_used;
    g_used += kStubSize;

    p[0] = 0x4C; p[1] = 0x8B; p[2] = 0xD1;   // mov r10, rcx
    p[3] = 0xB8;                              // mov eax, imm32
    *reinterpret_cast<uint32_t*>(p + 4) = ssn;
    p[8] = 0x0F; p[9] = 0x05;                 // syscall
    p[10] = 0xC3;                             // ret
    for (int i = 11; i < 16; ++i) p[i] = 0x90; // nop padding

    return (uintptr_t)p;
}

bool resolve_stub(const char* func_name, SyscallStub& out) {
    uint32_t ssn = resolve_ssn(func_name);
    if (!ssn) return false;
    out.ssn = ssn;
    out.tramp = make_trampoline(ssn);
    return out.tramp != 0;
}

// ---- typed function pointers ----------------------------------------------
typedef NTSTATUS (NTAPI *NtOpenProcess_t)
    (HANDLE*, ACCESS_MASK, OBJECT_ATTRIBUTES*, CLIENT_ID*);
typedef NTSTATUS (NTAPI *NtRead_t)
    (HANDLE, PVOID, PVOID, SIZE_T, PSIZE_T);
typedef NTSTATUS (NTAPI *NtWrite_t)
    (HANDLE, PVOID, PVOID, SIZE_T, PSIZE_T);
typedef NTSTATUS (NTAPI *NtProtect_t)
    (HANDLE, PVOID*, PSIZE_T, ULONG, PULONG);
typedef NTSTATUS (NTAPI *NtAlloc_t)
    (HANDLE, PVOID*, ULONG_PTR, PSIZE_T, ULONG, ULONG);
typedef NTSTATUS (NTAPI *NtThread_t)
    (HANDLE, PULONG);

#define RESOLVE_ONCE(var, name, type)                     \
    static type var = nullptr;                            \
    if (!var) {                                           \
        SyscallStub _s{};                                 \
        if (!resolve_stub(name, _s)) return 0xC0000001;   \
        var = (type)_s.tramp;                             \
    }

NTSTATUS NtOpenProcess(HANDLE* handle, ACCESS_MASK access,
                       OBJECT_ATTRIBUTES* oa, CLIENT_ID* cid) {
    RESOLVE_ONCE(fn, "NtOpenProcess", NtOpenProcess_t);
    return fn(handle, access, oa, cid);
}

NTSTATUS NtReadVirtualMemory(HANDLE proc, PVOID base, PVOID buf,
                             SIZE_T size, PSIZE_T read) {
    RESOLVE_ONCE(fn, "NtReadVirtualMemory", NtRead_t);
    return fn(proc, base, buf, size, read);
}

NTSTATUS NtWriteVirtualMemory(HANDLE proc, PVOID base, PVOID buf,
                              SIZE_T size, PSIZE_T written) {
    RESOLVE_ONCE(fn, "NtWriteVirtualMemory", NtWrite_t);
    return fn(proc, base, buf, size, written);
}

NTSTATUS NtProtectVirtualMemory(HANDLE proc, PVOID* base, PSIZE_T size,
                                ULONG new_protect, PULONG old_protect) {
    RESOLVE_ONCE(fn, "NtProtectVirtualMemory", NtProtect_t);
    return fn(proc, base, size, new_protect, old_protect);
}

NTSTATUS NtAllocateVirtualMemory(HANDLE proc, PVOID* base, ULONG_PTR zero,
                                 PSIZE_T size, ULONG type, ULONG protect) {
    RESOLVE_ONCE(fn, "NtAllocateVirtualMemory", NtAlloc_t);
    return fn(proc, base, zero, size, type, protect);
}

NTSTATUS NtSuspendThread(HANDLE thread, PULONG prev) {
    RESOLVE_ONCE(fn, "NtSuspendThread", NtThread_t);
    return fn(thread, prev);
}

NTSTATUS NtResumeThread(HANDLE thread, PULONG prev) {
    RESOLVE_ONCE(fn, "NtResumeThread", NtThread_t);
    return fn(thread, prev);
}

} // namespace kanha
