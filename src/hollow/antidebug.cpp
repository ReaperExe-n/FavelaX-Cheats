#include "antidebug.h"
#include "syscalls.h"
#include <winternl.h>
#include <cstring>

namespace kanha {

bool debugger_present() {
    if (IsDebuggerPresent()) return true;

    BOOL remote = FALSE;
    if (CheckRemoteDebuggerPresent(GetCurrentProcess(), &remote) && remote)
        return true;

    // NtQueryInformationProcess -> ProcessDebugPort
    // 0 means no debugger, non-zero means yes.
    typedef NTSTATUS (NTAPI *NtQIP_t)
        (HANDLE, PROCESSINFOCLASS, PVOID, ULONG, PULONG);
    auto NtQIP = (NtQIP_t)GetProcAddress(GetModuleHandleA("ntdll.dll"),
                                          "NtQueryInformationProcess");
    if (NtQIP) {
        DWORD_PTR debug_port = 0;
        ULONG ret = 0;
        if (NtQIP(GetCurrentProcess(), (PROCESSINFOCLASS)7 /*ProcessDebugPort*/,
                  &debug_port, sizeof(debug_port), &ret) >= 0) {
            if (debug_port != 0) return true;
        }
        // ProcessDebugFlags = 0x1F — 0 means being debugged, 1 means not.
        DWORD debug_flags = 0;
        if (NtQIP(GetCurrentProcess(), (PROCESSINFOCLASS)0x1F,
                  &debug_flags, sizeof(debug_flags), &ret) >= 0) {
            if (debug_flags == 0) return true;
        }
        // ProcessDebugObjectHandle = 0x1E
        HANDLE dbg_obj = nullptr;
        if (NtQIP(GetCurrentProcess(), (PROCESSINFOCLASS)0x1E,
                  &dbg_obj, sizeof(dbg_obj), &ret) >= 0) {
            if (dbg_obj != nullptr) return true;
        }
    }
    return false;
}

bool hardware_breakpoints_set() {
    CONTEXT ctx{};
    ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    if (!GetThreadContext(GetCurrentThread(), &ctx)) return false;

    return ctx.Dr0 || ctx.Dr1 || ctx.Dr2 || ctx.Dr3;
}

bool peb_flags_set() {
    // PEB -> BeingDebugged at offset 0x02 (x64)
    // PEB -> NtGlobalFlag at offset 0xBC (x64)
    // We can use __readgsqword(0x60) to get the PEB pointer.
#if defined(_MSC_VER)
    auto peb = (uint8_t*)__readgsqword(0x60);
#else
    uint8_t* peb = nullptr;
    __asm__ volatile("movq %%gs:0x60, %0" : "=r"(peb));
#endif
    if (!peb) return false;

    if (peb[0x02] != 0) return true;      // BeingDebugged

    DWORD nt_global_flag = *reinterpret_cast<DWORD*>(peb + 0xBC);
    // FLG_HEAP_ENABLE_TAIL_CHECK | FLG_HEAP_ENABLE_FREE_CHECK | FLG_HEAP_VALIDATE_PARAMETERS
    // = 0x70 when a debugger is attached with heap debug flags.
    if (nt_global_flag & 0x70) return true;

    return false;
}

bool is_being_debugged() {
    return debugger_present()
        || hardware_breakpoints_set()
        || peb_flags_set();
}

} // namespace kanha
