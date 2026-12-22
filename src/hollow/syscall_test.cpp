#include "syscalls.h"
#include <cstdio>
#include <windows.h>
#include <winternl.h>

int wmain() {
    std::puts("[*] resolving SSNs...");

    const char* names[] = {
        "NtOpenProcess",
        "NtReadVirtualMemory",
        "NtWriteVirtualMemory",
        "NtAllocateVirtualMemory",
        "NtProtectVirtualMemory",
        "NtSuspendThread",
        "NtResumeThread",
    };

    for (auto n : names) {
        uint32_t ssn = kanha::resolve_ssn(n);
        std::printf("    %-26s SSN = 0x%04X\n", n, ssn);
    }

    std::puts("\n[*] calling NtOpenProcess on self via direct syscall...");

    CLIENT_ID cid{};
    cid.UniqueProcess = (HANDLE)(uintptr_t)GetCurrentProcessId();
    cid.UniqueThread  = nullptr;

    OBJECT_ATTRIBUTES oa{};
    oa.Length = sizeof(oa);

    HANDLE h = nullptr;
    NTSTATUS st = kanha::NtOpenProcess(&h, PROCESS_QUERY_INFORMATION,
                                       &oa, &cid);
    std::printf("    status = 0x%08lX\n", (unsigned long)st);
    std::printf("    handle = %p\n", h);

    if (st == 0 && h) {
        std::puts("\n[+] HellsGate works. No ntdll.dll userland call was made.");
        CloseHandle(h);
    } else {
        std::puts("\n[-] syscall failed.");
    }
    return 0;
}
