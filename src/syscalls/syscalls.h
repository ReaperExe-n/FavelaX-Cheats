#pragma once
#include "../util/types.h"
#include <windows.h>
#include <winternl.h>

extern "C" {
    // direct syscall stubs (defined in syscalls.asm)
    NTSTATUS NtOpenProcess_Direct(PHANDLE, ACCESS_MASK,
                                  POBJECT_ATTRIBUTES, PCLIENT_ID);
    NTSTATUS NtReadVirtualMemory_Direct(HANDLE, PVOID, PVOID, SIZE_T, PSIZE_T);
    NTSTATUS NtWriteVirtualMemory_Direct(HANDLE, PVOID, PVOID, SIZE_T, PSIZE_T);
    NTSTATUS NtQuerySystemInformation_Direct(ULONG, PVOID, ULONG, PULONG);

    // SSN table — declared here, defined in ssn_resolver.cpp
    extern u32 g_ssn_table[4];
}

namespace ssn {
    u32 resolve(const char* func_name);
    void init();
}