#pragma once
#include <windows.h>
#include <winternl.h>
#include <cstdint>

namespace kanha {

struct SyscallStub {
    uint32_t  ssn   = 0;
    uintptr_t tramp = 0;
};

uint32_t resolve_ssn(const char* func_name);
bool     resolve_stub(const char* func_name, SyscallStub& out);

NTSTATUS NtOpenProcess(HANDLE* handle, ACCESS_MASK access,
                       OBJECT_ATTRIBUTES* oa, CLIENT_ID* cid);

NTSTATUS NtReadVirtualMemory(HANDLE proc, PVOID base, PVOID buf,
                             SIZE_T size, PSIZE_T read);

NTSTATUS NtWriteVirtualMemory(HANDLE proc, PVOID base, PVOID buf,
                              SIZE_T size, PSIZE_T written);

NTSTATUS NtProtectVirtualMemory(HANDLE proc, PVOID* base, PSIZE_T size,
                                ULONG new_protect, PULONG old_protect);

NTSTATUS NtAllocateVirtualMemory(HANDLE proc, PVOID* base, ULONG_PTR zero,
                                 PSIZE_T size, ULONG type, ULONG protect);

NTSTATUS NtSuspendThread(HANDLE thread, PULONG prev);
NTSTATUS NtResumeThread(HANDLE thread, PULONG prev);

} // namespace kanha
