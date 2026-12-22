#include "mem.h"
#include "../util/log.h"
#include <tlhelp32.h>
#include <psapi.h>

static DWORD find_pid(const std::wstring& name) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;

    PROCESSENTRY32W pe{ sizeof(pe) };
    DWORD found = 0;

    if (Process32FirstW(snap, &pe)) {
        do {
            if (_wcsicmp(pe.szExeFile, name.c_str()) == 0) {
                found = pe.th32ProcessID;
                break;
            }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return found;
}

bool Process::enable_debug_privilege() {
    HANDLE tok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(),
                          TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok))
        return false;

    TOKEN_PRIVILEGES tp{};
    tp.PrivilegeCount = 1;
    LookupPrivilegeValueW(nullptr, L"SeDebugPrivilege", &tp.Privileges[0].Luid);
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;

    BOOL ok = AdjustTokenPrivileges(tok, FALSE, &tp, 0, nullptr, nullptr);
    CloseHandle(tok);
    return ok && GetLastError() == ERROR_SUCCESS;
}

bool Process::attach(const std::wstring& name) {
    enable_debug_privilege();

    pid = find_pid(name);
    if (!pid) {
        klog::error("process not found: " + std::string(name.begin(), name.end()));
        return false;
    }

    h = OpenProcess(PROCESS_ALL_ACCESS, FALSE, pid);
    if (!h) {
        klog::error("OpenProcess failed (err " + std::to_string(GetLastError()) + ")");
        return false;
    }

    BOOL wow = FALSE;
    IsWow64Process(h, &wow);
    is64 = !wow;

    klog::info("attached to pid " + std::to_string(pid));
    return true;
}

void Process::detach() {
    if (h) { CloseHandle(h); h = nullptr; }
}

bool Process::read(uptr addr, void* buf, size_t n) {
    SIZE_T got = 0;
    return ReadProcessMemory(h, (LPCVOID)addr, buf, n, &got) && got == n;
}

bool Process::write(uptr addr, const void* buf, size_t n) {
    SIZE_T put = 0;
    return WriteProcessMemory(h, (LPVOID)addr, buf, n, &put) && put == n;
}

std::vector<Process::Region> Process::regions(DWORD filter) {
    std::vector<Region> out;
    MEMORY_BASIC_INFORMATION mbi{};
    uptr addr = 0;

    while (VirtualQueryEx(h, (LPCVOID)addr, &mbi, sizeof(mbi))) {
        if (mbi.State == MEM_COMMIT && (mbi.Protect & filter)) {
            out.push_back({
                (uptr)mbi.BaseAddress,
                (size_t)mbi.RegionSize,
                mbi.Protect,
                mbi.Type
            });
        }
        addr += mbi.RegionSize;
        if (addr < (uptr)mbi.BaseAddress) break;
    }
    return out;
}