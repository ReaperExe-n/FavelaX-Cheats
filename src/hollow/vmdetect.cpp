#include "vmdetect.h"
#include <intrin.h>
#include <cstring>
#include <string>
#include <tlhelp32.h>
#include <iphlpapi.h>
#include <cstdint>

#pragma comment(lib, "iphlpapi.lib")

namespace kanha {

bool cpuid_hypervisor() {
    int regs[4] = {};
#if defined(_MSC_VER)
    __cpuid(regs, 1);
#else
    __asm__ volatile("cpuid"
                     : "=a"(regs[0]), "=b"(regs[1]),
                       "=c"(regs[2]), "=d"(regs[3])
                     : "a"(1));
#endif
    return (regs[2] & (1 << 31)) != 0;
}

bool suspicious_mac() {
    // Fetch adapter info via GetAdaptersInfo, check OUI prefixes.
    ULONG buf_len = 0;
    GetAdaptersInfo(nullptr, &buf_len);
    if (!buf_len) return false;

    IP_ADAPTER_INFO* buf = (IP_ADAPTER_INFO*)malloc(buf_len);
    if (!buf) return false;
    if (GetAdaptersInfo(buf, &buf_len) != ERROR_SUCCESS) {
        free(buf); return false;
    }

    static const uint8_t ouis[][3] = {
        {0x00, 0x05, 0x69}, // VMware 1
        {0x00, 0x0C, 0x29}, // VMware 2
        {0x00, 0x1C, 0x14}, // VMware 3
        {0x00, 0x50, 0x56}, // VMware 4
        {0x08, 0x00, 0x27}, // VirtualBox
        {0x00, 0x15, 0x5D}, // Hyper-V
        {0x00, 0x16, 0x3E}, // Xen
        {0x52, 0x54, 0x00}, // QEMU
    };

    bool found = false;
    for (auto a = buf; a; a = a->Next) {
        for (auto& oui : ouis) {
            if (a->AddressLength >= 3 &&
                a->Address[0] == oui[0] &&
                a->Address[1] == oui[1] &&
                a->Address[2] == oui[2]) {
                found = true; break;
            }
        }
        if (found) break;
    }
    free(buf);
    return found;
}

bool small_system() {
    // RAM < 4 GB
    MEMORYSTATUSEX ms{ sizeof(ms) };
    if (GlobalMemoryStatusEx(&ms)) {
        if (ms.ullTotalPhys < (4ULL * 1024 * 1024 * 1024)) return true;
    }

    // System drive < 60 GB
    ULARGE_INTEGER free_b{}, total_b{};
    if (GetDiskFreeSpaceExA("C:\\", &free_b, &total_b, nullptr)) {
        if (total_b.QuadPart < (60ULL * 1024 * 1024 * 1024)) return true;
    }
    return false;
}

bool sandbox_name() {
    char user[256] = {};
    DWORD len = sizeof(user);
    if (GetUserNameA(user, &len)) {
        static const char* blacklist[] = {
            "sandbox", "malware", "analyst", "vmuser", "test", "john", "cuckoo"
        };
        for (auto b : blacklist) {
            if (_stricmp(user, b) == 0) return true;
        }
    }
    char host[256] = {};
    len = sizeof(host);
    if (GetComputerNameA(host, &len)) {
        static const char* blacklist[] = {
            "sandbox", "malware", "analysis", "cuckoo", "vmware", "vbox"
        };
        for (auto b : blacklist) {
            if (strstr(host, b) || strstr(_strlwr(host), b)) return true;
        }
    }
    return false;
}

bool analysis_tools_running() {
    static const wchar_t* names[] = {
        L"procexp.exe", L"procexp64.exe",
        L"procmon.exe", L"procmon64.exe",
        L"wireshark.exe", L"fiddler.exe",
        L"x64dbg.exe", L"x32dbg.exe",
        L"ollydbg.exe", L"ida64.exe", L"ida.exe",
        L"ghidra.exe", L"cheatengine-x86_64.exe",
        L"windbg.exe", L"dnspy.exe",
        L"pestudio.exe", L"pe-bear.exe",
        L"autoruns.exe", L"autoruns64.exe",
    };

    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return false;

    PROCESSENTRY32W pe{ sizeof(pe) };
    bool found = false;
    if (Process32FirstW(snap, &pe)) {
        do {
            for (auto n : names) {
                if (_wcsicmp(pe.szExeFile, n) == 0) { found = true; break; }
            }
            if (found) break;
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return found;
}

bool looks_like_analysis_environment() {
    return cpuid_hypervisor()
        || suspicious_mac()
        || small_system()
        || sandbox_name()
        || analysis_tools_running();
}

} // namespace kanha
