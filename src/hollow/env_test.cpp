#include "antidebug.h"
#include "vmdetect.h"
#include <cstdio>

int wmain() {
    std::puts("[*] antidebug checks:");

    std::printf("    IsDebuggerPresent / NtQuery       : %s\n",
        kanha::debugger_present() ? "TRIPPED" : "clean");
    std::printf("    Hardware breakpoints (DR regs)    : %s\n",
        kanha::hardware_breakpoints_set() ? "TRIPPED" : "clean");
    std::printf("    PEB BeingDebugged / NtGlobalFlag  : %s\n",
        kanha::peb_flags_set() ? "TRIPPED" : "clean");
    std::printf("    AGGREGATE is_being_debugged()     : %s\n",
        kanha::is_being_debugged() ? "TRIPPED" : "clean");

    std::puts("\n[*] VM / sandbox checks:");

    std::printf("    CPUID hypervisor bit              : %s\n",
        kanha::cpuid_hypervisor() ? "TRIPPED" : "clean");
    std::printf("    Suspicious MAC OUI                : %s\n",
        kanha::suspicious_mac() ? "TRIPPED" : "clean");
    std::printf("    Small system (RAM/disk)           : %s\n",
        kanha::small_system() ? "TRIPPED" : "clean");
    std::printf("    Sandbox username/hostname         : %s\n",
        kanha::sandbox_name() ? "TRIPPED" : "clean");
    std::printf("    Analysis tools running            : %s\n",
        kanha::analysis_tools_running() ? "TRIPPED" : "clean");
    std::printf("    AGGREGATE looks_like_analysis()   : %s\n",
        kanha::looks_like_analysis_environment() ? "TRIPPED" : "clean");

    return 0;
}
