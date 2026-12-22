#pragma once
#include <windows.h>

namespace kanha {

// CPUID hypervisor-present bit — catches ESXi, VMware, Hyper-V, Xen, QEMU.
bool cpuid_hypervisor();

// VMware / VBox / Hyper-V MAC OUI prefixes on any adapter.
bool suspicious_mac();

// System disk < 60 GB or RAM < 4 GB — typical of analysis VMs.
bool small_system();

// Username or hostname matches known sandbox patterns.
bool sandbox_name();

// Common analysis tools running on the box.
bool analysis_tools_running();

// Aggregate — any single check tripping = true.
bool looks_like_analysis_environment();

} // namespace kanha
