#pragma once
#include <windows.h>

namespace kanha {

// Returns true if we believe a debugger is attached or a human is
// actively inspecting this process. Callers should bail out cleanly.
bool debugger_present();

// True if any DR (debug register) slot is set — hardware breakpoints.
bool hardware_breakpoints_set();

// True if the PEB's BeingDebugged flag or NtGlobalFlag is set.
bool peb_flags_set();

// Aggregate — any single check tripping = true.
bool is_being_debugged();

} // namespace kanha
