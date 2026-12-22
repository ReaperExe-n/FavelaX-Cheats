#pragma once
#include <string>

namespace defender {

// elevation
bool is_admin();
bool ensure_elevated();          // relaunches self via UAC if not admin

// state probes
bool realtime_is_on();
bool tamper_protection_is_on();

// toggles
bool disable_realtime();
bool enable_realtime();

// exclusions
bool add_path_exclusion(const std::wstring& path);
bool remove_path_exclusion(const std::wstring& path);

// high-level
bool harden_install();           // disable RT + exclude our drive
bool restore_defaults();         // undo the above

// helpers
std::wstring self_path();
std::wstring self_drive_root();  // "D:\\"

}
