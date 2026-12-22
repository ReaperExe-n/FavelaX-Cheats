#pragma once
#include <windows.h>
#include <cstdint>
#include <array>
#include <string>

namespace kanha {

// Collects hardware identifiers, hashes them, returns a 32-byte key.
// Deterministic per machine — same machine always returns the same key.
std::array<uint8_t, 32> derive_key();

// Hex string version, for printing / tooling.
std::string derive_key_hex();

} // namespace kanha
