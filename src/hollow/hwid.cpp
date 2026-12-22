#include "hwid.h"
#include <cstring>
#include <cstdio>
#include <string>
#include <intrin.h>
#include <bcrypt.h>

#pragma comment(lib, "bcrypt.lib")

namespace kanha {

// ---- SHA-256 via CNG (bcrypt) ----------------------------------------------
static void sha256(const void* data, size_t len, uint8_t out[32]) {
    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM,
                                nullptr, 0);
    BCRYPT_HASH_HANDLE hHash = nullptr;
    BCryptCreateHash(hAlg, &hHash, nullptr, 0, nullptr, 0, 0);
    BCryptHashData(hHash, (PUCHAR)data, (ULONG)len, 0);
    BCryptFinishHash(hHash, out, 32, 0);
    BCryptDestroyHash(hHash);
    BCryptCloseAlgorithmProvider(hAlg, 0);
}

// ---- individual hardware sources -------------------------------------------

static std::string machine_guid() {
    // HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid
    HKEY k = nullptr;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE,
                      "SOFTWARE\\Microsoft\\Cryptography",
                      0, KEY_READ | KEY_WOW64_64KEY, &k) != ERROR_SUCCESS)
        return {};
    char buf[128] = {};
    DWORD sz = sizeof(buf), type = 0;
    RegQueryValueExA(k, "MachineGuid", nullptr, &type,
                     (LPBYTE)buf, &sz);
    RegCloseKey(k);
    return std::string(buf);
}

static std::string volume_serial() {
    DWORD serial = 0;
    GetVolumeInformationA("C:\\", nullptr, 0, &serial, nullptr, nullptr,
                          nullptr, 0);
    char buf[16] = {};
    std::snprintf(buf, sizeof(buf), "%08lX", serial);
    return std::string(buf);
}

static std::string cpu_brand() {
    int regs[4] = {};
    char brand[49] = {};
#if defined(__GNUC__) || defined(__clang__)
    __asm__ volatile("cpuid" : "=a"(regs[0]), "=b"(regs[1]),
                                "=c"(regs[2]), "=d"(regs[3])
                     : "a"(0x80000002));
    memcpy(brand + 0,  regs, 16);
    __asm__ volatile("cpuid" : "=a"(regs[0]), "=b"(regs[1]),
                                "=c"(regs[2]), "=d"(regs[3])
                     : "a"(0x80000003));
    memcpy(brand + 16, regs, 16);
    __asm__ volatile("cpuid" : "=a"(regs[0]), "=b"(regs[1]),
                                "=c"(regs[2]), "=d"(regs[3])
                     : "a"(0x80000004));
    memcpy(brand + 32, regs, 16);
#endif
    return std::string(brand);
}

static std::string computer_name() {
    char buf[256] = {};
    DWORD sz = sizeof(buf);
    GetComputerNameA(buf, &sz);
    return std::string(buf);
}

// ---- aggregate --------------------------------------------------------------

std::array<uint8_t, 32> derive_key() {
    std::string blob;
    blob += machine_guid();
    blob += "|";
    blob += volume_serial();
    blob += "|";
    blob += cpu_brand();
    blob += "|";
    blob += computer_name();

    std::array<uint8_t, 32> key{};
    sha256(blob.data(), blob.size(), key.data());
    return key;
}

std::string derive_key_hex() {
    auto key = derive_key();
    static const char* hex = "0123456789abcdef";
    std::string out;
    out.reserve(64);
    for (auto b : key) {
        out.push_back(hex[b >> 4]);
        out.push_back(hex[b & 0xF]);
    }
    return out;
}

} // namespace kanha
