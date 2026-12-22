#pragma once
#include <string>
#include <array>
#include <cstddef>
#include <cstdint>

namespace kanha {

constexpr uint8_t key_at(std::size_t i) {
    return static_cast<uint8_t>((i * 0x5B + 0x37) & 0xFF);
}

template <std::size_t N>
struct XorStr {
    std::array<char, N> data{};

    constexpr XorStr(const char (&s)[N]) {
        for (std::size_t i = 0; i < N; ++i)
            data[i] = static_cast<char>(s[i] ^ key_at(i));
    }

    std::string get() const {
        std::string out(N - 1, 0);
        for (std::size_t i = 0; i + 1 < N; ++i)
            out[i] = static_cast<char>(data[i] ^ key_at(i));
        return out;
    }
};

} // namespace kanha

#define XS(lit) (kanha::XorStr<sizeof(lit)>{lit}.get())
