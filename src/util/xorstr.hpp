#pragma once
#include "types.h"
#include <array>
#include <string>
#include <cstddef>

namespace xs {
    constexpr u64 KEY = 0xA7C3F19B5E2D8461ULL;

    template <size_t N>
    struct Enc {
        std::array<char, N> d{};
        constexpr Enc(const char (&s)[N]) {
            for (size_t i = 0; i < N; ++i)
                d[i] = s[i] ^ (char)((KEY >> ((i & 7) * 8)) & 0xFF);
        }
        std::string dec() const {
            std::string out(N - 1, 0);
            for (size_t i = 0; i < N - 1; ++i)
                out[i] = d[i] ^ (char)((KEY >> ((i & 7) * 8)) & 0xFF);
            return out;
        }
    };
}

#define XS(s) ([] { constexpr xs::Enc e(s); return e.dec(); }())