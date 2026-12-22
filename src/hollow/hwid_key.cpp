#include "hwid.h"
#include <cstdio>
#include <string>

int wmain() {
    std::string hex = kanha::derive_key_hex();
    std::printf("%s\n", hex.c_str());
    return 0;
}
