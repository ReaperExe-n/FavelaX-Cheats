#include "scan.h"
#include <cstring>
#include <cctype>
#include <cstdlib>

Pattern Scanner::parse(const std::string& sig) {
    Pattern p;
    size_t i = 0;

    while (i < sig.size()) {
        while (i < sig.size() && std::isspace((unsigned char)sig[i])) ++i;
        if (i >= sig.size()) break;

        if (sig[i] == '?') {
            p.bytes.push_back(0);
            p.mask.push_back(0);
            i += (i + 1 < sig.size() && sig[i + 1] == '?') ? 2 : 1;
        } else {
            char hex[3] = { sig[i], '0', 0 };
            if (i + 1 < sig.size()) hex[1] = sig[i + 1];
            p.bytes.push_back((u8)std::strtoul(hex, nullptr, 16));
            p.mask.push_back(1);
            i += 2;
        }
    }
    return p;
}