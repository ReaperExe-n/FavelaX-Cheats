#include "log.h"
#include <cstdio>

namespace klog {

void info(const std::string& m) {
    std::printf("[*] %s\n", m.c_str());
    std::fflush(stdout);
}

void warn(const std::string& m) {
    std::printf("[!] %s\n", m.c_str());
    std::fflush(stdout);
}

void error(const std::string& m) {
    std::printf("[-] %s\n", m.c_str());
    std::fflush(stdout);
}

void hex(const std::string& l, u64 v) {
    std::printf("[*] %s: 0x%llX\n", l.c_str(), (unsigned long long)v);
    std::fflush(stdout);
}

}