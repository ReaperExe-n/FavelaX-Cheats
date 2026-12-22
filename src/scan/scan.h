#pragma once
#include "../mem/mem.h"
#include "../util/types.h"
#include <string>
#include <vector>

struct Pattern {
    std::vector<u8> bytes;
    std::vector<u8> mask;   // 1 = match, 0 = wildcard
};

class Scanner {
public:
    explicit Scanner(Process& p) : proc(p) {}

    std::vector<uptr> scan_region(uptr base, size_t size, const Pattern& pat);
    std::vector<uptr> scan_all(const Pattern& pat, size_t max_hits = 32);
    std::vector<uptr> scan_range(uptr base, size_t size, const Pattern& pat);

    static Pattern parse(const std::string& sig);

private:
    Process& proc;
};