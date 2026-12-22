#include "scan.h"
#include <vector>

std::vector<uptr> Scanner::scan_region(uptr base, size_t size, const Pattern& pat) {
    std::vector<uptr> hits;
    if (pat.bytes.empty() || size < pat.bytes.size()) return hits;

    std::vector<u8> buf(size);
    if (!proc.read(base, buf.data(), size)) return hits;

    const size_t N = pat.bytes.size();
    const size_t M = size - N;

    for (size_t i = 0; i <= M; ++i) {
        bool ok = true;
        for (size_t j = 0; j < N; ++j) {
            if (pat.mask[j] && buf[i + j] != pat.bytes[j]) {
                ok = false;
                break;
            }
        }
        if (ok) hits.push_back(base + i);
    }
    return hits;
}

std::vector<uptr> Scanner::scan_all(const Pattern& pat, size_t max_hits) {
    std::vector<uptr> out;
    for (auto& r : proc.regions(
            PAGE_READWRITE | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_READ)) {

        auto h = scan_region(r.base, r.size, pat);
        for (auto a : h) {
            out.push_back(a);
            if (out.size() >= max_hits) return out;
        }
    }
    return out;
}

std::vector<uptr> Scanner::scan_range(uptr base, size_t size, const Pattern& pat) {
    return scan_region(base, size, pat);
}