#include "regions.h"

#include <windows.h>
#include <algorithm>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <map>
#include <vector>

namespace regions {

std::vector<Process::Region> top_by_size(Process& p, size_t n) {
    auto all = p.regions(
        PAGE_READWRITE | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_READ);
    std::sort(all.begin(), all.end(),
        [](const Process::Region& a, const Process::Region& b) {
            return a.size > b.size;
        });
    if (all.size() > n) all.resize(n);
    return all;
}

// Find the address window that contains the most bytes of MEM_PRIVATE,
// non-executable memory. This is where the guest RAM lives on MSI App Player.
Process::Region largest_cluster(Process& p) {
    auto all = p.regions(
        PAGE_READWRITE | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_READ);

    // Only consider MEM_PRIVATE regions (type 0x20000).
    // MEM_IMAGE (0x1000000) = DLLs/EXEs — skip.
    std::vector<Process::Region> candidates;
    for (auto& r : all) {
        if (r.type == 0x20000) candidates.push_back(r);
    }

    if (candidates.empty()) return {};

    // Bucket into 8 GB windows based on base address
    const uintptr_t WINDOW = 0x200000000ULL;  // 8 GB
    std::map<uintptr_t, size_t> buckets;
    for (auto& r : candidates) {
        uintptr_t bucket_base = (r.base / WINDOW) * WINDOW;
        buckets[bucket_base] += r.size;
    }

    // pick the bucket with most bytes
    uintptr_t best_base = 0;
    size_t    best_size = 0;
    for (auto& [base, size] : buckets) {
        if (size > best_size) {
            best_size = size;
            best_base = base;
        }
    }

    return { best_base, best_size, 0x4, 0x20000 };
}

Process::Region guess_guest_ram(Process& p) {
    return largest_cluster(p);
}

// ============================================================
// region dumper
// ============================================================

bool dump_one_region(Process& p, uintptr_t base, size_t size,
                     const std::string& path) {
    std::vector<uint8_t> buf(size);
    SIZE_T got = 0;
    if (!ReadProcessMemory(p.h, (LPCVOID)base,
                           buf.data(), size, &got) || got == 0)
        return false;
    std::ofstream f(path, std::ios::binary);
    if (!f) return false;
    f.write((const char*)buf.data(), (std::streamsize)got);
    return true;
}

int dump_all_regions(Process& p, const std::string& outDir) {
    std::filesystem::create_directories(outDir);

    std::ofstream manifest(outDir + "/manifest.json");
    manifest << "{\n  \"pid\": " << p.pid << ",\n  \"regions\": [\n";

    int idx = 0;
    bool first = true;
    size_t total = 0;

    for (auto& r : p.regions(MEM_COMMIT)) {
        if (!(r.protect & (PAGE_READONLY | PAGE_READWRITE |
                           PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE)))
            continue;
        if (r.protect & PAGE_GUARD) continue;
        if (r.size < 0x1000 || r.size > 0x40000000ull) continue;

        char fname[128];
        snprintf(fname, sizeof(fname), "region_%d_%llx.bin",
                 idx, (unsigned long long)r.base);

        std::string path = outDir + "/" + fname;
        if (!dump_one_region(p, r.base, r.size, path)) continue;

        if (!first) manifest << ",\n";
        first = false;
        manifest << "    { \"file\": \"" << fname
                 << "\", \"base\": " << std::dec << r.base
                 << ", \"size\": " << r.size
                 << ", \"protect\": " << r.protect
                 << ", \"type\": " << r.type << " }";

        printf("  [%d] base=0x%llx size=0x%zx type=0x%x\n", idx,
               (unsigned long long)r.base, r.size, r.type);
        total += r.size;
        idx++;
    }

    manifest << "\n  ],\n  \"total_bytes\": " << total << "\n}\n";
    printf("[+] dumped %d regions, %zu bytes total\n", idx, total);
    return idx;
}

}  // namespace regions