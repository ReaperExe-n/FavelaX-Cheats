#include "mem/mem.h"
#include "mem/regions.h"
#include "scan/scan.h"
#include "syscalls/syscalls.h"
#include "util/log.h"
#include "util/xorstr.hpp"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include <algorithm>

static void usage() {
    klog::info("usage:");
    klog::info("  controller.exe --regions");
    klog::info("  controller.exe --scan \"<pattern>\"");
    klog::info("  controller.exe --dump <addr-hex> <size>");
    klog::info("  controller.exe --dump-all <outDir>");
    klog::info("  controller.exe --guess-ram");
    klog::info("  controller.exe --topsizes");
}

static void cmd_regions(Process& p) {
    auto all = p.regions(
        PAGE_READWRITE | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_READ);

    klog::info("total regions: " + std::to_string(all.size()));

    for (auto& r : all) {
        char buf[160];
        std::snprintf(buf, sizeof(buf),
            "base=0x%llX size=%zu protect=0x%X type=0x%X",
            (unsigned long long)r.base,
            r.size,
            r.protect,
            r.type);
        klog::info(buf);
    }
}

static void cmd_guess_ram(Process& p) {
    auto g = regions::guess_guest_ram(p);
    if (!g.size) {
        klog::error("no regions found");
        return;
    }
    char buf[160];
    std::snprintf(buf, sizeof(buf),
        "guest RAM guess: base=0x%llX size=%zu (%.2f GB)",
        (unsigned long long)g.base,
        g.size,
        (double)g.size / (1024.0 * 1024.0 * 1024.0));
    klog::info(buf);
}

static void cmd_topsizes(Process& p) {
    auto all = p.regions(
        PAGE_READWRITE | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_READ);

    std::sort(all.begin(), all.end(),
        [](const Process::Region& a, const Process::Region& b) {
            return a.size > b.size;
        });

    klog::info("top 40 regions by size:");
    size_t count = 0;
    for (auto& r : all) {
        if (count >= 40) break;
        char buf[200];
        std::snprintf(buf, sizeof(buf),
            "size=%-14zu (%.3f GB) base=0x%llX protect=0x%X type=0x%X",
            r.size,
            (double)r.size / (1024.0 * 1024.0 * 1024.0),
            (unsigned long long)r.base,
            r.protect,
            r.type);
        klog::info(buf);
        ++count;
    }
}

static void cmd_scan(Process& p, const char* sig) {
    Pattern pat = Scanner::parse(sig);
    klog::info(std::string("scanning for: ") + sig);

    Scanner sc(p);
    auto hits = sc.scan_all(pat);

    klog::info("hits: " + std::to_string(hits.size()));
    for (auto a : hits) {
        char buf[64];
        std::snprintf(buf, sizeof(buf), "  0x%llX", (unsigned long long)a);
        klog::info(buf);
    }
}

static void cmd_dump(Process& p, uptr addr, size_t size) {
    std::vector<u8> buf(size);
    if (!p.read(addr, buf.data(), size)) {
        klog::error("read failed");
        return;
    }

    FILE* f = std::fopen("dump.bin", "wb");
    if (!f) { klog::error("cannot open dump.bin"); return; }

    std::fwrite(buf.data(), 1, size, f);
    std::fclose(f);
    klog::info("wrote dump.bin (" + std::to_string(size) + " bytes)");
}

static void cmd_dump_all(Process& p, const char* outDir) {
    klog::info(std::string("dumping all regions to: ") + outDir);
    int n = regions::dump_all_regions(p, std::string(outDir));
    klog::info("[+] dumped " + std::to_string(n) + " regions");
}

int main(int argc, char** argv) {
    if (argc < 2) { usage(); return 1; }

    ssn::init();

    std::wstring target = L"HD-Player.exe";

    Process p;
    if (!p.attach(target)) return 1;

    std::string cmd = argv[1];

    if (cmd == "--regions") {
        cmd_regions(p);
    } else if (cmd == "--guess-ram") {
        cmd_guess_ram(p);
    } else if (cmd == "--topsizes") {
        cmd_topsizes(p);
    } else if (cmd == "--scan" && argc >= 3) {
        cmd_scan(p, argv[2]);
    } else if (cmd == "--dump" && argc >= 4) {
        uptr addr = (uptr)std::strtoull(argv[2], nullptr, 16);
        size_t sz  = (size_t)std::strtoull(argv[3], nullptr, 10);
        cmd_dump(p, addr, sz);
    } else if (cmd == "--dump-all" && argc >= 3) {
        cmd_dump_all(p, argv[2]);
    } else {
        usage();
    }

    p.detach();
    return 0;
}