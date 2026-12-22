#include "resolver/resolver.h"
#include "scan/scan.h"
#include <cstdint>

namespace resolver {

uintptr_t resolve_rip_relative(Process& p, uintptr_t instruction_addr,
                               int disp_offset) {
    int32_t disp = 0;
    if (!p.read(instruction_addr + disp_offset, &disp, sizeof(disp)))
        return 0;
    uintptr_t after = instruction_addr + disp_offset + 4;
    return (uintptr_t)((int64_t)after + disp);
}

uintptr_t find_pointer(Process& p, const Pattern& pat, int disp_offset) {
    Scanner sc(p);
    auto hits = sc.scan_all(pat);
    if (hits.empty()) return 0;
    return resolve_rip_relative(p, hits[0], disp_offset);
}

}
