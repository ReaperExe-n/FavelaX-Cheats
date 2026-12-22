#pragma once
#include "mem/mem.h"
#include "scan/scan.h"

namespace resolver {

uintptr_t resolve_rip_relative(Process& p, uintptr_t instruction_addr,
                               int disp_offset = 3);

uintptr_t find_pointer(Process& p, const Pattern& pat, int disp_offset = 3);

}
