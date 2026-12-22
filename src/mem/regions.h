#pragma once
#include "mem.h"
#include <string>
#include <vector>

namespace regions {

    std::vector<Process::Region> top_by_size(Process& p, size_t n);

    Process::Region largest_cluster(Process& p);

    Process::Region guess_guest_ram(Process& p);

    int  dump_all_regions(Process& p, const std::string& outDir);
    bool dump_one_region(Process& p, uintptr_t base, size_t size,
                         const std::string& path);

}