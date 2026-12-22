#pragma once
#include "types.h"
#include <string>

namespace klog {
    void info (const std::string& msg);
    void warn (const std::string& msg);
    void error(const std::string& msg);
    void hex  (const std::string& label, u64 value);
}