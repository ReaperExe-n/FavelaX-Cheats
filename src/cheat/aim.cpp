#include "cheat/aim.h"
#include "cheat/behavior.h"
#include "util/log.h"

namespace cheat {

static bool g_on = false;

void aim_enable(bool on) {
    g_on = on;
    klog::info(std::string("[aim] ") + (on ? "on" : "off"));
}

bool aim_enabled() { return g_on; }

void aim_tick(Process& p) {
    if (!g_on) return;
    if (g_behavior.aim_level == AimLevel::Off) return;
    if (g_behavior.player_base == 0) return;
    // TODO: read local angle, compute delta to target head/body,
    // clamp step to g_behavior.aim_max_deg_tick, jitter, write back
}

}
