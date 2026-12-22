#include "cheat/speed.h"
#include "cheat/behavior.h"
#include "util/log.h"

namespace cheat {

void speed_set(Process& p, float mult) {
    if (mult > g_behavior.speed_cap) mult = g_behavior.speed_cap;
    if (mult < 0.1f) mult = 0.1f;
    g_behavior.speed_mult = mult;
    klog::info("[speed] set " + std::to_string(mult) + "x");
}

void speed_reset(Process& p) {
    g_behavior.speed_mult = 1.0f;
    klog::info("[speed] reset to 1.00x");
}

void speed_tick(Process& p) {
    if (g_behavior.player_base == 0) return;
    if (g_behavior.speed_mult == 1.0f) return;
    // TODO: write g_behavior.speed_mult to player_base + SPEED_OFF
}

}
