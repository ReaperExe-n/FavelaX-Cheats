#include "cheat/behavior.h"

Behavior g_behavior;

void Behavior::apply_level(AimLevel lvl) {
    aim_level = lvl;
    switch (lvl) {
        case AimLevel::Off:        aim_max_deg_tick = 0.0f;  break;
        case AimLevel::Subtle:     aim_max_deg_tick = 1.2f;  break;
        case AimLevel::Normal:     aim_max_deg_tick = 2.5f;  break;
        case AimLevel::Aggressive: aim_max_deg_tick = 5.0f;  break;
    }
}
