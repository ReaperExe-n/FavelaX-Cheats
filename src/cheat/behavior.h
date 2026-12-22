#pragma once
#include <cstdint>

enum class AimLevel { Off = 0, Subtle = 1, Normal = 2, Aggressive = 3 };

struct Behavior {
    // aim
    AimLevel aim_level          = AimLevel::Normal;
    float    aim_headshot_ratio = 0.65f;
    int      aim_reaction_ms    = 25;
    float    aim_fov_deg        = 45.0f;
    float    aim_max_deg_tick   = 2.5f;

    // esp
    bool esp_box      = false;
    bool esp_skeleton = false;
    bool esp_name     = false;
    bool esp_hp       = false;
    bool esp_line     = false;
    int  esp_distance_max_m = 100;
    int  esp_redraw_ms      = 90;

    // speed
    float speed_mult = 1.00f;
    float speed_cap  = 1.35f;

    // runtime — set once by resolver at startup
    uintptr_t player_base = 0;

    void apply_level(AimLevel lvl);
};

extern Behavior g_behavior;
