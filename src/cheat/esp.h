#pragma once
#include "mem/mem.h"

namespace cheat {

void esp_enable_box(bool on);
void esp_enable_skeleton(bool on);
void esp_enable_name(bool on);
void esp_enable_hp(bool on);
void esp_enable_line(bool on);
void esp_all_off();

bool esp_any_on();
void esp_tick(Process& p);

}
