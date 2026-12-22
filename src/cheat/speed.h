#pragma once
#include "mem/mem.h"

namespace cheat {

void speed_set(Process& p, float mult);
void speed_reset(Process& p);
void speed_tick(Process& p);

}
