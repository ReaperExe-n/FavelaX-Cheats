#pragma once
#include "mem/mem.h"

namespace cheat {

void aim_enable(bool on);
bool aim_enabled();
void aim_tick(Process& p);

}
