#pragma once
#include <atomic>
#include <thread>

namespace scrubber {

void start(int interval_ms = 30000);
void stop();
void set_interval(int interval_ms);
void run_once();
bool running();

}
