#include "persist/scrubber.h"
#include "anti/anti_forensics.h"
#include "util/log.h"

#include <atomic>
#include <chrono>
#include <thread>

namespace scrubber {

static std::atomic<bool> g_running{false};
static std::atomic<int>  g_interval_ms{30000};
static std::thread       g_thread;

static void loop() {
    auto last = std::chrono::steady_clock::now();
    while (g_running.load()) {
        auto now = std::chrono::steady_clock::now();
        auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
            now - last).count();
        if (elapsed >= g_interval_ms.load()) {
            run_once();
            last = now;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(500));
    }
}

void run_once() {
    anti::wipe_all();
}

void start(int interval_ms) {
    if (g_running.load()) return;
    g_interval_ms.store(interval_ms);
    g_running.store(true);
    g_thread = std::thread(loop);
    klog::info("[scrubber] started, interval=" + std::to_string(interval_ms) + "ms");
}

void stop() {
    if (!g_running.load()) return;
    g_running.store(false);
    if (g_thread.joinable()) g_thread.join();
    klog::info("[scrubber] stopped");
}

void set_interval(int ms) { g_interval_ms.store(ms); }
bool running()            { return g_running.load(); }

}
