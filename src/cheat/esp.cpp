#include "cheat/esp.h"
#include "cheat/behavior.h"
#include "util/log.h"

namespace cheat {

static void log_toggle(const char* n, bool on) {
    klog::info(std::string("[esp] ") + n + (on ? " on" : " off"));
}

void esp_enable_box(bool on)      { g_behavior.esp_box = on;      log_toggle("box", on); }
void esp_enable_skeleton(bool on) { g_behavior.esp_skeleton = on; log_toggle("skeleton", on); }
void esp_enable_name(bool on)     { g_behavior.esp_name = on;     log_toggle("name", on); }
void esp_enable_hp(bool on)       { g_behavior.esp_hp = on;       log_toggle("hp", on); }
void esp_enable_line(bool on)     { g_behavior.esp_line = on;     log_toggle("line", on); }

void esp_all_off() {
    g_behavior.esp_box = false;
    g_behavior.esp_skeleton = false;
    g_behavior.esp_name = false;
    g_behavior.esp_hp = false;
    g_behavior.esp_line = false;
    klog::info("[esp] all off");
}

bool esp_any_on() {
    return g_behavior.esp_box || g_behavior.esp_skeleton ||
           g_behavior.esp_name || g_behavior.esp_hp ||
           g_behavior.esp_line;
}

void esp_tick(Process& p) {
    if (!esp_any_on()) return;
    if (g_behavior.player_base == 0) return;
    // TODO: iterate entity list, project world->screen, draw
}

}
