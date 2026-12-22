#pragma once
#include <cstdint>
#include <string>

namespace anti {

void wipe_all();

void wipe_event_log_tail(int seconds);
void wipe_prefetch_recent(int seconds);
void wipe_bam_self();
void wipe_userassist_recent();
void wipe_runmru_recent();
void wipe_crash_dumps_recent();
void zero_our_strings();
void trim_srum_self();

// auth artifact wipers
void wipe_dns_cache();
void wipe_console_history();
void wipe_session_token(uint8_t* token, size_t len);

}
