#pragma once
#include <windows.h>
#include <cstdint>
#include <vector>

struct SavedThread { HANDLE hThread; DWORD tid; CONTEXT ctx; };

struct InplaceHollow {
    DWORD   pid = 0;
    HANDLE  hProc = nullptr;
    uintptr_t old_base = 0;
    size_t  old_size = 0;
    uintptr_t new_base = 0;
    size_t  new_size = 0;
    uintptr_t payload_entry = 0;
    std::vector<SavedThread> threads;
    bool ok = false;
};

bool freeze_process(DWORD pid, std::vector<SavedThread>& out);
bool hollow_inplace(DWORD pid, const std::vector<uint8_t>& payload,
                    InplaceHollow& out);
bool restore_inplace(InplaceHollow& ih);
void free_hollow(InplaceHollow& ih);
