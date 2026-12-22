#pragma once
#include "../util/types.h"
#include <windows.h>
#include <string>
#include <vector>

class Process {
public:
    HANDLE h    = nullptr;
    DWORD  pid  = 0;
    bool   is64 = false;

    bool attach(const std::wstring& exe_name);
    void detach();

    bool read (uptr addr, void* buf, size_t n);
    bool write(uptr addr, const void* buf, size_t n);

    template <typename T>
    T read(uptr a) {
        T v{};
        read(a, &v, sizeof(T));
        return v;
    }

    template <typename T>
    bool write(uptr a, const T& v) {
        return write(a, &v, sizeof(T));
    }

    struct Region {
        uptr   base;
        size_t size;
        DWORD  protect;
        DWORD  type;
    };

    std::vector<Region> regions(DWORD filter =
        PAGE_READWRITE | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_READ);

private:
    bool enable_debug_privilege();
};