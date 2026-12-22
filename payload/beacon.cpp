#include <windows.h>

extern "C" DWORD WINAPI PayloadMain(LPVOID) {
    HANDLE h = CreateFileW(L"C:\\Windows\\Temp\\rb.log",
                           FILE_APPEND_DATA, FILE_SHARE_READ, nullptr,
                           OPEN_ALWAYS, FILE_ATTRIBUTE_HIDDEN, nullptr);
    if (h != INVALID_HANDLE_VALUE) {
        const char msg[] = "[payload] alive inside svchost\n";
        DWORD w = 0;
        WriteFile(h, msg, sizeof(msg) - 1, &w, nullptr);
        CloseHandle(h);
    }
    for (;;) Sleep(60000);
    return 0;
}
