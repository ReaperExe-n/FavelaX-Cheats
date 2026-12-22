#include <windows.h>

static SERVICE_STATUS_HANDLE g_ssh = nullptr;
static SERVICE_STATUS        g_ss{};

static DWORD WINAPI HandlerEx(DWORD ctrl, DWORD, LPVOID, LPVOID) {
    if (ctrl == SERVICE_CONTROL_STOP) {
        g_ss.dwCurrentState = SERVICE_STOPPED;
        SetServiceStatus(g_ssh, &g_ss);
        return NO_ERROR;
    }
    return NO_ERROR;
}

// svchost loads the ServiceDll and calls THIS export by name.
// Must be named exactly "ServiceMain".
extern "C" __declspec(dllexport)
VOID WINAPI ServiceMain(DWORD, LPWSTR*) {
    g_ssh = RegisterServiceCtrlHandlerExW(L"KWorker", HandlerEx, nullptr);
    g_ss.dwServiceType             = SERVICE_WIN32_SHARE_PROCESS;
    g_ss.dwCurrentState            = SERVICE_START_PENDING;
    g_ss.dwControlsAccepted        = 0;
    g_ss.dwWin32ExitCode           = 0;
    g_ss.dwServiceSpecificExitCode = 0;
    g_ss.dwCheckPoint              = 0;
    g_ss.dwWaitHint                = 0;
    SetServiceStatus(g_ssh, &g_ss);

    g_ss.dwCurrentState     = SERVICE_RUNNING;
    g_ss.dwControlsAccepted = SERVICE_ACCEPT_STOP;
    SetServiceStatus(g_ssh, &g_ss);

    for (;;) Sleep(60000);
}

BOOL WINAPI DllMain(HINSTANCE, DWORD, LPVOID) { return TRUE; }
