#include "service_pid.h"

DWORD service_to_pid(const wchar_t* service_name) {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return 0;
    SC_HANDLE svc = OpenServiceW(scm, service_name, SERVICE_QUERY_STATUS);
    if (!svc) { CloseServiceHandle(scm); return 0; }

    SERVICE_STATUS_PROCESS ssp{};
    DWORD needed = 0;
    BOOL ok = QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO,
                                   (LPBYTE)&ssp, sizeof(ssp), &needed);
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return ok ? ssp.dwProcessId : 0;
}
