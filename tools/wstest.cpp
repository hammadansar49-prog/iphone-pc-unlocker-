// Connectivity check for the caBLE tunnel servers (dummy ids: an HTTP error reply = network OK).
#include "../src/hybrid.h"
#include <cstdio>
int main(int argc, char** argv) {
    for (const wchar_t* host : { L"cable.auth.com", L"cable.ua5v.com" }) {
        ULONGLONG t0 = GetTickCount64();
        hyb::WebSocket ws;
        std::wstring err;
        bool ok = ws.Connect(host, L"/cable/connect/000000/00000000000000000000000000000000", err);
        wprintf(L"%-16s %s  (%llu ms)\n", host, ok ? L"connected" : err.c_str(), GetTickCount64() - t0);
    }
    // plain HTTPS GET timing per phase against Apple
    HINTERNET s = WinHttpOpen(L"t", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, nullptr, nullptr, 0);
    BOOL on = TRUE; WinHttpSetOption(s, 140, &on, sizeof(on));
    ULONGLONG t0 = GetTickCount64();
    HINTERNET c = WinHttpConnect(s, L"cable.auth.com", 443, 0);
    HINTERNET r = WinHttpOpenRequest(c, L"GET", L"/", nullptr, nullptr, nullptr, WINHTTP_FLAG_SECURE);
    BOOL sent = WinHttpSendRequest(r, nullptr, 0, nullptr, 0, 0, 0);
    wprintf(L"GET send=%d err=%lu at %llu ms\n", sent, sent ? 0 : GetLastError(), GetTickCount64() - t0);
    BOOL rec = sent && WinHttpReceiveResponse(r, nullptr);
    DWORD code = 0, sz = sizeof(code);
    if (rec) WinHttpQueryHeaders(r, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, nullptr, &code, &sz, nullptr);
    wprintf(L"GET recv=%d code=%lu err=%lu at %llu ms\n", rec, code, rec ? 0 : GetLastError(), GetTickCount64() - t0);
    return 0;
}
