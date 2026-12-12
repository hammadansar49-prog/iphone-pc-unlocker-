// Tunnel connection timing: cold WebSocket upgrade vs. one that reuses a warmed-up TLS connection.
// Dummy routing/tunnel ids are used, so the server answers with an HTTP error; only the time matters.
#include "../src/hybrid.h"
#include <cstdio>
static void Try(const wchar_t* label, const wchar_t* host, HINTERNET session) {
    ULONGLONG t0 = GetTickCount64();
    hyb::WebSocket ws(session);
    std::wstring err;
    ws.ConnectOnce(host, L"/cable/connect/000000/00000000000000000000000000000000", err);
    wprintf(L"%-6s %-16s %-36s %llu ms\n", label, host, err.c_str(), GetTickCount64() - t0);
}
int main() {
    const wchar_t* host = L"cable.ua5v.com";
    Try(L"cold", host, nullptr);
    hyb::TunnelWarmer warm([](const std::wstring& s) { wprintf(L"       %s\n", s.c_str()); });
    warm.Start();
    Sleep(6000); // let the warm-up finish
    Try(L"warm", host, warm.Session());
    warm.Stop();
    return 0;
}
