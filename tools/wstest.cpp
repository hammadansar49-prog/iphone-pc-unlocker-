// Tunnel connection timing: fresh TLS WebSocket vs. a pre-connected one from tls::Pool.
// Dummy routing/tunnel ids are used, so the server answers with an HTTP error; only the time matters.
#include "../src/hybrid.h"
#include <cstdio>
static void Try(const wchar_t* label, const wchar_t* host, tls::Pool* pool) {
    ULONGLONG t0 = GetTickCount64();
    tls::WebSocket ws(pool);
    std::wstring err;
    bool ok = ws.Connect(host, L"/cable/connect/000000/00000000000000000000000000000000", err);
    wprintf(L"%-5s %-15s %-50s %5llu ms %s\n", label, host, ok ? L"upgraded" : err.c_str(), GetTickCount64() - t0, ws.reused ? L"(pre-connected)" : L"");
}
int main() {
    for (const wchar_t* h : { L"cable.auth.com", L"cable.ua5v.com" }) Try(L"cold", h, nullptr);
    tls::Pool pool([](const std::wstring& s) { wprintf(L"      %s\n", s.c_str()); });
    pool.Start({ L"cable.auth.com", L"cable.ua5v.com" });
    Sleep(9000);
    for (const wchar_t* h : { L"cable.auth.com", L"cable.ua5v.com" }) Try(L"warm", h, &pool);
    pool.Stop();
    return 0;
}
