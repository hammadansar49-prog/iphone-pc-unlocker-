// "Ask the owner" transport test: the PC waits on an ntfy.sh stream while a message is published,
// the way the KeyLink web page does it from the owner's phone.
#include "../src/hybrid.h"
#include <cstdio>
#include <ctime>
int main() {
    std::wstring topic = L"keylink-" + ToWide(B64UrlEncode(RandomBytes(16)));
    std::string payload = "QUJD.REVG.R0hJ";
    long long since = (long long)time(nullptr) - 5;
    std::atomic<bool> stop{ false };
    ULONGLONG t0 = GetTickCount64(), gotAt = 0;
    std::thread pub([&] {
        Sleep(3000); // owner opens the link a few seconds later
        t0 = GetTickCount64();
        bool ok = tls::NtfyPublish(topic, payload);
        wprintf(L"publish: %s in %llu ms\n", ok ? L"ok" : L"FAILED", GetTickCount64() - t0);
    });
    std::string got;
    bool ok = tls::NtfyWait(topic, since, GetTickCount64() + 20000, &stop,
        [&](const std::string& m) { got = m; gotAt = GetTickCount64(); return true; },
        [](bool offline) { wprintf(L"stream: %s\n", offline ? L"offline" : L"connected"); });
    pub.join();
    wprintf(L"received: %s, %llu ms after publish started\n", ok && got == payload ? L"yes, payload matches" : L"NO", gotAt ? gotAt - t0 : 0);
    std::wstring why;
    bool v = VerifyWebAssertion({}, got, "x", KL_WEB_HOST, why);
    wprintf(L"forged payload rejected: %s (%s)\n", v ? L"NO" : L"yes", why.c_str());
    return ok && got == payload && !v ? 0 : 1;
}
