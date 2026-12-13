// Renders the four lock screen designs to out\preview\theme-<n>.png for review.
#include <windows.h>
#include "../src/themes.h"
#include <cstdio>
#pragma comment(lib, "gdiplus.lib")
int main() {
    Gdiplus::GdiplusStartupInput in; ULONG_PTR tok;
    Gdiplus::GdiplusStartup(&tok, &in, nullptr);
    CreateDirectoryW(L"out\\preview", nullptr);
    for (int i = 0; i < theme::COUNT; i++) {
        wchar_t p[64]; swprintf_s(p, L"out\\preview\\theme-%d.png", i);
        wprintf(L"%-16s %s\n", theme::NAMES[i], theme::SavePng(i, 1920, 1080, p) ? L"ok" : L"FAILED");
    }
    Gdiplus::GdiplusShutdown(tok);
    return 0;
}
