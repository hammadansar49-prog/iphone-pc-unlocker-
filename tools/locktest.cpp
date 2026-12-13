// Sets a PNG as the current user's lock screen picture via the Windows API (as KeyLink does).
#include <windows.h>
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Storage.h>
#include <winrt/Windows.System.UserProfile.h>
#include <cstdio>
#pragma comment(lib, "windowsapp.lib")
int wmain(int argc, wchar_t** argv) {
    if (argc < 2) { wprintf(L"usage: locktest <png>\n"); return 2; }
    winrt::init_apartment();
    try {
        auto file = winrt::Windows::Storage::StorageFile::GetFileFromPathAsync(argv[1]).get();
        winrt::Windows::System::UserProfile::LockScreen::SetImageFileAsync(file).get();
        wprintf(L"lock screen picture set: %s\n", argv[1]);
        return 0;
    } catch (winrt::hresult_error const& e) {
        wprintf(L"FAILED 0x%08X %s\n", (unsigned)e.code(), e.message().c_str());
        return 1;
    }
}
