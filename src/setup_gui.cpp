// KeyLink — installer and desktop app in one executable.
//   KeyLinkSetup.exe            -> classic setup wizard (Welcome, Location, Installing, Finish)
//   KeyLink.exe /app            -> KeyLink desktop app (first run: Windows account + pair iPhone)
//   KeyLink.exe uninstall       -> remove KeyLink (used by Settings > Apps)
#define SECURITY_WIN32
#include "common.h"
#include "qrcode.h"
#include "hybrid.h"
#include "config.h"
#include "themes.h"
#include <winrt/Windows.Storage.h>
#include <winrt/Windows.System.UserProfile.h>
#include <thread>
#include <sddl.h>
#include <security.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <objidl.h>
#include <gdiplus.h>
#include <dwmapi.h>
#include <shellapi.h>
#include <lm.h>
#pragma comment(lib, "netapi32.lib")
#include <atomic>
#include <mutex>
#include <cmath>

#pragma comment(lib, "gdiplus.lib")
#pragma comment(lib, "secur32.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "dwmapi.lib")

using namespace Gdiplus;

static const wchar_t* CLSID_STR = L"{7A3E9C51-4B2D-4F8A-9C6E-1D2B3F4A5E60}";
static const wchar_t* UNINSTALL_KEY = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\KeyLink";
static const wchar_t* CP_KEY = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Authentication\\Credential Providers\\";

// ---- dark palette (app, banner)
static const Color C_BG(255, 0x0D, 0x10, 0x14), C_SIDE(255, 0x11, 0x15, 0x1B), C_SURF(255, 0x15, 0x1A, 0x21),
    C_LINE(255, 0x23, 0x2A, 0x33), C_TEXT(255, 0xE8, 0xEB, 0xEF), C_MUTED(255, 0xA3, 0xAD, 0xB9),
    C_FAINT(255, 0x8C, 0x96, 0xA3), C_BRASS(255, 0xD9, 0xA4, 0x41), C_GREEN(255, 0x3F, 0xBF, 0x7F),
    C_RED(255, 0xF8, 0x71, 0x71), C_DIM(255, 0x3A, 0x44, 0x52), C_CHIP(255, 0x1E, 0x25, 0x2E),
    C_SOFT(255, 0xC9, 0xD0, 0xD8);
// ---- light palette (installer)
static const Color L_BG(255, 0xFF, 0xFF, 0xFF), L_TEXT(255, 0x11, 0x18, 0x27), L_MUTED(255, 0x4B, 0x55, 0x63),
    L_BAR(255, 0xF3, 0xF4, 0xF6), L_LINE(255, 0xE5, 0xE7, 0xEB), L_BORDER(255, 0xD1, 0xD5, 0xDB),
    L_GREEN(255, 0x16, 0x8A, 0x4E), L_RED(255, 0xC2, 0x41, 0x0C);
static COLORREF Ref(const Color& c) { return RGB(c.GetR(), c.GetG(), c.GetB()); }

enum Page { I_WELCOME, I_LOCATION, I_PROGRESS, I_DONE, P_ACCOUNT, P_PAIR, P_APP, P_LINK, I_THEME, P_PHONES, P_PAIRED, P_CHANGEPW, P_LOOK };
enum { ID_NEXT = 101, ID_BACK, ID_CANCEL, ID_BROWSE, ID_PATH, ID_LAUNCH, ID_USER, ID_PASS, ID_NOPASS, ID_ADD, ID_ACCT, ID_UNINST, ID_LINK, ID_LINKOFF,
       ID_THEME0 = 140 }; // ID_THEME0 .. ID_THEME0 + theme::COUNT - 1
static HWND g_themeBtn[4], g_pass2, g_devName, g_more, g_del[5];
enum { ID_DEL0 = 150, ID_MORE = 160, ID_DEVNAME = 161, ID_CHPW = 162, ID_LOOK = 163 };
static HWND g_pass3, g_chpw, g_look;
static bool g_needNewPass = false;
static bool PasswordSaved();
static void RefreshPasswordMode();
static int g_theme = 0;
#define WM_PAIRED (WM_APP + 1)
#define WM_BT (WM_APP + 2)

static const int W = 760, H = 500, SIDE = 236, BAR = 64;
static const int CX = SIDE + 44, CW = W - CX - 44;

static HWND g_wnd, g_next, g_back, g_cancel, g_browse, g_path, g_launch, g_user, g_pass, g_nopass, g_add, g_acct, g_uninst, g_link, g_linkoff;
static HFONT g_font;
static HBRUSH g_fieldBrush, g_whiteBrush;
static Page g_page = I_WELCOME;
static bool g_app = false, g_needReboot = false, g_demo = false;
static std::wstring g_installDir, g_err;
static DWORD g_t0, g_pageT0;
static Config g_cfg;
static int g_fidoKeys = 0, g_bt = -1;          // paired FIDO iPhones; Bluetooth -1 unknown / 0 off / 1 on
static float g_progress = 0;
static int g_installStep = 0;
static bool g_installOk = false;

static std::mutex g_mu;                        // guards g_qr / g_status (pairing thread)
static qr::Code g_qr;
static std::wstring g_status;
static std::atomic<bool>* g_pairStop = nullptr;

static bool Hover(HWND h) { return GetWindowLongPtrW(h, GWLP_USERDATA) != 0; }

// ---------------------------------------------------------------- logging (shared log with the lock screen)
static void AppLog(const std::wstring& msg) {
    wchar_t dir[MAX_PATH];
    if (!GetEnvironmentVariableW(L"ProgramData", dir, MAX_PATH)) wcscpy_s(dir, L"C:\\ProgramData");
    std::wstring d = std::wstring(dir) + L"\\KeyLink";
    CreateDirectoryW(d.c_str(), nullptr);
    HANDLE f = CreateFileW((d + L"\\keylink.log").c_str(), FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_ALWAYS, 0, nullptr);
    if (f == INVALID_HANDLE_VALUE) return;
    SYSTEMTIME st; GetLocalTime(&st);
    wchar_t ts[64];
    swprintf_s(ts, L"%04d-%02d-%02d %02d:%02d:%02d  [app] ", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    std::string line = ToUtf8(ts + msg) + "\r\n";
    DWORD w; WriteFile(f, line.data(), (DWORD)line.size(), &w, nullptr);
    CloseHandle(f);
}

// ---------------------------------------------------------------- registry / install helpers
static void SetStr(HKEY k, const wchar_t* n, const std::wstring& v) {
    RegSetValueExW(k, n, 0, REG_SZ, (const BYTE*)v.c_str(), (DWORD)((v.size() + 1) * sizeof(wchar_t)));
}
static void SetDword(HKEY k, const wchar_t* n, DWORD v) { RegSetValueExW(k, n, 0, REG_DWORD, (const BYTE*)&v, sizeof(v)); }
static HKEY CreateKey(const std::wstring& path) {
    HKEY k = nullptr;
    RegCreateKeyExW(HKEY_LOCAL_MACHINE, path.c_str(), 0, nullptr, 0, KEY_ALL_ACCESS | KEY_WOW64_64KEY, nullptr, &k, nullptr);
    return k;
}
static HKEY OpenCfgWrite() {
    HKEY k = CreateKey(QRU_REG_KEY);
    if (!k) return nullptr;
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;OICI;KA;;;SY)(A;OICI;KA;;;BA)", SDDL_REVISION_1, &sd, nullptr)) {
        RegSetKeySecurity(k, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, sd);
        LocalFree(sd);
    }
    return k;
}
static DWORD ReadCfgDword(const wchar_t* name) {
    DWORD v = 0, sz = sizeof(v);
    RegGetValueW(HKEY_LOCAL_MACHINE, QRU_REG_KEY, name, RRF_RT_REG_DWORD | RRF_SUBKEY_WOW6464KEY, nullptr, &v, &sz);
    return v;
}
static std::wstring KnownFolder(REFKNOWNFOLDERID id) {
    PWSTR p = nullptr;
    std::wstring s;
    if (SUCCEEDED(SHGetKnownFolderPath(id, 0, nullptr, &p))) { s = p; CoTaskMemFree(p); }
    return s;
}
static std::wstring DefaultInstallDir() { std::wstring pf = KnownFolder(FOLDERID_ProgramFiles); return (pf.empty() ? L"C:\\Program Files" : pf) + L"\\KeyLink"; }
static std::wstring InstalledDir() {
    wchar_t buf[MAX_PATH] = {}; DWORD sz = sizeof(buf);
    if (RegGetValueW(HKEY_LOCAL_MACHINE, UNINSTALL_KEY, L"InstallLocation", RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY, nullptr, buf, &sz) == ERROR_SUCCESS && buf[0])
        return buf;
    return DefaultInstallDir();
}
static std::wstring SelfPath() { wchar_t p[MAX_PATH]; GetModuleFileNameW(nullptr, p, MAX_PATH); return p; }
static std::wstring DesktopLink() { return KnownFolder(FOLDERID_PublicDesktop) + L"\\KeyLink.lnk"; }
static std::wstring StartLink() { return KnownFolder(FOLDERID_CommonPrograms) + L"\\KeyLink.lnk"; }

static void MakeShortcut(const std::wstring& lnk, const std::wstring& target, const std::wstring& args) {
    IShellLinkW* sl = nullptr;
    if (FAILED(CoCreateInstance(CLSID_ShellLink, nullptr, CLSCTX_INPROC_SERVER, IID_IShellLinkW, (void**)&sl))) return;
    sl->SetPath(target.c_str());
    sl->SetArguments(args.c_str());
    sl->SetDescription(L"Unlock this PC with your iPhone");
    sl->SetIconLocation(target.c_str(), 0);
    IPersistFile* pf = nullptr;
    if (SUCCEEDED(sl->QueryInterface(IID_IPersistFile, (void**)&pf))) { pf->Save(lnk.c_str(), TRUE); pf->Release(); }
    sl->Release();
}

static bool WriteEmbeddedDll(const std::wstring& path) {
    HRSRC r = FindResourceW(nullptr, MAKEINTRESOURCEW(1), RT_RCDATA);
    if (!r) return false;
    const void* data = LockResource(LoadResource(nullptr, r));
    DWORD size = SizeofResource(nullptr, r);
    auto write = [&](const std::wstring& p) {
        HANDLE f = CreateFileW(p.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (f == INVALID_HANDLE_VALUE) return false;
        DWORD w = 0;
        BOOL ok = WriteFile(f, data, size, &w, nullptr) && w == size;
        CloseHandle(f);
        return ok == TRUE;
    };
    if (write(path)) return true;
    std::wstring tmp = path + L".new";   // in use by the lock screen: replace after reboot
    if (!write(tmp)) return false;
    MoveFileExW(tmp.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_DELAY_UNTIL_REBOOT);
    g_needReboot = true;
    return true;
}

// One install step at a time so the progress page can show them. Returns false + g_err on failure.
// Windows policy "Assign a default credential provider": LogonUI otherwise shows the provider
// used last (e.g. the password after one password sign-in) instead of KeyLink.
// Policy "Do not display the lock screen": after start-up and Win+L Windows goes straight to the
// sign-in screen, so the KeyLink QR code is visible without pressing a key. Removed on uninstall
// only if KeyLink was the one that set it (marker value).
static void SetNoLockScreen(bool on) {
    const wchar_t* pol = L"SOFTWARE\\Policies\\Microsoft\\Windows\\Personalization";
    if (on) {
        HKEY k = nullptr;
        DWORD cur = 0, sz = sizeof(cur);
        bool already = RegGetValueW(HKEY_LOCAL_MACHINE, pol, L"NoLockScreen", RRF_RT_REG_DWORD | RRF_SUBKEY_WOW6464KEY, nullptr, &cur, &sz) == ERROR_SUCCESS && cur == 1;
        if (!already && (k = CreateKey(pol))) {
            SetDword(k, L"NoLockScreen", 1);
            SetDword(k, L"KeyLinkSetNoLockScreen", 1);
            RegCloseKey(k);
        }
    } else {
        HKEY k = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, pol, 0, KEY_ALL_ACCESS | KEY_WOW64_64KEY, &k) == ERROR_SUCCESS) {
            DWORD m = 0, sz = sizeof(m);
            if (RegQueryValueExW(k, L"KeyLinkSetNoLockScreen", nullptr, nullptr, (BYTE*)&m, &sz) == ERROR_SUCCESS && m == 1) {
                RegDeleteValueW(k, L"NoLockScreen");
                RegDeleteValueW(k, L"KeyLinkSetNoLockScreen");
            }
            RegCloseKey(k);
        }
    }
}

static void SetDefaultProvider(bool on) {
    SetNoLockScreen(on);
    const wchar_t* pol = L"SOFTWARE\\Policies\\Microsoft\\Windows\\System";
    if (on) { if (HKEY k = CreateKey(pol)) { SetStr(k, L"DefaultCredentialProvider", CLSID_STR); RegCloseKey(k); } }
    else {
        HKEY k = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, pol, 0, KEY_ALL_ACCESS | KEY_WOW64_64KEY, &k) == ERROR_SUCCESS) {
            wchar_t cur[64] = {}; DWORD sz = sizeof(cur);
            if (RegQueryValueExW(k, L"DefaultCredentialProvider", nullptr, nullptr, (BYTE*)cur, &sz) == ERROR_SUCCESS && _wcsicmp(cur, CLSID_STR) == 0)
                RegDeleteValueW(k, L"DefaultCredentialProvider");
            RegCloseKey(k);
        }
    }
}
static bool InstallStepImpl(int step);

// Lock screen design: rendered to ProgramData\KeyLink\lockscreen.png and set through the
// PersonalizationCSP keys (Windows 10/11 Pro). The sign-in screen shows the same picture.
static const wchar_t* CSP_KEY = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\PersonalizationCSP";
static std::wstring LockScreenPng() {
    wchar_t dir[MAX_PATH];
    if (!GetEnvironmentVariableW(L"ProgramData", dir, MAX_PATH)) wcscpy_s(dir, L"C:\\ProgramData");
    std::wstring d = std::wstring(dir) + L"\\KeyLink";
    CreateDirectoryW(d.c_str(), nullptr);
    return d + L"\\lockscreen.png";
}
// Sets the signed-in user's lock screen picture through the Windows API (what Settings ›
// Personalization › Lock screen › Picture does). Works on Windows 10/11 Home and Pro, where the
// PersonalizationCSP keys are ignored; the sign-in screen shows the same picture.
static bool SetUserLockScreen(const std::wstring& png, std::wstring& err) {
    bool ok = false;
    std::thread t([&] { // WinRT .get() must not block the UI (STA) thread
        try {
            winrt::init_apartment(winrt::apartment_type::multi_threaded);
            auto file = winrt::Windows::Storage::StorageFile::GetFileFromPathAsync(png).get();
            winrt::Windows::System::UserProfile::LockScreen::SetImageFileAsync(file).get();
            ok = true;
        } catch (winrt::hresult_error const& e) { err = e.message().c_str(); }
        catch (...) { err = L"unknown error"; }
    });
    t.join();
    return ok;
}

static bool ApplyLockScreenTheme(int id) {
    // a new file name per design, so Windows never shows a cached older picture
    std::wstring png = LockScreenPng();
    png = png.substr(0, png.size() - 4) + L"-" + std::to_wstring(id) + L".png";
    int w = GetSystemMetrics(SM_CXSCREEN), h = GetSystemMetrics(SM_CYSCREEN);
    if (w < 1280 || h < 720) { w = 1920; h = 1080; }
    if (w < 1920) { h = h * 1920 / w; w = 1920; } // crisp on high-DPI screens too
    if (!theme::SavePng(id, w, h, png)) { AppLog(L"lock screen design: could not render " + png); return false; }

    std::wstring err;
    bool user = SetUserLockScreen(png, err);
    AppLog(std::wstring(L"lock screen design: ") + theme::NAMES[id] + (user ? L" set as the lock screen picture" : L" — lock screen API failed: " + err));

    // Sign-in screen: show the picture sharp (no acrylic blur) and use it as the device's default
    // lock/logon image, so it does not fall back to the blue Windows picture.
    if (HKEY k = CreateKey(L"SOFTWARE\\Policies\\Microsoft\\Windows\\System")) {
        SetDword(k, L"DisableAcrylicBackgroundOnLogon", 1);
        SetDword(k, L"KeyLinkSetAcrylic", 1);
        RegCloseKey(k);
    }
    if (HKEY k = CreateKey(L"SOFTWARE\\Policies\\Microsoft\\Windows\\Personalization")) {
        SetStr(k, L"LockScreenImage", png);
        SetDword(k, L"KeyLinkSetLockImage", 1);
        RegCloseKey(k);
    }
    // Enterprise/Education (and the screen before anyone signs in) also read the device-wide keys
    bool csp = false;
    if (HKEY k = CreateKey(CSP_KEY)) {
        SetStr(k, L"LockScreenImagePath", png);
        SetStr(k, L"LockScreenImageUrl", png);
        SetDword(k, L"LockScreenImageStatus", 1);
        RegCloseKey(k);
        csp = true;
    }
    if (HKEY c = OpenCfgWrite()) { SetDword(c, L"Theme", (DWORD)id); RegCloseKey(c); }
    return user || csp;
}
static void RemoveLockScreenTheme() {
    HKEY k = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, CSP_KEY, 0, KEY_ALL_ACCESS | KEY_WOW64_64KEY, &k) == ERROR_SUCCESS) {
        wchar_t cur[MAX_PATH] = {}; DWORD sz = sizeof(cur);
        std::wstring base = LockScreenPng(); base = base.substr(0, base.size() - 4); // ...\\lockscreen
        if (RegQueryValueExW(k, L"LockScreenImagePath", nullptr, nullptr, (BYTE*)cur, &sz) == ERROR_SUCCESS && _wcsnicmp(cur, base.c_str(), base.size()) == 0) {
            RegDeleteValueW(k, L"LockScreenImagePath");
            RegDeleteValueW(k, L"LockScreenImageUrl");
            RegDeleteValueW(k, L"LockScreenImageStatus");
        }
        RegCloseKey(k);
    }
    // policies KeyLink set (only if the marker says KeyLink set them)
    auto unsetIfMarked = [](const wchar_t* key, const wchar_t* marker, std::initializer_list<const wchar_t*> values) {
        HKEY p = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, key, 0, KEY_ALL_ACCESS | KEY_WOW64_64KEY, &p) != ERROR_SUCCESS) return;
        DWORD m = 0, sz = sizeof(m);
        if (RegQueryValueExW(p, marker, nullptr, nullptr, (BYTE*)&m, &sz) == ERROR_SUCCESS && m == 1) {
            for (auto v : values) RegDeleteValueW(p, v);
            RegDeleteValueW(p, marker);
        }
        RegCloseKey(p);
    };
    unsetIfMarked(L"SOFTWARE\\Policies\\Microsoft\\Windows\\System", L"KeyLinkSetAcrylic", { L"DisableAcrylicBackgroundOnLogon" });
    unsetIfMarked(L"SOFTWARE\\Policies\\Microsoft\\Windows\\Personalization", L"KeyLinkSetLockImage", { L"LockScreenImage" });
    std::wstring base = LockScreenPng(); base = base.substr(0, base.size() - 4);
    DeleteFileW((base + L".png").c_str());
    for (int i = 0; i < theme::COUNT; i++) DeleteFileW((base + L"-" + std::to_wstring(i) + L".png").c_str());
}
static bool InstallStep(int step) {
    static const wchar_t* names[] = { L"copy files", L"register lock screen", L"shortcuts", L"apps entry", L"lock screen design" };
    bool ok = InstallStepImpl(step);
    AppLog(std::wstring(L"install step ") + names[step % 5] + (ok ? L": ok" : L": FAILED " + g_err) + L" (" + g_installDir + L")");
    return ok;
}
static bool InstallStepImpl(int step) {
    std::wstring dir = g_installDir, dll = dir + L"\\KeyLinkCP.dll", exe = dir + L"\\KeyLink.exe";
    switch (step) {
    case 0: // copy files
        SHCreateDirectoryExW(nullptr, dir.c_str(), nullptr);
        if (!WriteEmbeddedDll(dll)) { g_err = L"Could not write files to " + dir; return false; }
        if (_wcsicmp(SelfPath().c_str(), exe.c_str()) != 0) {
            // close a running KeyLink app (window class KeyLinkWnd, other than this setup window)
            for (HWND w = FindWindowW(L"KeyLinkWnd", nullptr); w; w = FindWindowExW(nullptr, w, L"KeyLinkWnd", nullptr))
                if (w != g_wnd) PostMessageW(w, WM_CLOSE, 0, 0);
            for (int i = 0; i < 20 && !CopyFileW(SelfPath().c_str(), exe.c_str(), FALSE); i++) Sleep(100);
            if (GetFileAttributesW(exe.c_str()) == INVALID_FILE_ATTRIBUTES || !CopyFileW(SelfPath().c_str(), exe.c_str(), FALSE)) {
                // still in use: move the running copy aside (allowed for running exes) and remove it after reboot
                std::wstring old = exe + L".old";
                DeleteFileW(old.c_str());
                MoveFileExW(exe.c_str(), old.c_str(), MOVEFILE_REPLACE_EXISTING);
                MoveFileExW(old.c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT);
                if (!CopyFileW(SelfPath().c_str(), exe.c_str(), FALSE)) { g_err = L"Could not copy KeyLink.exe to " + dir + L". Close KeyLink and try again."; return false; }
            }
        }
        return true;
    case 1: { // register the lock screen sign-in
        std::wstring clsidKey = std::wstring(L"SOFTWARE\\Classes\\CLSID\\") + CLSID_STR;
        HKEY k = CreateKey(clsidKey);
        if (!k) { g_err = L"Could not register KeyLink (COM)."; return false; }
        SetStr(k, nullptr, L"KeyLink"); RegCloseKey(k);
        k = CreateKey(clsidKey + L"\\InprocServer32");
        if (!k) { g_err = L"Could not register KeyLink (COM)."; return false; }
        SetStr(k, nullptr, dll); SetStr(k, L"ThreadingModel", L"Apartment"); RegCloseKey(k);
        k = CreateKey(std::wstring(CP_KEY) + CLSID_STR);
        if (!k) { g_err = L"Could not register the lock screen sign-in."; return false; }
        SetStr(k, nullptr, L"KeyLink"); RegCloseKey(k);
        SetDefaultProvider(true); // show KeyLink first, even after a password sign-in
        return true;
    }
    case 2: // shortcuts
        MakeShortcut(DesktopLink(), exe, L"/app");
        MakeShortcut(StartLink(), exe, L"/app");
        return true;
    case 3: { // Settings > Apps entry
        HKEY k = CreateKey(UNINSTALL_KEY);
        if (k) {
            SetStr(k, L"DisplayName", L"KeyLink");
            SetStr(k, L"DisplayVersion", KL_VERSION);
            SetStr(k, L"Publisher", L"KeyLink");
            SetStr(k, L"InstallLocation", dir);
            SetStr(k, L"DisplayIcon", exe);
            SetStr(k, L"UninstallString", L"\"" + exe + L"\" uninstall");
            SetDword(k, L"NoModify", 1);
            SetDword(k, L"NoRepair", 1);
            SetDword(k, L"EstimatedSize", 1200);
            RegCloseKey(k);
        }
        for (const wchar_t* old : { L"C:\\Windows\\System32\\KeyLinkCP.dll" })
            if (GetFileAttributesW(old) != INVALID_FILE_ATTRIBUTES && !DeleteFileW(old)) MoveFileExW(old, nullptr, MOVEFILE_DELAY_UNTIL_REBOOT);
        return true;
    }
    case 4: // lock screen design
        if (!ApplyLockScreenTheme(g_theme)) { g_err = L"Could not set the lock screen design (KeyLink still works)."; }
        return true; // a design failure never blocks the install
    }
    return true;
}

static bool Uninstall(HWND owner = nullptr) {
    AppLog(L"uninstall requested by " + SelfPath() + L" cmd: " + GetCommandLineW());
    if (MessageBoxW(owner, L"Remove KeyLink from this PC?\n\nYour normal Windows sign-in is not affected.", L"KeyLink",
                    MB_YESNO | MB_ICONQUESTION) != IDYES) { AppLog(L"uninstall cancelled"); return false; }
    AppLog(L"uninstalling");
    std::wstring dir = InstalledDir();
    DeleteFileW(DesktopLink().c_str());
    DeleteFileW(StartLink().c_str());
    RegDeleteTreeW(HKEY_LOCAL_MACHINE, (std::wstring(CP_KEY) + CLSID_STR).c_str());
    RegDeleteTreeW(HKEY_LOCAL_MACHINE, (std::wstring(L"SOFTWARE\\Classes\\CLSID\\") + CLSID_STR).c_str());
    RegDeleteTreeW(HKEY_LOCAL_MACHINE, QRU_REG_KEY);
    SetDefaultProvider(false);
    RemoveLockScreenTheme();
    RegDeleteTreeW(HKEY_LOCAL_MACHINE, UNINSTALL_KEY);
    for (const wchar_t* f : { L"\\KeyLinkCP.dll", L"\\KeyLink.exe", L"\\KeyLinkSetup.exe" }) {
        std::wstring p = dir + f;
        if (GetFileAttributesW(p.c_str()) == INVALID_FILE_ATTRIBUTES) continue;
        if (!DeleteFileW(p.c_str())) MoveFileExW(p.c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT);
    }
    if (!RemoveDirectoryW(dir.c_str())) MoveFileExW(dir.c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT);
    MessageBoxW(owner, L"KeyLink has been removed from this PC.", L"KeyLink", MB_OK | MB_ICONINFORMATION);
    return true;
}

// ---------------------------------------------------------------- app state
static void ReloadConfig() {
    g_cfg = Config();
    LoadConfig(g_cfg);
    g_fidoKeys = g_cfg.keyFormat >= 3 ? (int)g_cfg.keys.size() : 0; // older passkeys (other rpId) must be paired again
}
static bool PasswordSaved() { if (g_demo) return true; return ReadCfgDword(L"PasswordSet") == 1 && !g_cfg.passwordBlob.empty(); }
// ---- paired phones: "xhex:yhex|name|type|date", at most MAX_PHONES
static const int MAX_PHONES = 5;
struct Phone { std::wstring key, name, type, date; };
static std::vector<Phone> PhonesOf(const Config& cfg);
static std::vector<Phone> Phones() { return PhonesOf(g_cfg); }
static std::vector<Phone> PhonesOf(const Config& cfg) {
    std::vector<Phone> out;
    if (cfg.keyFormat < 3) return out;
    for (auto& e : cfg.keys) {
        Phone p; size_t a = e.find(L'|');
        p.key = e.substr(0, a);
        if (a != std::wstring::npos) {
            std::wstring rest = e.substr(a + 1);
            size_t b = rest.find(L'|'), c = b == std::wstring::npos ? b : rest.find(L'|', b + 1);
            p.name = rest.substr(0, b);
            if (b != std::wstring::npos) p.type = rest.substr(b + 1, c == std::wstring::npos ? c : c - b - 1);
            if (c != std::wstring::npos) p.date = rest.substr(c + 1);
        }
        if (p.name.empty()) p.name = L"Phone " + std::to_wstring(out.size() + 1);
        out.push_back(p);
    }
    return out;
}
static bool SavePhones(const std::vector<Phone>& phones) {
    std::wstring multi;
    for (auto& p : phones) {
        std::wstring n = p.name; for (auto& ch : n) if (ch == L'|') ch = L'/';
        multi += p.key + L"|" + n + L"|" + p.type + L"|" + p.date; multi += L'\0';
    }
    multi += L'\0';
    HKEY k = OpenCfgWrite();
    if (!k) return false;
    if (phones.empty()) RegDeleteValueW(k, L"Keys");
    else RegSetValueExW(k, L"Keys", 0, REG_MULTI_SZ, (const BYTE*)multi.data(), (DWORD)(multi.size() * sizeof(wchar_t)));
    SetDword(k, L"KeyFormat", 3);
    RegCloseKey(k);
    return true;
}
// The passkey's AAGUID names the passkey provider (not the phone model: that is never shared).
static std::wstring ProviderName(const Bytes& aaguid) {
    std::string h = ToHex(aaguid);
    if (h == "fbfc3007154e4ecc8c0b6e020557d7bd" || h == "dd4ec289e01d41c9bb8970fa845d4bf2") return L"iCloud Keychain";
    if (h == "ea9b8d664d011d213ce4b6b48cb575d4") return L"Google Password Manager";
    if (h == "08987058cadc4b81b6e130de50dcbe96" || h == "9ddd1817af5a4672a2b93e3dd95000a9") return L"Windows Hello";
    if (h == "bada5566a7aa401fbd96457e6fa5beb9" || h == "b84e4048157946c0aa8da1d7b7a6f86a") return L"1Password";
    return L"Passkey";
}
static int g_newPhone = -1; // index of the phone just paired (for naming)
static bool SaveFidoKey(const Bytes& x, const Bytes& y, const Bytes& aaguid) {
    Config cur;
    LoadConfig(cur);
    if (cur.keyFormat < 3) cur.keys.clear(); // passkeys from older versions used another rpId
    cur.keyFormat = 3;
    std::vector<Phone> phones = PhonesOf(cur); // runs on the pairing thread: never touch g_cfg here
    if ((int)phones.size() >= MAX_PHONES) return false;
    SYSTEMTIME st; GetLocalTime(&st);
    wchar_t date[32]; swprintf_s(date, L"%04d-%02d-%02d", st.wYear, st.wMonth, st.wDay);
    Phone p{ ToWide(ToHex(x)) + L":" + ToWide(ToHex(y)), L"iPhone " + std::to_wstring(phones.size() + 1), ProviderName(aaguid), date };
    phones.push_back(p);
    g_newPhone = (int)phones.size() - 1;
    return SavePhones(phones);
}

static DWORD WINAPI BtThread(void*) {
    winrt::init_apartment(winrt::apartment_type::multi_threaded);
    PostMessageW(g_wnd, WM_BT, hyb::BluetoothAvailable() ? 1 : 0, 0);
    return 0;
}

// Pairing: FIDO makeCredential over the hybrid transport.
static DWORD WINAPI PairThread(void* p) {
    auto* stop = (std::atomic<bool>*)p;
    winrt::init_apartment(winrt::apartment_type::multi_threaded);
    wchar_t cn[MAX_COMPUTERNAME_LENGTH + 1]; DWORD cl = MAX_COMPUTERNAME_LENGTH + 1;
    GetComputerNameW(cn, &cl);
    std::string pc = ToUtf8(cn);
    while (!*stop) {
        hyb::Callbacks cb;
        cb.stop = stop;
        cb.showQr = [](const std::string& q) { std::lock_guard<std::mutex> l(g_mu); g_qr = qr::encode(q); g_status = L"Waiting for iPhone"; };
        cb.status = [](const std::wstring& s) { std::lock_guard<std::mutex> l(g_mu); g_status = s; };
        cb.log = AppLog;
        Bytes req = hyb::MakeMakeCredential(RandomBytes(32), RandomBytes(16), "KeyLink - " + pc, "KeyLink - " + pc);
        Bytes resp; std::wstring err;
        if (!hyb::Transact("mc", req, 180, cb, resp, err)) {
            if (*stop) break;
            if (err == L"timeout") continue;
            AppLog(L"pairing failed: " + err);
            { std::lock_guard<std::mutex> l(g_mu); g_status = err + L" — showing a new code…"; }
            for (int i = 0; i < 30 && !*stop; i++) Sleep(100);
            continue;
        }
        Bytes x, y, aaguid;
        if (!hyb::ParseNewCredential(resp, x, y, err, &aaguid)) {
            AppLog(L"pairing: " + err);
            std::lock_guard<std::mutex> l(g_mu); g_status = err;
            continue;
        }
        bool ok = SaveFidoKey(x, y, aaguid);
        AppLog(L"passkey provider: " + ProviderName(aaguid) + L" (" + ToWide(ToHex(aaguid)) + L")");
        AppLog(ok ? L"iPhone paired" : L"pairing: could not save key");
        if (!*stop) PostMessageW(g_wnd, WM_PAIRED, ok ? 1 : 0, 0);
        break;
    }
    delete stop;
    return 0;
}
static void StopPairing() { if (g_pairStop) { *g_pairStop = true; g_pairStop = nullptr; } }
static void StartPairing() {
    StopPairing();
    { std::lock_guard<std::mutex> l(g_mu); g_qr = qr::Code(); g_status = L"Preparing…"; }
    g_pairStop = new std::atomic<bool>(false);
    HANDLE t = CreateThread(nullptr, 0, PairThread, g_pairStop, 0, nullptr);
    if (t) CloseHandle(t);
}

// ---------------------------------------------------------------- drawing helpers
static void FE(Graphics& g, const Brush* b, REAL x, REAL y, REAL w, REAL h) { g.FillEllipse(b, x, y, w, h); }
static void DE(Graphics& g, const Pen* p, REAL x, REAL y, REAL w, REAL h) { g.DrawEllipse(p, x, y, w, h); }
static void FR(Graphics& g, const Brush* b, REAL x, REAL y, REAL w, REAL h) { g.FillRectangle(b, x, y, w, h); }
static void DL(Graphics& g, const Pen* p, REAL a, REAL b, REAL c, REAL d) { g.DrawLine(p, a, b, c, d); }
static void RoundPath(GraphicsPath& p, REAL x, REAL y, REAL w, REAL h, REAL r) {
    REAL d = r * 2;
    p.AddArc(x, y, d, d, 180, 90);
    p.AddArc(x + w - d, y, d, d, 270, 90);
    p.AddArc(x + w - d, y + h - d, d, d, 0, 90);
    p.AddArc(x, y + h - d, d, d, 90, 90);
    p.CloseFigure();
}
static void FillRound(Graphics& g, const Color& c, REAL x, REAL y, REAL w, REAL h, REAL r) {
    GraphicsPath p; RoundPath(p, x, y, w, h, r); SolidBrush b(c); g.FillPath(&b, &p);
}
static void StrokeRound(Graphics& g, const Color& c, REAL x, REAL y, REAL w, REAL h, REAL r, REAL width = 1) {
    GraphicsPath p; RoundPath(p, x, y, w, h, r); Pen pen(c, width); g.DrawPath(&pen, &p);
}
static void Text(Graphics& g, const std::wstring& s, REAL x, REAL y, REAL w, REAL h, REAL size, int style, const Color& c,
                 StringAlignment align = StringAlignmentNear) {
    FontFamily ff(L"Segoe UI");
    Font f(&ff, size, style, UnitPixel);
    SolidBrush b(c);
    StringFormat fmt;
    fmt.SetAlignment(align);
    RectF r(x, y, w, h);
    g.DrawString(s.c_str(), -1, &f, r, &fmt, &b);
}
static void KeyMark(Graphics& g, REAL x, REAL y, REAL s) {
    Pen p(C_BRASS, 2.4f * s);
    p.SetStartCap(LineCapRound); p.SetEndCap(LineCapRound);
    DE(g, &p, x + 4 * s, y + 8 * s, 12 * s, 12 * s);
    DL(g, &p, x + 16 * s, y + 14 * s, x + 25 * s, y + 14 * s);
    DL(g, &p, x + 21 * s, y + 14 * s, x + 21 * s, y + 18 * s);
    DL(g, &p, x + 25 * s, y + 14 * s, x + 25 * s, y + 17 * s);
}
// Padlock. open: 0 closed .. 1 shackle lifted. ringSpin < 0: no spinner; full = full ring in ringColor.
static void Padlock(Graphics& g, REAL cx, REAL cy, REAL s, REAL open, const Color& body, REAL ringSpin, const Color& ringColor, bool full = false) {
    Pen ring(C_LINE, 2 * s);
    DE(g, &ring, cx - 30 * s, cy - 30 * s, 60 * s, 60 * s);
    if (ringSpin >= 0) {
        Pen arc(ringColor, 2.4f * s);
        arc.SetStartCap(LineCapRound); arc.SetEndCap(LineCapRound);
        g.DrawArc(&arc, cx - 30 * s, cy - 30 * s, 60 * s, 60 * s, ringSpin, full ? 359.9f : 80);
    }
    GraphicsState st = g.Save();
    REAL pivotX = cx + 8 * s, pivotY = cy - 2 * s;
    g.TranslateTransform(pivotX, pivotY - 5 * s * open);
    g.RotateTransform(-22 * open);
    g.TranslateTransform(-pivotX, -pivotY);
    Pen sh(C_TEXT, 3.2f * s);
    sh.SetStartCap(LineCapRound); sh.SetEndCap(LineCapRound);
    GraphicsPath p;
    p.AddLine(cx - 8 * s, cy - 2 * s, cx - 8 * s, cy - 8 * s);
    p.AddArc(cx - 8 * s, cy - 16 * s, 16 * s, 16 * s, 180, 180);
    p.AddLine(cx + 8 * s, cy - 8 * s, cx + 8 * s, cy - 2 * s);
    g.DrawPath(&sh, &p);
    g.Restore(st);
    FillRound(g, body, cx - 12 * s, cy - 3 * s, 24 * s, 18 * s, 4 * s);
    SolidBrush hole(C_BG);
    FE(g, &hole, cx - 2.4f * s, cy + 3 * s, 4.8f * s, 4.8f * s);
    FR(g, &hole, cx - 1 * s, cy + 5 * s, 2 * s, 5 * s);
}
static REAL Ease(REAL t) { t = std::max(0.0f, std::min(1.0f, t)); return 1 - (1 - t) * (1 - t) * (1 - t); }
// closed -> opens -> closes loop
static REAL LoopOpen(REAL t, REAL period, REAL closedFor) {
    REAL c = fmodf(t, period), o = closedFor;
    return c < o ? 0 : c < o + 0.6f ? Ease((c - o) / 0.6f) : c < period - 0.6f ? 1 : 1 - Ease((c - (period - 0.6f)) / 0.6f);
}
static void CheckMark(Graphics& g, REAL cx, REAL cy, const Color& fill, const Color& stroke) {
    SolidBrush gb(fill); FE(g, &gb, cx - 9, cy - 9, 18, 18);
    Pen ck(stroke, 2); ck.SetStartCap(LineCapRound); ck.SetEndCap(LineCapRound);
    PointF pts[] = { {cx - 4, cy}, {cx - 1, cy + 3}, {cx + 4, cy - 3} };
    g.DrawLines(&ck, pts, 3);
}

// ---------------------------------------------------------------- installer painting (light)
static const wchar_t* STEP_NAMES[5] = { L"Copying files", L"Registering the lock screen sign-in", L"Creating shortcuts", L"Adding KeyLink to Settings › Apps", L"Applying your lock screen design" };

static void PaintInstaller(Graphics& g, REAL t) {
    SolidBrush bg(L_BG); FR(g, &bg, 0, 0, W, H);
    // banner
    SolidBrush ban(C_BG); FR(g, &ban, 0, 0, SIDE, H);
    KeyMark(g, 28, 30, 1);
    Text(g, L"KeyLink", 64, 33, 150, 24, 17, FontStyleBold, C_TEXT);
    REAL open; Color lockBody = C_TEXT; REAL spin = -1; bool full = false; Color ringC = C_BRASS;
    if (g_page == I_DONE) {
        REAL dt = (GetTickCount() - g_pageT0) / 1000.0f;
        open = Ease((dt - 0.3f) / 0.7f); lockBody = open > 0.5f ? C_GREEN : C_TEXT; spin = 0; full = true; ringC = C_GREEN;
    } else if (g_page == I_PROGRESS) {
        open = 0; spin = fmodf(t * 360, 360);
    } else {
        open = LoopOpen(t, 3.4f, 1.4f); lockBody = open > 0.5f ? C_GREEN : C_TEXT; spin = open == 0 ? fmodf(t * 300, 360) : -1;
    }
    Padlock(g, SIDE / 2.0f, 196, 1.9f, open, lockBody, spin, ringC, full);
    Text(g, L"Unlock Windows with your iPhone and Face ID.", 28, 270, SIDE - 56, 60, 14, FontStyleRegular, C_SOFT, StringAlignmentCenter);
    Text(g, std::wstring(L"Version ") + KL_VERSION, 28, H - 40, SIDE - 56, 20, 12, FontStyleRegular, C_FAINT, StringAlignmentCenter);

    // bottom bar
    SolidBrush bar(L_BAR); FR(g, &bar, SIDE, H - BAR, W - SIDE, BAR);
    Pen ln(L_LINE, 1); DL(g, &ln, SIDE, H - BAR, W, H - BAR);

    auto title = [&](const wchar_t* s) { Text(g, s, CX, 42, CW, 40, 24, FontStyleBold, L_TEXT); };
    auto body = [&](const std::wstring& s, REAL y, REAL h = 80) { Text(g, s, CX, y, CW, h, 14, FontStyleRegular, L_MUTED); };

    if (g_page == I_WELCOME) {
        title(L"Welcome to KeyLink Setup");
        body(L"Setup will install KeyLink on this computer.", 96, 24);
        body(L"KeyLink adds an iPhone sign-in to the Windows lock screen. Scan the QR code with your iPhone camera, confirm with Face ID, and your PC unlocks. No app is needed on the iPhone.", 130, 70);
        body(L"It is recommended that you close all other applications before continuing.", 214, 44);
        body(L"Click Next to continue.", 268, 24);
    } else if (g_page == I_LOCATION) {
        title(L"Choose install location");
        body(L"Setup will install KeyLink in the following folder. To install in a different folder, click Browse and select another folder.", 96, 50);
        Text(g, L"Destination folder", CX, 166, CW, 20, 13, FontStyleBold, L_TEXT);
        FillRound(g, L_BG, CX, 190, CW - 122, 40, 6);
        StrokeRound(g, L_BORDER, CX, 190, CW - 122, 40, 6);
        body(L"Space required: 1.2 MB", 246, 22);
        if (!g_err.empty()) Text(g, g_err, CX, 276, CW, 40, 13, FontStyleRegular, L_RED);
    } else if (g_page == I_THEME) {
        title(L"Choose your lock screen");
        body(L"Pick a background for the Windows sign-in screen. The KeyLink QR code appears in the middle.", 92, 44);
    } else if (g_page == I_PROGRESS) {
        title(L"Installing");
        body(L"Please wait while KeyLink is being installed.", 96, 24);
        FillRound(g, L_LINE, CX, 142, CW, 10, 5);
        if (g_progress > 0.01f) FillRound(g, C_BRASS, CX, 142, std::max(10.0f, CW * g_progress), 10, 5);
        int cur = std::min(4, g_installStep);
        Text(g, g_progress >= 1 ? L"Completed" : STEP_NAMES[cur] + std::wstring(L"…"), CX, 160, CW, 20, 13, FontStyleRegular, L_MUTED);
        for (int i = 0; i < 5; i++) {
            REAL y = 196 + i * 30.0f;
            bool done = i < g_installStep || g_progress >= 1;
            if (done) CheckMark(g, CX + 9, y + 10, L_GREEN, L_BG);
            else { Pen p(L_BORDER, 2); DE(g, &p, CX + 1, y + 2, 16, 16); }
            Text(g, STEP_NAMES[i], CX + 30, y, CW - 30, 22, 14, FontStyleRegular, done ? L_TEXT : L_MUTED);
        }
    } else if (g_page == I_DONE) {
        title(L"KeyLink is installed");
        body(L"KeyLink has been installed on this computer. Open KeyLink to connect your Windows account and your iPhone.", 96, 50);
        if (g_needReboot) Text(g, L"Restart your PC once to finish updating the lock screen sign-in.", CX, 238, CW, 40, 13, FontStyleBold, L_RED);
        body(L"KeyLink is on your desktop and in the Start menu. You can remove it at any time from Settings › Apps.", 274, 50);
    }
}

// ---------------------------------------------------------------- app painting (dark)
static void PaintApp(Graphics& g, REAL t) {
    SolidBrush bg(C_BG); FR(g, &bg, 0, 0, W, H);
    SolidBrush side(C_SIDE); FR(g, &side, 0, 0, SIDE, H);
    Pen line(C_LINE, 1); DL(g, &line, SIDE, 0, SIDE, H);
    KeyMark(g, 26, 22, 1);
    Text(g, L"KeyLink", 62, 26, 160, 24, 16, FontStyleBold, C_TEXT);

    const wchar_t* nav[] = { L"Overview", L"Phones", L"Windows account", L"Ask the owner" };
    int sel = (g_page == P_PAIR || g_page == P_PHONES || g_page == P_PAIRED) ? 1 : (g_page == P_ACCOUNT || g_page == P_CHANGEPW) ? 2 : g_page == P_LINK ? 3 : g_page == P_LOOK ? 4 : 0;
    for (int i = 0; i < 4; i++) {
        REAL y = 92 + i * 44.0f;
        if (i == sel) FillRound(g, C_CHIP, 16, y - 10, SIDE - 32, 40, 10);
        SolidBrush db(i == sel ? C_BRASS : C_DIM); FE(g, &db, 36, y + 6, 8, 8);
        Text(g, nav[i], 60, y, 160, 22, 14, i == sel ? FontStyleBold : FontStyleRegular, i == sel ? C_TEXT : C_MUTED);
    }
    Text(g, std::wstring(L"Version ") + KL_VERSION, 24, H - 44, SIDE - 44, 20, 12, FontStyleRegular, C_FAINT);

    auto header = [&](const wchar_t* tag, const wchar_t* title, const wchar_t* body) {
        Text(g, tag, CX, 40, CW, 18, 12, FontStyleBold, C_BRASS);
        Text(g, title, CX, 62, CW, 36, 26, FontStyleBold, C_TEXT);
        Text(g, body, CX, 104, CW, 48, 14, FontStyleRegular, C_MUTED);
    };

    if (g_page == P_ACCOUNT) {
        bool first = !PasswordSaved();
        bool fu = GetFocus() == g_user, fp = GetFocus() == g_pass, fp2 = GetFocus() == g_pass2;
        auto field = [&](const wchar_t* label, REAL y, bool focus) {
            Text(g, label, CX, y - 22, CW, 18, 13, FontStyleBold, C_MUTED);
            FillRound(g, C_SURF, CX, y, CW, 44, 10);
            StrokeRound(g, focus ? C_BRASS : C_LINE, CX, y, CW, 44, 10, focus ? 1.6f : 1);
        };
        if (g_needNewPass) {
            header(first ? L"STEP 1 OF 2 · WINDOWS PASSWORD" : L"WINDOWS PASSWORD", L"Create a Windows password",
                   L"This account has no password, so Windows signs in by itself. Set one — it becomes your Windows password.");
            field(L"Username", 180, fu);
            field(L"New Windows password", 252, fp);
            field(L"Confirm password", 324, fp2);
            if (!g_err.empty()) Text(g, g_err, CX, 374, CW, 40, 13, FontStyleRegular, C_RED);
        } else {
            header(first ? L"STEP 1 OF 2" : L"WINDOWS ACCOUNT", L"Your Windows account",
                   L"After Face ID, KeyLink signs you in with this account. Use your Windows password, not the PIN.");
            field(L"Username", 190, fu);
            field(L"Password", 272, fp);
            if (!g_err.empty()) Text(g, g_err, CX, 328, CW, 40, 13, FontStyleRegular, C_RED);
        }
    } else if (g_page == P_LOOK) {
        header(L"LOCK SCREEN", L"Lock screen design", L"Pick a background, then press Apply.");
    } else if (g_page == P_CHANGEPW) {
        header(L"WINDOWS PASSWORD", L"Change your password",
               L"The new password becomes your Windows password, and KeyLink saves it so unlocking keeps working.");
        bool f1 = GetFocus() == g_pass, f2 = GetFocus() == g_pass2, f3 = GetFocus() == g_pass3;
        auto field = [&](const wchar_t* label, REAL y, bool focus) {
            Text(g, label, CX, y - 22, CW, 18, 13, FontStyleBold, C_MUTED);
            FillRound(g, C_SURF, CX, y, CW, 44, 10);
            StrokeRound(g, focus ? C_BRASS : C_LINE, CX, y, CW, 44, 10, focus ? 1.6f : 1);
        };
        field(L"Current password", 180, f1);
        field(L"New password", 252, f2);
        field(L"Confirm new password", 324, f3);
        if (!g_err.empty()) Text(g, g_err, CX, 374, CW, 40, 13, FontStyleRegular, C_RED);
    } else if (g_page == P_PAIRED) {
        auto ph = Phones();
        int n = (int)ph.size();
        header((L"PHONE ADDED · " + std::to_wstring(n) + L" OF " + std::to_wstring(MAX_PHONES)).c_str(), L"Name this phone",
               L"Phones don't tell PCs their name or model, so give it a name you'll recognise.");
        bool fn = GetFocus() == g_devName;
        Text(g, L"Phone name", CX, 168, CW, 18, 13, FontStyleBold, C_MUTED);
        FillRound(g, C_SURF, CX, 190, CW, 44, 10);
        StrokeRound(g, fn ? C_BRASS : C_LINE, CX, 190, CW, 44, 10, fn ? 1.6f : 1);
        Text(g, L"For example: Hammad's iPhone 14 Pro", CX, 242, CW, 20, 12, FontStyleRegular, C_FAINT);
        if (g_newPhone >= 0 && g_newPhone < n) {
            CheckMark(g, CX + 9, 290, C_GREEN, C_BG);
            Text(g, L"Passkey saved in " + ph[g_newPhone].type + L" · added " + ph[g_newPhone].date, CX + 28, 280, CW - 28, 22, 13, FontStyleRegular, C_SOFT);
        }
        Text(g, n < MAX_PHONES ? L"Another phone can be added now, or later from Phones."
                               : L"This PC now has the maximum of 5 phones.", CX, 318, CW, 40, 13, FontStyleRegular, C_MUTED);
    } else if (g_page == P_PHONES) {
        auto ph = Phones();
        header((L"PHONES · " + std::to_wstring(ph.size()) + L" OF " + std::to_wstring(MAX_PHONES)).c_str(), L"Paired phones",
               L"Each phone has its own passkey and can unlock this PC. Remove a phone you no longer use.");
        if (ph.empty()) Text(g, L"No phone is paired yet.", CX, 176, CW, 22, 14, FontStyleRegular, C_SOFT);
        for (size_t i = 0; i < ph.size() && i < (size_t)MAX_PHONES; i++) {
            REAL y = 168 + i * 52.0f;
            FillRound(g, C_SURF, CX, y, CW, 46, 10);
            StrokeRound(g, C_LINE, CX, y, CW, 46, 10);
            Text(g, ph[i].name, CX + 16, y + 5, CW - 140, 20, 14, FontStyleBold, C_TEXT);
            Text(g, ph[i].type + (ph[i].date.empty() ? L"" : L" · added " + ph[i].date), CX + 16, y + 25, CW - 140, 18, 12, FontStyleRegular, C_FAINT);
        }
    } else if (g_page == P_LINK) {
        bool on = g_cfg.linkUnlock;
        header(on ? L"ASK THE OWNER · ON" : L"ASK THE OWNER · OFF", L"Unlock when you are not there",
               L"Someone at your PC taps “Try another way: ask the owner to scan” on the lock screen and sends you a photo of the code.");
        FillRound(g, C_SURF, CX, 168, CW, 190, 16);
        StrokeRound(g, C_LINE, CX, 168, CW, 190, 16);
        const wchar_t* st[] = { L"They send you a photo of the lock screen code",
                                L"You open it on your iPhone (tap the code in Photos)",
                                L"Confirm with Face ID — the PC unlocks" };
        for (int i = 0; i < 3; i++) {
            REAL y = 190 + i * 44.0f;
            SolidBrush cb(C_CHIP); FE(g, &cb, CX + 20, y, 26, 26);
            Text(g, std::to_wstring(i + 1), CX + 20, y + 4, 26, 20, 13, FontStyleBold, C_TEXT, StringAlignmentCenter);
            Text(g, st[i], CX + 58, y + 3, CW - 76, 22, 14, FontStyleRegular, C_SOFT);
        }
        Text(g, on ? L"Uses the same passkey as Bluetooth unlock. Also used automatically when Bluetooth is off."
                   : L"Turned off: the lock screen only offers Bluetooth unlock.",
             CX + 20, 324, CW - 40, 30, 12, FontStyleRegular, on ? C_FAINT : C_RED);
    } else if (g_page == P_PAIR) {
        bool link = false;
        header(g_fidoKeys == 0 && g_cfg.keyFormat < 3 ? L"STEP 2 OF 2" : L"ADD IPHONE", L"Pair your iPhone",
               L"Scan the code with the iPhone camera. Tap “Save a passkey” and confirm with Face ID. Keep Bluetooth on.");
        REAL qx = CX, qy = 166, qs = 200;
        FillRound(g, Color(255, 255, 255, 255), qx, qy, qs, qs, 14);
        std::wstring status;
        {
            std::lock_guard<std::mutex> l(g_mu);
            status = g_status;
            if (g_qr.size > 0) {
                int total = g_qr.size + 2;
                REAL m = (qs - 16) / total;
                SolidBrush dark(C_BG);
                for (int y = 0; y < g_qr.size; y++)
                    for (int x = 0; x < g_qr.size; x++)
                        if (g_qr.get(x, y)) FR(g, &dark, qx + 8 + (x + 1) * m, qy + 8 + (y + 1) * m, m + 0.4f, m + 0.4f);
            }
        }

        const wchar_t* stPair[] = { L"Open the Camera app", L"Tap “Save a passkey”", L"Confirm with Face ID" };
        const wchar_t* stLink[] = { L"Open the Camera app", L"Open the KeyLink link", L"Create passkey (Face ID)" };
        const wchar_t** st = link ? stLink : stPair;
        REAL sx = CX + qs + 32;
        for (int i = 0; i < 3; i++) {
            REAL y = 176 + i * 40.0f;
            SolidBrush cb(C_CHIP); FE(g, &cb, sx, y, 26, 26);
            Text(g, std::to_wstring(i + 1), sx, y + 4, 26, 20, 13, FontStyleBold, C_TEXT, StringAlignmentCenter);
            Text(g, st[i], sx + 38, y + 3, CW - qs - 70, 22, 14, FontStyleRegular, C_SOFT);
        }
        for (int i = 0; i < 3; i++) {
            REAL ph = sinf(t * 5 - i * 0.7f);
            BYTE a = (BYTE)(90 + 165 * std::max(0.0f, ph));
            SolidBrush d(Color(a, 0xD9, 0xA4, 0x41));
            FE(g, &d, sx + i * 11.0f, 310 - std::max(0.0f, ph) * 4, 6, 6);
        }
        Text(g, status, sx + 40, 302, CW - qs - 70, 60, 13, FontStyleRegular, C_MUTED);
    } else if (g_page == P_APP) {
        header(L"KEYLINK", L"Your PC unlocks with iPhone", L"Lock the PC, scan the QR code on the lock screen with your iPhone camera and confirm with Face ID.");
        FillRound(g, C_SURF, CX, 168, CW, 190, 16);
        StrokeRound(g, C_LINE, CX, 168, CW, 190, 16);
        REAL open = LoopOpen(t, 4.0f, 2.0f);
        Padlock(g, CX + 70, 263, 1.4f, open, open > 0.5f ? C_GREEN : C_TEXT, open == 0 ? fmodf(t * 300, 360) : -1, C_BRASS);
        bool active = g_fidoKeys > 0 && !g_cfg.passwordBlob.empty();
        REAL rx = CX + 140, ry = 184;
        auto row = [&](const std::wstring& k, const std::wstring& v, const Color& dot) {
            Text(g, k, rx, ry, 96, 20, 13, FontStyleRegular, C_FAINT);
            SolidBrush db(dot); FE(g, &db, rx + 100, ry + 6, 8, 8);
            REAL vw = (REAL)(CX + CW) - (rx + 114) - 12;
            Text(g, v, rx + 114, ry, vw, 20, v.size() > 18 ? 12.0f : 14.0f, FontStyleBold, C_TEXT);
            ry += 33;
        };
        row(L"Lock screen", active ? L"Active" : L"Not set up", active ? C_GREEN : C_RED);
        row(L"iPhones", std::to_wstring(g_fidoKeys) + L" paired", g_fidoKeys ? C_GREEN : C_RED);
        std::wstring acct = g_cfg.user.empty() ? L"—" : (g_cfg.domain.size() + g_cfg.user.size() > 20 ? g_cfg.user : g_cfg.domain + L"\\" + g_cfg.user);
        row(L"Account", acct, C_DIM);
        row(L"Bluetooth", g_bt < 0 ? L"Checking…" : g_bt ? L"On" : L"Off — turn it on", g_bt < 0 ? C_BRASS : g_bt ? C_GREEN : C_RED);
        row(L"Ask owner", g_cfg.linkUnlock ? L"On" : L"Off", g_cfg.linkUnlock ? C_GREEN : C_DIM);
    }
}

static void Paint(HDC hdc) {
    Graphics g(hdc);
    g.SetSmoothingMode(SmoothingModeAntiAlias);
    g.SetTextRenderingHint(TextRenderingHintClearTypeGridFit);
    REAL t = (GetTickCount() - g_t0) / 1000.0f;
    if (g_app) PaintApp(g, t); else PaintInstaller(g, t);
}

// Theme card: live thumbnail of the design + name; brass ring when selected.
static void DrawThemeCard(DRAWITEMSTRUCT* d, int id) {
    REAL w = (REAL)(d->rcItem.right - d->rcItem.left), h = (REAL)(d->rcItem.bottom - d->rcItem.top);
    Bitmap buf((INT)w, (INT)h, PixelFormat32bppARGB);
    {
        Graphics g(&buf);
        g.SetSmoothingMode(SmoothingModeAntiAlias);
        g.SetTextRenderingHint(TextRenderingHintClearTypeGridFit);
        SolidBrush bg(g_app ? C_BG : L_BG); FR(g, &bg, 0, 0, w, h);
        REAL tw = w - 8, th = tw * 9 / 16;
        GraphicsState st = g.Save();
        GraphicsPath clip; RoundPath(clip, 4, 4, tw, th, 8);
        g.SetClip(&clip);
        g.TranslateTransform(4, 4);
        theme::Draw(g, id, tw, th);
        g.ResetTransform();
        // miniature QR tile so the preview reads like the real screen
        REAL r = th * 0.15f, cx = 4 + tw / 2, cy = 4 + th * 0.41f;
        SolidBrush white(Color(255, 255, 255, 255)); FE(g, &white, cx - r, cy - r, 2 * r, 2 * r);
        SolidBrush dot(Color(255, 0x11, 0x18, 0x27));
        for (int y = 0; y < 5; y++) for (int x = 0; x < 5; x++)
            if ((x * 7 + y * 3) % 4 < 2) FR(g, &dot, cx - r * 0.55f + x * r * 0.22f, cy - r * 0.55f + y * r * 0.22f, r * 0.19f, r * 0.19f);
        g.Restore(st);
        bool sel = g_theme == id, hv = Hover(d->hwndItem);
        StrokeRound(g, sel ? C_BRASS : hv ? L_BORDER : L_LINE, 2, 2, tw + 4, th + 4, 10, sel ? 3.0f : 1.5f);
        Text(g, theme::NAMES[id], 4, th + 12, tw, 20, 14, FontStyleBold, g_app ? C_TEXT : L_TEXT);
        if (sel) CheckMark(g, tw - 10, 18, C_BRASS, L_BG);
    }
    Graphics out(d->hDC);
    out.DrawImage(&buf, 0, 0);
}

static void DrawButton(DRAWITEMSTRUCT* d) {
    if (d->CtlID >= ID_THEME0 && d->CtlID < ID_THEME0 + (UINT)theme::COUNT) { DrawThemeCard(d, d->CtlID - ID_THEME0); return; }
    Graphics g(d->hDC);
    g.SetSmoothingMode(SmoothingModeAntiAlias);
    g.SetTextRenderingHint(TextRenderingHintClearTypeGridFit);
    REAL w = (REAL)(d->rcItem.right - d->rcItem.left), h = (REAL)(d->rcItem.bottom - d->rcItem.top);
    bool pressed = (d->itemState & ODS_SELECTED) != 0, disabled = (d->itemState & ODS_DISABLED) != 0, hv = Hover(d->hwndItem) && !disabled;
    wchar_t label[64]; GetWindowTextW(d->hwndItem, label, 64);
    bool onCard = d->CtlID >= ID_DEL0 && d->CtlID < ID_DEL0 + 5;
    Color parent = g_app ? (d->CtlID == ID_UNINST || d->CtlID == ID_LINK || d->CtlID == ID_LOOK ? C_SIDE : onCard ? C_SURF : C_BG) : (d->CtlID == ID_BROWSE ? L_BG : L_BAR);
    SolidBrush bg(parent); FR(g, &bg, 0.0f, 0.0f, w, h);
    REAL r = g_app ? 10.0f : 6.0f;
    if (d->CtlID == ID_NEXT) {
        Color c = disabled ? Color(255, 0xE5, 0xD3, 0xAE) : pressed ? Color(255, 0xC2, 0x8E, 0x2E) : hv ? Color(255, 0xE6, 0xB4, 0x55) : C_BRASS;
        FillRound(g, c, 0, 0, w - 1, h - 1, r);
        Text(g, label, 0, (h - 22) / 2, w, 22, 14, FontStyleBold, Color(255, 0x16, 0x13, 0x0B), StringAlignmentCenter);
    } else if (g_app) {
        if (pressed || hv) FillRound(g, C_CHIP, 0, 0, w - 1, h - 1, r);
        StrokeRound(g, hv ? C_BRASS : Color(255, 0x33, 0x40, 0x4D), 0.5f, 0.5f, w - 2, h - 2, r);
        Text(g, label, 0, (h - 22) / 2, w, 22, 14, FontStyleBold, C_TEXT, StringAlignmentCenter);
    } else {
        FillRound(g, pressed ? L_LINE : L_BG, 0.5f, 0.5f, w - 2, h - 2, r);
        StrokeRound(g, hv ? C_BRASS : L_BORDER, 0.5f, 0.5f, w - 2, h - 2, r);
        Text(g, label, 0, (h - 22) / 2, w, 22, 14, FontStyleRegular, disabled ? L_BORDER : L_TEXT, StringAlignmentCenter);
    }
}

// ---------------------------------------------------------------- page logic
static void Show(HWND h, bool v) { ShowWindow(h, v ? SW_SHOW : SW_HIDE); }

static void ShowPage(Page p) {
    g_page = p;
    g_err.clear();
    g_pageT0 = GetTickCount();
    bool inst = !g_app;
    Show(g_back, (inst && (p == I_LOCATION || p == I_THEME)) || (g_app && (p == P_PAIR || p == P_ACCOUNT || p == P_LINK || p == P_PHONES || p == P_CHANGEPW || p == P_LOOK) && !g_cfg.user.empty()));
    int phoneCount = (int)Phones().size();
    Show(g_devName, p == P_PAIRED);
    Show(g_more, (p == P_PAIRED || p == P_PHONES) && phoneCount < MAX_PHONES);
    SetWindowTextW(g_more, p == P_PHONES ? (phoneCount ? L"Add another phone" : L"Add a phone") : L"Add another phone");
    for (int i = 0; i < MAX_PHONES; i++) Show(g_del[i], p == P_PHONES && i < phoneCount);
    Show(g_link, p == P_APP);
    Show(g_look, p == P_APP);
    Show(g_linkoff, p == P_LINK);
    if (p == P_LINK) SetWindowTextW(g_linkoff, g_cfg.linkUnlock ? L"Turn off" : L"Turn on");
    Show(g_cancel, inst && p != I_DONE);
    Show(g_browse, p == I_LOCATION);
    Show(g_path, p == I_LOCATION);
    Show(g_launch, p == I_DONE);
    for (int i = 0; i < theme::COUNT; i++) {
        Show(g_themeBtn[i], p == I_THEME || p == P_LOOK);
        if (p == P_LOOK) { int cw = 180, ch = (cw - 8) * 9 / 16 + 34, x0 = CX + (CW - 2 * cw - 20) / 2;
            SetWindowPos(g_themeBtn[i], nullptr, x0 + (i % 2) * (cw + 20), 140 + (i / 2) * (ch + 6), cw, ch, SWP_NOZORDER); }
    }
    Show(g_user, p == P_ACCOUNT);
    Show(g_pass, p == P_ACCOUNT);
    Show(g_nopass, false); // a real Windows password is required
    Show(g_pass2, p == P_CHANGEPW);
    Show(g_pass3, p == P_CHANGEPW);
    Show(g_chpw, false);
    if (p == P_CHANGEPW) {
        Show(g_pass, true);
        SetWindowPos(g_pass, nullptr, CX + 14, 191, CW - 28, 24, SWP_NOZORDER);
        SetWindowPos(g_pass2, nullptr, CX + 14, 263, CW - 28, 24, SWP_NOZORDER);
        SetWindowPos(g_pass3, nullptr, CX + 14, 335, CW - 28, 24, SWP_NOZORDER);
        for (HWND e : { g_pass, g_pass2, g_pass3 }) SetWindowTextW(e, L"");
    }
    Show(g_add, p == P_APP);
    Show(g_acct, p == P_APP);
    Show(g_uninst, p == P_APP);
    const wchar_t* next = p == I_WELCOME ? L"Next" : p == I_LOCATION ? L"Next" : p == I_THEME ? L"Install" : p == I_PROGRESS ? L"Next" : p == I_DONE ? L"Finish"
                        : p == P_ACCOUNT ? L"Save" : p == P_PAIR ? L"Done" : p == P_PAIRED ? L"Finish" : p == P_CHANGEPW ? L"Change" : p == P_LOOK ? L"Apply" : L"Lock PC now";
    SetWindowTextW(g_next, next);
    Show(g_next, p != P_PAIR && p != P_LINK && p != P_PHONES);
    if (g_app) { // Back sits next to the main button, or takes its place when there is none
        bool nextShown = p != P_PAIR && p != P_LINK && p != P_PHONES;
        SetWindowPos(g_back, nullptr, nextShown ? W - 44 - 150 - 12 - 110 : W - 44 - 110, H - 68, 110, 44, SWP_NOZORDER | SWP_NOSIZE);
    }
    EnableWindow(g_next, p != I_PROGRESS);
    EnableWindow(g_cancel, p != I_PROGRESS);
    if (p == P_ACCOUNT) SetFocus(g_pass);
    if (p == P_PAIRED) {
        auto ph = Phones();
        if (g_newPhone >= 0 && g_newPhone < (int)ph.size()) SetWindowTextW(g_devName, ph[g_newPhone].name.c_str());
        SetFocus(g_devName);
        SendMessageW(g_devName, EM_SETSEL, 0, -1);
    }
    InvalidateRect(g_wnd, nullptr, FALSE);
    InvalidateRect(g_next, nullptr, FALSE);
    if (p == P_ACCOUNT) RefreshPasswordMode();
}

static void BrowseFolder() {
    IFileOpenDialog* dlg = nullptr;
    if (FAILED(CoCreateInstance(CLSID_FileOpenDialog, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&dlg)))) return;
    DWORD opts = 0;
    dlg->GetOptions(&opts);
    dlg->SetOptions(opts | FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM);
    dlg->SetTitle(L"Choose where to install KeyLink");
    if (SUCCEEDED(dlg->Show(g_wnd))) {
        IShellItem* it = nullptr;
        if (SUCCEEDED(dlg->GetResult(&it))) {
            PWSTR p = nullptr;
            if (SUCCEEDED(it->GetDisplayName(SIGDN_FILESYSPATH, &p))) {
                std::wstring s = p;
                CoTaskMemFree(p);
                if (!s.empty() && s.back() == L'\\') s.pop_back();
                if (s.size() < 8 || _wcsicmp(s.substr(s.size() - 8).c_str(), L"\\KeyLink") != 0) s += L"\\KeyLink";
                g_installDir = s;
                SetWindowTextW(g_path, s.c_str());
            }
            it->Release();
        }
    }
    dlg->Release();
}

static void SplitUser(const std::wstring& full, std::wstring& user, std::wstring& domain) {
    size_t bs = full.find(L'\\');
    if (bs != std::wstring::npos) { domain = full.substr(0, bs); user = full.substr(bs + 1); return; }
    user = full;
    wchar_t cn[MAX_COMPUTERNAME_LENGTH + 1]; DWORD cl = MAX_COMPUTERNAME_LENGTH + 1;
    GetComputerNameW(cn, &cl); domain = cn;
}
// True when the Windows account signs in with an empty password (then Windows signs it in
// automatically at start-up and the KeyLink sign-in screen never appears).
static bool IsBlankPassword(const std::wstring& user, const std::wstring& domain) {
    HANDLE tok = nullptr;
    if (LogonUserW(user.c_str(), domain.c_str(), L"", LOGON32_LOGON_INTERACTIVE, LOGON32_PROVIDER_DEFAULT, &tok)) { CloseHandle(tok); return true; }
    return GetLastError() == ERROR_ACCOUNT_RESTRICTION; // "blank passwords are limited to console logon"
}
static void RefreshPasswordMode() {
    wchar_t ub[512] = {};
    GetWindowTextW(g_user, ub, 512);
    std::wstring user, domain;
    SplitUser(ub, user, domain);
    g_needNewPass = !user.empty() && IsBlankPassword(user, domain);
    // lay out the fields for "enter password" or "create password + confirm"
    SetWindowPos(g_user, nullptr, CX + 14, g_needNewPass ? 191 : 201, CW - 28, 24, SWP_NOZORDER);
    SetWindowPos(g_pass, nullptr, CX + 14, g_needNewPass ? 263 : 283, CW - 28, 24, SWP_NOZORDER);
    SetWindowPos(g_pass2, nullptr, CX + 14, 335, CW - 28, 24, SWP_NOZORDER);
    ShowWindow(g_pass2, g_needNewPass && g_page == P_ACCOUNT ? SW_SHOW : SW_HIDE);
    SetWindowTextW(g_next, g_needNewPass ? L"Set password" : L"Save");
    ShowWindow(g_chpw, g_page == P_ACCOUNT && !g_needNewPass && PasswordSaved() ? SW_SHOW : SW_HIDE);
    InvalidateRect(g_wnd, nullptr, FALSE);
}

// Saves `pass` (encrypted) as the password KeyLink signs in with.
static bool StoreKeyLinkPassword(const std::wstring& pass) {
    Bytes plain((const uint8_t*)pass.data(), (const uint8_t*)pass.data() + pass.size() * sizeof(wchar_t)), blob;
    bool ok = DpapiProtect(plain, blob);
    SecureZeroMemory(plain.data(), plain.size());
    HKEY k = ok ? OpenCfgWrite() : nullptr;
    if (!k) return false;
    RegSetValueExW(k, L"Password", 0, REG_BINARY, blob.data(), (DWORD)blob.size());
    SetDword(k, L"PasswordSet", 1);
    RegCloseKey(k);
    return true;
}

// Change the Windows password (current -> new); Windows checks the current one.
// The new password is saved for KeyLink too, so unlocking keeps working.
static void ChangePassword() {
    wchar_t a[512] = {}, b[512] = {}, c[512] = {};
    GetWindowTextW(g_pass, a, 512); GetWindowTextW(g_pass2, b, 512); GetWindowTextW(g_pass3, c, 512);
    std::wstring cur = a, nw = b;
    bool match = wcscmp(b, c) == 0;
    SecureZeroMemory(a, sizeof(a)); SecureZeroMemory(b, sizeof(b)); SecureZeroMemory(c, sizeof(c));
    auto done = [&](const std::wstring& err) {
        if (!cur.empty()) SecureZeroMemory(&cur[0], cur.size() * sizeof(wchar_t));
        if (!nw.empty()) SecureZeroMemory(&nw[0], nw.size() * sizeof(wchar_t));
        g_err = err; InvalidateRect(g_wnd, nullptr, FALSE);
    };
    if (cur.empty()) return done(L"Enter your current Windows password.");
    if (nw.size() < 4) return done(L"Choose a new password with at least 4 characters.");
    if (!match) return done(L"The two new passwords do not match.");
    if (nw == cur) return done(L"The new password is the same as the current one.");
    SetCursor(LoadCursor(nullptr, IDC_WAIT));
    NET_API_STATUS st = NetUserChangePassword(nullptr, g_cfg.user.c_str(), cur.c_str(), nw.c_str());
    if (st != NERR_Success) {
        AppLog(L"change Windows password failed: " + std::to_wstring(st));
        return done(st == ERROR_INVALID_PASSWORD ? L"The current password is not correct."
                  : st == NERR_PasswordTooShort ? L"Windows rejected the new password: it does not meet the password rules on this PC (length, history or complexity)."
                  : st == NERR_UserNotFound ? L"This is not a local account. Change the password in Settings › Accounts or on account.microsoft.com, then update it in KeyLink."
                  : L"Could not change the password (error " + std::to_wstring(st) + L").");
    }
    bool saved = StoreKeyLinkPassword(nw);
    AppLog(L"Windows password changed for " + g_cfg.domain + L"\\" + g_cfg.user + (saved ? L"; saved for KeyLink" : L"; NOT saved for KeyLink"));
    done(L"");
    ReloadConfig();
    MessageBoxW(g_wnd, saved ? L"Your Windows password has been changed.\n\nKeyLink will use the new password from now on."
                             : L"Your Windows password has been changed, but KeyLink could not save it. Enter it on the Windows account page.",
                L"KeyLink", saved ? MB_ICONINFORMATION : MB_ICONWARNING);
    ShowPage(saved ? P_APP : P_ACCOUNT);
}

static void SaveNewPhoneName() {
    auto ph = Phones();
    if (g_newPhone < 0 || g_newPhone >= (int)ph.size()) return;
    wchar_t nb[64] = {};
    GetWindowTextW(g_devName, nb, 64);
    std::wstring n = nb;
    while (!n.empty() && n.back() == L' ') n.pop_back();
    if (n.empty() || n == ph[g_newPhone].name) return;
    AppLog(L"phone named: " + n);
    ph[g_newPhone].name = n;
    SavePhones(ph);
    ReloadConfig();
}

static void AccountSave(bool) {
    wchar_t ub[512] = {}, pb[512] = {}, pb2[512] = {};
    GetWindowTextW(g_user, ub, 512);
    GetWindowTextW(g_pass, pb, 512);
    GetWindowTextW(g_pass2, pb2, 512);
    std::wstring full = ub, pass = pb;
    bool match = wcscmp(pb, pb2) == 0;
    SecureZeroMemory(pb, sizeof(pb)); SecureZeroMemory(pb2, sizeof(pb2));
    std::wstring domain, user;
    SplitUser(full, user, domain);
    auto fail = [&](const std::wstring& m) {
        if (!pass.empty()) SecureZeroMemory(&pass[0], pass.size() * sizeof(wchar_t));
        g_err = m; InvalidateRect(g_wnd, nullptr, FALSE);
    };
    if (user.empty()) return fail(L"Enter your username.");
    SetCursor(LoadCursor(nullptr, IDC_WAIT));
    if (IsBlankPassword(user, domain)) {
        // No Windows password yet: KeyLink needs one, so create it here.
        if (pass.size() < 4) return fail(L"Choose a password with at least 4 characters.");
        if (!match) return fail(L"The two passwords do not match.");
        USER_INFO_1003 ui{ (LPWSTR)pass.c_str() };
        NET_API_STATUS st = NetUserSetInfo(nullptr, user.c_str(), 1003, (LPBYTE)&ui, nullptr);
        if (st != NERR_Success) {
            AppLog(L"set Windows password failed: " + std::to_wstring(st));
            return fail(st == NERR_PasswordTooShort ? L"Windows rejected this password: it does not meet the password rules on this PC."
                       : st == NERR_UserNotFound ? L"This is not a local account. Set the password in Settings › Accounts, then try again."
                       : L"Could not set the Windows password (error " + std::to_wstring(st) + L"). Set it in Settings › Accounts › Sign-in options.");
        }
        AppLog(L"Windows password set for " + domain + L"\\" + user);
        g_needNewPass = false;
    }
    if (pass.empty()) return fail(L"Enter your Windows password (not the PIN).");
    HANDLE tok = nullptr;
    if (!LogonUserW(user.c_str(), domain.c_str(), pass.c_str(), LOGON32_LOGON_INTERACTIVE, LOGON32_PROVIDER_DEFAULT, &tok))
        return fail(L"That username or password is not correct. Use your Windows password, not the PIN.");
    CloseHandle(tok);
    Bytes plain((const uint8_t*)pass.data(), (const uint8_t*)pass.data() + pass.size() * sizeof(wchar_t)), blob;
    SecureZeroMemory(&pass[0], pass.size() * sizeof(wchar_t));
    bool ok = DpapiProtect(plain, blob);
    SecureZeroMemory(plain.data(), plain.size());
    HKEY k = ok ? OpenCfgWrite() : nullptr;
    if (!k) { g_err = L"Could not save the account."; InvalidateRect(g_wnd, nullptr, FALSE); return; }
    SetStr(k, L"User", user);
    SetStr(k, L"Domain", domain);
    RegSetValueExW(k, L"Password", 0, REG_BINARY, blob.data(), (DWORD)blob.size());
    SetDword(k, L"PasswordSet", 1); // pairing is only offered once a real password is saved
    RegCloseKey(k);
    SetWindowTextW(g_pass, L"");
    SetWindowTextW(g_pass2, L"");
    AppLog(L"account saved for " + domain + L"\\" + user);
    ReloadConfig();
    if (g_fidoKeys == 0) { StartPairing(); ShowPage(P_PAIR); }
    else ShowPage(P_APP);
}

// ---------------------------------------------------------------- window
static WNDPROC g_btnProc;
static LRESULT CALLBACK BtnProc(HWND h, UINT m, WPARAM w, LPARAM l) {
    if (m == WM_MOUSEMOVE && !Hover(h)) {
        SetWindowLongPtrW(h, GWLP_USERDATA, 1); InvalidateRect(h, nullptr, FALSE);
        TRACKMOUSEEVENT t{ sizeof(t), TME_LEAVE, h, 0 }; TrackMouseEvent(&t);
    } else if (m == WM_MOUSELEAVE) {
        SetWindowLongPtrW(h, GWLP_USERDATA, 0); InvalidateRect(h, nullptr, FALSE);
    } else if (m == WM_SETCURSOR && IsWindowEnabled(h)) {
        SetCursor(LoadCursor(nullptr, IDC_HAND)); return TRUE;
    }
    return CallWindowProcW(g_btnProc, h, m, w, l);
}
static HWND MakeButton(HWND parent, const wchar_t* text, int id, int x, int y, int w, int h) {
    HWND b = CreateWindowW(L"BUTTON", text, WS_CHILD | WS_TABSTOP | BS_OWNERDRAW, x, y, w, h, parent, (HMENU)(INT_PTR)id, nullptr, nullptr);
    WNDPROC old = (WNDPROC)SetWindowLongPtrW(b, GWLP_WNDPROC, (LONG_PTR)BtnProc);
    if (!g_btnProc) g_btnProc = old;
    return b;
}

static LRESULT CALLBACK WndProc(HWND h, UINT m, WPARAM w, LPARAM l) {
    switch (m) {
    case WM_CREATE: {
        g_wnd = h;
        g_font = CreateFontW(-15, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI");
        g_fieldBrush = CreateSolidBrush(Ref(C_SURF));
        g_whiteBrush = CreateSolidBrush(RGB(255, 255, 255));
        int by = H - (g_app ? 68 : 50), bh = g_app ? 44 : 34;
        if (g_app) {
            g_next = MakeButton(h, L"", ID_NEXT, W - 44 - 150, by, 150, bh);
            g_back = MakeButton(h, L"Back", ID_BACK, W - 44 - 150 - 12 - 110, by, 110, bh);
        } else {
            g_cancel = MakeButton(h, L"Cancel", ID_CANCEL, W - 24 - 96, by, 96, bh);
            g_next = MakeButton(h, L"", ID_NEXT, W - 24 - 96 - 10 - 104, by, 104, bh);
            g_back = MakeButton(h, L"Back", ID_BACK, W - 24 - 96 - 10 - 104 - 8 - 96, by, 96, bh);
        }
        if (!g_cancel) g_cancel = MakeButton(h, L"Cancel", ID_CANCEL, 0, 0, 1, 1);
        g_browse = MakeButton(h, L"Browse…", ID_BROWSE, CX + CW - 110, 190, 110, 40);
        for (int i = 0; i < theme::COUNT; i++) {
            int col = i % 2, row = i / 2, cw = (CW - 20) / 2, ch = (cw - 8) * 9 / 16 + 34;
            g_themeBtn[i] = MakeButton(h, theme::NAMES[i], ID_THEME0 + i, CX + col * (cw + 20), 136 + row * (ch + 6), cw, ch);
        }
        g_path = CreateWindowW(L"EDIT", g_installDir.c_str(), WS_CHILD | ES_AUTOHSCROLL | ES_READONLY, CX + 12, 201, CW - 146, 22, h, (HMENU)ID_PATH, nullptr, nullptr);
        g_launch = CreateWindowW(L"BUTTON", L"Launch KeyLink", WS_CHILD | WS_TABSTOP | BS_AUTOCHECKBOX, CX, 196, 220, 26, h, (HMENU)ID_LAUNCH, nullptr, nullptr);
        SendMessageW(g_launch, BM_SETCHECK, BST_CHECKED, 0);
        g_nopass = MakeButton(h, L"No password", ID_NOPASS, CX, H - 68, 150, 44);
        g_add = MakeButton(h, L"Phones", ID_ADD, CX, H - 68, 130, 44);
        g_more = MakeButton(h, L"Add another phone", ID_MORE, CX, H - 68, 190, 44);
        for (int i = 0; i < 5; i++) g_del[i] = MakeButton(h, L"Remove", ID_DEL0 + i, CX + CW - 104, 175 + i * 52, 90, 32);
        g_devName = CreateWindowW(L"EDIT", L"", WS_CHILD | WS_TABSTOP | ES_AUTOHSCROLL, CX + 14, 201, CW - 28, 24, h, (HMENU)(INT_PTR)ID_DEVNAME, nullptr, nullptr);
        SendMessageW(g_devName, EM_LIMITTEXT, 40, 0);
        SendMessageW(g_devName, WM_SETFONT, (WPARAM)CreateFontW(-16, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI"), TRUE);
        g_acct = MakeButton(h, L"Account", ID_ACCT, CX + 142, H - 68, 110, 44);
        g_uninst = MakeButton(h, L"Uninstall", ID_UNINST, 24, H - 112, SIDE - 48, 40);
        g_link = MakeButton(h, L"Ask the owner", ID_LINK, 24, H - 162, SIDE - 48, 40);
        g_look = MakeButton(h, L"Lock screen", ID_LOOK, 24, H - 212, SIDE - 48, 40);
        g_linkoff = MakeButton(h, L"Turn off", ID_LINKOFF, CX, H - 68, 130, 44);
        wchar_t sam[512]; ULONG sl = 512;
        std::wstring def = GetUserNameExW(NameSamCompatible, sam, &sl) ? sam : L"";
        g_user = CreateWindowW(L"EDIT", def.c_str(), WS_CHILD | WS_TABSTOP | ES_AUTOHSCROLL, CX + 14, 201, CW - 28, 24, h, (HMENU)ID_USER, nullptr, nullptr);
        g_pass = CreateWindowW(L"EDIT", L"", WS_CHILD | WS_TABSTOP | ES_AUTOHSCROLL | ES_PASSWORD, CX + 14, 283, CW - 28, 24, h, (HMENU)ID_PASS, nullptr, nullptr);
        g_pass2 = CreateWindowW(L"EDIT", L"", WS_CHILD | WS_TABSTOP | ES_AUTOHSCROLL | ES_PASSWORD, CX + 14, 335, CW - 28, 24, h, (HMENU)(INT_PTR)(ID_PASS + 100), nullptr, nullptr);
        g_pass3 = CreateWindowW(L"EDIT", L"", WS_CHILD | WS_TABSTOP | ES_AUTOHSCROLL | ES_PASSWORD, CX + 14, 335, CW - 28, 24, h, (HMENU)(INT_PTR)(ID_PASS + 101), nullptr, nullptr);
        SendMessageW(g_pass3, WM_SETFONT, (WPARAM)CreateFontW(-16, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI"), TRUE);
        SendMessageW(g_pass3, EM_SETPASSWORDCHAR, L'\x25CF', 0);
        g_chpw = MakeButton(h, L"Change password", ID_CHPW, CX, H - 68, 180, 44);
        SendMessageW(g_pass2, WM_SETFONT, (WPARAM)CreateFontW(-16, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI"), TRUE);
        SendMessageW(g_pass2, EM_SETPASSWORDCHAR, L'\x25CF', 0);
        for (HWND c : { g_path, g_launch, g_user, g_pass }) SendMessageW(c, WM_SETFONT, (WPARAM)g_font, TRUE);
        SendMessageW(g_user, WM_SETFONT, (WPARAM)CreateFontW(-16, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI"), TRUE);
        SendMessageW(g_pass, WM_SETFONT, (WPARAM)CreateFontW(-16, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI"), TRUE);
        SendMessageW(g_pass, EM_SETPASSWORDCHAR, L'\x25CF', 0);
        SetTimer(h, 1, 33, nullptr);
        if (g_app) {
            CloseHandle(CreateThread(nullptr, 0, BtThread, nullptr, 0, nullptr));
            if (!PasswordSaved()) ShowPage(P_ACCOUNT); // a Windows password comes first, pairing after
            else if (g_fidoKeys == 0) { StartPairing(); ShowPage(P_PAIR); }
            else ShowPage(P_APP);
        } else {
            ShowPage(I_WELCOME);
        }
        return 0;
    }
    case WM_TIMER:
        // keep the app in step with what is saved (pairing thread, the lock screen, another KeyLink window)
        if (g_app && !g_demo && (g_page == P_APP || g_page == P_PHONES)) {
            static DWORD lastReload = 0;
            if (GetTickCount() - lastReload > 2000) {
                lastReload = GetTickCount();
                std::vector<std::wstring> before = g_cfg.keys;
                bool linkBefore = g_cfg.linkUnlock;
                ReloadConfig();
                if (g_cfg.keys != before || g_cfg.linkUnlock != linkBefore) ShowPage(g_page); // re-layout (Remove buttons, counts)
            }
        }
        if (g_page == I_PROGRESS) {
            // advance the progress bar; run each real install step when the bar reaches it
            float target = std::min(1.0f, (GetTickCount() - g_pageT0) / 2600.0f);
            int stepDue = std::min(5, (int)(target * 5.0f + 0.2f));
            while (g_installStep < stepDue && g_installStep < 5) {
                if (!InstallStep(g_installStep)) {
                    AppLog(L"install failed: " + g_err);
                    std::wstring e = g_err;
                    ShowPage(I_LOCATION);
                    g_err = e;
                    return 0;
                }
                g_installStep++;
            }
            g_progress = target;
            if (target >= 1 && g_installStep >= 5) { g_installOk = true; ShowPage(I_DONE); }
        }
        {
            RECT r{ g_app ? SIDE + 1 : 0, 0, W, H - (g_app ? 80 : BAR) };
            InvalidateRect(h, &r, FALSE);
        }
        return 0;
    case WM_BT: g_bt = g_demo ? 1 : (int)w; return 0;
    case WM_ERASEBKGND: return 1;
    case WM_PAINT: {
        PAINTSTRUCT ps;
        HDC dc = BeginPaint(h, &ps);
        HDC mem = CreateCompatibleDC(dc);
        HBITMAP bmp = CreateCompatibleBitmap(dc, W, H);
        HGDIOBJ old = SelectObject(mem, bmp);
        Paint(mem);
        BitBlt(dc, 0, 0, W, H, mem, 0, 0, SRCCOPY);
        SelectObject(mem, old); DeleteObject(bmp); DeleteDC(mem);
        EndPaint(h, &ps);
        return 0;
    }
    case WM_CTLCOLOREDIT: {
        HDC dc = (HDC)w;
        SetTextColor(dc, Ref(C_TEXT));
        SetBkColor(dc, Ref(C_SURF));
        return (LRESULT)g_fieldBrush;
    }
    case WM_CTLCOLORSTATIC: { // read-only path box and the checkbox on the white installer pages
        HDC dc = (HDC)w;
        SetTextColor(dc, Ref(L_TEXT));
        SetBkColor(dc, RGB(255, 255, 255));
        return (LRESULT)g_whiteBrush;
    }
    case WM_DRAWITEM: DrawButton((DRAWITEMSTRUCT*)l); return TRUE;
    case WM_COMMAND:
        if (HIWORD(w) == EN_KILLFOCUS && (HWND)l == g_user && g_page == P_ACCOUNT) RefreshPasswordMode();
        if (HIWORD(w) == EN_SETFOCUS || HIWORD(w) == EN_KILLFOCUS) { InvalidateRect(h, nullptr, FALSE); return 0; }
        switch (LOWORD(w)) {
        case ID_NEXT:
            if (g_page == I_WELCOME) ShowPage(I_LOCATION);
            else if (g_page == I_LOCATION) ShowPage(I_THEME);
            else if (g_page == I_THEME) { g_installStep = 0; g_progress = 0; ShowPage(I_PROGRESS); }
            else if (g_page == I_DONE) {
                if (SendMessageW(g_launch, BM_GETCHECK, 0, 0) == BST_CHECKED)
                    ShellExecuteW(nullptr, L"open", (g_installDir + L"\\KeyLink.exe").c_str(), L"/app", nullptr, SW_SHOWNORMAL);
                DestroyWindow(h);
            }
            else if (g_page == P_ACCOUNT) AccountSave(false);
            else if (g_page == P_CHANGEPW) ChangePassword();
            else if (g_page == P_LOOK) {
                bool ok = ApplyLockScreenTheme(g_theme);
                MessageBoxW(h, ok ? (std::wstring(L"Lock screen design set to ") + theme::NAMES[g_theme] + L".\n\nPress Win + L to see it.").c_str()
                                  : L"Could not set the lock screen design.", L"KeyLink", ok ? MB_ICONINFORMATION : MB_ICONERROR);
                if (ok) ShowPage(P_APP);
            }
            else if (g_page == P_PAIRED) { SaveNewPhoneName(); ShowPage(P_APP); }
            else if (g_page == P_APP) LockWorkStation();
            break;
        case ID_BACK:
            if (g_page == I_LOCATION) ShowPage(I_WELCOME);
            else if (g_page == I_THEME) ShowPage(I_LOCATION);
            else if (g_page == P_PAIR) { StopPairing(); ShowPage(Phones().empty() ? P_APP : P_PHONES); }
            else if (g_page == P_LINK || g_page == P_PHONES) { StopPairing(); ShowPage(P_APP); }
            else if (g_page == P_ACCOUNT) ShowPage(P_APP);
            else if (g_page == P_CHANGEPW) ShowPage(P_ACCOUNT);
            else if (g_page == P_LOOK) ShowPage(P_APP);
            break;
        case ID_CANCEL:
            if (MessageBoxW(h, L"Are you sure you want to quit KeyLink Setup?", L"KeyLink Setup", MB_YESNO | MB_ICONQUESTION) == IDYES) DestroyWindow(h);
            break;
        case ID_BROWSE: BrowseFolder(); break;
        case ID_THEME0: case ID_THEME0 + 1: case ID_THEME0 + 2: case ID_THEME0 + 3:
            g_theme = LOWORD(w) - ID_THEME0;
            for (HWND b : g_themeBtn) InvalidateRect(b, nullptr, FALSE);
            break;
        case ID_NOPASS: AccountSave(true); break;
        case ID_ADD: if (!PasswordSaved()) { ShowPage(P_ACCOUNT); break; } ShowPage(P_PHONES); break;
        case ID_MORE:
            if (g_page == P_PAIRED) SaveNewPhoneName();
            if ((int)Phones().size() >= MAX_PHONES) { MessageBoxW(h, L"This PC already has 5 phones. Remove one first.", L"KeyLink", MB_ICONINFORMATION); break; }
            StartPairing(); ShowPage(P_PAIR); break;
        case ID_DEL0: case ID_DEL0 + 1: case ID_DEL0 + 2: case ID_DEL0 + 3: case ID_DEL0 + 4: {
            auto ph = Phones();
            size_t i = LOWORD(w) - ID_DEL0;
            if (i >= ph.size()) break;
            std::wstring q = L"Remove \u201c" + ph[i].name + L"\u201d?\n\nThis phone will no longer unlock this PC.";
            if (ph.size() == 1) q += L"\nIt is the last phone: the KeyLink sign-in stays hidden until you pair a phone again.";
            if (MessageBoxW(h, q.c_str(), L"KeyLink", MB_YESNO | MB_ICONQUESTION) != IDYES) break;
            AppLog(L"phone removed: " + ph[i].name);
            ph.erase(ph.begin() + i);
            SavePhones(ph); ReloadConfig(); ShowPage(P_PHONES);
            break;
        }
        case ID_ACCT: ShowPage(P_ACCOUNT); break;
        case ID_CHPW: ShowPage(P_CHANGEPW); break;
        case ID_LOOK: g_theme = (int)ReadCfgDword(L"Theme") % theme::COUNT; ShowPage(P_LOOK); break;
        case ID_LINK: ShowPage(P_LINK); break;
        case ID_LINKOFF: {
            bool turnOn = !g_cfg.linkUnlock;
            if (!turnOn && MessageBoxW(h, L"Turn off “Ask the owner”?\n\nThe lock screen will only offer Bluetooth unlock.", L"KeyLink",
                                       MB_YESNO | MB_ICONQUESTION) != IDYES) break;
            if (HKEY k = OpenCfgWrite()) { SetDword(k, L"LinkUnlock", turnOn ? 1 : 0); RegCloseKey(k); }
            AppLog(turnOn ? L"ask-the-owner unlock turned on" : L"ask-the-owner unlock turned off");
            ReloadConfig();
            ShowPage(P_LINK);
            break;
        }
        case ID_UNINST: StopPairing(); if (Uninstall(h)) DestroyWindow(h); break;
        }
        return 0;
    case WM_PAIRED:
        StopPairing();
        ReloadConfig();
        if (!w) {
            MessageBoxW(h, (int)Phones().size() >= MAX_PHONES ? L"This PC already has 5 phones. Remove one in Phones first."
                                                              : L"The passkey was created but could not be saved on this PC.", L"KeyLink", MB_ICONERROR);
            ShowPage(P_PHONES);
        } else ShowPage(P_PAIRED);
        return 0;
    case WM_CLOSE:
        if (g_page == I_PROGRESS) return 0;
        if (!g_app && g_page != I_DONE &&
            MessageBoxW(h, L"Are you sure you want to quit KeyLink Setup?", L"KeyLink Setup", MB_YESNO | MB_ICONQUESTION) != IDYES) return 0;
        DestroyWindow(h);
        return 0;
    case WM_DESTROY:
        StopPairing();
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(h, m, w, l);
}

int WINAPI wWinMain(HINSTANCE inst, HINSTANCE, LPWSTR, int show) {
    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    for (int i = 1; i < argc; i++) {
        std::wstring a = argv[i];
        if (a == L"uninstall" || a == L"/uninstall") return Uninstall() ? 0 : 1;
        if (a == L"/app") g_app = true;
        if (a == L"/demo") g_demo = true; // sample data for documentation screenshots
    }
    // KeyLink.exe started without arguments from its install folder = the app
    std::wstring self = SelfPath();
    if (!g_app && self.size() > 12 && _wcsicmp(self.substr(self.size() - 12).c_str(), L"\\KeyLink.exe") == 0) g_app = true;

    g_installDir = InstalledDir();
    if (g_app) ReloadConfig();
    if (g_app && !g_demo) {
        SetDefaultProvider(true);
        // self-repair: put the Desktop / Start menu shortcuts back if something removed them
        std::wstring exe = g_installDir + L"\\KeyLink.exe";
        if (GetFileAttributesW(exe.c_str()) != INVALID_FILE_ATTRIBUTES) {
            for (const std::wstring& lnk : { DesktopLink(), StartLink() })
                if (GetFileAttributesW(lnk.c_str()) == INVALID_FILE_ATTRIBUTES) { MakeShortcut(lnk, exe, L"/app"); AppLog(L"shortcut restored: " + lnk); }
        }
    }
    if (g_demo) {
        g_app = true;
        g_cfg.user = L"Alex"; g_cfg.domain = L"WORKSTATION"; g_cfg.passwordBlob = Bytes(1, 1);
        g_fidoKeys = 3; g_cfg.keyFormat = 3;
        g_cfg.keys = { L"00:00|Alex's iPhone 14 Pro|iCloud Keychain|2026-12-13", L"00:00|Sara's iPhone 13|iCloud Keychain|2026-12-13", L"00:00|Work Pixel 8|Google Password Manager|2026-12-12" };
    }

    SetProcessDPIAware();
    GdiplusStartupInput gsi;
    ULONG_PTR gtok;
    GdiplusStartup(&gtok, &gsi, nullptr);
    g_t0 = GetTickCount();

    WNDCLASSW wc{};
    wc.lpfnWndProc = WndProc;
    wc.hInstance = inst;
    wc.hCursor = LoadCursor(nullptr, IDC_ARROW);
    wc.hIcon = LoadIcon(inst, MAKEINTRESOURCE(100));
    wc.lpszClassName = L"KeyLinkWnd";
    RegisterClassW(&wc);

    RECT r{ 0, 0, W, H };
    DWORD style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_CLIPCHILDREN;
    AdjustWindowRect(&r, style, FALSE);
    int ww = r.right - r.left, wh = r.bottom - r.top;
    HWND h = CreateWindowW(L"KeyLinkWnd", g_app ? L"KeyLink" : L"KeyLink Setup", style,
                           (GetSystemMetrics(SM_CXSCREEN) - ww) / 2, (GetSystemMetrics(SM_CYSCREEN) - wh) / 2, ww, wh,
                           nullptr, nullptr, inst, nullptr);
    if (g_app) { BOOL dark = TRUE; DwmSetWindowAttribute(h, 20 /*DWMWA_USE_IMMERSIVE_DARK_MODE*/, &dark, sizeof(dark)); }
    ShowWindow(h, show);

    MSG msg;
    while (GetMessageW(&msg, nullptr, 0, 0)) {
        if (!IsDialogMessageW(h, &msg)) { TranslateMessage(&msg); DispatchMessageW(&msg); }
    }
    GdiplusShutdown(gtok);
    return 0;
}
