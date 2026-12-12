// KeyLinkSetup.exe — graphical installer for KeyLink.
//   KeyLinkSetup.exe                 -> setup wizard
//   KeyLinkSetup.exe uninstall       -> remove KeyLink (used by Apps & Features)
//   KeyLinkSetup.exe /relay=https://… -> use another relay
#define SECURITY_WIN32
#include "common.h"
#include "qrcode.h"
#include "config.h"
#include <sddl.h>
#include <security.h>
#include <shlobj.h>
#include <objidl.h>
#include <gdiplus.h>
#include <dwmapi.h>
#include <shellapi.h>
#include <atomic>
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

// ---- palette (same as the design canvas)
static const Color C_BG(255, 0x0D, 0x10, 0x14), C_SIDE(255, 0x11, 0x15, 0x1B), C_SURF(255, 0x15, 0x1A, 0x21),
    C_LINE(255, 0x23, 0x2A, 0x33), C_TEXT(255, 0xE8, 0xEB, 0xEF), C_MUTED(255, 0xA3, 0xAD, 0xB9),
    C_FAINT(255, 0x8C, 0x96, 0xA3), C_BRASS(255, 0xD9, 0xA4, 0x41), C_GREEN(255, 0x3F, 0xBF, 0x7F),
    C_RED(255, 0xF8, 0x71, 0x71), C_DIM(255, 0x3A, 0x44, 0x52), C_CHIP(255, 0x1E, 0x25, 0x2E);
static COLORREF Ref(const Color& c) { return RGB(c.GetR(), c.GetG(), c.GetB()); }

enum Page { P_WELCOME, P_ACCOUNT, P_PAIR, P_DONE, P_APP };
enum { ID_NEXT = 101, ID_BACK = 102, ID_USER = 103, ID_PASS = 104, ID_NOPASS = 105, ID_ADD = 106, ID_UNINST = 107, ID_ACCT = 108 };
static HWND g_nopass, g_add, g_uninst, g_acct;
static bool g_app = false;          // running as the installed KeyLink desktop app (/app)
static int g_relayOk = -1;          // -1 checking, 0 offline, 1 online
static Config g_cfg;
#define WM_PAIRED (WM_APP + 1)
#define WM_NETERR (WM_APP + 2)
#define WM_RELAY (WM_APP + 3)
static bool Hover(HWND h) { return GetWindowLongPtrW(h, GWLP_USERDATA) != 0; }

static const int W = 780, H = 500, SIDE = 230, CX = SIDE + 44, CW = W - CX - 44;

static HWND g_wnd, g_next, g_back, g_user, g_pass;
static HFONT g_editFont;
static HBRUSH g_fieldBrush;
static Page g_page = P_WELCOME;
static std::wstring g_relay = KL_DEFAULT_RELAY, g_err, g_status;
static qr::Code g_qr;
static std::string g_sid;
static std::atomic<bool> g_cancel{ false };
static HANDLE g_pairThread;
static bool g_hasKeys = false, g_needReboot = false;
static DWORD g_t0, g_doneT0;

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
static std::wstring InstallDir() {
    PWSTR p = nullptr;
    std::wstring d = L"C:\\Program Files";
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_ProgramFiles, 0, nullptr, &p))) { d = p; CoTaskMemFree(p); }
    return d + L"\\KeyLink";
}
static std::wstring SelfPath() {
    wchar_t p[MAX_PATH];
    GetModuleFileNameW(nullptr, p, MAX_PATH);
    return p;
}

static bool SaveKey(const std::string& resp) {
    Bytes x, y;
    if (!FromHex(JsonStr(resp, "x"), x) || !FromHex(JsonStr(resp, "y"), y) || x.size() != 32 || y.size() != 32) return false;
    Config cur;
    LoadConfig(cur);
    cur.keys.push_back(ToWide(ToHex(x)) + L":" + ToWide(ToHex(y)));
    std::wstring multi;
    for (auto& e : cur.keys) { multi += e; multi += L'\0'; }
    multi += L'\0';
    HKEY k = OpenCfgWrite();
    if (!k) return false;
    RegSetValueExW(k, L"Keys", 0, REG_MULTI_SZ, (const BYTE*)multi.data(), (DWORD)(multi.size() * sizeof(wchar_t)));
    RegCloseKey(k);
    return true;
}

static bool WriteEmbeddedDll(const std::wstring& path) {
    HRSRC r = FindResourceW(nullptr, MAKEINTRESOURCEW(1), RT_RCDATA);
    if (!r) return false;
    HGLOBAL g = LoadResource(nullptr, r);
    const void* data = LockResource(g);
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
    // in use by the lock screen: replace after reboot
    std::wstring tmp = path + L".new";
    if (!write(tmp)) return false;
    MoveFileExW(tmp.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_DELAY_UNTIL_REBOOT);
    g_needReboot = true;
    return true;
}

static std::wstring KnownFolder(REFKNOWNFOLDERID id) {
    PWSTR p = nullptr;
    std::wstring s;
    if (SUCCEEDED(SHGetKnownFolderPath(id, 0, nullptr, &p))) { s = p; CoTaskMemFree(p); }
    return s;
}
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
static std::wstring DesktopLink() { return KnownFolder(FOLDERID_PublicDesktop) + L"\\KeyLink.lnk"; }
static std::wstring StartLink() { return KnownFolder(FOLDERID_CommonPrograms) + L"\\KeyLink.lnk"; }

static bool DoInstall(std::wstring& err) {
    std::wstring dir = InstallDir();
    CreateDirectoryW(dir.c_str(), nullptr);
    std::wstring dll = dir + L"\\KeyLinkCP.dll", exe = dir + L"\\KeyLink.exe";
    DeleteFileW((dir + L"\\KeyLinkSetup.exe").c_str()); // older layout
    if (!WriteEmbeddedDll(dll)) { err = L"Could not write KeyLinkCP.dll to " + dir; return false; }
    if (_wcsicmp(SelfPath().c_str(), exe.c_str()) != 0) CopyFileW(SelfPath().c_str(), exe.c_str(), FALSE);

    std::wstring clsidKey = std::wstring(L"SOFTWARE\\Classes\\CLSID\\") + CLSID_STR;
    HKEY k = CreateKey(clsidKey);
    if (!k) { err = L"COM registration failed."; return false; }
    SetStr(k, nullptr, L"KeyLink"); RegCloseKey(k);
    k = CreateKey(clsidKey + L"\\InprocServer32");
    if (!k) { err = L"COM registration failed."; return false; }
    SetStr(k, nullptr, dll); SetStr(k, L"ThreadingModel", L"Apartment"); RegCloseKey(k);
    k = CreateKey(std::wstring(L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Authentication\\Credential Providers\\") + CLSID_STR);
    if (!k) { err = L"Credential provider registration failed."; return false; }
    SetStr(k, nullptr, L"KeyLink"); RegCloseKey(k);

    k = CreateKey(UNINSTALL_KEY);
    if (k) {
        SetStr(k, L"DisplayName", L"KeyLink");
        SetStr(k, L"DisplayVersion", KL_VERSION);
        SetStr(k, L"Publisher", L"KeyLink");
        SetStr(k, L"InstallLocation", dir);
        SetStr(k, L"DisplayIcon", exe);
        SetStr(k, L"UninstallString", L"\"" + exe + L"\" uninstall");
        SetDword(k, L"NoModify", 1);
        SetDword(k, L"NoRepair", 1);
        RegCloseKey(k);
    }
    MakeShortcut(DesktopLink(), exe, L"/app");
    MakeShortcut(StartLink(), exe, L"/app");
    // remove a copy left by the old console installer
    std::wstring old = L"C:\\Windows\\System32\\KeyLinkCP.dll";
    if (GetFileAttributesW(old.c_str()) != INVALID_FILE_ATTRIBUTES && !DeleteFileW(old.c_str()))
        MoveFileExW(old.c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT);
    return true;
}

static bool Uninstall(HWND owner = nullptr) {
    if (MessageBoxW(owner, L"Remove KeyLink from this PC?\n\nYour normal password sign-in is not affected.", L"KeyLink",
                    MB_YESNO | MB_ICONQUESTION) != IDYES) return false;
    DeleteFileW(DesktopLink().c_str());
    DeleteFileW(StartLink().c_str());
    RegDeleteTreeW(HKEY_LOCAL_MACHINE, (std::wstring(L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Authentication\\Credential Providers\\") + CLSID_STR).c_str());
    RegDeleteTreeW(HKEY_LOCAL_MACHINE, (std::wstring(L"SOFTWARE\\Classes\\CLSID\\") + CLSID_STR).c_str());
    RegDeleteTreeW(HKEY_LOCAL_MACHINE, QRU_REG_KEY);
    RegDeleteTreeW(HKEY_LOCAL_MACHINE, UNINSTALL_KEY);
    std::wstring dir = InstallDir();
    for (const wchar_t* f : { L"\\KeyLinkCP.dll", L"\\KeyLink.exe", L"\\KeyLinkSetup.exe" }) {
        std::wstring p = dir + f;
        if (GetFileAttributesW(p.c_str()) == INVALID_FILE_ATTRIBUTES) continue;
        if (!DeleteFileW(p.c_str())) MoveFileExW(p.c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT);
    }
    if (!RemoveDirectoryW(dir.c_str())) MoveFileExW(dir.c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT);
    MessageBoxW(owner, L"KeyLink has been removed.", L"KeyLink", MB_OK | MB_ICONINFORMATION);
    return true;
}

static DWORD WINAPI RelayCheckThread(void*) {
    std::string resp;
    int st = HttpPost(g_relay + L"/u", "", resp, 10000);
    PostMessageW(g_wnd, WM_RELAY, st == 200 ? 1 : 0, 0);
    return 0;
}

// ---------------------------------------------------------------- pairing thread
static DWORD WINAPI PairThread(void*) {
    std::wstring url = g_relay + L"/api/wait?sid=" + ToWide(g_sid);
    while (!g_cancel) {
        std::string resp;
        int st = HttpPost(url, "", resp, 30000);
        if (g_cancel) break;
        if (st == 200) {
            PostMessageW(g_wnd, WM_PAIRED, SaveKey(resp) ? 1 : 0, 0);
            return 0;
        }
        if (st == 0 || st >= 400) { PostMessageW(g_wnd, WM_NETERR, 0, 0); Sleep(3000); }
    }
    return 0;
}
static void StartPairing() {
    g_cancel = false;
    g_sid = B64UrlEncode(RandomBytes(16));
    g_qr = qr::encode(ToUtf8(g_relay) + "/p#" + g_sid);
    g_status = L"Waiting for iPhone";
    g_pairThread = CreateThread(nullptr, 0, PairThread, nullptr, 0, nullptr);
}
static void StopPairing() {
    g_cancel = true;
    if (g_pairThread) { CloseHandle(g_pairThread); g_pairThread = nullptr; }
}

// ---------------------------------------------------------------- drawing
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
    GraphicsPath p; RoundPath(p, x, y, w, h, r);
    SolidBrush b(c); g.FillPath(&b, &p);
}
static void StrokeRound(Graphics& g, const Color& c, REAL x, REAL y, REAL w, REAL h, REAL r, REAL width = 1) {
    GraphicsPath p; RoundPath(p, x, y, w, h, r);
    Pen pen(c, width); g.DrawPath(&pen, &p);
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

// Padlock. open: 0 = closed, 1 = shackle lifted/rotated. ringSpin < 0 = no spinner.
static void Padlock(Graphics& g, REAL cx, REAL cy, REAL s, REAL open, const Color& body, REAL ringSpin, const Color& ringColor) {
    Pen ring(C_LINE, 2 * s);
    DE(g, &ring, cx - 30 * s, cy - 30 * s, 60 * s, 60 * s);
    if (ringSpin >= 0) {
        Pen arc(ringColor, 2.4f * s);
        arc.SetStartCap(LineCapRound); arc.SetEndCap(LineCapRound);
        g.DrawArc(&arc, cx - 30 * s, cy - 30 * s, 60 * s, 60 * s, ringSpin, ringColor.GetValue() == C_GREEN.GetValue() ? 359.9f : 80);
    }
    // shackle: rotate around its right foot, lift up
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

static void Paint(HDC hdc) {
    Graphics g(hdc);
    g.SetSmoothingMode(SmoothingModeAntiAlias);
    g.SetTextRenderingHint(TextRenderingHintClearTypeGridFit);
    REAL t = (GetTickCount() - g_t0) / 1000.0f;

    SolidBrush bg(C_BG); FR(g, &bg, 0, 0, W, H);
    SolidBrush side(C_SIDE); FR(g, &side, 0, 0, SIDE, H);
    Pen line(C_LINE, 1); DL(g, &line, SIDE, 0, SIDE, H);

    KeyMark(g, 26, 22, 1);
    Text(g, g_app ? L"KeyLink" : L"KeyLink Setup", 62, 26, 160, 24, 16, FontStyleBold, C_TEXT);

    if (g_app) {
        const wchar_t* nav[] = { L"Overview", L"Add iPhone", L"Windows account" };
        int sel = g_page == P_PAIR ? 1 : g_page == P_ACCOUNT ? 2 : 0;
        for (int i = 0; i < 3; i++) {
            REAL y = 92 + i * 46.0f;
            if (i == sel) FillRound(g, C_CHIP, 16, y - 10, SIDE - 32, 40, 10);
            SolidBrush db(i == sel ? C_BRASS : C_DIM); FE(g, &db, 36, y + 6, 8, 8);
            Text(g, nav[i], 60, y, 160, 22, 14, i == sel ? FontStyleBold : FontStyleRegular, i == sel ? C_TEXT : C_MUTED);
        }
        Text(g, std::wstring(L"Version ") + KL_VERSION, 24, H - 44, SIDE - 44, 20, 12, FontStyleRegular, C_FAINT);
    }
    const wchar_t* steps[] = { L"Welcome", L"Windows account", L"Pair iPhone", L"Finish" };
    for (int i = 0; i < (g_app ? 0 : 4); i++) {
        REAL y = 92 + i * 46.0f;
        bool cur = i == (int)g_page, done = i < (int)g_page || (g_page == P_DONE && i == 3);
        if (cur) FillRound(g, C_CHIP, 16, y - 10, SIDE - 32, 40, 10);
        REAL cx = 40, cy = y + 10;
        if (done) {
            SolidBrush gb(C_GREEN); FE(g, &gb, cx - 9, cy - 9, 18, 18);
            Pen ck(C_BG, 2); ck.SetStartCap(LineCapRound); ck.SetEndCap(LineCapRound);
            PointF pts[] = { {cx - 4, cy}, {cx - 1, cy + 3}, {cx + 4, cy - 3} };
            g.DrawLines(&ck, pts, 3);
        } else if (cur) {
            Pen rp(C_BRASS, 2); DE(g, &rp, cx - 8, cy - 8, 16, 16);
            SolidBrush db(C_BRASS); FE(g, &db, cx - 3.5f, cy - 3.5f, 7, 7);
        } else {
            Pen rp(C_DIM, 2); DE(g, &rp, cx - 8, cy - 8, 16, 16);
        }
        Text(g, steps[i], 60, y, 160, 22, 14, cur ? FontStyleBold : FontStyleRegular, cur ? C_TEXT : C_MUTED);
    }
    if (!g_app) Text(g, L"Your Windows password is encrypted on this PC. It never leaves it.", 24, H - 84, SIDE - 44, 60, 12, FontStyleRegular, C_FAINT);

    auto header = [&](int n, const wchar_t* title, const wchar_t* body) {
        std::wstring tag = !g_app ? L"STEP " + std::to_wstring(n) + L" OF 4" : n == 3 ? L"ADD IPHONE" : n == 2 ? L"WINDOWS ACCOUNT" : L"KEYLINK";
        Text(g, tag, CX, 40, CW, 18, 12, FontStyleBold, C_BRASS);
        Text(g, title, CX, 62, CW, 36, 26, FontStyleBold, C_TEXT);
        Text(g, body, CX, 104, CW, 48, 14, FontStyleRegular, C_MUTED);
    };

    if (g_page == P_WELCOME) {
        header(1, L"Unlock this PC with your iPhone",
               L"A QR code appears on the Windows lock screen. Scan it with the iPhone camera and confirm with Face ID. No app to install on the iPhone.");
        // looping lock animation: closed -> opens -> closes
        REAL cyc = fmodf(t, 3.2f);
        REAL open = cyc < 1.2f ? 0 : cyc < 1.8f ? Ease((cyc - 1.2f) / 0.6f) : cyc < 2.6f ? 1 : 1 - Ease((cyc - 2.6f) / 0.6f);
        Color body = open > 0.5f ? C_GREEN : C_TEXT;
        Padlock(g, CX + 70, 250, 1.6f, open, body, cyc < 1.2f ? fmodf(t * 360, 360) : -1, C_BRASS);
        const wchar_t* pts[] = { L"Works on Wi-Fi or mobile data",
                                 L"Face ID passkey, verified on this PC",
                                 L"Password sign-in always available" };
        for (int i = 0; i < 3; i++) {
            REAL y = 206 + i * 30.0f;
            SolidBrush db(C_BRASS); FE(g, &db, CX + 170, y + 7, 6, 6);
            Text(g, pts[i], CX + 186, y, CW - 186, 22, 14, FontStyleRegular, Color(255, 0xC9, 0xD0, 0xD8));
        }
    } else if (g_page == P_ACCOUNT) {
        header(2, L"Your Windows account",
               L"After Face ID, KeyLink signs you in with this account. Use your Windows password, not the PIN.");
        Text(g, L"Username", CX, 168, CW, 18, 13, FontStyleBold, C_MUTED);
        bool fu = GetFocus() == g_user, fp = GetFocus() == g_pass;
        FillRound(g, C_SURF, CX, 190, CW, 44, 10);
        StrokeRound(g, fu ? C_BRASS : C_LINE, CX, 190, CW, 44, 10, fu ? 1.6f : 1);
        Text(g, L"Password", CX, 250, CW, 18, 13, FontStyleBold, C_MUTED);
        FillRound(g, C_SURF, CX, 272, CW, 44, 10);
        StrokeRound(g, fp ? C_BRASS : C_LINE, CX, 272, CW, 44, 10, fp ? 1.6f : 1);
        if (!g_err.empty()) Text(g, g_err, CX, 328, CW, 40, 13, FontStyleRegular, C_RED);
    } else if (g_page == P_PAIR) {
        header(3, L"Pair your iPhone",
               L"Scan with the iPhone camera, open the link and tap “Create passkey”. Face ID saves a key that only this PC trusts.");
        REAL qx = CX, qy = 166, qs = 200;
        FillRound(g, Color(255, 255, 255, 255), qx, qy, qs, qs, 14);
        if (g_qr.size > 0) {
            int total = g_qr.size + 2;
            REAL m = (qs - 16) / total;
            SolidBrush dark(C_BG);
            for (int y = 0; y < g_qr.size; y++)
                for (int x = 0; x < g_qr.size; x++)
                    if (g_qr.get(x, y)) FR(g, &dark, qx + 8 + (x + 1) * m, qy + 8 + (y + 1) * m, m + 0.4f, m + 0.4f);
        }
        // scan line sweeping the QR
        REAL sweep = (sinf(t * 2.6f) + 1) / 2;
        Pen sl(Color(200, 0xD9, 0xA4, 0x41), 2);
        DL(g, &sl, qx + 12, qy + 14 + sweep * (qs - 28), qx + qs - 12, qy + 14 + sweep * (qs - 28));

        const wchar_t* st[] = { L"Open Camera on your iPhone", L"Tap the KeyLink link", L"Create passkey with Face ID" };
        REAL sx = CX + qs + 32;
        for (int i = 0; i < 3; i++) {
            REAL y = 176 + i * 40.0f;
            SolidBrush cb(C_CHIP); FE(g, &cb, sx, y, 26, 26);
            Text(g, std::to_wstring(i + 1), sx, y + 4, 26, 20, 13, FontStyleBold, C_TEXT, StringAlignmentCenter);
            Text(g, st[i], sx + 38, y + 3, CW - qs - 70, 22, 14, FontStyleRegular, Color(255, 0xC9, 0xD0, 0xD8));
        }
        for (int i = 0; i < 3; i++) {
            REAL ph = sinf(t * 5 - i * 0.7f);
            BYTE a = (BYTE)(90 + 165 * std::max(0.0f, ph));
            SolidBrush d(Color(a, 0xD9, 0xA4, 0x41));
            FE(g, &d, sx + i * 11.0f, 310 - std::max(0.0f, ph) * 4, 6, 6);
        }
        Text(g, g_status, sx + 40, 302, CW - qs - 70, 40, 13, FontStyleRegular, C_MUTED);
    } else if (g_page == P_DONE) {
        REAL dt = (GetTickCount() - g_doneT0) / 1000.0f;
        REAL open = Ease((dt - 0.5f) / 0.7f);
        Padlock(g, CX + CW / 2, 150, 1.8f, open, open > 0.5f ? C_GREEN : C_TEXT, dt < 0.5f ? fmodf(t * 400, 360) : 0, dt < 0.5f ? C_BRASS : C_GREEN);
        Text(g, L"KeyLink is ready", CX, 224, CW, 36, 26, FontStyleBold, C_TEXT, StringAlignmentCenter);
        Text(g, g_needReboot ? L"Restart your PC once to finish the update. Then press Win + L, choose KeyLink on the lock screen and scan the QR code with your iPhone."
                             : L"Press Win + L to lock this PC. Choose KeyLink on the lock screen, scan the QR code with your iPhone and confirm with Face ID.",
             CX + 20, 268, CW - 40, 60, 14, FontStyleRegular, C_MUTED, StringAlignmentCenter);
        Text(g, L"KeyLink is on your desktop and in the Start menu.", CX, 340, CW, 20, 12, FontStyleRegular, C_FAINT, StringAlignmentCenter);
    } else if (g_page == P_APP) {
        header(1, L"Your PC unlocks with iPhone", L"Lock the PC, scan the QR code on the lock screen with your iPhone camera and confirm with Face ID.");
        FillRound(g, C_SURF, CX, 168, CW, 190, 16);
        StrokeRound(g, C_LINE, CX, 168, CW, 190, 16);
        // gentle looping lock animation inside the status card
        REAL cyc = fmodf(t, 4.0f);
        REAL open = cyc < 2.0f ? 0 : cyc < 2.6f ? Ease((cyc - 2.0f) / 0.6f) : cyc < 3.3f ? 1 : 1 - Ease((cyc - 3.3f) / 0.6f);
        Padlock(g, CX + 76, 263, 1.5f, open, open > 0.5f ? C_GREEN : C_TEXT, cyc < 2.0f ? fmodf(t * 300, 360) : -1, C_BRASS);

        bool active = g_cfg.keys.size() > 0 && !g_cfg.passwordBlob.empty();
        REAL rx = CX + 160, ry = 192;
        auto row = [&](const std::wstring& k, const std::wstring& v, const Color& dot) {
            Text(g, k, rx, ry, 120, 20, 13, FontStyleRegular, C_FAINT);
            SolidBrush db(dot); FE(g, &db, rx + 124, ry + 6, 8, 8);
            Text(g, v, rx + 138, ry, CW - 300, 20, 14, FontStyleBold, C_TEXT);
            ry += 38;
        };
        row(L"Lock screen", active ? L"Active" : L"Not set up", active ? C_GREEN : C_RED);
        row(L"iPhones", std::to_wstring(g_cfg.keys.size()) + (g_cfg.keys.size() == 1 ? L" paired" : L" paired"), g_cfg.keys.empty() ? C_RED : C_GREEN);
        row(L"Account", g_cfg.user.empty() ? L"—" : g_cfg.domain + L"\\" + g_cfg.user, C_DIM);
        row(L"Relay", g_relayOk < 0 ? L"Checking…" : g_relayOk ? L"Online" : L"Offline", g_relayOk < 0 ? C_BRASS : g_relayOk ? C_GREEN : C_RED);
        if (!g_err.empty()) Text(g, g_err, CX, 372, CW, 20, 13, FontStyleRegular, C_RED);
    }
}

static void DrawButton(DRAWITEMSTRUCT* d) {
    Graphics g(d->hDC);
    g.SetSmoothingMode(SmoothingModeAntiAlias);
    g.SetTextRenderingHint(TextRenderingHintClearTypeGridFit);
    REAL w = (REAL)(d->rcItem.right - d->rcItem.left), h = (REAL)(d->rcItem.bottom - d->rcItem.top);
    SolidBrush bg(d->CtlID == ID_UNINST ? C_SIDE : C_BG); FR(g, &bg, 0.0f, 0.0f, w, h);
    bool pressed = (d->itemState & ODS_SELECTED) != 0;
    wchar_t label[64]; GetWindowTextW(d->hwndItem, label, 64);
    if (d->CtlID == ID_NEXT) {
        Color c = pressed ? Color(255, 0xC2, 0x8E, 0x2E) : Hover(d->hwndItem) ? Color(255, 0xE6, 0xB4, 0x55) : C_BRASS;
        FillRound(g, c, 0, 0, w - 1, h - 1, 10);
        Text(g, label, 0, (h - 22) / 2, w, 22, 14, FontStyleBold, Color(255, 0x16, 0x13, 0x0B), StringAlignmentCenter);
    } else {
        bool hv = Hover(d->hwndItem);
        if (pressed || hv) FillRound(g, C_CHIP, 0, 0, w - 1, h - 1, 10);
        StrokeRound(g, hv ? C_BRASS : Color(255, 0x33, 0x40, 0x4D), 0.5f, 0.5f, w - 2, h - 2, 10);
        Text(g, label, 0, (h - 22) / 2, w, 22, 14, FontStyleBold, C_TEXT, StringAlignmentCenter);
    }
}

// ---------------------------------------------------------------- page logic
static void ShowPage(Page p) {
    g_page = p;
    g_err.clear();
    bool acc = p == P_ACCOUNT;
    ShowWindow(g_user, acc ? SW_SHOW : SW_HIDE);
    ShowWindow(g_pass, acc ? SW_SHOW : SW_HIDE);
    ShowWindow(g_nopass, acc ? SW_SHOW : SW_HIDE);
    ShowWindow(g_back, (p == P_ACCOUNT || p == P_PAIR) ? SW_SHOW : SW_HIDE);
    bool app = p == P_APP;
    ShowWindow(g_add, app ? SW_SHOW : SW_HIDE);
    ShowWindow(g_acct, app ? SW_SHOW : SW_HIDE);
    ShowWindow(g_uninst, app ? SW_SHOW : SW_HIDE);
    const wchar_t* next = p == P_WELCOME ? L"Install" : p == P_ACCOUNT ? (g_app ? L"Save" : L"Next")
                        : p == P_PAIR ? L"Skip" : p == P_APP ? L"Lock PC now" : L"Open KeyLink";
    SetWindowTextW(g_next, next);
    ShowWindow(g_next, (p == P_PAIR && (g_app || !g_hasKeys)) ? SW_HIDE : SW_SHOW);
    if (acc) SetFocus(g_pass);
    if (p == P_DONE) g_doneT0 = GetTickCount();
    InvalidateRect(g_wnd, nullptr, FALSE);
}

static void FinishInstall() {
    std::wstring err;
    if (!DoInstall(err)) { MessageBoxW(g_wnd, err.c_str(), L"KeyLink", MB_ICONERROR); return; }
    ShowPage(P_DONE);
}

static void AccountNext(bool noPassword) {
    wchar_t ub[512] = {}, pb[512] = {};
    GetWindowTextW(g_user, ub, 512);
    if (!noPassword) GetWindowTextW(g_pass, pb, 512);
    std::wstring full = ub, pass = pb;
    SecureZeroMemory(pb, sizeof(pb));
    std::wstring domain, user;
    size_t bs = full.find(L'\\');
    if (bs != std::wstring::npos) { domain = full.substr(0, bs); user = full.substr(bs + 1); }
    else {
        user = full;
        wchar_t cn[MAX_COMPUTERNAME_LENGTH + 1]; DWORD cl = MAX_COMPUTERNAME_LENGTH + 1;
        GetComputerNameW(cn, &cl); domain = cn;
    }
    if (user.empty()) { g_err = L"Enter your username."; InvalidateRect(g_wnd, nullptr, FALSE); return; }
    if (pass.empty() && !noPassword) {
        g_err = L"Enter your password. If this account has no password, press “No password”.";
        InvalidateRect(g_wnd, nullptr, FALSE);
        return;
    }

    SetCursor(LoadCursor(nullptr, IDC_WAIT));
    HANDLE tok = nullptr;
    if (LogonUserW(user.c_str(), domain.c_str(), pass.c_str(), LOGON32_LOGON_INTERACTIVE, LOGON32_PROVIDER_DEFAULT, &tok)) {
        CloseHandle(tok);
    } else if (!(pass.empty() && GetLastError() == ERROR_ACCOUNT_RESTRICTION)) {
        // ERROR_ACCOUNT_RESTRICTION with an empty password = blank-password account (allowed at the lock screen)
        if (!pass.empty()) SecureZeroMemory(&pass[0], pass.size() * sizeof(wchar_t));
        g_err = noPassword ? L"This account has a password. Enter it above and press Next."
                           : L"That username or password is not correct. Use your Windows password, not the PIN.";
        InvalidateRect(g_wnd, nullptr, FALSE);
        return;
    }
    Bytes plain((const uint8_t*)pass.data(), (const uint8_t*)pass.data() + pass.size() * sizeof(wchar_t)), blob;
    if (!pass.empty()) SecureZeroMemory(&pass[0], pass.size() * sizeof(wchar_t));
    if (plain.empty()) plain.assign(2, 0); // blank password: store a single NUL (DPAPI needs data)
    bool ok = DpapiProtect(plain, blob);
    SecureZeroMemory(plain.data(), plain.size());
    HKEY k = ok ? OpenCfgWrite() : nullptr;
    if (!k) { g_err = L"Could not save the account. Run setup as administrator."; InvalidateRect(g_wnd, nullptr, FALSE); return; }
    SetStr(k, L"RelayUrl", g_relay);
    SetStr(k, L"User", user);
    SetStr(k, L"Domain", domain);
    RegSetValueExW(k, L"Password", 0, REG_BINARY, blob.data(), (DWORD)blob.size());
    RegCloseKey(k);
    SetWindowTextW(g_pass, L"");
    if (g_app) { g_cfg = Config(); LoadConfig(g_cfg); ShowPage(P_APP); return; }
    StartPairing();
    ShowPage(P_PAIR);
}

// ---------------------------------------------------------------- window
static WNDPROC g_btnProc;
static LRESULT CALLBACK BtnProc(HWND h, UINT m, WPARAM w, LPARAM l) {
    if (m == WM_MOUSEMOVE && !Hover(h)) {
        SetWindowLongPtrW(h, GWLP_USERDATA, 1); InvalidateRect(h, nullptr, FALSE);
        TRACKMOUSEEVENT t{ sizeof(t), TME_LEAVE, h, 0 }; TrackMouseEvent(&t);
    } else if (m == WM_MOUSELEAVE) {
        SetWindowLongPtrW(h, GWLP_USERDATA, 0); InvalidateRect(h, nullptr, FALSE);
    } else if (m == WM_SETCURSOR) {
        SetCursor(LoadCursor(nullptr, IDC_HAND)); return TRUE;
    }
    return CallWindowProcW(g_btnProc, h, m, w, l);
}

static LRESULT CALLBACK WndProc(HWND h, UINT m, WPARAM w, LPARAM l) {
    switch (m) {
    case WM_CREATE: {
        g_wnd = h;
        g_editFont = CreateFontW(-16, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI");
        g_fieldBrush = CreateSolidBrush(Ref(C_SURF));
        g_next = CreateWindowW(L"BUTTON", L"Install", WS_CHILD | WS_VISIBLE | BS_OWNERDRAW, W - 44 - 140, H - 68, 140, 44, h, (HMENU)ID_NEXT, nullptr, nullptr);
        g_back = CreateWindowW(L"BUTTON", L"Back", WS_CHILD | BS_OWNERDRAW, W - 44 - 140 - 12 - 110, H - 68, 110, 44, h, (HMENU)ID_BACK, nullptr, nullptr);
        g_btnProc = (WNDPROC)SetWindowLongPtrW(g_next, GWLP_WNDPROC, (LONG_PTR)BtnProc);
        SetWindowLongPtrW(g_back, GWLP_WNDPROC, (LONG_PTR)BtnProc);
        g_nopass = CreateWindowW(L"BUTTON", L"No password", WS_CHILD | BS_OWNERDRAW, CX, H - 68, 150, 44, h, (HMENU)ID_NOPASS, nullptr, nullptr);
        SetWindowLongPtrW(g_nopass, GWLP_WNDPROC, (LONG_PTR)BtnProc);
        g_add = CreateWindowW(L"BUTTON", L"Add iPhone", WS_CHILD | BS_OWNERDRAW, CX, H - 68, 130, 44, h, (HMENU)ID_ADD, nullptr, nullptr);
        g_acct = CreateWindowW(L"BUTTON", L"Account", WS_CHILD | BS_OWNERDRAW, CX + 142, H - 68, 110, 44, h, (HMENU)ID_ACCT, nullptr, nullptr);
        g_uninst = CreateWindowW(L"BUTTON", L"Uninstall", WS_CHILD | BS_OWNERDRAW, 24, H - 112, SIDE - 48, 40, h, (HMENU)ID_UNINST, nullptr, nullptr);
        for (HWND b : { g_add, g_acct, g_uninst }) SetWindowLongPtrW(b, GWLP_WNDPROC, (LONG_PTR)BtnProc);
        wchar_t sam[512]; ULONG sl = 512;
        std::wstring def = GetUserNameExW(NameSamCompatible, sam, &sl) ? sam : L"";
        g_user = CreateWindowW(L"EDIT", def.c_str(), WS_CHILD | WS_TABSTOP | ES_AUTOHSCROLL, CX + 14, 201, CW - 28, 24, h, (HMENU)ID_USER, nullptr, nullptr);
        g_pass = CreateWindowW(L"EDIT", L"", WS_CHILD | WS_TABSTOP | ES_AUTOHSCROLL | ES_PASSWORD, CX + 14, 283, CW - 28, 24, h, (HMENU)ID_PASS, nullptr, nullptr);
        SendMessageW(g_user, WM_SETFONT, (WPARAM)g_editFont, TRUE);
        SendMessageW(g_pass, WM_SETFONT, (WPARAM)g_editFont, TRUE);
        SendMessageW(g_pass, EM_SETPASSWORDCHAR, L'\x25CF', 0);
        SetTimer(h, 1, 33, nullptr);
        if (g_app) {
            ShowPage(P_APP);
            CloseHandle(CreateThread(nullptr, 0, RelayCheckThread, nullptr, 0, nullptr));
        } else {
            ShowPage(P_WELCOME);
        }
        return 0;
    }
    case WM_RELAY:
        g_relayOk = (int)w;
        return 0;
    case WM_TIMER: {
        RECT r{ SIDE + 1, 0, W, H - 80 };
        InvalidateRect(h, &r, FALSE);
        return 0;
    }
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
    case WM_DRAWITEM: DrawButton((DRAWITEMSTRUCT*)l); return TRUE;
    case WM_COMMAND:
        if (HIWORD(w) == EN_SETFOCUS || HIWORD(w) == EN_KILLFOCUS) { InvalidateRect(h, nullptr, FALSE); return 0; }
        if (LOWORD(w) == ID_NEXT) {
            if (g_page == P_WELCOME) ShowPage(P_ACCOUNT);
            else if (g_page == P_ACCOUNT) AccountNext(false);
            else if (g_page == P_PAIR) { StopPairing(); FinishInstall(); }
            else if (g_page == P_APP) LockWorkStation();
            else { // P_DONE: open the installed desktop app
                ShellExecuteW(nullptr, L"open", (InstallDir() + L"\\KeyLink.exe").c_str(), L"/app", nullptr, SW_SHOWNORMAL);
                DestroyWindow(h);
            }
        } else if (LOWORD(w) == ID_NOPASS) {
            AccountNext(true);
        } else if (LOWORD(w) == ID_ADD) {
            StartPairing(); ShowPage(P_PAIR);
        } else if (LOWORD(w) == ID_ACCT) {
            ShowPage(P_ACCOUNT);
        } else if (LOWORD(w) == ID_UNINST) {
            if (Uninstall(h)) DestroyWindow(h);
        } else if (LOWORD(w) == ID_BACK) {
            if (g_page == P_PAIR) { StopPairing(); ShowPage(g_app ? P_APP : P_ACCOUNT); }
            else if (g_page == P_ACCOUNT) ShowPage(g_app ? P_APP : P_WELCOME);
        }
        return 0;
    case WM_PAIRED:
        if (w && g_app) { StopPairing(); g_cfg = Config(); LoadConfig(g_cfg); ShowPage(P_APP); }
        else if (w) { g_hasKeys = true; FinishInstall(); }
        else { g_status = L"The iPhone sent invalid data. Scan again."; StopPairing(); StartPairing(); }
        return 0;
    case WM_NETERR:
        g_status = L"Can't reach the KeyLink relay. Check the internet connection…";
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
    for (int i = 1; i < argc; i++) {
        std::wstring a = argv[i];
        if (a == L"uninstall" || a == L"/uninstall") return Uninstall() ? 0 : 1;
        if (a == L"/app") g_app = true;
        if (a.rfind(L"/relay=", 0) == 0) g_relay = a.substr(7);
    }
    while (!g_relay.empty() && g_relay.back() == L'/') g_relay.pop_back();
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);

    Config existing;
    if (LoadConfig(existing)) {
        g_hasKeys = !existing.keys.empty() && existing.relayUrl == g_relay;
        if (g_app) { g_cfg = existing; if (!existing.relayUrl.empty()) g_relay = existing.relayUrl; }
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
    wc.lpszClassName = L"KeyLinkSetup";
    RegisterClassW(&wc);

    RECT r{ 0, 0, W, H };
    DWORD style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_CLIPCHILDREN;
    AdjustWindowRect(&r, style, FALSE);
    int ww = r.right - r.left, wh = r.bottom - r.top;
    HWND h = CreateWindowW(L"KeyLinkSetup", g_app ? L"KeyLink" : L"KeyLink Setup", style,
                           (GetSystemMetrics(SM_CXSCREEN) - ww) / 2, (GetSystemMetrics(SM_CYSCREEN) - wh) / 2, ww, wh,
                           nullptr, nullptr, inst, nullptr);
    BOOL dark = TRUE;
    DwmSetWindowAttribute(h, 20 /*DWMWA_USE_IMMERSIVE_DARK_MODE*/, &dark, sizeof(dark));
    ShowWindow(h, show);

    MSG msg;
    while (GetMessageW(&msg, nullptr, 0, 0)) {
        if (!IsDialogMessageW(h, &msg)) { TranslateMessage(&msg); DispatchMessageW(&msg); }
    }
    GdiplusShutdown(gtok);
    return 0;
}
