// KeyLinkSetup.exe — install / pair iPhone / uninstall.
//   KeyLinkSetup.exe            -> full install (asks everything)
//   KeyLinkSetup.exe pair       -> add another iPhone
//   KeyLinkSetup.exe uninstall  -> remove everything
#define SECURITY_WIN32
#include "common.h"
#include "qrcode.h"
#include <sddl.h>
#include <conio.h>
#include <security.h>
#include <iostream>

#pragma comment(lib, "secur32.lib")

static const wchar_t* CLSID_STR = L"{7A3E9C51-4B2D-4F8A-9C6E-1D2B3F4A5E60}";

static void Out(const std::wstring& s) {
    DWORD w;
    WriteConsoleW(GetStdHandle(STD_OUTPUT_HANDLE), s.c_str(), (DWORD)s.size(), &w, nullptr);
}
static std::wstring ReadLine() {
    wchar_t buf[1024]; DWORD rd = 0;
    ReadConsoleW(GetStdHandle(STD_INPUT_HANDLE), buf, 1023, &rd, nullptr);
    std::wstring s(buf, rd);
    while (!s.empty() && (s.back() == L'\r' || s.back() == L'\n' || s.back() == L' ')) s.pop_back();
    return s;
}
static std::wstring ReadPassword() {
    std::wstring s;
    for (;;) {
        wint_t c = _getwch();
        if (c == L'\r' || c == L'\n') break;
        if (c == 8) { if (!s.empty()) { s.pop_back(); Out(L"\b \b"); } continue; }
        if (c == 3) ExitProcess(1);
        s += (wchar_t)c; Out(L"*");
    }
    Out(L"\n");
    return s;
}
static void Fail(const std::wstring& m) {
    Out(L"\n[X] " + m + L"\n\nEnter dabayein...");
    ReadLine();
    ExitProcess(1);
}

// Light modules drawn as white blocks so it scans on a dark console.
static void PrintQr(const std::string& text) {
    qr::Code c = qr::encode(text);
    int n = c.size, q = 2;
    auto light = [&](int x, int y) {
        if (x < 0 || y < 0 || x >= n || y >= n) return true;
        return !c.get(x, y);
    };
    std::wstring o;
    for (int y = -q; y < n + q; y += 2) {
        o += L"  ";
        for (int x = -q; x < n + q; x++) {
            bool t = light(x, y), b = (y + 1 < n + q) ? light(x, y + 1) : false;
            o += t && b ? L'\x2588' : t ? L'\x2580' : b ? L'\x2584' : L' ';
        }
        o += L"\n";
    }
    Out(o);
}

static HKEY OpenCfg(bool write) {
    HKEY k = nullptr;
    if (write) {
        if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, QRU_REG_KEY, 0, nullptr, 0, KEY_ALL_ACCESS | KEY_WOW64_64KEY, nullptr, &k, nullptr) != ERROR_SUCCESS)
            Fail(L"Registry likh nahi saka. Setup ko 'Run as administrator' se chalayein.");
        // Only SYSTEM and Administrators may read this key.
        PSECURITY_DESCRIPTOR sd = nullptr;
        if (ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;OICI;KA;;;SY)(A;OICI;KA;;;BA)", SDDL_REVISION_1, &sd, nullptr)) {
            RegSetKeySecurity(k, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, sd);
            LocalFree(sd);
        }
    } else if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, QRU_REG_KEY, 0, KEY_ALL_ACCESS | KEY_WOW64_64KEY, &k) != ERROR_SUCCESS) {
        return nullptr;
    }
    return k;
}
static void SetStr(HKEY k, const wchar_t* n, const std::wstring& v) {
    RegSetValueExW(k, n, 0, REG_SZ, (const BYTE*)v.c_str(), (DWORD)((v.size() + 1) * sizeof(wchar_t)));
}

static void Pair(const Config& cfg) {
    std::string sid = B64UrlEncode(RandomBytes(16));
    std::string url = ToUtf8(cfg.relayUrl) + "/p#" + sid;
    Out(L"\n=== iPhone pairing ===\nApne iPhone ke Camera se ye QR scan karein, link kholein, aur Face ID se passkey banayein:\n\n");
    PrintQr(url);
    Out(L"\n  (Ya ye link iPhone Safari mein kholein: " + ToWide(url) + L")\n\nIntezar ho raha hai");

    std::wstring waitUrl = cfg.relayUrl + L"/api/wait?sid=" + ToWide(sid);
    ULONGLONG end = GetTickCount64() + 5 * 60 * 1000;
    std::string resp;
    for (;;) {
        if (GetTickCount64() > end) Fail(L"5 minute mein pairing nahi hui. Dobara koshish karein: KeyLinkSetup.exe pair");
        int st = HttpPost(waitUrl, "", resp, 30000);
        if (st == 200) break;
        if (st == 0) { Out(L"\n  Relay se connect nahi ho saka (internet / relay URL check karein)"); Sleep(3000); }
        Out(L".");
    }
    Bytes x, y;
    if (!FromHex(JsonStr(resp, "x"), x) || !FromHex(JsonStr(resp, "y"), y) || x.size() != 32 || y.size() != 32)
        Fail(L"iPhone se ghalat data aaya.");

    HKEY k = OpenCfg(true);
    Config cur;
    LoadConfig(cur);
    std::wstring entry = ToWide(ToHex(x)) + L":" + ToWide(ToHex(y));
    cur.keys.push_back(entry);
    std::wstring multi;
    for (auto& e : cur.keys) { multi += e; multi += L'\0'; }
    multi += L'\0';
    RegSetValueExW(k, L"Keys", 0, REG_MULTI_SZ, (const BYTE*)multi.data(), (DWORD)(multi.size() * sizeof(wchar_t)));
    RegCloseKey(k);
    Out(L"\n\n[OK] iPhone jud gaya!\n");
}

static std::wstring ExeDir() {
    wchar_t p[MAX_PATH];
    GetModuleFileNameW(nullptr, p, MAX_PATH);
    std::wstring s(p);
    return s.substr(0, s.find_last_of(L'\\'));
}
static std::wstring SysDir() {
    wchar_t p[MAX_PATH];
    GetSystemDirectoryW(p, MAX_PATH);
    return p;
}

static void RegisterProvider(const std::wstring& dllPath) {
    std::wstring clsidKey = std::wstring(L"SOFTWARE\\Classes\\CLSID\\") + CLSID_STR;
    HKEY k;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, clsidKey.c_str(), 0, nullptr, 0, KEY_ALL_ACCESS | KEY_WOW64_64KEY, nullptr, &k, nullptr) != ERROR_SUCCESS)
        Fail(L"COM registration fail.");
    SetStr(k, nullptr, L"KeyLink");
    RegCloseKey(k);
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, (clsidKey + L"\\InprocServer32").c_str(), 0, nullptr, 0, KEY_ALL_ACCESS | KEY_WOW64_64KEY, nullptr, &k, nullptr) != ERROR_SUCCESS)
        Fail(L"COM registration fail.");
    SetStr(k, nullptr, dllPath);
    SetStr(k, L"ThreadingModel", L"Apartment");
    RegCloseKey(k);
    std::wstring cp = std::wstring(L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Authentication\\Credential Providers\\") + CLSID_STR;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, cp.c_str(), 0, nullptr, 0, KEY_ALL_ACCESS | KEY_WOW64_64KEY, nullptr, &k, nullptr) != ERROR_SUCCESS)
        Fail(L"Credential provider registration fail.");
    SetStr(k, nullptr, L"KeyLink");
    RegCloseKey(k);
}

static void Uninstall() {
    std::wstring cp = std::wstring(L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Authentication\\Credential Providers\\") + CLSID_STR;
    RegDeleteTreeW(HKEY_LOCAL_MACHINE, cp.c_str());
    RegDeleteTreeW(HKEY_LOCAL_MACHINE, (std::wstring(L"SOFTWARE\\Classes\\CLSID\\") + CLSID_STR).c_str());
    RegDeleteTreeW(HKEY_LOCAL_MACHINE, QRU_REG_KEY);
    std::wstring dll = SysDir() + L"\\KeyLinkCP.dll";
    if (!DeleteFileW(dll.c_str())) MoveFileExW(dll.c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT);
    Out(L"[OK] KeyLink hata diya gaya.\n");
}

int wmain(int argc, wchar_t** argv) {
    SetConsoleOutputCP(CP_UTF8);
    std::wstring cmd = argc > 1 ? argv[1] : L"install";
    Out(L"KeyLink Setup\n===============\n");

    if (cmd == L"uninstall") { Uninstall(); return 0; }

    if (cmd == L"pair") {
        Config cfg;
        if (!LoadConfig(cfg)) Fail(L"Pehle install karein.");
        Pair(cfg);
        Out(L"Enter dabayein..."); ReadLine();
        return 0;
    }

    // ---- install ----
    Config cfg;
    LoadConfig(cfg);
    std::wstring defRelay = cfg.relayUrl;
    Out(L"\nRelay URL (Cloudflare worker, jaise https://keylink.NAME.workers.dev)");
    if (!defRelay.empty()) Out(L" [" + defRelay + L"]");
    Out(L": ");
    std::wstring relay = ReadLine();
    if (relay.empty()) relay = defRelay;
    while (!relay.empty() && relay.back() == L'/') relay.pop_back();
    if (relay.rfind(L"https://", 0) != 0) Fail(L"Relay URL https:// se shuru hona chahiye.");

    wchar_t sam[512]; ULONG samLen = 512;
    std::wstring defUser = GetUserNameExW(NameSamCompatible, sam, &samLen) ? sam : L"";
    Out(L"\nWindows username [" + defUser + L"]: ");
    std::wstring full = ReadLine();
    if (full.empty()) full = defUser;
    std::wstring domain, user;
    size_t bs = full.find(L'\\');
    if (bs != std::wstring::npos) { domain = full.substr(0, bs); user = full.substr(bs + 1); }
    else {
        user = full;
        wchar_t cn[MAX_COMPUTERNAME_LENGTH + 1]; DWORD cl = MAX_COMPUTERNAME_LENGTH + 1;
        GetComputerNameW(cn, &cl);
        domain = cn;
    }

    Out(L"Windows password (Microsoft account hai to uska password; PIN nahi): ");
    std::wstring pass = ReadPassword();
    HANDLE tok = nullptr;
    if (!LogonUserW(user.c_str(), domain.c_str(), pass.c_str(), LOGON32_LOGON_INTERACTIVE, LOGON32_PROVIDER_DEFAULT, &tok))
        Fail(L"Username ya password ghalat hai (error " + std::to_wstring(GetLastError()) + L").");
    CloseHandle(tok);

    Bytes plain((const uint8_t*)pass.data(), (const uint8_t*)pass.data() + pass.size() * sizeof(wchar_t)), blob;
    SecureZeroMemory(&pass[0], pass.size() * sizeof(wchar_t));
    if (!DpapiProtect(plain, blob)) Fail(L"Password encrypt nahi hua.");
    SecureZeroMemory(plain.data(), plain.size());

    HKEY k = OpenCfg(true);
    SetStr(k, L"RelayUrl", relay);
    SetStr(k, L"User", user);
    SetStr(k, L"Domain", domain);
    RegSetValueExW(k, L"Password", 0, REG_BINARY, blob.data(), (DWORD)blob.size());
    RegCloseKey(k);
    Out(L"[OK] Account save ho gaya (encrypted).\n");

    cfg = Config();
    LoadConfig(cfg);
    if (cfg.keys.empty()) Pair(cfg);
    else {
        Out(L"\nPehle se " + std::to_wstring(cfg.keys.size()) + L" iPhone jude hain. Naya jodna hai? (y/N): ");
        std::wstring a = ReadLine();
        if (a == L"y" || a == L"Y") Pair(cfg);
    }

    std::wstring src = ExeDir() + L"\\KeyLinkCP.dll";
    std::wstring dst = SysDir() + L"\\KeyLinkCP.dll";
    if (!CopyFileW(src.c_str(), dst.c_str(), FALSE)) {
        // DLL may be in use by LogonUI: replace on reboot
        std::wstring tmp = dst + L".new";
        if (!CopyFileW(src.c_str(), tmp.c_str(), FALSE)) Fail(L"KeyLinkCP.dll copy nahi hui. Setup ke saath same folder mein honi chahiye.");
        MoveFileExW(tmp.c_str(), dst.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_DELAY_UNTIL_REBOOT);
        Out(L"[i] DLL reboot ke baad update hogi.\n");
    }
    RegisterProvider(dst);

    Out(L"\n[OK] Install mukammal!\nAb Win+L dabayein (ya PC restart karein). Lock screen par 'KeyLink' tile chunein,\n"
        L"iPhone camera se QR scan karein, Face ID karein — PC unlock ho jayega.\n"
        L"Password wala normal login bhi hamesha available rahega.\n\nEnter dabayein...");
    ReadLine();
    return 0;
}
