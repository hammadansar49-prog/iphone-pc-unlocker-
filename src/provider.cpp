// KeyLink — Windows Credential Provider.
// Shows a FIDO:/ QR code on the Windows logon / lock screen. The iPhone camera opens its native
// passkey sheet, Face ID signs the request, the answer arrives over the FIDO hybrid transport
// (Bluetooth proximity + tunnel server), this DLL verifies it and logs the saved account in.
#define SECURITY_WIN32
#include "common.h"
#include "qrcode.h"
#include "hybrid.h"
#include "config.h"
#include "tile.h"
#include <mutex>
#include <credentialprovider.h>
#include <ntsecapi.h>
#include <security.h>
#include <shlwapi.h>
#include <new>
#include <atomic>

#pragma comment(lib, "secur32.lib")
#pragma comment(lib, "shlwapi.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "user32.lib")

// {7A3E9C51-4B2D-4F8A-9C6E-1D2B3F4A5E60}
static const CLSID CLSID_QRUnlock = { 0x7a3e9c51, 0x4b2d, 0x4f8a, { 0x9c, 0x6e, 0x1d, 0x2b, 0x3f, 0x4a, 0x5e, 0x60 } };

static std::atomic<long> g_dllRefs{ 0 };
static HINSTANCE g_hinst = nullptr;

enum FieldId { FI_QR = 0, FI_TITLE, FI_STATUS, FI_LINK, FI_COUNT };

// CPFG_CREDENTIAL_PROVIDER_LOGO / _LABEL: icon + name shown under "Sign-in options"
static const GUID KL_CPFG_LOGO = { 0x2d837775, 0xf6cd, 0x464e, { 0xa7, 0x45, 0x48, 0x2f, 0xd0, 0xb4, 0x74, 0x93 } };
static const GUID KL_CPFG_LABEL = { 0x286bbff3, 0xbad4, 0x438f, { 0xb0, 0x07, 0x79, 0xb7, 0x26, 0x7c, 0x3d, 0x48 } };

static const CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR s_fields[FI_COUNT] = {
    { FI_QR, CPFT_TILE_IMAGE, (LPWSTR)L"KeyLink", KL_CPFG_LOGO },
    { FI_TITLE, CPFT_LARGE_TEXT, (LPWSTR)L"KeyLink", KL_CPFG_LABEL },
    { FI_STATUS, CPFT_SMALL_TEXT, (LPWSTR)L"Status", GUID_NULL },
    { FI_LINK, CPFT_COMMAND_LINK, (LPWSTR)L"Use a link instead", GUID_NULL },
};

// Diagnostic log: C:\ProgramData\KeyLink\keylink.log (kept under 256 KB)
static void Log(const std::wstring& msg) {
    wchar_t dir[MAX_PATH];
    if (!GetEnvironmentVariableW(L"ProgramData", dir, MAX_PATH)) wcscpy_s(dir, L"C:\\ProgramData");
    std::wstring d = std::wstring(dir) + L"\\KeyLink";
    CreateDirectoryW(d.c_str(), nullptr);
    std::wstring path = d + L"\\keylink.log";
    WIN32_FILE_ATTRIBUTE_DATA fa;
    if (GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &fa) && fa.nFileSizeLow > 256 * 1024) DeleteFileW(path.c_str());
    HANDLE f = CreateFileW(path.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_ALWAYS, 0, nullptr);
    if (f == INVALID_HANDLE_VALUE) return;
    SYSTEMTIME st; GetLocalTime(&st);
    wchar_t ts[64];
    swprintf_s(ts, L"%04d-%02d-%02d %02d:%02d:%02d  ", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    std::string line = ToUtf8(ts + msg) + "\r\n";
    DWORD w; WriteFile(f, line.data(), (DWORD)line.size(), &w, nullptr);
    CloseHandle(f);
}

// ---------------------------------------------------------------- QR bitmap
// Windows 10 crops the tile image into a circle, so the QR is kept inside the inscribed square.
static HBITMAP RenderQr(const std::string& text) {
    const int W = 192;
    qr::Code code = qr::encode(text);
    int total = code.size + 4; // quiet zone 2
    int inner = (int)(W * 0.80);
    int px = std::max(1, inner / total);
    int drawn = px * total;
    int off = (W - drawn) / 2;

    BITMAPINFO bi{};
    bi.bmiHeader.biSize = sizeof(bi.bmiHeader);
    bi.bmiHeader.biWidth = W;
    bi.bmiHeader.biHeight = -W;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;
    void* bits = nullptr;
    HBITMAP bmp = CreateDIBSection(nullptr, &bi, DIB_RGB_COLORS, &bits, nullptr, 0);
    if (!bmp) return nullptr;
    uint32_t* p = (uint32_t*)bits;
    for (int y = 0; y < W; y++)
        for (int x = 0; x < W; x++) {
            int mx = (x - off) / px - 2, my = (y - off) / px - 2;
            bool dark = x >= off && y >= off && mx >= 0 && my >= 0 && mx < code.size && my < code.size && code.get(mx, my);
            p[y * W + x] = dark ? 0xFF000000 : 0xFFFFFFFF;
        }
    return bmp;
}

// ---------------------------------------------------------------- logon packing
static void InitUS(UNICODE_STRING& us, const std::wstring& s) {
    us.Length = (USHORT)(s.size() * sizeof(wchar_t));
    us.MaximumLength = us.Length;
    us.Buffer = (PWSTR)s.c_str();
}

static HRESULT PackLogon(CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus, const std::wstring& domain, const std::wstring& user,
                         const std::wstring& pass, BYTE** ppb, DWORD* pcb) {
    KERB_INTERACTIVE_UNLOCK_LOGON kiul{};
    KERB_INTERACTIVE_LOGON& kil = kiul.Logon;
    kil.MessageType = (cpus == CPUS_UNLOCK_WORKSTATION) ? KerbWorkstationUnlockLogon : KerbInteractiveLogon;
    InitUS(kil.LogonDomainName, domain);
    InitUS(kil.UserName, user);
    InitUS(kil.Password, pass);

    DWORD cb = sizeof(kiul) + kil.LogonDomainName.Length + kil.UserName.Length + kil.Password.Length;
    BYTE* buf = (BYTE*)CoTaskMemAlloc(cb);
    if (!buf) return E_OUTOFMEMORY;
    auto* out = (KERB_INTERACTIVE_UNLOCK_LOGON*)buf;
    *out = kiul;
    BYTE* pos = buf + sizeof(kiul);
    auto copy = [&](UNICODE_STRING& dst, const UNICODE_STRING& src) {
        memcpy(pos, src.Buffer, src.Length);
        dst.Buffer = (PWSTR)(pos - buf); // offset, as LSA expects for packed buffers
        pos += src.Length;
    };
    copy(out->Logon.LogonDomainName, kil.LogonDomainName);
    copy(out->Logon.UserName, kil.UserName);
    copy(out->Logon.Password, kil.Password);
    *ppb = buf;
    *pcb = cb;
    return S_OK;
}

static HRESULT NegotiatePackage(ULONG* pkg) {
    HANDLE lsa;
    if (LsaConnectUntrusted(&lsa) != 0) return E_FAIL;
    LSA_STRING name;
    name.Buffer = (PCHAR)NEGOSSP_NAME_A;
    name.Length = (USHORT)strlen(name.Buffer);
    name.MaximumLength = name.Length + 1;
    NTSTATUS st = LsaLookupAuthenticationPackage(lsa, &name, pkg);
    LsaDeregisterLogonProcess(lsa);
    return st == 0 ? S_OK : E_FAIL;
}

// ---------------------------------------------------------------- Credential
class Provider;

class Credential : public ICredentialProviderCredential {
public:
    Credential() { InitializeCriticalSection(&_cs); _status = L"Starting..."; }
    ~Credential() {
        if (_bmp) DeleteObject(_bmp);
        if (_events) _events->Release();
        DeleteCriticalSection(&_cs);
    }
    CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus = CPUS_LOGON;
    Provider* provider = nullptr;

    // called from the worker thread
    void SetStatus(const std::wstring& s) {
        EnterCriticalSection(&_cs);
        _status = s;
        if (_events) _events->SetFieldString(this, FI_STATUS, _status.c_str());
        LeaveCriticalSection(&_cs);
    }
    void SetLink(const std::wstring& text) {
        EnterCriticalSection(&_cs);
        bool changed = text != _link;
        _link = text;
        if (_events && changed) {
            _events->SetFieldString(this, FI_LINK, _link.c_str());
            _events->SetFieldState(this, FI_LINK, _link.empty() ? CPFS_HIDDEN : CPFS_DISPLAY_IN_SELECTED_TILE);
        }
        LeaveCriticalSection(&_cs);
    }
    void SetQr(HBITMAP bmp) {
        EnterCriticalSection(&_cs);
        if (_bmp) DeleteObject(_bmp);
        _bmp = bmp;
        if (_events && _bmp) _events->SetFieldBitmap(this, FI_QR, _bmp);
        LeaveCriticalSection(&_cs);
    }

    // IUnknown
    IFACEMETHODIMP_(ULONG) AddRef() override { return ++_ref; }
    IFACEMETHODIMP_(ULONG) Release() override { long r = --_ref; if (!r) delete this; return r; }
    IFACEMETHODIMP QueryInterface(REFIID riid, void** ppv) override {
        if (riid == IID_IUnknown || riid == IID_ICredentialProviderCredential) {
            *ppv = static_cast<ICredentialProviderCredential*>(this); AddRef(); return S_OK;
        }
        *ppv = nullptr; return E_NOINTERFACE;
    }

    // ICredentialProviderCredential
    IFACEMETHODIMP Advise(ICredentialProviderCredentialEvents* e) override {
        EnterCriticalSection(&_cs);
        if (_events) _events->Release();
        _events = e; if (_events) _events->AddRef();
        LeaveCriticalSection(&_cs);
        return S_OK;
    }
    IFACEMETHODIMP UnAdvise() override {
        EnterCriticalSection(&_cs);
        if (_events) _events->Release();
        _events = nullptr;
        LeaveCriticalSection(&_cs);
        return S_OK;
    }
    IFACEMETHODIMP SetSelected(BOOL* pbAutoLogon) override { *pbAutoLogon = FALSE; return S_OK; }
    IFACEMETHODIMP SetDeselected() override { return S_OK; }
    IFACEMETHODIMP GetFieldState(DWORD id, CREDENTIAL_PROVIDER_FIELD_STATE* s, CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE* is) override {
        if (id >= FI_COUNT) return E_INVALIDARG;
        if (id == FI_LINK) {
            EnterCriticalSection(&_cs);
            *s = _link.empty() ? CPFS_HIDDEN : CPFS_DISPLAY_IN_SELECTED_TILE;
            LeaveCriticalSection(&_cs);
            *is = CPFIS_NONE;
            return S_OK;
        }
        *s = (id == FI_STATUS) ? CPFS_DISPLAY_IN_SELECTED_TILE : CPFS_DISPLAY_IN_BOTH;
        *is = CPFIS_NONE;
        return S_OK;
    }
    IFACEMETHODIMP GetStringValue(DWORD id, LPWSTR* ppsz) override {
        if (id == FI_TITLE) return SHStrDupW(L"KeyLink", ppsz);
        if (id == FI_STATUS || id == FI_LINK) {
            EnterCriticalSection(&_cs);
            HRESULT hr = SHStrDupW(id == FI_STATUS ? _status.c_str() : _link.c_str(), ppsz);
            LeaveCriticalSection(&_cs);
            return hr;
        }
        return E_INVALIDARG;
    }
    IFACEMETHODIMP GetBitmapValue(DWORD id, HBITMAP* phbmp) override {
        if (id != FI_QR) return E_INVALIDARG;
        EnterCriticalSection(&_cs);
        HBITMAP src = _bmp;
        HBITMAP copy = src ? (HBITMAP)CopyImage(src, IMAGE_BITMAP, 0, 0, LR_CREATEDIBSECTION) : nullptr;
        LeaveCriticalSection(&_cs);
        if (!copy) copy = RenderQr("KeyLink");
        *phbmp = copy;
        return copy ? S_OK : E_FAIL;
    }
    IFACEMETHODIMP GetCheckboxValue(DWORD, BOOL*, LPWSTR*) override { return E_NOTIMPL; }
    IFACEMETHODIMP GetSubmitButtonValue(DWORD, DWORD*) override { return E_NOTIMPL; }
    IFACEMETHODIMP GetComboBoxValueCount(DWORD, DWORD*, DWORD*) override { return E_NOTIMPL; }
    IFACEMETHODIMP GetComboBoxValueAt(DWORD, DWORD, LPWSTR*) override { return E_NOTIMPL; }
    IFACEMETHODIMP SetStringValue(DWORD, LPCWSTR) override { return E_NOTIMPL; }
    IFACEMETHODIMP SetCheckboxValue(DWORD, BOOL) override { return E_NOTIMPL; }
    IFACEMETHODIMP SetComboBoxSelectedValue(DWORD, DWORD) override { return E_NOTIMPL; }
    IFACEMETHODIMP CommandLinkClicked(DWORD id) override;
    IFACEMETHODIMP GetSerialization(CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE* pcpgsr,
                                    CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* pcpcs,
                                    LPWSTR* ppszOptionalStatusText, CREDENTIAL_PROVIDER_STATUS_ICON* pcpsiOptionalStatusIcon) override;
    IFACEMETHODIMP ReportResult(NTSTATUS ntsStatus, NTSTATUS, LPWSTR* ppszOptionalStatusText, CREDENTIAL_PROVIDER_STATUS_ICON* icon) override {
        *ppszOptionalStatusText = nullptr;
        *icon = CPSI_NONE;
        if (ntsStatus != 0) {
            wchar_t hex[16]; swprintf_s(hex, L"0x%08X", (unsigned)ntsStatus);
            Log(std::wstring(L"Windows rejected the sign-in, status ") + hex);
            SHStrDupW(L"KeyLink could not sign in. Did the Windows password change? Open KeyLink and set it again.", ppszOptionalStatusText);
            *icon = CPSI_ERROR;
        }
        return S_OK;
    }

private:
    std::atomic<long> _ref{ 1 };
    CRITICAL_SECTION _cs;
    std::wstring _status, _link;
    HBITMAP _bmp = nullptr;
    ICredentialProviderCredentialEvents* _events = nullptr;
};

// ---------------------------------------------------------------- Provider
class Provider : public ICredentialProvider {
public:
    Provider() { g_dllRefs++; InitializeCriticalSection(&_cs); }
    ~Provider() {
        if (_cred) { _cred->provider = nullptr; _cred->Release(); }
        DeleteCriticalSection(&_cs);
        g_dllRefs--;
    }

    std::atomic<bool> approved{ false };

    IFACEMETHODIMP_(ULONG) AddRef() override { return ++_ref; }
    IFACEMETHODIMP_(ULONG) Release() override { long r = --_ref; if (!r) delete this; return r; }
    IFACEMETHODIMP QueryInterface(REFIID riid, void** ppv) override {
        if (riid == IID_IUnknown || riid == IID_ICredentialProvider) {
            *ppv = static_cast<ICredentialProvider*>(this); AddRef(); return S_OK;
        }
        *ppv = nullptr; return E_NOINTERFACE;
    }

    IFACEMETHODIMP SetUsageScenario(CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus, DWORD) override {
        if (cpus != CPUS_LOGON && cpus != CPUS_UNLOCK_WORKSTATION) return E_NOTIMPL;
        bool loaded = LoadConfig(_cfg);
        Log(L"SetUsageScenario cpus=" + std::to_wstring((int)cpus) + L" config=" + (loaded ? L"ok" : L"missing") +
            L" keys=" + std::to_wstring(_cfg.keys.size()) + L" linkKeys=" + std::to_wstring(_cfg.remoteKeys.size()) +
            L" password=" + (_cfg.passwordBlob.empty() ? L"missing" : L"ok"));
        if (!loaded || (_cfg.keys.empty() && _cfg.remoteKeys.empty()) || _cfg.passwordBlob.empty()) return E_NOTIMPL; // not set up: hide tile
        _cpus = cpus;
        if (!_cred) { _cred = new (std::nothrow) Credential(); if (!_cred) return E_OUTOFMEMORY; }
        _cred->cpus = cpus;
        _cred->provider = this;
        return S_OK;
    }
    IFACEMETHODIMP SetSerialization(const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION*) override { return E_NOTIMPL; }

    IFACEMETHODIMP Advise(ICredentialProviderEvents* pcpe, UINT_PTR ctx) override {
        EnterCriticalSection(&_cs);
        if (_events) _events->Release();
        _events = pcpe; if (_events) _events->AddRef();
        _ctx = ctx;
        LeaveCriticalSection(&_cs);
        StartWorker();
        return S_OK;
    }
    IFACEMETHODIMP UnAdvise() override {
        StopWorker();
        EnterCriticalSection(&_cs);
        if (_events) _events->Release();
        _events = nullptr;
        LeaveCriticalSection(&_cs);
        return S_OK;
    }
    IFACEMETHODIMP GetFieldDescriptorCount(DWORD* pdw) override { *pdw = FI_COUNT; return S_OK; }
    IFACEMETHODIMP GetFieldDescriptorAt(DWORD i, CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR** pp) override {
        if (i >= FI_COUNT || !pp) return E_INVALIDARG;
        auto* d = (CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR*)CoTaskMemAlloc(sizeof(CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR));
        if (!d) return E_OUTOFMEMORY;
        *d = s_fields[i];
        if (FAILED(SHStrDupW(s_fields[i].pszLabel, &d->pszLabel))) { CoTaskMemFree(d); return E_OUTOFMEMORY; }
        *pp = d;
        return S_OK;
    }
    IFACEMETHODIMP GetCredentialCount(DWORD* pdwCount, DWORD* pdwDefault, BOOL* pbAuto) override {
        *pdwCount = 1;
        *pdwDefault = 0; // KeyLink is the default tile; password stays under "Sign-in options"
        *pbAuto = approved ? TRUE : FALSE;
        return S_OK;
    }
    IFACEMETHODIMP GetCredentialAt(DWORD i, ICredentialProviderCredential** pp) override {
        if (i != 0 || !_cred) return E_INVALIDARG;
        return _cred->QueryInterface(IID_ICredentialProviderCredential, (void**)pp);
    }

    const Config& cfg() const { return _cfg; }
    // "Use a link instead" / "Back to the Bluetooth code"
    void ToggleMode() { _mode = _mode ? 0 : 1; _sessionStop = true; }

private:
    void StartWorker() {
        if (_thread) return;
        _stop = false;
        AddRef();
        HMODULE self;
        GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, (LPCWSTR)&CLSID_QRUnlock, &self); // keep DLL loaded while thread runs
        _thread = CreateThread(nullptr, 0, ThreadProc, this, 0, nullptr);
        if (!_thread) { FreeLibrary(self); Release(); return; }
        // tile animation: its own thread, same lifetime rules
        AddRef();
        GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, (LPCWSTR)&CLSID_QRUnlock, &self);
        HANDLE a = CreateThread(nullptr, 0, AnimProc, this, 0, nullptr);
        if (a) CloseHandle(a); else { FreeLibrary(self); Release(); }
    }

    // New QR text for the tile (FIDO or link code); the animation thread redraws it.
    void SetTileCode(const std::string& text) {
        qr::Code c;
        try { c = qr::encode(text); } catch (...) { return; }
        { std::lock_guard<std::mutex> l(_tileMu); _tileCode = c; } // drawn by the animation thread (GDI+ lives there)
    }
    void RenderTileNow() {
        qr::Code c;
        { std::lock_guard<std::mutex> l(_tileMu); c = _tileCode; }
        if (c.size == 0) return;
        float angle = (float)((GetTickCount64() - _animT0) % 3600000) * 0.018f; // 18 degrees a second (one turn per 20 s)
        HBITMAP bmp = tile::Render(c, (int)(_cfg.theme % 4), angle);
        if (bmp) _cred->SetQr(bmp);
    }
    static DWORD WINAPI AnimProc(void* p) {
        auto* self = (Provider*)p;
        Gdiplus::GdiplusStartupInput in; ULONG_PTR tok = 0;
        if (Gdiplus::GdiplusStartup(&tok, &in, nullptr) == Gdiplus::Ok) {
            while (!self->_stop) {
                if (!self->approved) self->RenderTileNow(); // ~12 frames a second
                Sleep(80);
            }
            Gdiplus::GdiplusShutdown(tok);
        }
        self->Release();
        HMODULE mod;
        GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, (LPCWSTR)&CLSID_QRUnlock, &mod);
        FreeLibraryAndExitThread(mod, 0);
    }
    void StopWorker() {
        _stop = true;
        _sessionStop = true;
        // Thread holds its own reference on this object and on the DLL; it exits after the current poll.
        if (_thread) { CloseHandle(_thread); _thread = nullptr; }
    }
    void Sleep2(DWORD ms) { for (DWORD t = 0; t < ms && !_stop && !_sessionStop; t += 200) Sleep(200); }

    static DWORD WINAPI ThreadProc(void* p) {
        auto* self = (Provider*)p;
        self->Run();
        self->Release();
        HMODULE mod;
        GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, (LPCWSTR)&CLSID_QRUnlock, &mod);
        FreeLibraryAndExitThread(mod, 0);
    }

    void Approve() {
        _cred->SetStatus(L"Face ID confirmed. Unlocking…");
        approved = true;
        EnterCriticalSection(&_cs);
        if (_events) _events->CredentialsChanged(_ctx);
        LeaveCriticalSection(&_cs);
        for (int i = 0; i < 100 && approved && !_stop; i++) Sleep(200);
    }

    void Run() {
        if (!_cred) return;
        winrt::init_apartment(winrt::apartment_type::multi_threaded);
        // Wi-Fi first (it is needed in both modes); Windows reconnects to saved networks by itself.
        {
            std::wstring note;
            if (hyb::EnsureWifiOn(note)) Log(L"wifi: " + note);
            else if (!note.empty()) Log(L"wifi: " + note);
        }
        while (!_stop) {
            approved = false;
            _sessionStop = false;
            // Passkeys paired with KeyLink 1.0+ (KeyFormat 3) work for both Bluetooth and the owner link.
            bool hasFido = !_cfg.keys.empty();
            bool hasLink = _cfg.linkUnlock && ((_cfg.keyFormat >= 3 && hasFido) || !_cfg.remoteKeys.empty());
            int mode = (_mode == 1 || !hasFido) ? 1 : 0;
            bool autoLink = false;
            if (mode == 0) {
                // then Bluetooth: switch it on if it is off
                std::wstring note;
                bool bt = hyb::EnsureBluetoothOn(note);
                if (!note.empty()) Log(L"bluetooth: " + note);
                if (!bt) {
                    if (hasLink) { mode = 1; autoLink = true; }
                    else {
                        _cred->SetLink(L"");
                        _cred->SetStatus(L"Bluetooth is off and could not be switched on. Turn it on, or sign in with your password.");
                        Sleep2(5000);
                        continue;
                    }
                }
            }
            if (mode == 0) _cred->SetLink(hasLink ? L"Try another way: ask the owner to scan" : L"");
            else _cred->SetLink(hasFido && !autoLink ? L"Back to the Bluetooth code" : L"");
            if (mode == 0) RunFido(); else RunLink(autoLink);
        }
    }

    std::vector<std::wstring> LinkKeys() const {
        std::vector<std::wstring> k = _cfg.remoteKeys;
        if (_cfg.keyFormat >= 3) k.insert(k.end(), _cfg.keys.begin(), _cfg.keys.end());
        return k;
    }

    // Link / remote unlock: QR (or a photo of it) opens the KeyLink web page; the signed answer arrives via ntfy.sh.
    void RunLink(bool bluetoothOff) {
        std::string sid = B64UrlEncode(RandomBytes(16));
        wchar_t cn[MAX_COMPUTERNAME_LENGTH + 1]; DWORD cl = MAX_COMPUTERNAME_LENGTH + 1;
        GetComputerNameW(cn, &cl);
        std::string url = ToUtf8(KL_WEB_BASE) + "r/#" + sid + "~" + ToUtf8(cn);
        SetTileCode(url);
        const wchar_t* ready = bluetoothOff
            ? L"Bluetooth is off. Scan this code with the owner's iPhone, or send them a photo of it."
            : L"Send a photo of this code to the owner. They open it and confirm with Face ID.";
        _cred->SetStatus(ready);
        Log(L"link session started");
        std::wstring topic = L"keylink-" + ToWide(sid);
        long long since = (long long)time(nullptr) - 5;
        ULONGLONG deadline = GetTickCount64() + 10 * 60 * 1000; // a photo sent by chat can take a while
        std::vector<std::wstring> keys = LinkKeys();
        bool wasOffline = false;
        tls::NtfyWait(topic, since, deadline, &_sessionStop,
            [&](const std::string& m) {
                std::wstring why;
                if (VerifyWebAssertion(keys, m, sid, KL_WEB_HOST, why)) {
                    Log(L"link passkey verified, signing in");
                    Approve();
                    return true;
                }
                Log(L"link answer rejected: " + why);
                _cred->SetStatus(L"That passkey is not allowed to unlock this PC.");
                return false;
            },
            [&](bool offline) {
                if (offline && !wasOffline) _cred->SetStatus(L"Waiting for the network… You can also sign in with your password.");
                if (!offline && wasOffline) _cred->SetStatus(ready);
                wasOffline = offline;
            });
    }

    void RunFido() {
        {
            _cred->SetStatus(L"Scan with your iPhone camera, then confirm with Face ID.");
            Bytes cdh = RandomBytes(32);
            hyb::Callbacks cb;
            cb.stop = &_sessionStop;
            cb.showQr = [this](const std::string& qr) { SetTileCode(qr); };
            cb.status = [this](const std::wstring& s) { _cred->SetStatus(s); };
            cb.log = [](const std::wstring& s) { Log(s); };
            Bytes resp;
            std::wstring err;
            bool ok = hyb::Transact("ga", hyb::MakeGetAssertion(cdh), 180, cb, resp, err); // new QR every 3 minutes
            if (_stop || _sessionStop) return;
            if (!ok) {
                if (err == L"timeout") return;
                Log(L"hybrid failed: " + err);
                _cred->SetStatus(err.find(L"Bluetooth") != std::wstring::npos
                                     ? L"Bluetooth is not available. Use a link instead, or sign in with your password."
                                     : L"Could not connect to the iPhone (" + err + L"). Showing a new code…");
                Sleep2(4000);
                return;
            }
            std::wstring why;
            if (hyb::VerifyGetAssertion(_cfg, resp, cdh, why)) {
                Log(L"passkey verified, signing in");
                Approve();
            } else {
                Log(L"passkey rejected: " + why);
                _cred->SetStatus(L"This passkey is not paired with this PC. Open KeyLink to add your iPhone.");
                Sleep2(4000);
            }
        }
    }

    std::atomic<long> _ref{ 1 };
    CRITICAL_SECTION _cs;
    Config _cfg;
    CREDENTIAL_PROVIDER_USAGE_SCENARIO _cpus = CPUS_LOGON;
    Credential* _cred = nullptr;
    ICredentialProviderEvents* _events = nullptr;
    UINT_PTR _ctx = 0;
    HANDLE _thread = nullptr;
    std::atomic<bool> _stop{ false }, _sessionStop{ false };
    std::atomic<int> _mode{ 0 }; // 0 = Bluetooth (FIDO hybrid), 1 = link
    std::mutex _tileMu;
    qr::Code _tileCode;
    ULONGLONG _animT0 = GetTickCount64();
    friend class Credential;
};

HRESULT Credential::CommandLinkClicked(DWORD id) {
    if (id != FI_LINK || !provider) return E_INVALIDARG;
    provider->ToggleMode();
    return S_OK;
}

HRESULT Credential::GetSerialization(CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE* pcpgsr,
                                     CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* pcpcs,
                                     LPWSTR* ppszOptionalStatusText, CREDENTIAL_PROVIDER_STATUS_ICON* icon) {
    *pcpgsr = CPGSR_NO_CREDENTIAL_NOT_FINISHED;
    *ppszOptionalStatusText = nullptr;
    *icon = CPSI_NONE;
    if (!provider || !provider->approved) {
        SHStrDupW(L"Scan the QR code with your iPhone first.", ppszOptionalStatusText);
        return S_OK;
    }
    provider->approved = false;

    const Config& cfg = provider->cfg();
    Bytes plain;
    if (!DpapiUnprotect(cfg.passwordBlob, plain)) {
        SHStrDupW(L"KeyLink could not read the saved account. Open KeyLink and set it again.", ppszOptionalStatusText);
        *icon = CPSI_ERROR;
        *pcpgsr = CPGSR_NO_CREDENTIAL_FINISHED;
        return S_OK;
    }
    std::wstring pass((const wchar_t*)plain.data(), plain.size() / sizeof(wchar_t));
    while (!pass.empty() && pass.back() == L'\0') pass.pop_back(); // blank-password accounts
    SecureZeroMemory(plain.data(), plain.size());

    ULONG pkg = 0;
    HRESULT hr = NegotiatePackage(&pkg);
    if (SUCCEEDED(hr)) hr = PackLogon(cpus, cfg.domain, cfg.user, pass, &pcpcs->rgbSerialization, &pcpcs->cbSerialization);
    SecureZeroMemory(&pass[0], pass.size() * sizeof(wchar_t));
    if (FAILED(hr)) return hr;
    pcpcs->ulAuthenticationPackage = pkg;
    pcpcs->clsidCredentialProvider = CLSID_QRUnlock;
    *pcpgsr = CPGSR_RETURN_CREDENTIAL_FINISHED;
    return S_OK;
}

// ---------------------------------------------------------------- COM plumbing
class Factory : public IClassFactory {
public:
    IFACEMETHODIMP_(ULONG) AddRef() override { return 2; }
    IFACEMETHODIMP_(ULONG) Release() override { return 1; }
    IFACEMETHODIMP QueryInterface(REFIID riid, void** ppv) override {
        if (riid == IID_IUnknown || riid == IID_IClassFactory) { *ppv = static_cast<IClassFactory*>(this); return S_OK; }
        *ppv = nullptr; return E_NOINTERFACE;
    }
    IFACEMETHODIMP CreateInstance(IUnknown* outer, REFIID riid, void** ppv) override {
        *ppv = nullptr;
        if (outer) return CLASS_E_NOAGGREGATION;
        auto* p = new (std::nothrow) Provider();
        if (!p) return E_OUTOFMEMORY;
        HRESULT hr = p->QueryInterface(riid, ppv);
        p->Release();
        return hr;
    }
    IFACEMETHODIMP LockServer(BOOL lock) override { if (lock) g_dllRefs++; else g_dllRefs--; return S_OK; }
};
static Factory g_factory;

extern "C" BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) { g_hinst = h; DisableThreadLibraryCalls(h); }
    return TRUE;
}
STDAPI DllCanUnloadNow() { return g_dllRefs > 0 ? S_FALSE : S_OK; }
STDAPI DllGetClassObject(REFCLSID clsid, REFIID riid, void** ppv) {
    if (clsid != CLSID_QRUnlock) return CLASS_E_CLASSNOTAVAILABLE;
    return g_factory.QueryInterface(riid, ppv);
}
