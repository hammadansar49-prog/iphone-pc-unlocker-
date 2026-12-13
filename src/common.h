// Shared helpers: encoding, crypto (SHA-256, ECDSA P-256 verify, DPAPI), HTTP (WinHTTP), config.
#pragma once
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <bcrypt.h>
#include <winhttp.h>
#include <wincrypt.h>
#include <dpapi.h>
#include <string>
#include <vector>
#include <cstdint>

#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "winhttp.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "advapi32.lib")

#define QRU_REG_KEY L"SOFTWARE\\KeyLink"
typedef std::vector<uint8_t> Bytes;

// ---------------- encoding ----------------
inline std::string ToUtf8(const std::wstring& w) {
    if (w.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    std::string s(n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), &s[0], n, nullptr, nullptr);
    return s;
}
inline std::wstring ToWide(const std::string& s) {
    if (s.empty()) return {};
    int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), nullptr, 0);
    std::wstring w(n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), &w[0], n);
    return w;
}

inline std::string B64UrlEncode(const Bytes& d) {
    static const char* t = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    std::string o;
    size_t i = 0;
    for (; i + 2 < d.size(); i += 3) {
        uint32_t v = (d[i] << 16) | (d[i + 1] << 8) | d[i + 2];
        o += t[(v >> 18) & 63]; o += t[(v >> 12) & 63]; o += t[(v >> 6) & 63]; o += t[v & 63];
    }
    if (i + 1 == d.size()) {
        uint32_t v = d[i] << 16;
        o += t[(v >> 18) & 63]; o += t[(v >> 12) & 63];
    } else if (i + 2 == d.size()) {
        uint32_t v = (d[i] << 16) | (d[i + 1] << 8);
        o += t[(v >> 18) & 63]; o += t[(v >> 12) & 63]; o += t[(v >> 6) & 63];
    }
    return o;
}
inline bool B64UrlDecode(const std::string& s, Bytes& out) {
    out.clear();
    uint32_t acc = 0; int bits = 0;
    for (char ch : s) {
        int v;
        if (ch >= 'A' && ch <= 'Z') v = ch - 'A';
        else if (ch >= 'a' && ch <= 'z') v = ch - 'a' + 26;
        else if (ch >= '0' && ch <= '9') v = ch - '0' + 52;
        else if (ch == '-' || ch == '+') v = 62;
        else if (ch == '_' || ch == '/') v = 63;
        else if (ch == '=') break;
        else return false;
        acc = (acc << 6) | v; bits += 6;
        if (bits >= 8) { bits -= 8; out.push_back((uint8_t)(acc >> bits)); }
    }
    return true;
}
inline std::string ToHex(const Bytes& d) {
    static const char* h = "0123456789abcdef";
    std::string o;
    for (uint8_t b : d) { o += h[b >> 4]; o += h[b & 15]; }
    return o;
}
inline bool FromHex(const std::string& s, Bytes& out) {
    out.clear();
    if (s.size() % 2) return false;
    auto nib = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (size_t i = 0; i < s.size(); i += 2) {
        int a = nib(s[i]), b = nib(s[i + 1]);
        if (a < 0 || b < 0) return false;
        out.push_back((uint8_t)(a * 16 + b));
    }
    return true;
}

// Extracts "key":"value" from compact JSON (values we need contain no escapes).
inline std::string JsonStr(const std::string& json, const std::string& key) {
    std::string pat = "\"" + key + "\"";
    size_t p = json.find(pat);
    if (p == std::string::npos) return {};
    p = json.find(':', p + pat.size());
    if (p == std::string::npos) return {};
    p = json.find('"', p);
    if (p == std::string::npos) return {};
    size_t e = json.find('"', p + 1);
    if (e == std::string::npos) return {};
    return json.substr(p + 1, e - p - 1);
}

// ---------------- crypto ----------------
inline Bytes RandomBytes(size_t n) {
    Bytes b(n);
    BCryptGenRandom(nullptr, b.data(), (ULONG)n, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    return b;
}
inline Bytes Sha256(const void* data, size_t len) {
    Bytes h(32);
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0);
    BCRYPT_HASH_HANDLE hh = nullptr;
    BCryptCreateHash(alg, &hh, nullptr, 0, nullptr, 0, 0);
    BCryptHashData(hh, (PUCHAR)data, (ULONG)len, 0);
    BCryptFinishHash(hh, h.data(), 32, 0);
    BCryptDestroyHash(hh);
    BCryptCloseAlgorithmProvider(alg, 0);
    return h;
}
inline Bytes Sha256(const Bytes& b) { return Sha256(b.data(), b.size()); }
inline Bytes Sha256(const std::string& s) { return Sha256(s.data(), s.size()); }

// DER ECDSA signature -> raw r||s (64 bytes)
inline bool DerToRaw(const Bytes& der, Bytes& raw) {
    raw.assign(64, 0);
    size_t p = 0;
    if (der.size() < 8 || der[p++] != 0x30) return false;
    if (der[p] & 0x80) p += 1 + (der[p] & 0x7F); else p++;
    for (int k = 0; k < 2; k++) {
        if (p + 2 > der.size() || der[p++] != 0x02) return false;
        size_t len = der[p++];
        if (p + len > der.size()) return false;
        size_t s = p, l = len;
        while (l > 32 && der[s] == 0) { s++; l--; }
        if (l > 32) return false;
        memcpy(&raw[k * 32 + (32 - l)], &der[s], l);
        p += len;
    }
    return true;
}

inline bool EcdsaP256Verify(const Bytes& x, const Bytes& y, const Bytes& hash, const Bytes& rawSig) {
    if (x.size() != 32 || y.size() != 32 || hash.size() != 32 || rawSig.size() != 64) return false;
    BCRYPT_ALG_HANDLE alg = nullptr;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_ECDSA_P256_ALGORITHM, nullptr, 0) != 0) return false;
    Bytes blob(sizeof(BCRYPT_ECCKEY_BLOB) + 64);
    auto* hdr = (BCRYPT_ECCKEY_BLOB*)blob.data();
    hdr->dwMagic = BCRYPT_ECDSA_PUBLIC_P256_MAGIC;
    hdr->cbKey = 32;
    memcpy(&blob[sizeof(BCRYPT_ECCKEY_BLOB)], x.data(), 32);
    memcpy(&blob[sizeof(BCRYPT_ECCKEY_BLOB) + 32], y.data(), 32);
    BCRYPT_KEY_HANDLE key = nullptr;
    bool ok = false;
    if (BCryptImportKeyPair(alg, nullptr, BCRYPT_ECCPUBLIC_BLOB, &key, blob.data(), (ULONG)blob.size(), 0) == 0) {
        ok = BCryptVerifySignature(key, nullptr, (PUCHAR)hash.data(), 32, (PUCHAR)rawSig.data(), 64, 0) == 0;
        BCryptDestroyKey(key);
    }
    BCryptCloseAlgorithmProvider(alg, 0);
    return ok;
}

inline bool DpapiProtect(const Bytes& in, Bytes& out) {
    DATA_BLOB i{ (DWORD)in.size(), (BYTE*)in.data() }, o{};
    if (!CryptProtectData(&i, L"KeyLink", nullptr, nullptr, nullptr, CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN, &o)) return false;
    out.assign(o.pbData, o.pbData + o.cbData);
    LocalFree(o.pbData);
    return true;
}
inline bool DpapiUnprotect(const Bytes& in, Bytes& out) {
    DATA_BLOB i{ (DWORD)in.size(), (BYTE*)in.data() }, o{};
    if (!CryptUnprotectData(&i, nullptr, nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &o)) return false;
    out.assign(o.pbData, o.pbData + o.cbData);
    SecureZeroMemory(o.pbData, o.cbData);
    LocalFree(o.pbData);
    return true;
}

// ---------------- HTTP ----------------
inline int HttpRequest(const wchar_t* method, const std::wstring& url, const std::string& body, std::string& resp, DWORD timeoutMs);
inline int HttpGet(const std::wstring& url, std::string& resp, DWORD timeoutMs) { return HttpRequest(L"GET", url, "", resp, timeoutMs); }
// Returns HTTP status (0 on network error).
inline int HttpPost(const std::wstring& url, const std::string& body, std::string& resp, DWORD timeoutMs, HINTERNET* = nullptr) {
    return HttpRequest(L"POST", url, body, resp, timeoutMs);
}
inline int HttpRequest(const wchar_t* method, const std::wstring& url, const std::string& body, std::string& resp, DWORD timeoutMs) {
    HINTERNET* pAbort = nullptr;
    resp.clear();
    URL_COMPONENTS uc{ sizeof(uc) };
    wchar_t host[256] = {}, path[2048] = {};
    uc.lpszHostName = host; uc.dwHostNameLength = 256;
    uc.lpszUrlPath = path; uc.dwUrlPathLength = 2048;
    wchar_t extra[1024] = {};
    uc.lpszExtraInfo = extra; uc.dwExtraInfoLength = 1024;
    if (!WinHttpCrackUrl(url.c_str(), 0, 0, &uc)) return 0;
    std::wstring fullPath = std::wstring(path) + extra;

    HINTERNET s = WinHttpOpen(L"KeyLink/1.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!s) return 0;
    if (pAbort) *pAbort = s;
    BOOL ff = TRUE; // IPv6 fast fallback (option 140)
    WinHttpSetOption(s, 140, &ff, sizeof(ff));
    WinHttpSetTimeouts(s, 10000, 10000, 10000, timeoutMs);
    int status = 0;
    HINTERNET c = WinHttpConnect(s, host, uc.nPort, 0);
    HINTERNET r = c ? WinHttpOpenRequest(c, method, fullPath.c_str(), nullptr, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
                                         uc.nScheme == INTERNET_SCHEME_HTTPS ? WINHTTP_FLAG_SECURE : 0) : nullptr;
    if (r) {
        const wchar_t* hdr = L"Content-Type: application/json\r\n";
        if (WinHttpSendRequest(r, hdr, (DWORD)-1L, (LPVOID)body.data(), (DWORD)body.size(), (DWORD)body.size(), 0) &&
            WinHttpReceiveResponse(r, nullptr)) {
            DWORD code = 0, sz = sizeof(code);
            WinHttpQueryHeaders(r, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_HEADER_NAME_BY_INDEX, &code, &sz, WINHTTP_NO_HEADER_INDEX);
            status = (int)code;
            for (;;) {
                DWORD avail = 0;
                if (!WinHttpQueryDataAvailable(r, &avail) || avail == 0) break;
                if (resp.size() + avail > 65536) break;
                std::string buf(avail, '\0');
                DWORD rd = 0;
                if (!WinHttpReadData(r, &buf[0], avail, &rd) || rd == 0) break;
                resp.append(buf.data(), rd);
            }
        }
        WinHttpCloseHandle(r);
    }
    if (c) WinHttpCloseHandle(c);
    if (pAbort) *pAbort = nullptr;
    WinHttpCloseHandle(s);
    return status;
}

// ---------------- config (HKLM\SOFTWARE\QRUnlock) ----------------
struct Config {
    std::wstring relayUrl;  // e.g. https://keylink.name.workers.dev
    std::wstring user, domain;
    Bytes passwordBlob;     // DPAPI
    std::vector<std::wstring> keys;       // FIDO hybrid passkeys, "xhex:yhex"
    std::vector<std::wstring> remoteKeys; // legacy web-only passkeys, "xhex:yhex"
    bool linkUnlock = true;               // "Try another way: ask the owner to scan"
    DWORD keyFormat = 0;                  // 3 = passkeys created for the shared web rpId
    DWORD theme = 0;                      // lock screen design (tile animation style)
};

inline std::wstring RegGetStr(HKEY k, const wchar_t* name) {
    DWORD type = 0, sz = 0;
    if (RegQueryValueExW(k, name, nullptr, &type, nullptr, &sz) != ERROR_SUCCESS || type != REG_SZ) return {};
    std::wstring s(sz / sizeof(wchar_t), L'\0');
    RegQueryValueExW(k, name, nullptr, nullptr, (BYTE*)&s[0], &sz);
    while (!s.empty() && s.back() == L'\0') s.pop_back();
    return s;
}

inline bool LoadConfig(Config& c) {
    HKEY k;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, QRU_REG_KEY, 0, KEY_READ | KEY_WOW64_64KEY, &k) != ERROR_SUCCESS) return false;
    c.relayUrl = RegGetStr(k, L"RelayUrl");
    c.user = RegGetStr(k, L"User");
    c.domain = RegGetStr(k, L"Domain");
    DWORD type = 0, sz = 0;
    if (RegQueryValueExW(k, L"Password", nullptr, &type, nullptr, &sz) == ERROR_SUCCESS && type == REG_BINARY) {
        c.passwordBlob.resize(sz);
        RegQueryValueExW(k, L"Password", nullptr, nullptr, c.passwordBlob.data(), &sz);
    }
    auto multi = [&](const wchar_t* name, std::vector<std::wstring>& out) {
        DWORD t = 0, n = 0;
        if (RegQueryValueExW(k, name, nullptr, &t, nullptr, &n) == ERROR_SUCCESS && t == REG_MULTI_SZ && n > 0) {
            std::wstring buf(n / sizeof(wchar_t) + 1, L'\0');
            RegQueryValueExW(k, name, nullptr, nullptr, (BYTE*)&buf[0], &n);
            for (const wchar_t* p = buf.c_str(); *p; p += wcslen(p) + 1) out.push_back(p);
        }
    };
    multi(L"Keys", c.keys);
    multi(L"RemoteKeys", c.remoteKeys);
    DWORD dv = 0, ds = sizeof(dv), dt = 0;
    if (RegQueryValueExW(k, L"LinkUnlock", nullptr, &dt, (BYTE*)&dv, &ds) == ERROR_SUCCESS && dt == REG_DWORD) c.linkUnlock = dv != 0;
    ds = sizeof(dv);
    if (RegQueryValueExW(k, L"KeyFormat", nullptr, &dt, (BYTE*)&dv, &ds) == ERROR_SUCCESS && dt == REG_DWORD) c.keyFormat = dv;
    ds = sizeof(dv);
    if (RegQueryValueExW(k, L"Theme", nullptr, &dt, (BYTE*)&dv, &ds) == ERROR_SUCCESS && dt == REG_DWORD) c.theme = dv;
    RegCloseKey(k);
    while (!c.relayUrl.empty() && c.relayUrl.back() == L'/') c.relayUrl.pop_back();
    return !c.user.empty();
}

inline std::string HostOf(const std::wstring& url) {
    URL_COMPONENTS uc{ sizeof(uc) };
    wchar_t host[256] = {};
    uc.lpszHostName = host; uc.dwHostNameLength = 256;
    if (!WinHttpCrackUrl(url.c_str(), 0, 0, &uc)) return {};
    return ToUtf8(host);
}

// A stored passkey entry is "xhex:yhex" optionally followed by "|name|type|date".
inline std::wstring KeyXY(const std::wstring& k) { return k.substr(0, k.find(L'|')); }

// ---------------- web passkey (link / remote unlock) ----------------
// payload: "<authenticatorData>.<clientDataJSON>.<DER signature>" (base64url), posted by the KeyLink web page.
inline bool VerifyWebAssertion(const std::vector<std::wstring>& keys, const std::string& payload, const std::string& challenge,
                               const std::string& rpHost, std::wstring& why) {
    size_t a = payload.find('.'), b = a == std::string::npos ? a : payload.find('.', a + 1);
    if (b == std::string::npos) { why = L"malformed"; return false; }
    Bytes ad, cd, der, raw;
    if (!B64UrlDecode(payload.substr(0, a), ad) || !B64UrlDecode(payload.substr(a + 1, b - a - 1), cd) ||
        !B64UrlDecode(payload.substr(b + 1), der) || ad.size() < 37 || !DerToRaw(der, raw)) { why = L"bad encoding"; return false; }
    std::string cdj(cd.begin(), cd.end());
    if (JsonStr(cdj, "type") != "webauthn.get") { why = L"wrong type"; return false; }
    if (JsonStr(cdj, "challenge") != challenge) { why = L"wrong challenge"; return false; }
    if (JsonStr(cdj, "origin") != "https://" + rpHost) { why = L"wrong origin"; return false; }
    Bytes rpHash = Sha256(rpHost);
    if (memcmp(ad.data(), rpHash.data(), 32) != 0) { why = L"wrong rpId"; return false; }
    if ((ad[32] & 0x05) != 0x05) { why = L"user not verified"; return false; }
    Bytes msg = ad, cdHash = Sha256(cd);
    msg.insert(msg.end(), cdHash.begin(), cdHash.end());
    Bytes h = Sha256(msg);
    for (const auto& k : keys) {
        std::wstring kx = KeyXY(k); // "x:y|name|type|date"
        size_t c = kx.find(L':');
        if (c == std::wstring::npos) continue;
        Bytes x, y;
        if (!FromHex(ToUtf8(kx.substr(0, c)), x) || !FromHex(ToUtf8(kx.substr(c + 1)), y)) continue;
        if (EcdsaP256Verify(x, y, h, raw)) return true;
    }
    why = L"signature does not match a paired iPhone";
    return false;
}


// ---------------- WebAuthn assertion verification (legacy relay) ----------------
// resp JSON: {"ad":b64url authenticatorData,"cd":b64url clientDataJSON,"sig":b64url DER signature}
inline bool VerifyAssertion(const Config& cfg, const std::string& resp, const std::string& expectedChallenge) {
    Bytes ad, cd, der, raw;
    if (!B64UrlDecode(JsonStr(resp, "ad"), ad) || !B64UrlDecode(JsonStr(resp, "cd"), cd) ||
        !B64UrlDecode(JsonStr(resp, "sig"), der)) return false;
    if (ad.size() < 37 || !DerToRaw(der, raw)) return false;

    std::string host = HostOf(cfg.relayUrl);
    std::string cdj(cd.begin(), cd.end());
    if (JsonStr(cdj, "type") != "webauthn.get") return false;
    if (JsonStr(cdj, "challenge") != expectedChallenge) return false;
    if (JsonStr(cdj, "origin") != "https://" + host) return false;

    Bytes rpHash = Sha256(host);
    if (memcmp(ad.data(), rpHash.data(), 32) != 0) return false;
    if ((ad[32] & 0x05) != 0x05) return false; // user present + user verified (Face ID)

    Bytes msg = ad;
    Bytes cdHash = Sha256(cd);
    msg.insert(msg.end(), cdHash.begin(), cdHash.end());
    Bytes h = Sha256(msg);

    for (const auto& k : cfg.keys) {
        std::wstring kx = KeyXY(k); // "x:y|name|type|date"
        size_t c = kx.find(L':');
        if (c == std::wstring::npos) continue;
        Bytes x, y;
        if (!FromHex(ToUtf8(kx.substr(0, c)), x) || !FromHex(ToUtf8(kx.substr(c + 1)), y)) continue;
        if (EcdsaP256Verify(x, y, h, raw)) return true;
    }
    return false;
}
