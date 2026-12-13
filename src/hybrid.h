// FIDO CTAP 2.2 "hybrid" transport (caBLE v2) — the client side, as used by browsers for
// "use a passkey from another device". The PC shows a FIDO:/ QR code, the iPhone camera
// recognises it and shows the native passkey sheet, the phone proves it is nearby with a
// Bluetooth LE advert, and the CTAP request/response travel through the phone vendor's
// tunnel server (end-to-end encrypted with a Noise handshake).
#pragma once
#include "common.h"
#include "tlsws.h"
#include "config.h"
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.Devices.Bluetooth.h>
#include <winrt/Windows.Devices.Bluetooth.Advertisement.h>
#include <winrt/Windows.Devices.Radios.h>
#include <winrt/Windows.Storage.Streams.h>
#include <atomic>
#include <mutex>
#include <functional>
#include <ctime>
#include <map>
#include <thread>

#pragma comment(lib, "windowsapp.lib")

namespace hyb {

// One passkey serves both the Bluetooth (FIDO hybrid) flow and the "ask the owner" web link,
// so both use the web pages' host as relying party id.
static const char* RP_ID = KL_WEB_HOST;

// ======================================================================== CBOR (subset)
struct Cbor {
    enum T { UINT, NEG, BYTES, TEXT, ARRAY, MAP, BOOL, NUL, OTHER } t = NUL;
    uint64_t u = 0;        // UINT value, or NEG encoded n (value = -1 - n)
    Bytes b; std::string s;
    std::vector<Cbor> a;
    std::vector<std::pair<Cbor, Cbor>> m;
    bool bl = false;
    int64_t i() const { return t == NEG ? -1 - (int64_t)u : (int64_t)u; }
    const Cbor* get(int64_t key) const {
        for (auto& kv : m) if ((kv.first.t == UINT || kv.first.t == NEG) && kv.first.i() == key) return &kv.second;
        return nullptr;
    }
    const Cbor* get(const std::string& key) const {
        for (auto& kv : m) if (kv.first.t == TEXT && kv.first.s == key) return &kv.second;
        return nullptr;
    }
};

inline void cHead(Bytes& o, int major, uint64_t v) {
    uint8_t mt = (uint8_t)(major << 5);
    if (v < 24) o.push_back(mt | (uint8_t)v);
    else if (v < 0x100) { o.push_back(mt | 24); o.push_back((uint8_t)v); }
    else if (v < 0x10000) { o.push_back(mt | 25); o.push_back((uint8_t)(v >> 8)); o.push_back((uint8_t)v); }
    else if (v < 0x100000000ull) { o.push_back(mt | 26); for (int k = 3; k >= 0; k--) o.push_back((uint8_t)(v >> (8 * k))); }
    else { o.push_back(mt | 27); for (int k = 7; k >= 0; k--) o.push_back((uint8_t)(v >> (8 * k))); }
}
inline void cInt(Bytes& o, int64_t v) { if (v >= 0) cHead(o, 0, (uint64_t)v); else cHead(o, 1, (uint64_t)(-1 - v)); }
inline void cBytes(Bytes& o, const Bytes& b) { cHead(o, 2, b.size()); o.insert(o.end(), b.begin(), b.end()); }
inline void cText(Bytes& o, const std::string& s) { cHead(o, 3, s.size()); o.insert(o.end(), s.begin(), s.end()); }
inline void cArray(Bytes& o, size_t n) { cHead(o, 4, n); }
inline void cMap(Bytes& o, size_t n) { cHead(o, 5, n); }
inline void cBool(Bytes& o, bool v) { o.push_back(v ? 0xF5 : 0xF4); }

inline bool cParse(const Bytes& d, size_t& p, Cbor& out, int depth = 0) {
    if (p >= d.size() || depth > 16) return false;
    uint8_t ib = d[p++];
    int major = ib >> 5, ai = ib & 31;
    uint64_t v = 0;
    if (ai < 24) v = ai;
    else if (ai <= 27) {
        int n = 1 << (ai - 24);
        if (p + n > d.size()) return false;
        for (int k = 0; k < n; k++) v = (v << 8) | d[p++];
    } else if (major != 7) return false;
    switch (major) {
    case 0: out.t = Cbor::UINT; out.u = v; return true;
    case 1: out.t = Cbor::NEG; out.u = v; return true;
    case 2: if (p + v > d.size()) return false; out.t = Cbor::BYTES; out.b.assign(d.begin() + p, d.begin() + p + (size_t)v); p += (size_t)v; return true;
    case 3: if (p + v > d.size()) return false; out.t = Cbor::TEXT; out.s.assign(d.begin() + p, d.begin() + p + (size_t)v); p += (size_t)v; return true;
    case 4: out.t = Cbor::ARRAY; for (uint64_t k = 0; k < v; k++) { Cbor c; if (!cParse(d, p, c, depth + 1)) return false; out.a.push_back(c); } return true;
    case 5: out.t = Cbor::MAP; for (uint64_t k = 0; k < v; k++) { Cbor a, b; if (!cParse(d, p, a, depth + 1) || !cParse(d, p, b, depth + 1)) return false; out.m.push_back({ a, b }); } return true;
    case 6: return cParse(d, p, out, depth + 1); // tag: ignore
    case 7: if (ai == 20 || ai == 21) { out.t = Cbor::BOOL; out.bl = ai == 21; return true; } if (ai == 22) { out.t = Cbor::NUL; return true; } out.t = Cbor::OTHER; return true;
    }
    return false;
}
inline bool cParse(const Bytes& d, Cbor& out) { size_t p = 0; return cParse(d, p, out); }

// ======================================================================== crypto
inline Bytes HmacSha256(const Bytes& key, const Bytes& data) {
    Bytes out(32);
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, BCRYPT_ALG_HANDLE_HMAC_FLAG);
    BCRYPT_HASH_HANDLE h = nullptr;
    BCryptCreateHash(alg, &h, nullptr, 0, (PUCHAR)key.data(), (ULONG)key.size(), 0);
    BCryptHashData(h, (PUCHAR)data.data(), (ULONG)data.size(), 0);
    BCryptFinishHash(h, out.data(), 32, 0);
    BCryptDestroyHash(h);
    BCryptCloseAlgorithmProvider(alg, 0);
    return out;
}
inline Bytes Hkdf(const Bytes& ikm, const Bytes& salt, const Bytes& info, size_t len) {
    Bytes prk = HmacSha256(salt.empty() ? Bytes(32, 0) : salt, ikm);
    Bytes out, t;
    for (uint8_t c = 1; out.size() < len; c++) {
        Bytes in = t; in.insert(in.end(), info.begin(), info.end()); in.push_back(c);
        t = HmacSha256(prk, in);
        out.insert(out.end(), t.begin(), t.end());
    }
    out.resize(len);
    return out;
}
// caBLE v2 key derivation: HKDF(secret, salt=nonce, info=uint32 LE purpose)
enum Purpose : uint32_t { kEIDKey = 1, kTunnelID = 2, kPSK = 3 };
inline Bytes Derive(const Bytes& secret, const Bytes& nonce, uint32_t purpose, size_t len) {
    Bytes info = { (uint8_t)purpose, (uint8_t)(purpose >> 8), (uint8_t)(purpose >> 16), (uint8_t)(purpose >> 24) };
    return Hkdf(secret, nonce, info, len);
}

inline bool AesEcbDecryptBlock(const Bytes& key, const Bytes& in, Bytes& out) {
    BCRYPT_ALG_HANDLE alg = nullptr; BCRYPT_KEY_HANDLE k = nullptr;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_AES_ALGORITHM, nullptr, 0) != 0) return false;
    BCryptSetProperty(alg, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_ECB, sizeof(BCRYPT_CHAIN_MODE_ECB), 0);
    bool ok = false;
    if (BCryptGenerateSymmetricKey(alg, &k, nullptr, 0, (PUCHAR)key.data(), (ULONG)key.size(), 0) == 0) {
        out.assign(16, 0); ULONG cb = 0;
        ok = BCryptDecrypt(k, (PUCHAR)in.data(), 16, nullptr, nullptr, 0, out.data(), 16, &cb, 0) == 0;
        BCryptDestroyKey(k);
    }
    BCryptCloseAlgorithmProvider(alg, 0);
    return ok;
}

// AES-256-GCM. encrypt: out = ct||tag. decrypt: in = ct||tag.
inline bool AesGcm(bool encrypt, const Bytes& key, const Bytes& nonce, const Bytes& ad, const Bytes& in, Bytes& out) {
    BCRYPT_ALG_HANDLE alg = nullptr; BCRYPT_KEY_HANDLE k = nullptr;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_AES_ALGORITHM, nullptr, 0) != 0) return false;
    BCryptSetProperty(alg, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_GCM, sizeof(BCRYPT_CHAIN_MODE_GCM), 0);
    bool ok = false;
    if (BCryptGenerateSymmetricKey(alg, &k, nullptr, 0, (PUCHAR)key.data(), (ULONG)key.size(), 0) == 0) {
        BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO ai;
        BCRYPT_INIT_AUTH_MODE_INFO(ai);
        Bytes n = nonce, a = ad, tag(16);
        ai.pbNonce = n.data(); ai.cbNonce = (ULONG)n.size();
        ai.pbAuthData = a.empty() ? nullptr : a.data(); ai.cbAuthData = (ULONG)a.size();
        ULONG cb = 0;
        if (encrypt) {
            out.assign(in.size(), 0);
            ai.pbTag = tag.data(); ai.cbTag = 16;
            ok = BCryptEncrypt(k, (PUCHAR)(in.empty() ? nullptr : in.data()), (ULONG)in.size(), &ai, nullptr, 0,
                               out.empty() ? nullptr : out.data(), (ULONG)out.size(), &cb, 0) == 0;
            out.insert(out.end(), tag.begin(), tag.end());
        } else if (in.size() >= 16) {
            Bytes ct(in.begin(), in.end() - 16);
            tag.assign(in.end() - 16, in.end());
            ai.pbTag = tag.data(); ai.cbTag = 16;
            out.assign(ct.size(), 0);
            ok = BCryptDecrypt(k, ct.empty() ? nullptr : ct.data(), (ULONG)ct.size(), &ai, nullptr, 0,
                               out.empty() ? nullptr : out.data(), (ULONG)out.size(), &cb, 0) == 0;
        }
        BCryptDestroyKey(k);
    }
    BCryptCloseAlgorithmProvider(alg, 0);
    return ok;
}

// P-256 key for ECDH
struct EcKey {
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_KEY_HANDLE key = nullptr;
    Bytes x, y;
    bool Generate() {
        if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_ECDH_P256_ALGORITHM, nullptr, 0) != 0) return false;
        if (BCryptGenerateKeyPair(alg, &key, 256, 0) != 0 || BCryptFinalizeKeyPair(key, 0) != 0) return false;
        Bytes blob(sizeof(BCRYPT_ECCKEY_BLOB) + 64); ULONG cb = 0;
        if (BCryptExportKey(key, nullptr, BCRYPT_ECCPUBLIC_BLOB, blob.data(), (ULONG)blob.size(), &cb, 0) != 0) return false;
        x.assign(blob.begin() + sizeof(BCRYPT_ECCKEY_BLOB), blob.begin() + sizeof(BCRYPT_ECCKEY_BLOB) + 32);
        y.assign(blob.begin() + sizeof(BCRYPT_ECCKEY_BLOB) + 32, blob.end());
        return true;
    }
    Bytes Uncompressed() const { Bytes o{ 0x04 }; o.insert(o.end(), x.begin(), x.end()); o.insert(o.end(), y.begin(), y.end()); return o; }
    Bytes Compressed() const { Bytes o{ (uint8_t)(0x02 | (y[31] & 1)) }; o.insert(o.end(), x.begin(), x.end()); return o; }
    // peer: 65-byte uncompressed point. Returns the 32-byte big-endian x coordinate of the shared point.
    bool Ecdh(const Bytes& peer, Bytes& out) const {
        if (peer.size() != 65 || peer[0] != 0x04) return false;
        Bytes blob(sizeof(BCRYPT_ECCKEY_BLOB) + 64);
        auto* h = (BCRYPT_ECCKEY_BLOB*)blob.data();
        h->dwMagic = BCRYPT_ECDH_PUBLIC_P256_MAGIC; h->cbKey = 32;
        memcpy(&blob[sizeof(BCRYPT_ECCKEY_BLOB)], &peer[1], 64);
        BCRYPT_KEY_HANDLE pk = nullptr;
        if (BCryptImportKeyPair(alg, nullptr, BCRYPT_ECCPUBLIC_BLOB, &pk, blob.data(), (ULONG)blob.size(), 0) != 0) return false;
        BCRYPT_SECRET_HANDLE s = nullptr;
        bool ok = false;
        if (BCryptSecretAgreement(key, pk, &s, 0) == 0) {
            out.assign(32, 0); ULONG cb = 0;
            ok = BCryptDeriveKey(s, BCRYPT_KDF_RAW_SECRET, nullptr, out.data(), 32, &cb, 0) == 0 && cb == 32;
            std::reverse(out.begin(), out.end()); // RAW_SECRET is little-endian
            BCryptDestroySecret(s);
        }
        BCryptDestroyKey(pk);
        return ok;
    }
    ~EcKey() { if (key) BCryptDestroyKey(key); if (alg) BCryptCloseAlgorithmProvider(alg, 0); }
};

// ======================================================================== Noise (KNpsk0, P-256, AES-GCM, SHA-256)
struct Noise {
    Bytes ck, h, k;
    uint32_t n = 0;
    void Init(const std::string& name) {
        h.assign(32, 0);
        if (name.size() <= 32) memcpy(h.data(), name.data(), name.size()); else h = Sha256(name);
        ck = h; k.clear(); n = 0;
    }
    void MixHash(const Bytes& d) { Bytes in = h; in.insert(in.end(), d.begin(), d.end()); h = Sha256(in); }
    void MixKey(const Bytes& ikm) {
        Bytes o = Hkdf(ikm, ck, {}, 64);
        ck.assign(o.begin(), o.begin() + 32); k.assign(o.begin() + 32, o.end()); n = 0;
    }
    void MixKeyAndHash(const Bytes& ikm) {
        Bytes o = Hkdf(ikm, ck, {}, 96);
        ck.assign(o.begin(), o.begin() + 32);
        MixHash(Bytes(o.begin() + 32, o.begin() + 64));
        k.assign(o.begin() + 64, o.end()); n = 0;
    }
    Bytes Nonce() const { Bytes nn(12, 0); nn[0] = (uint8_t)(n >> 24); nn[1] = (uint8_t)(n >> 16); nn[2] = (uint8_t)(n >> 8); nn[3] = (uint8_t)n; return nn; }
    Bytes EncryptAndHash(const Bytes& pt) { Bytes ct; AesGcm(true, k, Nonce(), h, pt, ct); n++; MixHash(ct); return ct; }
    bool DecryptAndHash(const Bytes& ct, Bytes& pt) { if (!AesGcm(false, k, Nonce(), h, ct, pt)) return false; n++; MixHash(ct); return true; }
    void Split(Bytes& k1, Bytes& k2) { Bytes o = Hkdf({}, ck, {}, 64); k1.assign(o.begin(), o.begin() + 32); k2.assign(o.begin() + 32, o.end()); }
};

// Post-handshake message encryption (caBLE v2 "Crypter"): 32-byte padding, AES-256-GCM, empty AD.
struct Crypter {
    Bytes rk, wk;
    uint32_t rn = 0, wn = 0;
    int construction = -1; // -1 unknown, 0 = LE counter at start, 1 = BE counter at end
    static Bytes NonceFor(uint32_t c, int kind) {
        Bytes n(12, 0);
        if (kind == 1) { n[8] = (uint8_t)(c >> 24); n[9] = (uint8_t)(c >> 16); n[10] = (uint8_t)(c >> 8); n[11] = (uint8_t)c; }
        else { n[0] = (uint8_t)c; n[1] = (uint8_t)(c >> 8); n[2] = (uint8_t)(c >> 16); n[3] = (uint8_t)(c >> 24); }
        return n;
    }
    Bytes Encrypt(Bytes msg) {
        size_t padded = (msg.size() + 1 + 31) & ~(size_t)31;
        uint8_t pad = (uint8_t)(padded - msg.size() - 1);
        msg.resize(padded, 0);
        msg.back() = pad;
        Bytes ct;
        AesGcm(true, wk, NonceFor(wn++, construction < 0 ? 1 : construction), {}, msg, ct);
        return ct;
    }
    bool Decrypt(const Bytes& ct, Bytes& msg) {
        Bytes pt;
        bool ok = false;
        for (int kind : { 1, 0 }) {
            if (construction >= 0 && kind != construction) continue;
            if (AesGcm(false, rk, NonceFor(rn, kind), {}, ct, pt)) { ok = true; if (rn > 0) construction = kind; break; }
        }
        if (!ok) return false;
        rn++;
        if (pt.empty()) return false;
        size_t pad = pt.back();
        if (pad + 1 > pt.size()) return false;
        msg.assign(pt.begin(), pt.end() - pad - 1);
        return true;
    }
};

// ======================================================================== QR payload
inline std::string DigitEncode(const Bytes& in) {
    static const int partial[] = { 0, 3, 5, 8, 10, 13, 15 };
    std::string out;
    size_t i = 0;
    char buf[32];
    for (; i + 7 <= in.size(); i += 7) {
        uint64_t v = 0;
        for (int j = 6; j >= 0; j--) v = (v << 8) | in[i + j];
        sprintf_s(buf, "%017llu", (unsigned long long)v);
        out += buf;
    }
    size_t rem = in.size() - i;
    if (rem) {
        uint64_t v = 0;
        for (int j = (int)rem - 1; j >= 0; j--) v = (v << 8) | in[i + j];
        sprintf_s(buf, "%0*llu", partial[rem], (unsigned long long)v);
        out += buf;
    }
    return out;
}

inline std::string BuildQr(const EcKey& identity, const Bytes& secret, const char* hint) {
    Bytes c;
    cMap(c, 6);
    cInt(c, 0); cBytes(c, identity.Compressed());
    cInt(c, 1); cBytes(c, secret);
    cInt(c, 2); cInt(c, 2);                       // number of assigned tunnel server domains we know
    cInt(c, 3); cInt(c, (int64_t)time(nullptr));
    cInt(c, 4); cBool(c, false);                  // no state-assisted transactions (no linking)
    cInt(c, 5); cText(c, hint);                   // "ga" = sign in, "mc" = create passkey
    return "FIDO:/" + DigitEncode(c);
}

inline std::wstring TunnelDomain(uint16_t v) {
    if (v == 0) return L"cable.ua5v.com";   // Google
    if (v == 1) return L"cable.auth.com";   // Apple
    // hashed domain encoding
    const char prefix[] = "caBLEv2 tunnel server domain";
    Bytes in(prefix, prefix + sizeof(prefix) - 1);
    in.push_back((uint8_t)v); in.push_back((uint8_t)(v >> 8)); in.push_back(0);
    Bytes dg = Sha256(in);
    uint64_t r = 0;
    for (int k = 7; k >= 0; k--) r = (r << 8) | dg[k];
    static const char* tlds[] = { ".com", ".org", ".net", ".info" };
    const char* tld = tlds[r & 3];
    r >>= 2;
    std::string d = "cable.";
    static const char b32[] = "abcdefghijklmnopqrstuvwxyz234567";
    while (r) { d.push_back(b32[r & 31]); r >>= 5; }
    d += tld;
    return ToWide(d);
}

// ======================================================================== BLE advert scanning
// Calls onAdvert(20-byte service data) for every caBLE advert (service UUID 0xFFF9 or 0xFDE2).
class BleScanner {
public:
    bool Start(std::function<void(const Bytes&)> onAdvert, std::wstring& err) {
        try {
            using namespace winrt::Windows::Devices::Bluetooth::Advertisement;
            _w = BluetoothLEAdvertisementWatcher();
            _w.ScanningMode(BluetoothLEScanningMode::Active);
            _cb = onAdvert;
            _tok = _w.Received([this](auto const&, BluetoothLEAdvertisementReceivedEventArgs const& a) {
                seen++;
                for (auto sec : a.Advertisement().DataSections()) {
                    if (sec.DataType() != 0x16) continue;
                    auto buf = sec.Data();
                    if (buf.Length() != 22) continue;
                    Bytes d(buf.Length());
                    memcpy(d.data(), buf.data(), d.size());
                    uint16_t uuid = (uint16_t)(d[0] | (d[1] << 8));
                    if (uuid != 0xFFF9 && uuid != 0xFDE2) continue;
                    _cb(Bytes(d.begin() + 2, d.end()));
                }
            });
            _w.Start();
            if (_w.Status() == BluetoothLEAdvertisementWatcherStatus::Aborted) { err = L"Bluetooth is off or not available."; return false; }
            return true;
        } catch (winrt::hresult_error const& e) {
            err = L"Bluetooth error: " + std::wstring(e.message().c_str());
            return false;
        } catch (...) { err = L"Bluetooth is not available."; return false; }
    }
    bool Running() { try { return _w && _w.Status() == winrt::Windows::Devices::Bluetooth::Advertisement::BluetoothLEAdvertisementWatcherStatus::Started; } catch (...) { return false; } }
    void Stop() { try { if (_w) { _w.Stop(); _w.Received(_tok); } } catch (...) {} }
    // A watcher created while Windows is still starting Bluetooth (right after boot) can stay
    // silent; recreate it.
    bool Restart(std::wstring& err) { Stop(); _w = nullptr; seen = 0; return Start(_cb, err); }
    ~BleScanner() { Stop(); }
    std::atomic<int> seen{ 0 }; // all adverts received (any device) — shows the radio is working
private:
    winrt::Windows::Devices::Bluetooth::Advertisement::BluetoothLEAdvertisementWatcher _w{ nullptr };
    winrt::event_token _tok{};
    std::function<void(const Bytes&)> _cb;
};

// Switches the Wi-Fi radio on if it is off (Windows then reconnects to saved networks).
// Returns true if Wi-Fi was off and has been switched on.
inline bool EnsureWifiOn(std::wstring& note) {
    try {
        using namespace winrt::Windows::Devices::Radios;
        auto radios = Radio::GetRadiosAsync().get();
        bool switched = false;
        for (auto const& r : radios) {
            if (r.Kind() != RadioKind::WiFi || r.State() == RadioState::On) continue;
            if (Radio::RequestAccessAsync().get() != RadioAccessStatus::Allowed) { note = L"Wi-Fi radio access denied"; continue; }
            if (r.SetStateAsync(RadioState::On).get() == RadioAccessStatus::Allowed) { switched = true; note = L"Wi-Fi switched on"; }
            else note = L"could not switch Wi-Fi on";
        }
        return switched;
    } catch (...) { return false; }
}

// Waits until a TCP connection to the tunnel server succeeds (internet is up), up to `ms`.
inline bool WaitForInternet(DWORD ms, std::atomic<bool>* stop) {
    ULONGLONG end = GetTickCount64() + ms;
    do {
        tls::WsaInit();
        addrinfo hints{}, *res = nullptr;
        hints.ai_family = AF_INET; hints.ai_socktype = SOCK_STREAM;
        if (getaddrinfo("cable.auth.com", "443", &hints, &res) == 0 && res) { freeaddrinfo(res); return true; }
        for (int i = 0; i < 10 && !(stop && *stop); i++) Sleep(100);
    } while (GetTickCount64() < end && !(stop && *stop));
    return false;
}

// Turns the Bluetooth radio on if it is off. Returns true when Bluetooth LE is on afterwards.
inline bool EnsureBluetoothOn(std::wstring& note) {
    try {
        using namespace winrt::Windows::Devices::Radios;
        auto ad = winrt::Windows::Devices::Bluetooth::BluetoothAdapter::GetDefaultAsync().get();
        if (!ad) { note = L"no Bluetooth adapter"; return false; }
        if (!ad.IsLowEnergySupported()) { note = L"adapter without Bluetooth LE"; return false; }
        auto radio = ad.GetRadioAsync().get();
        if (!radio) { note = L"no radio"; return false; }
        if (radio.State() == RadioState::On) return true;
        auto access = Radio::RequestAccessAsync().get();
        if (access != RadioAccessStatus::Allowed) { note = L"radio access denied"; return false; }
        auto r = radio.SetStateAsync(RadioState::On).get();
        if (r != RadioAccessStatus::Allowed) { note = L"could not switch Bluetooth on"; return false; }
        for (int i = 0; i < 30 && radio.State() != RadioState::On; i++) Sleep(100);
        note = L"Bluetooth switched on";
        return radio.State() == RadioState::On;
    } catch (winrt::hresult_error const& e) { note = std::wstring(L"Bluetooth: ") + e.message().c_str(); return false; }
    catch (...) { note = L"Bluetooth unavailable"; return false; }
}

inline bool BluetoothAvailable() {
    try {
        auto ad = winrt::Windows::Devices::Bluetooth::BluetoothAdapter::GetDefaultAsync().get();
        if (!ad || !ad.IsLowEnergySupported()) return false;
        auto radio = ad.GetRadioAsync().get();
        return radio && radio.State() == winrt::Windows::Devices::Radios::RadioState::On;
    } catch (...) { return false; }
}

// ======================================================================== WebSocket (WinHTTP)
#ifndef WINHTTP_OPTION_IPV6_FAST_FALLBACK
#define WINHTTP_OPTION_IPV6_FAST_FALLBACK 140
#endif
inline HINTERNET OpenSession() {
    HINTERNET s = WinHttpOpen(L"KeyLink/1.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!s) return nullptr;
    BOOL on = TRUE; // networks with broken IPv6 otherwise hang on the AAAA addresses
    WinHttpSetOption(s, WINHTTP_OPTION_IPV6_FAST_FALLBACK, &on, sizeof(on));
    WinHttpSetTimeouts(s, 15000, 15000, 15000, 60000);
    return s;
}

// Keeps DNS + TCP + TLS to the tunnel servers warm while the QR code is on screen, so the
// WebSocket upgrade after the scan reuses a pooled connection instead of starting from zero.
class TunnelWarmer {
public:
    explicit TunnelWarmer(std::function<void(const std::wstring&)> log) : _log(log) { _s = OpenSession(); }
    HINTERNET Session() const { return _s; }
    void Start() {
        if (!_s) return;
        _t = std::thread([this] {
            while (!_stop) {
                for (const wchar_t* h : { L"cable.auth.com", L"cable.ua5v.com" }) if (!_stop) Ping(h);
                for (int i = 0; i < 450 && !_stop; i++) Sleep(100); // refresh every 45 s
            }
        });
    }
    void Stop() { _stop = true; if (_t.joinable()) _t.join(); }
    ~TunnelWarmer() { Stop(); if (_s) WinHttpCloseHandle(_s); }
private:
    void Ping(const wchar_t* host) {
        ULONGLONG t0 = GetTickCount64();
        HINTERNET c = WinHttpConnect(_s, host, INTERNET_DEFAULT_HTTPS_PORT, 0);
        HINTERNET r = c ? WinHttpOpenRequest(c, L"GET", L"/", nullptr, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE) : nullptr;
        bool ok = r && WinHttpSendRequest(r, nullptr, 0, nullptr, 0, 0, 0) && WinHttpReceiveResponse(r, nullptr);
        if (ok) { // drain the body so the connection goes back to the pool
            DWORD avail = 0, rd = 0; char buf[1024];
            while (WinHttpQueryDataAvailable(r, &avail) && avail) if (!WinHttpReadData(r, buf, std::min<DWORD>(avail, sizeof(buf)), &rd) || !rd) break;
        }
        if (r) WinHttpCloseHandle(r);
        if (c) WinHttpCloseHandle(c);
        if (_log && !_logged[host]) { _logged[host] = true; _log(std::wstring(L"warm-up ") + host + (ok ? L" ok in " : L" failed after ") + std::to_wstring(GetTickCount64() - t0) + L" ms"); }
    }
    HINTERNET _s = nullptr;
    std::thread _t;
    std::atomic<bool> _stop{ false };
    std::map<std::wstring, bool> _logged;
    std::function<void(const std::wstring&)> _log;
};

class WebSocket {
public:
    explicit WebSocket(HINTERNET sharedSession = nullptr) : _shared(sharedSession) {}
    bool Connect(const std::wstring& host, const std::wstring& path, std::wstring& err) {
        for (int attempt = 0; attempt < 2; attempt++) {
            if (ConnectOnce(host, path, err)) return true;
            Close();
        }
        return false;
    }
    bool ConnectOnce(const std::wstring& host, const std::wstring& path, std::wstring& err) {
        _s = _shared ? _shared : OpenSession();
        if (!_s) { err = L"WinHTTP open failed"; return false; }
        _c = WinHttpConnect(_s, host.c_str(), INTERNET_DEFAULT_HTTPS_PORT, 0);
        HINTERNET r = _c ? WinHttpOpenRequest(_c, L"GET", path.c_str(), nullptr, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE) : nullptr;
        if (!r) { err = L"Could not reach " + host; return false; }
        WinHttpSetOption(r, WINHTTP_OPTION_UPGRADE_TO_WEB_SOCKET, nullptr, 0);
        const wchar_t* hdr = L"Sec-WebSocket-Protocol: fido.cable\r\n";
        if (!WinHttpSendRequest(r, hdr, (DWORD)-1L, nullptr, 0, 0, 0) || !WinHttpReceiveResponse(r, nullptr)) {
            err = L"Tunnel connection failed (" + std::to_wstring(GetLastError()) + L")"; WinHttpCloseHandle(r); return false;
        }
        DWORD code = 0, sz = sizeof(code);
        WinHttpQueryHeaders(r, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_HEADER_NAME_BY_INDEX, &code, &sz, WINHTTP_NO_HEADER_INDEX);
        if (code != 101) { err = L"Tunnel server refused (HTTP " + std::to_wstring(code) + L")"; WinHttpCloseHandle(r); return false; }
        _ws = WinHttpWebSocketCompleteUpgrade(r, 0);
        WinHttpCloseHandle(r);
        if (!_ws) { err = L"WebSocket upgrade failed"; return false; }
        return true;
    }
    bool Send(const Bytes& d) {
        return WinHttpWebSocketSend(_ws, WINHTTP_WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE, (PVOID)d.data(), (DWORD)d.size()) == NO_ERROR;
    }
    bool Receive(Bytes& out) {
        out.clear();
        for (;;) {
            uint8_t buf[8192]; DWORD rd = 0;
            WINHTTP_WEB_SOCKET_BUFFER_TYPE type;
            if (WinHttpWebSocketReceive(_ws, buf, sizeof(buf), &rd, &type) != NO_ERROR) return false;
            if (type == WINHTTP_WEB_SOCKET_CLOSE_BUFFER_TYPE) return false;
            out.insert(out.end(), buf, buf + rd);
            if (out.size() > 1 << 20) return false;
            if (type == WINHTTP_WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE || type == WINHTTP_WEB_SOCKET_UTF8_MESSAGE_BUFFER_TYPE) return true;
        }
    }
    void Close() {
        if (_ws) { WinHttpWebSocketClose(_ws, WINHTTP_WEB_SOCKET_SUCCESS_CLOSE_STATUS, nullptr, 0); WinHttpCloseHandle(_ws); _ws = nullptr; }
        if (_c) { WinHttpCloseHandle(_c); _c = nullptr; }
        if (_s && _s != _shared) WinHttpCloseHandle(_s);
        _s = nullptr;
    }
    ~WebSocket() { Close(); }
private:
    HINTERNET _s = nullptr, _c = nullptr, _ws = nullptr, _shared = nullptr;
};

// ======================================================================== one hybrid transaction
struct Callbacks {
    std::function<void(const std::string& qr)> showQr;
    std::function<void(const std::wstring& status)> status;
    std::function<void(const std::wstring& line)> log;
    std::atomic<bool>* stop = nullptr;
};

// Shows a QR, waits for the phone (up to timeoutSec), then sends `ctapRequest` (command byte + CBOR)
// and returns the phone's CTAP response (status byte + CBOR). Returns false on timeout/error (err set).
inline bool Transact(const char* hint, const Bytes& ctapRequest, int timeoutSec, const Callbacks& cb, Bytes& ctapResponse, std::wstring& err) {
    auto log = [&](const std::wstring& s) { if (cb.log) cb.log(s); };
    EcKey identity;
    if (!identity.Generate()) { err = L"Key generation failed"; return false; }
    Bytes secret = RandomBytes(16);
    Bytes eidKey = Derive(secret, {}, kEIDKey, 64);
    Bytes aesKey(eidKey.begin(), eidKey.begin() + 32), macKey(eidKey.begin() + 32, eidKey.end());

    // warm the tunnel connections while the user is scanning
    tls::Pool pool(log);
    pool.Start({ L"cable.auth.com", L"cable.ua5v.com" });

    std::mutex mu;
    Bytes plain;
    BleScanner ble;
    std::wstring bleErr;
    bool bleOk = ble.Start([&](const Bytes& adv) {
        Bytes ct(adv.begin(), adv.begin() + 16);
        Bytes mac = HmacSha256(macKey, ct);
        if (memcmp(mac.data(), adv.data() + 16, 4) != 0) return;
        Bytes p;
        if (!AesEcbDecryptBlock(aesKey, ct, p) || p[0] != 0) return;
        std::lock_guard<std::mutex> g(mu);
        if (plain.empty()) plain = p;
    }, bleErr);
    if (!bleOk) { err = bleErr; log(L"BLE: " + bleErr); return false; }

    // Bluetooth is already listening when the code appears, so no advert is missed
    cb.showQr(BuildQr(identity, secret, hint));
    ULONGLONG shownAt = GetTickCount64();

    ULONGLONG deadline = GetTickCount64() + (ULONGLONG)timeoutSec * 1000;
    ULONGLONG nextHealth = GetTickCount64() + 6000;
    bool offlineShown = false;
    for (;;) {
        { std::lock_guard<std::mutex> g(mu); if (!plain.empty()) break; }
        if (cb.stop && *cb.stop) { ble.Stop(); err = L"stopped"; return false; }
        if (GetTickCount64() > deadline) { ble.Stop(); err = L"timeout"; return false; }
        if (GetTickCount64() > nextHealth) {
            nextHealth = GetTickCount64() + 6000;
            // no advert from any device for 6 s, or the watcher stopped: Bluetooth was not ready, recreate it
            if (!ble.Running() || ble.seen == 0) {
                std::wstring note, e2;
                EnsureBluetoothOn(note);
                bool ok = ble.Restart(e2);
                log(L"BLE watcher restarted (" + std::wstring(ok ? L"ok" : e2.c_str()) + (note.empty() ? L"" : L", " + note) + L")");
            }
            ble.seen = 0;
            // tell the user while the network is still coming up (e.g. right after boot)
            if (!pool.online && !offlineShown) { cb.status(L"Waiting for the network… You can scan now; it connects as soon as the PC is online."); offlineShown = true; }
            else if (pool.online && offlineShown) { cb.status(L"Scan with your iPhone camera, then confirm with Face ID."); offlineShown = false; }
        }
        Sleep(100);
    }
    ble.Stop();
    log(L"advert received " + std::to_wstring((GetTickCount64() - shownAt) / 1000) + L" s after the QR appeared");
    cb.status(L"iPhone found. Connecting…");

    Bytes routing(plain.begin() + 11, plain.begin() + 14);
    uint16_t domainId = (uint16_t)(plain[14] | (plain[15] << 8));
    std::wstring host = TunnelDomain(domainId);
    Bytes tunnelId = Derive(secret, {}, kTunnelID, 16);
    std::string hexR = ToHex(routing), hexT = ToHex(tunnelId);
    for (auto& ch : hexR) ch = (char)toupper(ch);
    for (auto& ch : hexT) ch = (char)toupper(ch);
    std::wstring path = L"/cable/connect/" + ToWide(hexR) + L"/" + ToWide(hexT);
    log(L"advert ok, tunnel " + host + path);

    if (!pool.online) { cb.status(L"iPhone found. Waiting for the network…"); WaitForInternet(20000, cb.stop); }
    tls::WebSocket ws(&pool);
    ULONGLONG t0 = GetTickCount64();
    if (!ws.Connect(host, path, err)) { log(L"ws: " + err + L" after " + std::to_wstring(GetTickCount64() - t0) + L" ms"); return false; }
    log(L"ws connected in " + std::to_wstring(GetTickCount64() - t0) + L" ms" + (ws.reused ? L" (pre-connected)" : L" (new connection)"));

    // ---- Noise KNpsk0 handshake (initiator)
    Bytes psk = Derive(secret, plain, kPSK, 32);
    Noise nz;
    nz.Init("Noise_KNpsk0_P256_AESGCM_SHA256");
    nz.MixHash(Bytes{ 1 });                 // QR-initiated prologue
    nz.MixHash(identity.Uncompressed());
    nz.MixKeyAndHash(psk);
    EcKey eph;
    if (!eph.Generate()) { err = L"Key generation failed"; return false; }
    Bytes ephPub = eph.Uncompressed();
    nz.MixHash(ephPub);
    nz.MixKey(ephPub);
    Bytes msg = ephPub, ct0 = nz.EncryptAndHash({});
    msg.insert(msg.end(), ct0.begin(), ct0.end());
    if (!ws.Send(msg)) { err = L"Tunnel send failed"; return false; }

    Bytes resp;
    if (!ws.Receive(resp) || resp.size() < 65 + 16) { err = L"No handshake reply from iPhone"; log(L"handshake: no reply, size=" + std::to_wstring(resp.size())); return false; }
    Bytes peer(resp.begin(), resp.begin() + 65), rct(resp.begin() + 65, resp.end());
    Bytes ee, se, hsPlain;
    if (!eph.Ecdh(peer, ee) || !identity.Ecdh(peer, se)) { err = L"Bad handshake key"; return false; }
    nz.MixHash(peer);
    nz.MixKey(peer);
    nz.MixKey(ee);
    nz.MixKey(se);
    if (!nz.DecryptAndHash(rct, hsPlain)) { err = L"Handshake verification failed"; log(L"handshake: decrypt failed"); return false; }
    Crypter cr;
    nz.Split(cr.wk, cr.rk);
    log(L"handshake ok");

    // ---- post-handshake message from the phone (getInfo etc.)
    Bytes frame, phm;
    if (!ws.Receive(frame) || !cr.Decrypt(frame, phm)) { err = L"No data from iPhone"; log(L"post-handshake: failed"); return false; }
    log(L"post-handshake " + std::to_wstring(phm.size()) + L" bytes");
    cb.status(L"Confirm on your iPhone…");

    // ---- CTAP request (message type 1 = CTAP)
    Bytes req{ 1 };
    req.insert(req.end(), ctapRequest.begin(), ctapRequest.end());
    if (!ws.Send(cr.Encrypt(req))) { err = L"Tunnel send failed"; return false; }

    for (;;) {
        if (!ws.Receive(frame)) { err = L"iPhone closed the connection"; log(L"ctap: connection closed"); return false; }
        Bytes m;
        if (!cr.Decrypt(frame, m) || m.empty()) { err = L"Could not decrypt the iPhone reply"; log(L"ctap: decrypt failed"); return false; }
        if (m[0] == 1 && m.size() >= 2) { ctapResponse.assign(m.begin() + 1, m.end()); break; } // CTAP reply
        if (m[0] == 0) { err = L"iPhone cancelled"; return false; }                              // shutdown
        log(L"ignoring message type " + std::to_wstring(m[0]));
    }
    ws.Close();
    return true;
}

// ======================================================================== CTAP helpers
inline Bytes MakeGetAssertion(const Bytes& clientDataHash) {
    Bytes c{ 0x02 };
    cMap(c, 2);
    cInt(c, 1); cText(c, RP_ID);
    cInt(c, 2); cBytes(c, clientDataHash);
    return c;
}

inline Bytes MakeMakeCredential(const Bytes& clientDataHash, const Bytes& userId, const std::string& userName, const std::string& displayName) {
    Bytes c{ 0x01 };
    cMap(c, 5);
    cInt(c, 1); cBytes(c, clientDataHash);
    cInt(c, 2); cMap(c, 2); cText(c, "id"); cText(c, RP_ID); cText(c, "name"); cText(c, "KeyLink");
    cInt(c, 3); cMap(c, 3); cText(c, "id"); cBytes(c, userId); cText(c, "name"); cText(c, userName); cText(c, "displayName"); cText(c, displayName);
    cInt(c, 4); cArray(c, 1); cMap(c, 2); cText(c, "alg"); cInt(c, -7); cText(c, "type"); cText(c, "public-key");
    cInt(c, 7); cMap(c, 1); cText(c, "rk"); cBool(c, true);
    return c;
}

// makeCredential response -> public key (x, y)
inline bool ParseNewCredential(const Bytes& resp, Bytes& x, Bytes& y, std::wstring& err, Bytes* aaguid = nullptr) {
    if (resp.empty() || resp[0] != 0) { err = L"iPhone returned error " + std::to_wstring(resp.empty() ? -1 : resp[0]); return false; }
    Cbor m;
    if (!cParse(Bytes(resp.begin() + 1, resp.end()), m) || m.t != Cbor::MAP) { err = L"Bad response"; return false; }
    const Cbor* ad = m.get(2);
    if (!ad || ad->t != Cbor::BYTES || ad->b.size() < 55) { err = L"No authenticator data"; return false; }
    const Bytes& a = ad->b;
    if (!(a[32] & 0x40)) { err = L"No credential in response"; return false; }
    size_t credLen = (a[53] << 8) | a[54];
    size_t p = 55 + credLen;
    Cbor cose;
    if (p > a.size() || !cParse(a, p, cose) || cose.t != Cbor::MAP) { err = L"Bad public key"; return false; }
    const Cbor *cx = cose.get(-2), *cy = cose.get(-3);
    if (!cx || !cy || cx->b.size() != 32 || cy->b.size() != 32) { err = L"Unsupported key type"; return false; }
    x = cx->b; y = cy->b;
    if (aaguid) aaguid->assign(a.begin() + 37, a.begin() + 53); // identifies the passkey provider
    return true;
}

// getAssertion response -> verified against any saved key
inline bool VerifyGetAssertion(const Config& cfg, const Bytes& resp, const Bytes& clientDataHash, std::wstring& why) {
    if (resp.empty() || resp[0] != 0) { why = L"CTAP error " + std::to_wstring(resp.empty() ? -1 : resp[0]); return false; }
    Cbor m;
    if (!cParse(Bytes(resp.begin() + 1, resp.end()), m) || m.t != Cbor::MAP) { why = L"bad CBOR"; return false; }
    const Cbor *ad = m.get(2), *sig = m.get(3);
    if (!ad || !sig || ad->b.size() < 37) { why = L"missing fields"; return false; }
    Bytes rpHash = Sha256(std::string(RP_ID));
    if (memcmp(ad->b.data(), rpHash.data(), 32) != 0) { why = L"wrong rpId"; return false; }
    if ((ad->b[32] & 0x05) != 0x05) { why = L"user not verified"; return false; }
    Bytes raw;
    if (!DerToRaw(sig->b, raw)) { why = L"bad signature encoding"; return false; }
    Bytes msg = ad->b;
    msg.insert(msg.end(), clientDataHash.begin(), clientDataHash.end());
    Bytes h = Sha256(msg);
    for (const auto& k : cfg.keys) {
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

} // namespace hyb
