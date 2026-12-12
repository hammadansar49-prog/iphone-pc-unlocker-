// Minimal TLS (Windows Schannel) + WebSocket client with pre-connection.
// The tunnel connection is opened while the QR code is on screen; after the scan only the
// HTTP upgrade (one round trip) is left, instead of DNS + TCP + TLS + upgrade.
#pragma once
#include "common.h"
#include <winsock2.h>
#include <ws2tcpip.h>
#ifndef SECURITY_WIN32
#define SECURITY_WIN32
#endif
#include <security.h>
#include <schannel.h>
#include <memory>
#include <mutex>
#include <thread>
#include <atomic>
#include <map>
#include <functional>
#include <algorithm>
#include <ctime>

#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "secur32.lib")

namespace tls {

inline void WsaInit() { static bool done = false; if (!done) { WSADATA d; WSAStartup(MAKEWORD(2, 2), &d); done = true; } }

class Conn {
public:
    ~Conn() { Close(); }
    std::wstring host;
    ULONGLONG connectedAt = 0;

    bool Connect(const std::wstring& h, std::wstring& err, DWORD timeoutMs = 8000) {
        WsaInit();
        host = h;
        std::string hs = ToUtf8(h);
        addrinfo hints{}, *res = nullptr;
        hints.ai_family = AF_UNSPEC; hints.ai_socktype = SOCK_STREAM; hints.ai_protocol = IPPROTO_TCP;
        if (getaddrinfo(hs.c_str(), "443", &hints, &res) != 0 || !res) { err = L"DNS lookup failed for " + h; return false; }
        std::vector<addrinfo*> addrs;
        for (addrinfo* a = res; a; a = a->ai_next) if (a->ai_family == AF_INET) addrs.push_back(a);   // IPv4 first:
        for (addrinfo* a = res; a; a = a->ai_next) if (a->ai_family == AF_INET6) addrs.push_back(a);  // many networks have broken IPv6
        bool ok = false;
        for (addrinfo* a : addrs) {
            SOCKET s = socket(a->ai_family, a->ai_socktype, a->ai_protocol);
            if (s == INVALID_SOCKET) continue;
            u_long nb = 1; ioctlsocket(s, FIONBIO, &nb);
            connect(s, a->ai_addr, (int)a->ai_addrlen);
            fd_set w; FD_ZERO(&w); FD_SET(s, &w);
            fd_set e; FD_ZERO(&e); FD_SET(s, &e);
            timeval tv{ 3, 0 };
            if (select(0, nullptr, &w, &e, &tv) == 1 && FD_ISSET(s, &w)) {
                nb = 0; ioctlsocket(s, FIONBIO, &nb);
                DWORD to = timeoutMs; setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (char*)&to, sizeof(to));
                setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (char*)&to, sizeof(to));
                BOOL nd = TRUE; setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (char*)&nd, sizeof(nd));
                _s = s; ok = true; break;
            }
            closesocket(s);
        }
        freeaddrinfo(res);
        if (!ok) { err = L"Could not connect to " + h; return false; }
        if (!Handshake(err)) { Close(); return false; }
        connectedAt = GetTickCount64();
        return true;
    }

    bool SendAll(const uint8_t* data, size_t len) {
        while (len) {
            size_t n = std::min<size_t>(len, _sizes.cbMaximumMessage);
            Bytes buf(_sizes.cbHeader + n + _sizes.cbTrailer);
            memcpy(&buf[_sizes.cbHeader], data, n);
            SecBuffer b[4] = {
                { _sizes.cbHeader, SECBUFFER_STREAM_HEADER, buf.data() },
                { (ULONG)n, SECBUFFER_DATA, buf.data() + _sizes.cbHeader },
                { _sizes.cbTrailer, SECBUFFER_STREAM_TRAILER, buf.data() + _sizes.cbHeader + n },
                { 0, SECBUFFER_EMPTY, nullptr } };
            SecBufferDesc d{ SECBUFFER_VERSION, 4, b };
            if (EncryptMessage(&_ctx, 0, &d, 0) != SEC_E_OK) return false;
            if (!RawSend(buf.data(), b[0].cbBuffer + b[1].cbBuffer + b[2].cbBuffer)) return false;
            data += n; len -= n;
        }
        return true;
    }
    // Exactly n plaintext bytes.
    bool Read(uint8_t* out, size_t n) {
        while (_plain.size() < n) if (!Fill()) return false;
        memcpy(out, _plain.data(), n);
        _plain.erase(_plain.begin(), _plain.begin() + n);
        return true;
    }
    // Plaintext up to and including "\r\n\r\n".
    bool ReadHeaders(std::string& out) {
        for (;;) {
            std::string s(_plain.begin(), _plain.end());
            size_t p = s.find("\r\n\r\n");
            if (p != std::string::npos) {
                out = s.substr(0, p + 4);
                _plain.erase(_plain.begin(), _plain.begin() + p + 4);
                return true;
            }
            if (_plain.size() > 16384 || !Fill()) return false;
        }
    }
    // Everything until the server closes the connection.
    Bytes ReadAll(size_t limit = 1 << 20) {
        while (_plain.size() < limit && Fill()) {}
        Bytes out; out.swap(_plain);
        return out;
    }
    void Close() {
        if (_haveCtx) { DeleteSecurityContext(&_ctx); _haveCtx = false; }
        if (_haveCred) { FreeCredentialsHandle(&_cred); _haveCred = false; }
        if (_s != INVALID_SOCKET) { closesocket(_s); _s = INVALID_SOCKET; }
    }
private:
    bool RawSend(const uint8_t* p, size_t n) {
        while (n) { int r = send(_s, (const char*)p, (int)n, 0); if (r <= 0) return false; p += r; n -= r; }
        return true;
    }
    bool RawRecv() {
        uint8_t tmp[16384];
        int r = recv(_s, (char*)tmp, sizeof(tmp), 0);
        _timedOut = r < 0 && WSAGetLastError() == WSAETIMEDOUT;
        if (r <= 0) return false;
        _in.insert(_in.end(), tmp, tmp + r);
        return true;
    }
    bool Handshake(std::wstring& err) {
        SCHANNEL_CRED sc{};
        sc.dwVersion = SCHANNEL_CRED_VERSION;
        sc.dwFlags = SCH_CRED_AUTO_CRED_VALIDATION | SCH_USE_STRONG_CRYPTO | SCH_CRED_NO_DEFAULT_CREDS;
        if (AcquireCredentialsHandleW(nullptr, (LPWSTR)UNISP_NAME_W, SECPKG_CRED_OUTBOUND, nullptr, &sc, nullptr, nullptr, &_cred, nullptr) != SEC_E_OK) {
            err = L"TLS credentials failed"; return false;
        }
        _haveCred = true;
        const DWORD flags = ISC_REQ_SEQUENCE_DETECT | ISC_REQ_REPLAY_DETECT | ISC_REQ_CONFIDENTIALITY |
                            ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_STREAM | ISC_REQ_EXTENDED_ERROR;
        DWORD outFlags = 0;
        SecBuffer ob{ 0, SECBUFFER_TOKEN, nullptr };
        SecBufferDesc od{ SECBUFFER_VERSION, 1, &ob };
        SECURITY_STATUS st = InitializeSecurityContextW(&_cred, nullptr, (SEC_WCHAR*)host.c_str(), flags, 0, 0, nullptr, 0, &_ctx, &od, &outFlags, nullptr);
        if (st != SEC_I_CONTINUE_NEEDED) { err = L"TLS start failed"; return false; }
        _haveCtx = true;
        bool sent = ob.cbBuffer ? RawSend((uint8_t*)ob.pvBuffer, ob.cbBuffer) : true;
        if (ob.pvBuffer) FreeContextBuffer(ob.pvBuffer);
        if (!sent) { err = L"TLS send failed"; return false; }

        bool needRead = true;
        for (;;) {
            if (needRead && !RawRecv()) { err = L"TLS handshake: connection closed"; return false; }
            SecBuffer ib[2] = { { (ULONG)_in.size(), SECBUFFER_TOKEN, _in.data() }, { 0, SECBUFFER_EMPTY, nullptr } };
            SecBufferDesc id{ SECBUFFER_VERSION, 2, ib };
            SecBuffer ob2[1] = { { 0, SECBUFFER_TOKEN, nullptr } };
            SecBufferDesc od2{ SECBUFFER_VERSION, 1, ob2 };
            st = InitializeSecurityContextW(&_cred, &_ctx, (SEC_WCHAR*)host.c_str(), flags, 0, 0, &id, 0, nullptr, &od2, &outFlags, nullptr);
            if (st == SEC_E_INCOMPLETE_MESSAGE) { needRead = true; continue; }
            if (ob2[0].cbBuffer && ob2[0].pvBuffer) {
                bool s2 = RawSend((uint8_t*)ob2[0].pvBuffer, ob2[0].cbBuffer);
                FreeContextBuffer(ob2[0].pvBuffer);
                if (!s2) { err = L"TLS send failed"; return false; }
            }
            if (st != SEC_E_OK && st != SEC_I_CONTINUE_NEEDED) {
                wchar_t hex[16]; swprintf_s(hex, L"0x%08X", (unsigned)st);
                err = std::wstring(L"TLS handshake failed ") + hex; return false;
            }
            if (ib[1].BufferType == SECBUFFER_EXTRA && ib[1].cbBuffer) {
                Bytes extra(_in.end() - ib[1].cbBuffer, _in.end());
                _in.swap(extra);
                needRead = false;
            } else { _in.clear(); needRead = true; }
            if (st == SEC_E_OK) break;
        }
        QueryContextAttributesW(&_ctx, SECPKG_ATTR_STREAM_SIZES, &_sizes);
        return true;
    }
    // Decrypts at least one record into _plain.
    bool Fill() {
        for (;;) {
            if (!_in.empty()) {
                SecBuffer b[4] = { { (ULONG)_in.size(), SECBUFFER_DATA, _in.data() }, { 0, SECBUFFER_EMPTY, nullptr },
                                   { 0, SECBUFFER_EMPTY, nullptr }, { 0, SECBUFFER_EMPTY, nullptr } };
                SecBufferDesc d{ SECBUFFER_VERSION, 4, b };
                SECURITY_STATUS st = DecryptMessage(&_ctx, &d, 0, nullptr);
                if (st == SEC_E_OK) {
                    Bytes extra;
                    bool got = false;
                    for (auto& x : b) {
                        if (x.BufferType == SECBUFFER_DATA && x.cbBuffer) { _plain.insert(_plain.end(), (uint8_t*)x.pvBuffer, (uint8_t*)x.pvBuffer + x.cbBuffer); got = true; }
                        if (x.BufferType == SECBUFFER_EXTRA && x.cbBuffer) extra.assign(_in.end() - x.cbBuffer, _in.end());
                    }
                    _in.swap(extra);
                    if (got) return true;
                    continue;
                }
                if (st != SEC_E_INCOMPLETE_MESSAGE) return false; // closed / renegotiation not supported
            }
            if (!RawRecv()) return false;
        }
    }
public:
    bool TimedOut() const { return _timedOut; }
    // One '\n'-terminated line (without the newline). False on close or receive timeout (see TimedOut()).
    bool ReadLine(std::string& line) {
        for (;;) {
            auto it = std::find(_plain.begin(), _plain.end(), (uint8_t)'\n');
            if (it != _plain.end()) {
                line.assign(_plain.begin(), it);
                _plain.erase(_plain.begin(), it + 1);
                return true;
            }
            if (_plain.size() > 65536 || !Fill()) return false;
        }
    }
private:
    bool _timedOut = false;
    SOCKET _s = INVALID_SOCKET;
    CredHandle _cred{}; CtxtHandle _ctx{};
    bool _haveCred = false, _haveCtx = false;
    SecPkgContext_StreamSizes _sizes{};
    Bytes _in, _plain;
};

// Keeps one ready TLS connection per tunnel host, refreshed every 40 s.
class Pool {
public:
    explicit Pool(std::function<void(const std::wstring&)> log) : _log(log) {}
    void Start(std::vector<std::wstring> hosts) {
        _t = std::thread([this, hosts] {
            std::map<std::wstring, bool> lastOk;
            while (!_stop) {
                bool allOk = true;
                for (auto& h : hosts) {
                    if (_stop) break;
                    auto c = std::make_unique<Conn>();
                    std::wstring err;
                    ULONGLONG t0 = GetTickCount64();
                    bool ok = c->Connect(h, err);
                    allOk = allOk && ok;
                    // log the first result and every change (e.g. network came up after boot)
                    if (_log && (!_logged[h] || lastOk[h] != ok)) {
                        _logged[h] = true; lastOk[h] = ok;
                        _log(L"pre-connect " + h + (ok ? L" ok in " : L" failed: " + err + L" after ") + std::to_wstring(GetTickCount64() - t0) + L" ms");
                    }
                    if (ok) { std::lock_guard<std::mutex> l(_mu); _ready[h] = std::move(c); }
                }
                online = allOk;
                // refresh every 40 s; while the network is down (e.g. right after boot) retry every 3 s
                for (int i = 0; i < (allOk ? 400 : 30) && !_stop; i++) Sleep(100);
            }
        });
    }
    std::unique_ptr<Conn> Take(const std::wstring& host) {
        std::lock_guard<std::mutex> l(_mu);
        auto it = _ready.find(host);
        if (it == _ready.end() || !it->second) return nullptr;
        auto c = std::move(it->second);
        _ready.erase(it);
        if (GetTickCount64() - c->connectedAt > 55000) return nullptr; // probably closed by the server
        return c;
    }
    void Stop() { _stop = true; if (_t.joinable()) _t.join(); }
    ~Pool() { Stop(); }
    std::atomic<bool> online{ false };
private:
    std::thread _t;
    std::atomic<bool> _stop{ false };
    std::mutex _mu;
    std::map<std::wstring, std::unique_ptr<Conn>> _ready;
    std::map<std::wstring, bool> _logged;
    std::function<void(const std::wstring&)> _log;
};

// Simple HTTPS request (HTTP/1.0, so no chunked encoding) over the IPv4-first TLS client.
// Returns the HTTP status, 0 on network error.
inline int HttpsRequest(const char* method, const std::wstring& host, const std::string& path, const std::string& body, std::string& resp) {
    resp.clear();
    Conn c;
    std::wstring err;
    if (!c.Connect(host, err)) return 0;
    std::string req = std::string(method) + " " + path + " HTTP/1.0\r\nHost: " + ToUtf8(host) +
                      "\r\nUser-Agent: KeyLink/1.0\r\nContent-Length: " + std::to_string(body.size()) + "\r\nConnection: close\r\n\r\n" + body;
    if (!c.SendAll((const uint8_t*)req.data(), req.size())) return 0;
    std::string hdr;
    if (!c.ReadHeaders(hdr)) return 0;
    int status = 0;
    size_t sp = hdr.find(' ');
    if (sp != std::string::npos) status = atoi(hdr.c_str() + sp + 1);
    Bytes b = c.ReadAll();
    resp.assign(b.begin(), b.end());
    return status;
}

// ntfy.sh topic helpers (link / remote unlock transport).
inline bool NtfyPublish(const std::wstring& topic, const std::string& text) {
    std::string r;
    return HttpsRequest("POST", L"ntfy.sh", "/" + ToUtf8(topic), text, r) == 200;
}
// Messages published to `topic` since `since` (unix seconds).
inline bool NtfyPoll(const std::wstring& topic, long long since, std::vector<std::string>& messages) {
    std::string resp;
    if (HttpsRequest("GET", L"ntfy.sh", "/" + ToUtf8(topic) + "/json?poll=1&since=" + std::to_string(since), "", resp) != 200) return false;
    size_t p = 0;
    while ((p = resp.find("\"event\":\"message\"", p)) != std::string::npos) {
        size_t m = resp.find("\"message\":\"", p);
        if (m == std::string::npos) break;
        m += 11;
        size_t e = resp.find('"', m);
        if (e == std::string::npos) break;
        messages.push_back(resp.substr(m, e - m));
        p = e;
    }
    return true;
}

// Waits for messages on an ntfy.sh topic over one long-lived streaming connection (no polling,
// so no rate limits). onMessage returns true to stop. Reconnects if the stream drops.
// Returns false only on stop/deadline; `offline` is set while the server cannot be reached.
inline bool NtfyWait(const std::wstring& topic, long long since, ULONGLONG deadline, std::atomic<bool>* stop,
                     std::function<bool(const std::string&)> onMessage, std::function<void(bool offline)> onState) {
    while (!(stop && *stop) && GetTickCount64() < deadline) {
        Conn c;
        std::wstring err;
        if (!c.Connect(L"ntfy.sh", err, 1000)) { if (onState) onState(true); for (int i = 0; i < 30 && !(stop && *stop); i++) Sleep(100); continue; }
        std::string req = "GET /" + ToUtf8(topic) + "/json?since=" + std::to_string(since) +
                          " HTTP/1.0\r\nHost: ntfy.sh\r\nUser-Agent: KeyLink/1.0\r\n\r\n";
        if (!c.SendAll((const uint8_t*)req.data(), req.size())) continue;
        if (onState) onState(false);
        std::string line;
        bool headersDone = false;
        while (!(stop && *stop) && GetTickCount64() < deadline) {
            if (!c.ReadLine(line)) { if (c.TimedOut()) continue; break; } // timeout = check stop flag; else reconnect
            if (!headersDone) { if (line == "\r" || line.empty()) headersDone = true; continue; }
            if (line.find("\"event\":\"message\"") == std::string::npos) continue;
            size_t m = line.find("\"message\":\"");
            if (m == std::string::npos) continue;
            m += 11;
            size_t e = line.find('"', m);
            if (e == std::string::npos) continue;
            since = (long long)time(nullptr) - 2;
            if (onMessage(line.substr(m, e - m))) return true;
        }
    }
    return false;
}

inline std::string B64Std(const Bytes& d) {
    std::string s = B64UrlEncode(d);
    for (auto& c : s) { if (c == '-') c = '+'; else if (c == '_') c = '/'; }
    while (s.size() % 4) s += '=';
    return s;
}

class WebSocket {
public:
    explicit WebSocket(Pool* pool = nullptr) : _pool(pool) {}
    bool Connect(const std::wstring& host, const std::wstring& path, std::wstring& err) {
        if (_pool) {
            _c = _pool->Take(host);
            if (_c) {
                reused = true;
                if (Upgrade(host, path, err)) return true;
                if (_answered) return false;   // server replied (e.g. unknown tunnel): retrying won't help
                reused = false;                // pooled connection was dead: open a fresh one
            }
        }
        for (int attempt = 0; attempt < 2; attempt++) {
            _c = std::make_unique<Conn>();
            if (_c->Connect(host, err) && Upgrade(host, path, err)) return true;
            if (_answered) return false;
        }
        return false;
    }
    bool Send(const Bytes& d) {
        Bytes f{ 0x82 };
        size_t n = d.size();
        if (n < 126) f.push_back(0x80 | (uint8_t)n);
        else if (n < 65536) { f.push_back(0x80 | 126); f.push_back((uint8_t)(n >> 8)); f.push_back((uint8_t)n); }
        else { f.push_back(0x80 | 127); for (int k = 7; k >= 0; k--) f.push_back((uint8_t)((uint64_t)n >> (8 * k))); }
        Bytes mask = RandomBytes(4);
        f.insert(f.end(), mask.begin(), mask.end());
        for (size_t i = 0; i < n; i++) f.push_back(d[i] ^ mask[i & 3]);
        return _c && _c->SendAll(f.data(), f.size());
    }
    bool Receive(Bytes& out) {
        out.clear();
        for (;;) {
            uint8_t h[2];
            if (!_c || !_c->Read(h, 2)) return false;
            bool fin = (h[0] & 0x80) != 0;
            int op = h[0] & 0x0F;
            uint64_t len = h[1] & 0x7F;
            if (len == 126) { uint8_t e[2]; if (!_c->Read(e, 2)) return false; len = (e[0] << 8) | e[1]; }
            else if (len == 127) { uint8_t e[8]; if (!_c->Read(e, 8)) return false; len = 0; for (int k = 0; k < 8; k++) len = (len << 8) | e[k]; }
            uint8_t mk[4] = {};
            if (h[1] & 0x80) { if (!_c->Read(mk, 4)) return false; }
            if (len > (1u << 20)) return false;
            Bytes p((size_t)len);
            if (len && !_c->Read(p.data(), (size_t)len)) return false;
            if (h[1] & 0x80) for (size_t i = 0; i < p.size(); i++) p[i] ^= mk[i & 3];
            if (op == 0x8) return false;                       // close
            if (op == 0x9) { SendControl(0xA, p); continue; }  // ping -> pong
            if (op == 0xA) continue;                           // pong
            out.insert(out.end(), p.begin(), p.end());
            if (fin) return true;
        }
    }
    void Close() { if (_c) { SendControl(0x8, {}); _c->Close(); _c.reset(); } }
    ~WebSocket() { if (_c) _c->Close(); }
    bool reused = false;
private:
    bool Upgrade(const std::wstring& host, const std::wstring& path, std::wstring& err) {
        std::string req = "GET " + ToUtf8(path) + " HTTP/1.1\r\nHost: " + ToUtf8(host) +
            "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: " + B64Std(RandomBytes(16)) +
            "\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: fido.cable\r\nUser-Agent: KeyLink/1.0\r\n\r\n";
        std::string resp;
        _answered = false;
        if (!_c->SendAll((const uint8_t*)req.data(), req.size()) || !_c->ReadHeaders(resp)) { err = L"Tunnel upgrade failed"; return false; }
        _answered = true;
        if (resp.compare(0, 12, "HTTP/1.1 101") != 0) {
            err = L"Tunnel server refused (" + ToWide(resp.substr(0, std::min<size_t>(resp.find("\r\n"), 40))) + L")";
            return false;
        }
        return true;
    }
    void SendControl(int op, const Bytes& p) {
        Bytes f{ (uint8_t)(0x80 | op), (uint8_t)(0x80 | (p.size() & 0x7F)) };
        Bytes mask = RandomBytes(4);
        f.insert(f.end(), mask.begin(), mask.end());
        for (size_t i = 0; i < p.size(); i++) f.push_back(p[i] ^ mask[i & 3]);
        if (_c) _c->SendAll(f.data(), f.size());
    }
    Pool* _pool;
    bool _answered = false;
    std::unique_ptr<Conn> _c;
};

} // namespace tls
using tls::NtfyPoll;
