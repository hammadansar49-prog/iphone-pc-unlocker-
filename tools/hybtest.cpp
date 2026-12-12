// Self-tests for the hybrid transport crypto pieces.
#include "../src/hybrid.h"
#include "../src/qrcode.h"
#include <cstdio>

static int fails = 0;
static void Check(const char* name, bool ok) { printf("%-40s %s\n", name, ok ? "OK" : "FAIL"); if (!ok) fails++; }

int main() {
    winrt::init_apartment();
    // RFC 5869 test case 1
    Bytes ikm(22, 0x0b), salt, info, okm;
    FromHex("000102030405060708090a0b0c", salt);
    FromHex("f0f1f2f3f4f5f6f7f8f9", info);
    okm = hyb::Hkdf(ikm, salt, info, 42);
    Check("HKDF RFC5869 #1", ToHex(okm) == "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865");

    // AES-GCM round trip + tamper detection
    Bytes key = RandomBytes(32), nonce(12, 0), pt = { 1, 2, 3, 4, 5 }, ct, back;
    bool enc = hyb::AesGcm(true, key, nonce, { 9 }, pt, ct);
    bool dec = hyb::AesGcm(false, key, nonce, { 9 }, ct, back);
    Check("AES-GCM round trip", enc && dec && back == pt);
    ct[0] ^= 1;
    Check("AES-GCM rejects tampering", !hyb::AesGcm(false, key, nonce, { 9 }, ct, back));
    // AES-GCM NIST test (key=0, iv=0, empty pt): tag 530f8afbc74536b9a963b4f1c4cb738b
    Bytes z32(32, 0), tagOnly;
    hyb::AesGcm(true, z32, Bytes(12, 0), {}, {}, tagOnly);
    Check("AES-256-GCM known tag", ToHex(tagOnly) == "530f8afbc74536b9a963b4f1c4cb738b");

    // ECDH agreement
    hyb::EcKey a, b;
    Bytes s1, s2;
    bool ka = a.Generate() && b.Generate();
    Check("ECDH shared secret matches", ka && a.Ecdh(b.Uncompressed(), s1) && b.Ecdh(a.Uncompressed(), s2) && s1 == s2 && s1.size() == 32);

    // Noise: two sides with the same inputs agree on traffic keys
    hyb::Noise n1, n2;
    n1.Init("Noise_KNpsk0_P256_AESGCM_SHA256"); n2.Init("Noise_KNpsk0_P256_AESGCM_SHA256");
    n1.MixKeyAndHash({ 7 }); n2.MixKeyAndHash({ 7 });
    Bytes c0 = n1.EncryptAndHash({}), p0;
    Check("Noise encrypt/decrypt", n2.DecryptAndHash(c0, p0) && p0.empty());

    // Crypter round trip (both directions use the same key in this test)
    hyb::Crypter w, r;
    w.wk = r.rk = RandomBytes(32);
    Bytes m1 = { 1, 0xA0 }, out;
    Check("Crypter msg 0", r.Decrypt(w.Encrypt(m1), out) && out == m1);
    Check("Crypter msg 1", r.Decrypt(w.Encrypt(m1), out) && out == m1);

    // digit encoding: 7 bytes -> 17 digits, partial 1 byte -> 3 digits
    Check("DigitEncode 7 bytes", hyb::DigitEncode(Bytes(7, 0xFF)) == "72057594037927935");
    Check("DigitEncode 1 byte", hyb::DigitEncode(Bytes{ 0x05 }) == "005");

    // QR payload size / version
    std::string q = hyb::BuildQr(a, RandomBytes(16), "ga");
    qr::Code code = qr::encode(q);
    printf("QR length %zu chars -> %d modules\n", q.size(), code.size);
    Check("QR fits version <= 7", code.size <= 45);

    printf("Bluetooth available: %s\n", hyb::BluetoothAvailable() ? "yes" : "no");
    printf(fails ? "\n%d FAILED\n" : "\nALL PASSED\n", fails);
    return fails;
}
