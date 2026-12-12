// Minimal QR Code encoder (byte mode, ECC level M, versions 1-40).
// Algorithm follows ISO/IEC 18004. Fixed mask 0 (valid per spec).
#pragma once
#include <vector>
#include <string>
#include <cstdint>
#include <stdexcept>
#include <algorithm>
#include <cstdlib>

namespace qr {

static const int8_t ECC_PER_BLOCK_M[41] = {-1,10,16,26,18,24,16,18,22,22,26,30,22,22,24,24,28,28,26,26,26,26,28,28,28,28,28,28,28,28,28,28,28,28,28,28,28,28,28,28,28};
static const int8_t NUM_BLOCKS_M[41]    = {-1,1,1,1,2,2,4,4,4,5,5,5,8,9,9,10,10,11,13,14,16,17,17,18,20,21,23,25,26,28,29,31,33,35,37,38,40,43,45,47,49};

struct Code {
    int size = 0;
    std::vector<std::vector<bool>> mod;   // [y][x] true = dark
    std::vector<std::vector<bool>> func;
    bool get(int x, int y) const { return mod[y][x]; }
};

inline int rawModules(int ver) {
    int r = (16 * ver + 128) * ver + 64;
    if (ver >= 2) {
        int na = ver / 7 + 2;
        r -= (25 * na - 10) * na - 55;
        if (ver >= 7) r -= 36;
    }
    return r;
}
inline int dataCodewords(int ver) {
    return rawModules(ver) / 8 - ECC_PER_BLOCK_M[ver] * NUM_BLOCKS_M[ver];
}

inline uint8_t gfMul(uint8_t x, uint8_t y) {
    int z = 0;
    for (int i = 7; i >= 0; i--) {
        z = (z << 1) ^ ((z >> 7) * 0x11D);
        z ^= ((y >> i) & 1) * x;
    }
    return (uint8_t)z;
}

inline std::vector<uint8_t> rsDivisor(int deg) {
    std::vector<uint8_t> r(deg, 0);
    r[deg - 1] = 1;
    uint8_t root = 1;
    for (int i = 0; i < deg; i++) {
        for (int j = 0; j < deg; j++) {
            r[j] = gfMul(r[j], root);
            if (j + 1 < deg) r[j] ^= r[j + 1];
        }
        root = gfMul(root, 0x02);
    }
    return r;
}

inline std::vector<uint8_t> rsRemainder(const std::vector<uint8_t>& data, const std::vector<uint8_t>& div) {
    std::vector<uint8_t> r(div.size(), 0);
    for (uint8_t b : data) {
        uint8_t f = b ^ r[0];
        r.erase(r.begin());
        r.push_back(0);
        for (size_t i = 0; i < r.size(); i++) r[i] ^= gfMul(div[i], f);
    }
    return r;
}

inline void setF(Code& c, int x, int y, bool dark) { c.mod[y][x] = dark; c.func[y][x] = true; }

inline void drawFinder(Code& c, int x, int y) {
    for (int dy = -4; dy <= 4; dy++)
        for (int dx = -4; dx <= 4; dx++) {
            int d = std::max(std::abs(dx), std::abs(dy));
            int xx = x + dx, yy = y + dy;
            if (xx >= 0 && xx < c.size && yy >= 0 && yy < c.size) setF(c, xx, yy, d != 2 && d != 4);
        }
}
inline void drawAlign(Code& c, int x, int y) {
    for (int dy = -2; dy <= 2; dy++)
        for (int dx = -2; dx <= 2; dx++)
            setF(c, x + dx, y + dy, std::max(std::abs(dx), std::abs(dy)) != 1);
}

inline void drawFormat(Code& c, int mask) {
    int data = (0 /*M*/ << 3) | mask;
    int rem = data;
    for (int i = 0; i < 10; i++) rem = (rem << 1) ^ ((rem >> 9) * 0x537);
    int bits = ((data << 10) | rem) ^ 0x5412;
    auto bit = [&](int i) { return ((bits >> i) & 1) != 0; };
    for (int i = 0; i <= 5; i++) setF(c, 8, i, bit(i));
    setF(c, 8, 7, bit(6));
    setF(c, 8, 8, bit(7));
    setF(c, 7, 8, bit(8));
    for (int i = 9; i < 15; i++) setF(c, 14 - i, 8, bit(i));
    for (int i = 0; i < 8; i++) setF(c, c.size - 1 - i, 8, bit(i));
    for (int i = 8; i < 15; i++) setF(c, 8, c.size - 15 + i, bit(i));
    setF(c, 8, c.size - 8, true);
}

inline Code encode(const std::string& text) {
    std::vector<uint8_t> bytes(text.begin(), text.end());
    int ver = 1;
    for (;; ver++) {
        if (ver > 40) throw std::runtime_error("QR data too long");
        int ccBits = ver <= 9 ? 8 : 16;
        if (4 + ccBits + (int)bytes.size() * 8 <= dataCodewords(ver) * 8) break;
    }
    int ccBits = ver <= 9 ? 8 : 16;
    int cap = dataCodewords(ver) * 8;

    std::vector<bool> bb;
    auto app = [&](uint32_t v, int n) { for (int i = n - 1; i >= 0; i--) bb.push_back(((v >> i) & 1) != 0); };
    app(4, 4);
    app((uint32_t)bytes.size(), ccBits);
    for (uint8_t b : bytes) app(b, 8);
    app(0, std::min(4, cap - (int)bb.size()));
    app(0, (8 - (int)bb.size() % 8) % 8);
    for (uint8_t pad = 0xEC; (int)bb.size() < cap; pad ^= 0xEC ^ 0x11) app(pad, 8);

    std::vector<uint8_t> data(bb.size() / 8, 0);
    for (size_t i = 0; i < bb.size(); i++) if (bb[i]) data[i >> 3] |= 1 << (7 - (i & 7));

    // ECC + interleave
    int nb = NUM_BLOCKS_M[ver], eccLen = ECC_PER_BLOCK_M[ver];
    int raw = rawModules(ver) / 8;
    int numShort = nb - raw % nb;
    int shortLen = raw / nb;
    auto div = rsDivisor(eccLen);
    std::vector<std::vector<uint8_t>> blocks;
    for (int i = 0, k = 0; i < nb; i++) {
        int len = shortLen - eccLen + (i < numShort ? 0 : 1);
        std::vector<uint8_t> dat(data.begin() + k, data.begin() + k + len);
        k += len;
        auto ecc = rsRemainder(dat, div);
        if (i < numShort) dat.push_back(0);
        dat.insert(dat.end(), ecc.begin(), ecc.end());
        blocks.push_back(dat);
    }
    std::vector<uint8_t> all;
    for (size_t i = 0; i < blocks[0].size(); i++)
        for (int j = 0; j < nb; j++)
            if (i != (size_t)(shortLen - eccLen) || j >= numShort) all.push_back(blocks[j][i]);

    Code c;
    c.size = ver * 4 + 17;
    c.mod.assign(c.size, std::vector<bool>(c.size, false));
    c.func.assign(c.size, std::vector<bool>(c.size, false));

    for (int i = 0; i < c.size; i++) { setF(c, 6, i, i % 2 == 0); setF(c, i, 6, i % 2 == 0); }
    drawFinder(c, 3, 3);
    drawFinder(c, c.size - 4, 3);
    drawFinder(c, 3, c.size - 4);
    if (ver >= 2) {
        int na = ver / 7 + 2;
        int step = (ver * 8 + na * 3 + 5) / (na * 4 - 4) * 2;
        std::vector<int> pos(na);
        pos[0] = 6;
        for (int i = na - 1, p = c.size - 7; i >= 1; i--, p -= step) pos[i] = p;
        for (int i = 0; i < na; i++)
            for (int j = 0; j < na; j++)
                if (!((i == 0 && j == 0) || (i == 0 && j == na - 1) || (i == na - 1 && j == 0)))
                    drawAlign(c, pos[i], pos[j]);
    }
    drawFormat(c, 0); // reserve
    if (ver >= 7) {
        int rem = ver;
        for (int i = 0; i < 12; i++) rem = (rem << 1) ^ ((rem >> 11) * 0x1F25);
        long bits = ((long)ver << 12) | rem;
        for (int i = 0; i < 18; i++) {
            bool b = ((bits >> i) & 1) != 0;
            int a = c.size - 11 + i % 3, bq = i / 3;
            setF(c, a, bq, b);
            setF(c, bq, a, b);
        }
    }

    // codewords
    size_t i = 0;
    for (int right = c.size - 1; right >= 1; right -= 2) {
        if (right == 6) right = 5;
        for (int vert = 0; vert < c.size; vert++)
            for (int j = 0; j < 2; j++) {
                int x = right - j;
                bool up = ((right + 1) & 2) == 0;
                int y = up ? c.size - 1 - vert : vert;
                if (!c.func[y][x] && i < all.size() * 8) {
                    c.mod[y][x] = ((all[i >> 3] >> (7 - (i & 7))) & 1) != 0;
                    i++;
                }
            }
    }
    // mask 0
    for (int y = 0; y < c.size; y++)
        for (int x = 0; x < c.size; x++)
            if (!c.func[y][x] && (x + y) % 2 == 0) c.mod[y][x] = !c.mod[y][x];
    drawFormat(c, 0);
    return c;
}

} // namespace qr
