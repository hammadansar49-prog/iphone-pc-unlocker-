// Writes out\qrtest.bmp using the same QR encoder as KeyLink, for a scan test with a phone.
#include "../src/qrcode.h"
#include <cstdio>
int main(int argc, char** argv) {
    std::string text = argc > 1 ? argv[1] : "https://example.com/keylink-qr-test-1234567890abcdef";
    qr::Code c = qr::encode(text);
    const int px = 10, total = (c.size + 8) * px;
    int rowBytes = (total * 3 + 3) & ~3;
    FILE* f = fopen("out\\qrtest.bmp", "wb");
    if (!f) return 1;
    unsigned int fileSize = 54 + rowBytes * total;
    unsigned char h[54] = { 'B','M' };
    *(unsigned int*)&h[2] = fileSize; *(unsigned int*)&h[10] = 54; *(unsigned int*)&h[14] = 40;
    *(int*)&h[18] = total; *(int*)&h[22] = total; *(unsigned short*)&h[26] = 1; *(unsigned short*)&h[28] = 24;
    fwrite(h, 1, 54, f);
    std::vector<unsigned char> row(rowBytes);
    for (int y = total - 1; y >= 0; y--) {
        for (int x = 0; x < total; x++) {
            int mx = x / px - 4, my = y / px - 4;
            bool d = mx >= 0 && my >= 0 && mx < c.size && my < c.size && c.get(mx, my);
            unsigned char v = d ? 0 : 255;
            row[x * 3] = row[x * 3 + 1] = row[x * 3 + 2] = v;
        }
        fwrite(row.data(), 1, rowBytes, f);
    }
    fclose(f);
    printf("version size %d\n", c.size);
    return 0;
}
