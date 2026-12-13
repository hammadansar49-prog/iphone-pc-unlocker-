// Contact sheet of the animated sign-in tile: 4 designs x 3 moments -> out\preview\tiles.png
#define NOMINMAX
#include <windows.h>
#include <algorithm>
using std::min; using std::max;
#include "../src/tile.h"
#include <string>
#include <cstdio>
int main() {
    Gdiplus::GdiplusStartupInput in; ULONG_PTR tok;
    Gdiplus::GdiplusStartup(&tok, &in, nullptr);
    {
        qr::Code code = qr::encode("FIDO:/1234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890");
        const int cols = 3, rows = 4, pad = 12, S = tile::W;
        Gdiplus::Bitmap sheet(cols * (S + pad) + pad, rows * (S + pad) + pad, PixelFormat32bppARGB);
        Gdiplus::Graphics g(&sheet);
        g.Clear(Gdiplus::Color(255, 40, 44, 52));
        const float moments[cols] = { 0.0f, 60.0f, 150.0f }; // degrees of turn (0 s, ~3 s, ~8 s)
        for (int r = 0; r < rows; r++)
            for (int c = 0; c < cols; c++) {
                HBITMAP h = tile::Render(code, r, moments[c]);
                Gdiplus::Bitmap* b = Gdiplus::Bitmap::FromHBITMAP(h, nullptr);
                g.DrawImage(b, pad + c * (S + pad), pad + r * (S + pad));
                delete b; DeleteObject(h);
            }
        CLSID png; UINT n = 0, sz = 0;
        Gdiplus::GetImageEncodersSize(&n, &sz);
        std::string buf(sz, '\0'); auto* enc = (Gdiplus::ImageCodecInfo*)&buf[0];
        Gdiplus::GetImageEncoders(n, sz, enc);
        for (UINT i = 0; i < n; i++) if (wcscmp(enc[i].MimeType, L"image/png") == 0) png = enc[i].Clsid;
        CreateDirectoryW(L"out\\preview", nullptr);
        wprintf(sheet.Save(L"out\\preview\\tiles.png", &png, nullptr) == Gdiplus::Ok ? L"saved\n" : L"FAILED\n");
    }
    Gdiplus::GdiplusShutdown(tok);
    return 0;
}
