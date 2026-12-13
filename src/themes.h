// Lock screen background themes (the 4 designs from the KeyLink design canvas), drawn with GDI+.
// Designed on a 1440x810 grid and scaled to any size. Windows draws the sign-in tile, name,
// status text and links on top, centred, in white — each theme keeps that area dark and clear.
#pragma once
#include <windows.h>
#include <objidl.h>
#include <gdiplus.h>
#include <cmath>
#include <string>

namespace theme {
using namespace Gdiplus;

static const int COUNT = 4;
static const wchar_t* NAMES[COUNT] = { L"Graphite Vault", L"Blueprint", L"Brass Dial", L"Paper" };
static const wchar_t* BLURBS[COUNT] = {
    L"Dark graphite with brass vault rings",
    L"Engineering drawing on deep blue",
    L"Combination-lock dial in brass",
    L"Warm paper with an ink seal" };

inline Color A(BYTE a, COLORREF c) { return Color(a, GetRValue(c), GetGValue(c), GetBValue(c)); }

inline void Text(Graphics& g, const wchar_t* s, REAL x, REAL y, REAL size, int style, const Color& c, const wchar_t* family = L"Segoe UI") {
    FontFamily ff(family);
    Font f(ff.IsAvailable() ? &ff : FontFamily::GenericSansSerif(), size, style, UnitPixel);
    SolidBrush b(c);
    g.DrawString(s, -1, &f, PointF(x, y), &b);
}
inline void Grid(Graphics& g, REAL step, const Color& c, REAL w, REAL h) {
    Pen p(c, 1);
    for (REAL x = 0; x <= w; x += step) g.DrawLine(&p, x, 0.0f, x, h);
    for (REAL y = 0; y <= h; y += step) g.DrawLine(&p, 0.0f, y, w, y);
}
inline void Ring(Graphics& g, REAL cx, REAL cy, REAL r, const Color& c, REAL width = 1) {
    Pen p(c, width);
    g.DrawEllipse(&p, cx - r, cy - r, 2 * r, 2 * r);
}
inline void KeyMark(Graphics& g, REAL x, REAL y, REAL s, const Color& c) {
    Pen p(c, 2.4f * s); p.SetStartCap(LineCapRound); p.SetEndCap(LineCapRound);
    g.DrawEllipse(&p, x + 4 * s, y + 8 * s, 12 * s, 12 * s);
    g.DrawLine(&p, x + 16 * s, y + 14 * s, x + 25 * s, y + 14 * s);
    g.DrawLine(&p, x + 21 * s, y + 14 * s, x + 21 * s, y + 18 * s);
    g.DrawLine(&p, x + 25 * s, y + 14 * s, x + 25 * s, y + 17 * s);
}

// Draws theme `id` into a w x h area. Coordinates below are on the 1440x810 design grid.
inline void Draw(Graphics& g, int id, REAL w, REAL h) {
    g.SetSmoothingMode(SmoothingModeAntiAlias);
    g.SetTextRenderingHint(TextRenderingHintAntiAlias);
    GraphicsState st = g.Save();
    REAL s = w / 1440.0f;
    g.ScaleTransform(s, h / 810.0f / (h / 810.0f) * s);
    const REAL W = 1440, H = h / s, cx = 720, cy = 330 * (H / 810);
    const REAL PI = 3.14159265f;

    if (id == 0) { // Graphite Vault
        SolidBrush bg(Color(255, 0x0B, 0x0E, 0x12)); g.FillRectangle(&bg, 0.0f, 0.0f, W, H);
        Grid(g, 48, Color(9, 255, 255, 255), W, H);
        COLORREF brass = RGB(0xD9, 0xA4, 0x41);
        const REAL radii[] = { 190, 250, 330, 430, 560 }; const BYTE al[] = { 140, 72, 41, 23, 13 };
        for (int i = 0; i < 5; i++) Ring(g, cx, cy, radii[i], A(al[i], brass), i == 0 ? 1.5f : 1.0f);
        Pen tick(A(90, brass), 2);
        for (int i = 0; i < 60; i++) {
            REAL a = i * PI / 30, r2 = i % 5 == 0 ? 222.0f : 212.0f;
            g.DrawLine(&tick, cx + 202 * cosf(a), cy + 202 * sinf(a), cx + r2 * cosf(a), cy + r2 * sinf(a));
        }
        KeyMark(g, 56, 44, 1.0f, A(255, brass));
        Text(g, L"KEYLINK SECURE SIGN-IN", 92, 49, 15, FontStyleBold, Color(255, 0xE8, 0xEB, 0xEF));
    } else if (id == 1) { // Blueprint
        SolidBrush bg(Color(255, 0x0A, 0x1A, 0x33)); g.FillRectangle(&bg, 0.0f, 0.0f, W, H);
        COLORREF line = RGB(0x7F, 0xB2, 0xFF), ink = RGB(0x9C, 0xC3, 0xFF);
        Grid(g, 24, A(20, line), W, H);
        Grid(g, 120, A(41, line), W, H);
        Pen sk(A(140, ink), 1.4f);
        REAL by = H - 250; // padlock sketch, bottom left
        GraphicsPath sh; sh.AddLine(150.0f, by, 150.0f, by - 70); sh.AddArc(150.0f, by - 140, 140.0f, 140.0f, 180, 180); sh.AddLine(290.0f, by - 70, 290.0f, by);
        g.DrawPath(&sk, &sh);
        g.DrawRectangle(&sk, 120.0f, by, 200.0f, 150.0f);
        g.DrawEllipse(&sk, 204.0f, by + 46, 32.0f, 32.0f);
        g.DrawLine(&sk, 220.0f, by + 78, 220.0f, by + 112);
        g.DrawEllipse(&sk, 1194.0f, 144.0f, 92.0f, 92.0f); // key sketch, top right
        g.DrawEllipse(&sk, 1224.0f, 174.0f, 32.0f, 32.0f);
        g.DrawLine(&sk, 1286.0f, 190.0f, 1406.0f, 190.0f);
        g.DrawLine(&sk, 1380.0f, 190.0f, 1380.0f, 220.0f);
        g.DrawLine(&sk, 1406.0f, 190.0f, 1406.0f, 212.0f);
        Pen dash(A(90, ink), 1); REAL pat[] = { 4, 6 }; dash.SetDashPattern(pat, 2);
        g.DrawEllipse(&dash, cx - 168, cy - 168, 336.0f, 336.0f);
        g.DrawLine(&dash, cx, cy - 210, cx, cy + 210);
        g.DrawLine(&dash, cx - 210, cy, cx + 210, cy);
        Text(g, L"FIG. 1 — PADLOCK, SHACKLE RELEASE", 100, by + 166, 11, FontStyleRegular, A(255, ink), L"Consolas");
        Text(g, L"FIG. 2 — KEY, P-256", 1194, 118, 11, FontStyleRegular, A(255, ink), L"Consolas");
        Text(g, L"KEYLINK / SIGN-IN", 56, 44, 13, FontStyleRegular, A(255, ink), L"Consolas");
        Text(g, L"DWG NO. KL-01 · REV 1.0", 56, 64, 13, FontStyleRegular, A(255, ink), L"Consolas");
    } else if (id == 2) { // Brass Dial
        SolidBrush bg(Color(255, 0x07, 0x07, 0x07)); g.FillRectangle(&bg, 0.0f, 0.0f, W, H);
        COLORREF brass = RGB(0xC9, 0xA1, 0x5A);
        SolidBrush face(Color(255, 0x14, 0x11, 0x0C)); g.FillEllipse(&face, cx - 372, cy - 372, 744.0f, 744.0f);
        Ring(g, cx, cy, 372, A(128, brass), 2);
        Ring(g, cx, cy, 300, A(64, brass));
        Ring(g, cx, cy, 160, A(102, brass));
        FontFamily ff(L"Segoe UI"); Font f(&ff, 15, FontStyleBold, UnitPixel);
        SolidBrush nb(A(255, brass));
        StringFormat ctr; ctr.SetAlignment(StringAlignmentCenter); ctr.SetLineAlignment(StringAlignmentCenter);
        for (int i = 0; i < 100; i++) {
            REAL a = -PI / 2 + i * PI / 50; bool big = i % 10 == 0, mid = i % 5 == 0;
            REAL r2 = big ? 352.0f : mid ? 342.0f : 332.0f;
            Pen p(A(big ? 230 : 115, brass), big ? 2.4f : 1.2f);
            g.DrawLine(&p, cx + 318 * cosf(a), cy + 318 * sinf(a), cx + r2 * cosf(a), cy + r2 * sinf(a));
            if (big) { wchar_t n[8]; swprintf_s(n, L"%d", i); g.DrawString(n, -1, &f, PointF(cx + 290 * cosf(a), cy + 290 * sinf(a)), &ctr, &nb); }
        }
        Text(g, L"KEYLINK", 56, 50, 13, FontStyleBold, A(255, brass));
    } else { // Paper
        SolidBrush bg(Color(255, 0xF1, 0xED, 0xE4)); g.FillRectangle(&bg, 0.0f, 0.0f, W, H);
        Pen thin(Color(38, 0x1C, 0x1A, 0x17), 1);
        g.DrawLine(&thin, 0.0f, H - 170, W, H - 170);
        Pen vert(Color(20, 0x1C, 0x1A, 0x17), 1);
        g.DrawLine(&vert, 300.0f, 0.0f, 300.0f, H);
        g.DrawLine(&vert, 1140.0f, 0.0f, 1140.0f, H);
        // ink seal: Windows writes white text in the middle, so the middle stays dark
        SolidBrush ink(Color(255, 0x1C, 0x1A, 0x17)); g.FillEllipse(&ink, cx - 330, cy - 330, 660.0f, 660.0f);
        Ring(g, cx, cy, 342, Color(255, 0xB5, 0x48, 0x2C), 2);
        Ring(g, cx, cy, 150, Color(255, 0xB5, 0x48, 0x2C), 2);
        Text(g, L"KeyLink", 56, 44, 30, FontStyleBold, Color(255, 0x1C, 0x1A, 0x17), L"Georgia");
        Text(g, L"Your iPhone is the key.", 58, 86, 13, FontStyleRegular, Color(255, 0x5C, 0x56, 0x4C));
    }
    g.Restore(st);
}

// Renders a theme to a PNG file (e.g. 1920x1080). Returns true on success.
inline bool SavePng(int id, int w, int h, const std::wstring& path) {
    Bitmap bmp(w, h, PixelFormat32bppARGB);
    {
        Graphics g(&bmp);
        Draw(g, id, (REAL)w, (REAL)h);
    }
    UINT num = 0, size = 0;
    GetImageEncodersSize(&num, &size);
    if (!size) return false;
    std::string buf(size, '\0');
    auto* enc = (ImageCodecInfo*)&buf[0];
    GetImageEncoders(num, size, enc);
    for (UINT i = 0; i < num; i++)
        if (wcscmp(enc[i].MimeType, L"image/png") == 0)
            return bmp.Save(path.c_str(), &enc[i].Clsid, nullptr) == Ok;
    return false;
}

} // namespace theme
