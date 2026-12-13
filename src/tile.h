// Animated KeyLink sign-in tile: the QR code on white in the middle, with a ring around it
// that slowly turns, styled after the chosen lock screen design. Rendered with GDI+ into a
// 192x192 DIB that the credential provider hands to LogonUI (SetFieldBitmap) ~12 times a second.
#pragma once
#include <windows.h>
#include <objidl.h>
#include <gdiplus.h>
#include <cmath>
#include "qrcode.h"

#pragma comment(lib, "gdiplus.lib")

namespace tile {
using namespace Gdiplus;

static const int W = 192;

struct Style { ARGB bg, accent; };
inline Style StyleFor(int theme) {
    switch (theme) {
    case 1: return { 0xFF0A1A33, 0xFF9CC3FF };  // Blueprint
    case 2: return { 0xFF14110C, 0xFFC9A15A };  // Brass Dial
    case 3: return { 0xFF1C1A17, 0xFFB5482C };  // Paper (ink seal)
    default: return { 0xFF0B0E12, 0xFFD9A441 }; // Graphite Vault
    }
}
inline Color Alpha(ARGB c, BYTE a) { return Color(a, (BYTE)(c >> 16), (BYTE)(c >> 8), (BYTE)c); }

inline void Ticks(Graphics& g, ARGB c, int count, REAL r1, REAL rMinor, REAL rMajor, int majorEvery, REAL rotDeg, BYTE aMinor, BYTE aMajor, REAL wMinor, REAL wMajor) {
    const REAL PI = 3.14159265f, cx = W / 2.0f, cy = W / 2.0f;
    for (int i = 0; i < count; i++) {
        bool major = i % majorEvery == 0;
        REAL a = (rotDeg + i * 360.0f / count) * PI / 180;
        REAL r2 = major ? rMajor : rMinor;
        Pen p(Alpha(c, major ? aMajor : aMinor), major ? wMajor : wMinor);
        g.DrawLine(&p, cx + r1 * cosf(a), cy + r1 * sinf(a), cx + r2 * cosf(a), cy + r2 * sinf(a));
    }
}

// angle: seconds-based rotation in degrees (grows over time)
inline HBITMAP Render(const qr::Code& code, int theme, REAL angle) {
    BITMAPINFO bi{};
    bi.bmiHeader.biSize = sizeof(bi.bmiHeader);
    bi.bmiHeader.biWidth = W; bi.bmiHeader.biHeight = -W;
    bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 32; bi.bmiHeader.biCompression = BI_RGB;
    void* bits = nullptr;
    HBITMAP bmp = CreateDIBSection(nullptr, &bi, DIB_RGB_COLORS, &bits, nullptr, 0);
    if (!bmp) return nullptr;
    {
        Bitmap canvas(W, W, W * 4, PixelFormat32bppARGB, (BYTE*)bits);
        Graphics g(&canvas);
        g.SetSmoothingMode(SmoothingModeAntiAlias);
        Style s = StyleFor(theme);
        SolidBrush bg(Color(s.bg)); g.FillRectangle(&bg, 0, 0, W, W);
        const REAL c = W / 2.0f;

        switch (theme) {
        case 1: { // Blueprint: dashed orbit turning, a bright dot circling, fixed crosshair marks
            Pen dash(Alpha(s.accent, 150), 1.5f);
            REAL pat[] = { 3, 4 }; dash.SetDashPattern(pat, 2);
            GraphicsState st = g.Save();
            g.TranslateTransform(c, c); g.RotateTransform(angle); g.TranslateTransform(-c, -c);
            g.DrawEllipse(&dash, c - 88, c - 88, 176.0f, 176.0f);
            g.Restore(st);
            Pen thin(Alpha(s.accent, 60), 1);
            g.DrawEllipse(&thin, c - 80, c - 80, 160.0f, 160.0f);
            Pen mark(Alpha(s.accent, 200), 1.5f);
            for (int k = 0; k < 4; k++) {
                REAL a = k * 1.5707963f;
                g.DrawLine(&mark, c + 82 * cosf(a), c + 82 * sinf(a), c + 94 * cosf(a), c + 94 * sinf(a));
            }
            REAL a = angle * 3 * 3.14159265f / 180;
            SolidBrush glow(Alpha(s.accent, 70)); g.FillEllipse(&glow, c + 88 * cosf(a) - 6, c + 88 * sinf(a) - 6, 12.0f, 12.0f);
            SolidBrush dot(Alpha(s.accent, 255)); g.FillEllipse(&dot, c + 88 * cosf(a) - 3, c + 88 * sinf(a) - 3, 6.0f, 6.0f);
            break;
        }
        case 2: { // Brass Dial: a combination dial turning slowly back and forth, fixed pointer
            REAL turn = 40 * sinf(angle * 3.14159265f / 180 * 0.6f);
            Ticks(g, s.accent, 100, 80, 85, 92, 10, -90 + turn, 110, 240, 1.0f, 2.2f);
            Pen ring(Alpha(s.accent, 130), 1.5f);
            g.DrawEllipse(&ring, c - 94, c - 94, 188.0f, 188.0f);
            SolidBrush ptr(Alpha(s.accent, 255));
            PointF tri[] = { {c - 5, 1}, {c + 5, 1}, {c, 9} };
            g.FillPolygon(&ptr, tri, 3);
            break;
        }
        case 3: { // Paper: an ink seal — two dashed rings turning in opposite directions
            for (int k = 0; k < 2; k++) {
                Pen p(Alpha(s.accent, k ? 150 : 230), k ? 1.2f : 2.0f);
                REAL pat[] = { k ? 2.0f : 6.0f, k ? 3.0f : 3.0f }; p.SetDashPattern(pat, 2);
                REAL r = k ? 84.0f : 91.0f;
                GraphicsState st = g.Save();
                g.TranslateTransform(c, c); g.RotateTransform(k ? -angle * 1.5f : angle); g.TranslateTransform(-c, -c);
                g.DrawEllipse(&p, c - r, c - r, 2 * r, 2 * r);
                g.Restore(st);
            }
            break;
        }
        default: { // Graphite Vault: watch-like tick ring turning, with a light sweep
            Pen ring(Alpha(s.accent, 70), 1);
            g.DrawEllipse(&ring, c - 92, c - 92, 184.0f, 184.0f);
            Ticks(g, s.accent, 60, 82, 87, 91, 5, angle, 100, 230, 1.2f, 2.0f);
            Pen sweep(Alpha(s.accent, 255), 2.4f);
            sweep.SetStartCap(LineCapRound); sweep.SetEndCap(LineCapRound);
            g.DrawArc(&sweep, c - 92, c - 92, 184.0f, 184.0f, angle * 4, 46);
            Pen sweep2(Alpha(s.accent, 90), 2.4f);
            g.DrawArc(&sweep2, c - 92, c - 92, 184.0f, 184.0f, angle * 4 - 30, 30);
            break;
        }
        }

        // QR on white in the middle (4 px modules, quiet zone 2); drawn over the ring
        if (code.size > 0) {
            int px = code.size <= 33 ? 4 : 3, total = code.size + 4, side = total * px;
            REAL o = (W - side) / 2.0f;
            SolidBrush white(Color(255, 255, 255, 255));
            GraphicsPath rr; REAL r = 7, d = 2 * r;
            rr.AddArc(o - 2, o - 2, d, d, 180, 90); rr.AddArc(o + side + 2 - d, o - 2, d, d, 270, 90);
            rr.AddArc(o + side + 2 - d, o + side + 2 - d, d, d, 0, 90); rr.AddArc(o - 2, o + side + 2 - d, d, d, 90, 90);
            rr.CloseFigure();
            g.FillPath(&white, &rr);
            g.SetSmoothingMode(SmoothingModeNone);
            SolidBrush black(Color(255, 0, 0, 0));
            for (int y = 0; y < code.size; y++)
                for (int x = 0; x < code.size; x++)
                    if (code.get(x, y)) g.FillRectangle(&black, (INT)o + (x + 2) * px, (INT)o + (y + 2) * px, px, px);
        }
    }
    return bmp;
}

} // namespace tile
