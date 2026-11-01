// =============================================================================
//  ui_theme.h  -  shared premium "deep blue" theme for the control panel and
//  Media Guard. Colours + small GDI+ helpers (glow, gradient fill, logo mark).
//  Requires <gdiplus.h> to be included (with the NOMINMAX min/max shim) and the
//  including TU to compile with GDI+ available. All names Gdiplus-qualified.
// =============================================================================
#pragma once
#include <cmath>

// ---- premium deep-blue palette ----
// (navy variant used by Media Guard so it reads distinct from the panel)
static const Gdiplus::Color TH_NAVY    (255,  46,  78, 186);   // deeper indigo-navy accent
static const Gdiplus::Color TH_NAVY_HI (255,  78, 112, 220);
static const Gdiplus::Color TH_NAVY_DK (255,  26,  44, 120);
static const Gdiplus::Color TH_BG      (255,   6,  10,  20);   // near-black navy (top of bg gradient)
static const Gdiplus::Color TH_BG2     (255,  10,  17,  34);   // bottom of bg gradient
static const Gdiplus::Color TH_GLOWBG  ( 46,  54, 130, 255);   // soft radial glow behind header (a,r,g,b)
static const Gdiplus::Color TH_HEADER  (255,   9,  15,  28);
static const Gdiplus::Color TH_CARD    (255,  15,  25,  44);
static const Gdiplus::Color TH_CARD_HI (255,  28,  44,  74);   // card top highlight edge
static const Gdiplus::Color TH_CARD_BRD(255,  30,  47,  78);
static const Gdiplus::Color TH_ACCENT  (255,  56, 128, 255);   // #3880FF
static const Gdiplus::Color TH_ACCENT2 (255,  56, 196, 248);   // cyan end of accent gradient
static const Gdiplus::Color TH_ACC_HI  (255,  96, 160, 255);
static const Gdiplus::Color TH_ACC_DK  (255,  30,  86, 190);
static const Gdiplus::Color TH_CYAN    (255,  86, 206, 250);
static const Gdiplus::Color TH_TXT     (255, 234, 241, 252);
static const Gdiplus::Color TH_TXT_MUTE(255, 141, 162, 196);
static const Gdiplus::Color TH_GREEN   (255,  52, 211, 153);
static const Gdiplus::Color TH_AMBER   (255, 245, 185,  66);
static const Gdiplus::Color TH_RED     (255, 240,  82,  82);

namespace thui {

static void RRectPath(Gdiplus::GraphicsPath& p, Gdiplus::RectF r, float rad) {
    float d = rad * 2;
    if (d > r.Width)  d = r.Width;
    if (d > r.Height) d = r.Height;
    p.Reset();
    p.AddArc(r.X, r.Y, d, d, 180, 90);
    p.AddArc(r.GetRight() - d, r.Y, d, d, 270, 90);
    p.AddArc(r.GetRight() - d, r.GetBottom() - d, d, d, 0, 90);
    p.AddArc(r.X, r.GetBottom() - d, d, d, 90, 90);
    p.CloseFigure();
}
static void Stroke(Gdiplus::Graphics& g, Gdiplus::RectF r, float rad, const Gdiplus::Color& c, float w = 1.f) {
    Gdiplus::GraphicsPath p; RRectPath(p, r, rad); Gdiplus::Pen pen(c, w); g.DrawPath(&pen, &p);
}
// Soft glow: a few expanding, low-alpha rounded fills behind a shape.
static void Glow(Gdiplus::Graphics& g, Gdiplus::RectF r, float rad, const Gdiplus::Color& c, float spread = 10.f, int layers = 7) {
    for (int i = layers; i >= 1; --i) {
        float grow = spread * i / layers;
        BYTE a = (BYTE)(c.GetAlpha() / (float)(layers) * (float)(layers - i + 1) * 0.5f);
        Gdiplus::Color gc(a, c.GetR(), c.GetG(), c.GetB());
        Gdiplus::RectF rr(r.X - grow, r.Y - grow, r.Width + 2 * grow, r.Height + 2 * grow);
        Gdiplus::GraphicsPath p; RRectPath(p, rr, rad + grow);
        Gdiplus::SolidBrush b(gc); g.FillPath(&b, &p);
    }
}
// Vertical gradient rounded fill.
static void GradFill(Gdiplus::Graphics& g, Gdiplus::RectF r, float rad, const Gdiplus::Color& top, const Gdiplus::Color& bot) {
    Gdiplus::GraphicsPath p; RRectPath(p, r, rad);
    Gdiplus::LinearGradientBrush br(Gdiplus::PointF(r.X, r.Y - 1), Gdiplus::PointF(r.X, r.GetBottom() + 1), top, bot);
    g.FillPath(&br, &p);
}
// Wireframe isometric cube - a "virtualization / graphics engine" mark.
static void CubeMark(Gdiplus::Graphics& g, float cx, float cy, float s) {
    float r = s * 0.5f, hx = r * 0.866f, hy = r * 0.5f;
    Gdiplus::PointF top(cx, cy - r), ur(cx + hx, cy - hy), lr(cx + hx, cy + hy),
                    bot(cx, cy + r), ll(cx - hx, cy + hy), ul(cx - hx, cy - hy), ctr(cx, cy);
    Gdiplus::GraphicsPath hex;
    hex.AddLine(top, ur); hex.AddLine(ur, lr); hex.AddLine(lr, bot);
    hex.AddLine(bot, ll); hex.AddLine(ll, ul); hex.CloseFigure();
    for (int i = 4; i >= 1; --i) { Gdiplus::Pen gp(Gdiplus::Color((BYTE)(9*i),56,150,255),(float)(i*2)); g.DrawPath(&gp,&hex); }
    Gdiplus::LinearGradientBrush fb(Gdiplus::PointF(cx,cy-r),Gdiplus::PointF(cx,cy+r),Gdiplus::Color(70,56,120,210),Gdiplus::Color(30,20,40,90));
    g.FillPath(&fb, &hex);
    Gdiplus::Pen pn(TH_ACCENT2, 1.6f); pn.SetLineJoin(Gdiplus::LineJoinRound); g.DrawPath(&pn, &hex);
    Gdiplus::Pen sp(Gdiplus::Color(210,130,200,255), 1.3f); sp.SetStartCap(Gdiplus::LineCapRound); sp.SetEndCap(Gdiplus::LineCapRound);
    g.DrawLine(&sp, top, ctr); g.DrawLine(&sp, ll, ctr); g.DrawLine(&sp, lr, ctr);
    Gdiplus::SolidBrush nb(Gdiplus::Color(255,210,235,255)); g.FillEllipse(&nb, ctr.X-1.8f, ctr.Y-1.8f, 3.6f, 3.6f);
}

// A faint "neural network / algorithm" mesh across the header band, fading down.
// Node positions are deterministic so repaints do not flicker.
static void MeshBand(Gdiplus::Graphics& g, float w, float topH, const Gdiplus::Color& acc) {
    const int N = 30;
    Gdiplus::PointF nd[N];
    for (int i = 0; i < N; ++i) {
        float fx = (float)((i*73 + 17) % 101) / 100.0f;
        float fy = (float)((i*41 + 7)  % 101) / 100.0f;
        nd[i] = Gdiplus::PointF(fx * w, fy * topH);
    }
    float thr = w * 0.16f;
    for (int i = 0; i < N; ++i) for (int j = i + 1; j < N; ++j) {
        float dx = nd[i].X - nd[j].X, dy = nd[i].Y - nd[j].Y, d = sqrtf(dx*dx + dy*dy);
        if (d < thr) {
            float ymid = (nd[i].Y + nd[j].Y) * 0.5f;
            float fade = 1.0f - ymid / topH; if (fade < 0) fade = 0;
            BYTE a = (BYTE)(46 * (1.0f - d / thr) * fade);
            if (a > 3) { Gdiplus::Pen pen(Gdiplus::Color(a, acc.GetR(), acc.GetG(), acc.GetB()), 1.0f); g.DrawLine(&pen, nd[i], nd[j]); }
        }
    }
    for (int i = 0; i < N; ++i) {
        float fade = 1.0f - nd[i].Y / topH; if (fade < 0) fade = 0;
        BYTE a = (BYTE)(140 * fade * fade);
        if (a > 4) { Gdiplus::SolidBrush b(Gdiplus::Color(a, acc.GetR(), acc.GetG(), acc.GetB()));
            g.FillEllipse(&b, nd[i].X - 1.7f, nd[i].Y - 1.7f, 3.4f, 3.4f); }
    }
}

} // namespace thui
