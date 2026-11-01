// =============================================================================
//  secure-wallpaper control panel  (secure-wallpaper-ui.exe)
// -----------------------------------------------------------------------------
//  A small, hardened native control panel for the wallpaper engine. Same
//  security posture as the engine: pure Win32 + GDI+ (OS components only), no
//  third-party libraries, no embedded browser, no network code, runs as the
//  invoking user. It only: reads/writes config.ini, launches / stops the engine
//  (secure-wallpaper-v2.exe), picks and optionally sanitizes a video, and shows
//  live status. It is a launcher/config tool, not the background component.
// =============================================================================
#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX

#include <windows.h>
#include <windowsx.h>        // GET_X_LPARAM / GET_Y_LPARAM
#include <shellapi.h>
#include <shlobj.h>
#include <shobjidl.h>        // IFileOpenDialog
#include <shlwapi.h>
#include <dwmapi.h>
#include <string>
#include <vector>
#include <algorithm>
#include <fstream>
#include <cstdint>
#include <cstring>
#include <cstdio>
#include <cstdlib>

// GDI+ needs min/max; provide them under NOMINMAX.
namespace Gdiplus { using std::min; using std::max; }
#include <gdiplus.h>

#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "shlwapi.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "dwmapi.lib")
#pragma comment(lib, "gdiplus.lib")

using namespace Gdiplus;

// ---------------------------------------------------------------------------
//  Theme  -  premium deep-blue palette lives in ui_theme.h (single source).
//  These aliases keep existing call sites (BG, ACCENT, ...) unchanged.
// ---------------------------------------------------------------------------
#include "ui_theme.h"
static const Color BG = TH_BG, BG2 = TH_BG2, HEADER = TH_HEADER, CARD = TH_CARD,
    CARD_BRD = TH_CARD_BRD, ACCENT = TH_ACCENT, ACCENT_HI = TH_ACC_HI, ACCENT_DK = TH_ACC_DK,
    CYAN = TH_CYAN, TXT = TH_TXT, TXT_MUTE = TH_TXT_MUTE, GREEN = TH_GREEN,
    REDc = TH_RED, REDc_DK = TH_ACC_DK;

// ---------------------------------------------------------------------------
//  Globals / layout
// ---------------------------------------------------------------------------
static HWND  g_main = nullptr;
static ULONG_PTR g_gdip = 0;
static std::wstring g_exeDir;
static std::wstring g_videoPath;
static std::wstring g_sanMsg;
static int   g_monitorIndex = -2;   // -2 all, -1 primary, 0.. specific
static int   g_fit = 0;             // 0 cover, 1 contain
static bool  g_loop = true;
static bool  g_pause = true;
static int   g_monCount = 1;
static bool  g_running = false;
static bool  g_onCloseTray = true;        // X: minimize to tray (true) or quit (false)
static NOTIFYICONDATAW g_nid{};
static bool  g_trayShown = false;
static const UINT WM_TRAY = WM_APP + 1;   // tray icon callback
static const UINT WM_UIRESTORE = WM_APP + 2;  // another instance asks us to show

// --- wallpaper library (each entry = a sanitized clean.mp4 + PNG preview frames) ---
struct WpEntry {
    std::wstring id;          // library sub-folder name
    std::wstring name;        // display name
    std::wstring cleanPath;   // library\<id>\clean.mp4  (the only file ever played)
    int w = 0, h = 0, frames = 0, tw = 480, th = 270;
    std::vector<Gdiplus::Bitmap*> fr;   // preview frames, lazily loaded
    bool loaded = false;
};
static std::vector<WpEntry> g_lib;
static int  g_scroll = 0;        // gallery scroll offset (px)
static int  g_animIdx = 0;       // preview animation counter
static int  g_hoverTile = -1;    // tile under the cursor (-1 none)
static std::wstring g_appliedId; // library id of the currently-applied wallpaper
static bool g_animOn = false;
static bool g_pendingStart = false;   // deferred (re)start, fired once the old engine is gone
static int  g_pendTicks = 0;          // safety counter for the fast-restart poll

// Wider, two-column layout: a control rail on the left, the wallpaper library
// (animated previews) on the right.
static const int WINW = 980, WINH = 660, PAD = 28;
static const int LX = PAD, LW = 300;                 // left control rail
static const int GX = 350, GW = WINW - PAD - GX;     // gallery column (x, width)
static const int GY = 124, GB = WINH - PAD;          // gallery tiles top / bottom
static const int TILE_GAP = 16, TILE_COLS = 2;
static const UINT TMR_STATUS = 1, TMR_ANIM = 2, TMR_PENDING = 3;  // status / preview anim / fast restart

static const wchar_t* kEngine = L"secure-wallpaper-v2.exe";
static const wchar_t* kMutex  = L"Local\\secure-wallpaper-v2.single-instance";
static const wchar_t* kUiMutex = L"Local\\secure-wallpaper-ui.single-instance";

// control ids
enum { IDC_ADD=1001, IDC_MON, IDC_COVER, IDC_CONTAIN,
       IDC_LOOP, IDC_PAUSE, IDC_TRAY, IDC_QUITSET, IDC_START, IDC_STOP };

enum BtnStyle { S_PRIMARY, S_DANGER, S_GHOST, S_SEGMENT, S_TOGGLE };
struct Btn { BtnStyle style; std::wstring text; bool hot=false, checked=false; int id=0; };

// ---------------------------------------------------------------------------
//  small helpers
// ---------------------------------------------------------------------------
static std::wstring ExeDir() {
    wchar_t p[MAX_PATH]; DWORD n = GetModuleFileNameW(nullptr, p, MAX_PATH);
    std::wstring s(p, n); size_t sl = s.find_last_of(L'\\');
    return sl == std::wstring::npos ? L"." : s.substr(0, sl);
}
static std::wstring Trim(const std::wstring& s) {
    size_t a = s.find_first_not_of(L" \t\r\n"), b = s.find_last_not_of(L" \t\r\n");
    return a == std::wstring::npos ? L"" : s.substr(a, b - a + 1);
}

static void LoadConfig() {
    std::wstring path = g_exeDir + L"\\config.ini";
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return;
    LARGE_INTEGER sz; GetFileSizeEx(h, &sz);
    std::vector<char> raw((size_t)sz.QuadPart); DWORD rd = 0;
    ReadFile(h, raw.data(), (DWORD)raw.size(), &rd, nullptr); CloseHandle(h);
    size_t off = (rd >= 3 && (unsigned char)raw[0] == 0xEF) ? 3 : 0;
    int n = MultiByteToWideChar(CP_UTF8, 0, raw.data()+off, (int)(rd-off), nullptr, 0);
    std::wstring t(n, 0); MultiByteToWideChar(CP_UTF8, 0, raw.data()+off, (int)(rd-off), &t[0], n);
    size_t pos = 0;
    while (pos < t.size()) {
        size_t e = t.find(L'\n', pos); if (e == std::wstring::npos) e = t.size();
        std::wstring line = Trim(t.substr(pos, e-pos)); pos = e+1;
        if (line.empty() || line[0]==L'#' || line[0]==L';' || line[0]==L'[') continue;
        size_t eq = line.find(L'='); if (eq == std::wstring::npos) continue;
        std::wstring k = Trim(line.substr(0,eq)), v = Trim(line.substr(eq+1));
        if (k==L"video") g_videoPath = v;
        else if (k==L"monitor") g_monitorIndex = (v==L"all"||v==L"-2")? -2 : _wtoi(v.c_str());
        else if (k==L"fit") g_fit = (v==L"contain"||v==L"1")?1:0;
        else if (k==L"loop") g_loop = !(v==L"0"||v==L"false");
        else if (k==L"pauseWhenCovered") g_pause = (v==L"1"||v==L"true");
        else if (k==L"onClose") g_onCloseTray = (v!=L"quit");
    }
}

static void SaveConfig() {
    std::wstring mon = g_monitorIndex==-2 ? L"all" : std::to_wstring(g_monitorIndex);
    std::wstring w =
        L"# secure-wallpaper configuration (written by the control panel)\r\n"
        L"video = " + g_videoPath + L"\r\n"
        L"monitor = " + mon + L"\r\n"
        L"fit = " + std::wstring(g_fit? L"contain":L"cover") + L"\r\n"
        L"loop = " + std::wstring(g_loop? L"1":L"0") + L"\r\n"
        L"pauseWhenCovered = " + std::wstring(g_pause? L"1":L"0") + L"\r\n"
        L"onClose = " + std::wstring(g_onCloseTray? L"tray":L"quit") + L"\r\n"
        L"fpsCap = 0\r\n";
    int n = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), -1, nullptr, 0, nullptr, nullptr);
    std::vector<char> u8(n);
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), -1, u8.data(), n, nullptr, nullptr);
    std::wstring path = g_exeDir + L"\\config.ini";
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, 0, nullptr);
    if (h != INVALID_HANDLE_VALUE) { DWORD wr=0; WriteFile(h, u8.data(), n-1, &wr, nullptr); CloseHandle(h); }
}

static bool EngineRunning() {
    HANDLE m = OpenMutexW(SYNCHRONIZE, FALSE, kMutex);
    if (m) { CloseHandle(m); return true; }
    return false;
}

static void RunEngine(const wchar_t* args) {
    std::wstring exe = g_exeDir + L"\\" + kEngine;
    std::wstring cmd = L"\"" + exe + L"\"";
    if (args && *args) { cmd += L" "; cmd += args; }
    STARTUPINFOW si{ sizeof(si) }; PROCESS_INFORMATION pi{};
    std::vector<wchar_t> buf(cmd.begin(), cmd.end()); buf.push_back(0);
    if (CreateProcessW(exe.c_str(), buf.data(), nullptr, nullptr, FALSE,
                       CREATE_NO_WINDOW, nullptr, g_exeDir.c_str(), &si, &pi)) {
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    }
}
static void StopEngine() {
    g_pendingStart = false;               // an explicit stop cancels any deferred start
    if (g_main) KillTimer(g_main, TMR_PENDING);
    RunEngine(L"--stop");
    for (int i=0;i<20 && EngineRunning(); ++i) Sleep(100);
}
// Switching / starting the wallpaper: if an instance is already up, ask it to
// stop and launch the new one only once it is fully gone (its single-instance
// mutex released). The 1s status timer performs the deferred start, so the UI
// never blocks on teardown and the two brokers never collide.
static void RequestStart() {
    SaveConfig();
    if (EngineRunning()) {
        RunEngine(L"--stop");
        g_pendingStart = true; g_pendTicks = 0;
        SetTimer(g_main, TMR_PENDING, 80, nullptr);   // poll fast, relaunch the instant it's gone
    } else {
        g_pendingStart = false; RunEngine(L"");
    }
}

// Native file picker for a video.
static bool PickVideo(std::wstring& out) {
    IFileOpenDialog* dlg = nullptr;
    if (FAILED(CoCreateInstance(CLSID_FileOpenDialog, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&dlg))))
        return false;
    COMDLG_FILTERSPEC f[] = { { L"Video files", L"*.mp4;*.mov;*.mkv;*.webm;*.avi;*.m4v;*.wmv" },
                              { L"All files", L"*.*" } };
    dlg->SetFileTypes(2, f);
    dlg->SetTitle(L"Choose a wallpaper video");
    bool ok = false;
    if (SUCCEEDED(dlg->Show(g_main))) {
        IShellItem* it = nullptr;
        if (SUCCEEDED(dlg->GetResult(&it))) {
            PWSTR p = nullptr;
            if (SUCCEEDED(it->GetDisplayName(SIGDN_FILESYSPATH, &p))) { out = p; CoTaskMemFree(p); ok = true; }
            it->Release();
        }
    }
    dlg->Release();
    return ok;
}

#include "mp4_remux.h"   // native MP4/MOV sanitizer (shared, bounds-checked)

// Sanitize 'src' into exactly 'outPath'. Prefers the SANDBOXED media-guard
// worker (parses the untrusted video inside an AppContainer with no network);
// falls back to the in-process bounds-checked remux only if media-guard is gone.
static bool SanitizeInto(const std::wstring& src, const std::wstring& outPath) {
    std::wstring mg = g_exeDir + L"\\media-guard.exe";
    if (PathFileExistsW(mg.c_str())) {
        std::wstring cmd = L"\"" + mg + L"\" --clean \"" + src + L"\" \"" + outPath + L"\"";
        STARTUPINFOW si{ sizeof(si) }; PROCESS_INFORMATION pi{};
        std::vector<wchar_t> b(cmd.begin(), cmd.end()); b.push_back(0);
        if (CreateProcessW(mg.c_str(), b.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, g_exeDir.c_str(), &si, &pi)) {
            WaitForSingleObject(pi.hProcess, 120000);
            DWORD code = 1; GetExitCodeProcess(pi.hProcess, &code);
            CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
            if (code == 0 && PathFileExistsW(outPath.c_str())) {
                g_sanMsg = L"Sanitized inside an AppContainer sandbox (video-only, metadata removed).";
                return true;
            }
        }
    }
    std::wstring summary; int frames = 0; bool audio = false;
    bool ok = mp4::Sanitize(src, outPath, summary, frames, audio);
    g_sanMsg = ok ? summary : (L"Could not sanitize: " + summary);
    return ok;
}

// ---------------------------------------------------------------------------
//  Wallpaper library  -  each entry lives in library\<id>\ as a sanitized
//  clean.mp4 plus fNN.png preview frames + meta.txt + name.txt. The gallery
//  only ever reads these; it never decodes an untrusted file, and swapping a
//  look-alike file into some other folder cannot change what the library shows.
// ---------------------------------------------------------------------------
static void RefreshRunState();        // defined after the controls
static int TileW(); static int TileH();                        // gallery tile size
static Gdiplus::Bitmap* MakeTileBitmap(Gdiplus::Bitmap& src);  // pre-scaled preview frame

static std::wstring LibDir() { return g_exeDir + L"\\library"; }

static std::string ReadSmallFileA(const std::wstring& path) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return {};
    DWORD sz = GetFileSize(h, nullptr); std::string s;
    if (sz && sz != INVALID_FILE_SIZE) { s.resize(sz); DWORD rd = 0; ReadFile(h, &s[0], sz, &rd, nullptr); s.resize(rd); }
    CloseHandle(h); return s;
}
static void WriteSmallFileU8(const std::wstring& path, const std::wstring& text) {
    int n = WideCharToMultiByte(CP_UTF8, 0, text.c_str(), -1, nullptr, 0, nullptr, nullptr);
    std::vector<char> b(n); WideCharToMultiByte(CP_UTF8, 0, text.c_str(), -1, b.data(), n, nullptr, nullptr);
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, 0, nullptr);
    if (h != INVALID_HANDLE_VALUE) { DWORD wr = 0; WriteFile(h, b.data(), n > 0 ? n - 1 : 0, &wr, nullptr); CloseHandle(h); }
}
static std::wstring Utf8ToW(std::string s) {
    while (!s.empty() && (s.back()=='\r'||s.back()=='\n'||s.back()==' ')) s.pop_back();
    if (s.empty()) return L"";
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0);
    std::wstring w(n, 0); MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), &w[0], n); return w;
}
static void ParseMeta(WpEntry& e) {
    std::string m = ReadSmallFileA(LibDir() + L"\\" + e.id + L"\\meta.txt");
    size_t p = 0;
    while (p < m.size()) {
        size_t nl = m.find('\n', p); if (nl == std::string::npos) nl = m.size();
        std::string line = m.substr(p, nl - p); p = nl + 1;
        size_t eq = line.find('='); if (eq == std::string::npos) continue;
        std::string k = line.substr(0, eq); int v = atoi(line.c_str() + eq + 1);
        if (k=="w") e.w=v; else if (k=="h") e.h=v; else if (k=="frames") e.frames=v;
        else if (k=="tw") e.tw=v; else if (k=="th") e.th=v;
    }
    if (e.frames < 0) e.frames = 0; if (e.frames > 48) e.frames = 48;
}
static void FreeEntryFrames(WpEntry& e) { for (auto* b : e.fr) delete b; e.fr.clear(); e.loaded = false; }
static void FreeLib() { for (auto& e : g_lib) FreeEntryFrames(e); g_lib.clear(); }

static void ScanLibrary() {
    FreeLib();
    std::wstring dir = LibDir();
    WIN32_FIND_DATAW fd; HANDLE h = FindFirstFileW((dir + L"\\*").c_str(), &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
            std::wstring n = fd.cFileName; if (n == L"." || n == L"..") continue;
            std::wstring clean = dir + L"\\" + n + L"\\clean.mp4";
            if (!PathFileExistsW(clean.c_str())) continue;
            WpEntry e; e.id = n; e.cleanPath = clean;
            ParseMeta(e);
            e.name = Utf8ToW(ReadSmallFileA(dir + L"\\" + n + L"\\name.txt"));
            if (e.name.empty()) e.name = n;
            g_lib.push_back(std::move(e));
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    std::sort(g_lib.begin(), g_lib.end(), [](const WpEntry& a, const WpEntry& b){ return a.id < b.id; });
    g_appliedId.clear();
    for (auto& e : g_lib)
        if (_wcsicmp(e.cleanPath.c_str(), g_videoPath.c_str()) == 0) { g_appliedId = e.id; break; }
}
static void EnsureFrames(WpEntry& e) {
    if (e.loaded) return; e.loaded = true;
    for (int i = 0; i < e.frames; ++i) {
        wchar_t fn[MAX_PATH]; _snwprintf_s(fn, _TRUNCATE, L"%s\\%s\\f%02d.png", LibDir().c_str(), e.id.c_str(), i);
        Bitmap tmp(fn);
        if (tmp.GetLastStatus() != Ok) continue;
        // Pre-scale to the exact tile size ONCE (into memory, so the PNG is not
        // kept locked). Animation then just blits 1:1 -- no per-frame scaling.
        Bitmap* t = MakeTileBitmap(tmp);
        if (t) { if (t->GetLastStatus() == Ok) e.fr.push_back(t); else delete t; }
    }
}
static std::wstring NewLibId() {
    SYSTEMTIME t; GetLocalTime(&t); wchar_t b[32];
    _snwprintf_s(b, _TRUNCATE, L"wp_%04d%02d%02d_%02d%02d%02d", t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond);
    return b;
}
static void RemoveDirTree(const std::wstring& dir) {
    std::vector<wchar_t> from(dir.begin(), dir.end()); from.push_back(0); from.push_back(0);
    SHFILEOPSTRUCTW op{}; op.wFunc = FO_DELETE; op.pFrom = from.data();
    op.fFlags = FOF_NO_UI | FOF_NOCONFIRMATION | FOF_SILENT | FOF_NOERRORUI;
    SHFileOperationW(&op);
}

// Sanitize 'src' into a new library entry and build its preview frames.
static bool AddToLibrary(const std::wstring& src) {
    CreateDirectoryW(LibDir().c_str(), nullptr);
    std::wstring base = NewLibId(), id = base, edir = LibDir() + L"\\" + id;
    for (int k = 1; PathFileExistsW(edir.c_str()); ++k) { id = base + L"_" + std::to_wstring(k); edir = LibDir() + L"\\" + id; }
    if (!CreateDirectoryW(edir.c_str(), nullptr)) return false;
    std::wstring clean = edir + L"\\clean.mp4";
    if (!SanitizeInto(src, clean)) { RemoveDirTree(edir); return false; }
    // Build the safe animated preview from the CLEAN copy (headless, sandboxable).
    std::wstring exe = g_exeDir + L"\\" + kEngine;
    std::wstring cmd = L"\"" + exe + L"\" --thumbs \"" + clean + L"\" \"" + edir + L"\" 16";
    STARTUPINFOW si{ sizeof(si) }; PROCESS_INFORMATION pi{};
    std::vector<wchar_t> b(cmd.begin(), cmd.end()); b.push_back(0);
    if (CreateProcessW(exe.c_str(), b.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, g_exeDir.c_str(), &si, &pi)) {
        WaitForSingleObject(pi.hProcess, 120000); CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    }
    std::wstring nm = src; size_t sl = nm.find_last_of(L'\\'); if (sl != std::wstring::npos) nm = nm.substr(sl + 1);
    size_t dot = nm.find_last_of(L'.'); if (dot != std::wstring::npos) nm = nm.substr(0, dot);
    WriteSmallFileU8(edir + L"\\name.txt", nm);
    return true;
}
static void ApplyEntry(size_t idx) {
    if (idx >= g_lib.size()) return;
    g_videoPath = g_lib[idx].cleanPath; g_appliedId = g_lib[idx].id;
    RequestStart(); RefreshRunState();
    InvalidateRect(g_main, nullptr, FALSE);
}
static void RemoveEntry(size_t idx) {
    if (idx >= g_lib.size()) return;
    std::wstring id = g_lib[idx].id; bool wasApplied = (id == g_appliedId);
    FreeEntryFrames(g_lib[idx]);
    RemoveDirTree(LibDir() + L"\\" + id);
    if (wasApplied) { StopEngine(); g_videoPath.clear(); SaveConfig(); }
    ScanLibrary();
    InvalidateRect(g_main, nullptr, FALSE);
}

// ---------------------------------------------------------------------------
//  GDI+ drawing helpers
// ---------------------------------------------------------------------------
static void RoundRectPath(GraphicsPath& p, RectF r, float rad) {
    float d = rad*2;
    p.AddArc(r.X, r.Y, d, d, 180, 90);
    p.AddArc(r.GetRight()-d, r.Y, d, d, 270, 90);
    p.AddArc(r.GetRight()-d, r.GetBottom()-d, d, d, 0, 90);
    p.AddArc(r.X, r.GetBottom()-d, d, d, 90, 90);
    p.CloseFigure();
}
static void FillRound(Graphics& g, RectF r, float rad, const Color& c) {
    GraphicsPath p; RoundRectPath(p, r, rad); SolidBrush b(c); g.FillPath(&b, &p);
}
static void StrokeRound(Graphics& g, RectF r, float rad, const Color& c, float w=1.f) {
    GraphicsPath p; RoundRectPath(p, r, rad); Pen pen(c, w); g.DrawPath(&pen, &p);
}
static void DrawText(Graphics& g, const wchar_t* t, RectF r, const Font& f, const Color& c,
                     StringAlignment ha=StringAlignmentCenter, StringAlignment va=StringAlignmentCenter) {
    StringFormat sf; sf.SetAlignment(ha); sf.SetLineAlignment(va);
    sf.SetTrimming(StringTrimmingEllipsisPath); sf.SetFormatFlags(StringFormatFlagsNoWrap);
    SolidBrush b(c); g.DrawString(t, -1, &f, r, &sf, &b);
}

// ---------------------------------------------------------------------------
//  owner-drawn button subclass (hover tracking)
// ---------------------------------------------------------------------------
static LRESULT CALLBACK BtnProc(HWND h, UINT m, WPARAM w, LPARAM l, UINT_PTR, DWORD_PTR) {
    Btn* b = (Btn*)GetWindowLongPtrW(h, GWLP_USERDATA);
    if (m == WM_MOUSEMOVE) {
        if (b && !b->hot) { b->hot = true; InvalidateRect(h, nullptr, FALSE);
            TRACKMOUSEEVENT t{ sizeof(t), TME_LEAVE, h, 0 }; TrackMouseEvent(&t); }
    } else if (m == WM_MOUSELEAVE) {
        if (b && b->hot) { b->hot = false; InvalidateRect(h, nullptr, FALSE); }
    }
    return DefSubclassProc(h, m, w, l);
}
#include <commctrl.h>
#pragma comment(lib, "comctl32.lib")

static HWND MakeButton(int id, BtnStyle st, const wchar_t* text, int x, int y, int w, int h, bool checked=false) {
    HWND b = CreateWindowExW(0, L"BUTTON", text, WS_CHILD|WS_VISIBLE|BS_OWNERDRAW,
                             x, y, w, h, g_main, (HMENU)(INT_PTR)id, nullptr, nullptr);
    Btn* d = new Btn{ st, text, false, checked, id };
    SetWindowLongPtrW(b, GWLP_USERDATA, (LONG_PTR)d);
    SetWindowSubclass(b, BtnProc, 1, 0);
    return b;
}

static Font* g_fBtn=nullptr; static Font* g_fBtnB=nullptr;

static void DrawButton(DRAWITEMSTRUCT* di) {
    Btn* b = (Btn*)GetWindowLongPtrW(di->hwndItem, GWLP_USERDATA);
    if (!b) return;
    bool pressed = (di->itemState & ODS_SELECTED) != 0;
    Graphics g(di->hDC); g.SetSmoothingMode(SmoothingModeAntiAlias);
    g.SetTextRenderingHint(TextRenderingHintClearTypeGridFit);
    RECT rc = di->rcItem;
    RectF r((REAL)rc.left, (REAL)rc.top, (REAL)(rc.right-rc.left-1), (REAL)(rc.bottom-rc.top-1));
    // clear to window bg first
    SolidBrush bg(BG); g.FillRectangle(&bg, (INT)rc.left, (INT)rc.top, (INT)(rc.right-rc.left), (INT)(rc.bottom-rc.top));

    Color fill = CARD, border = CARD_BRD, text = TXT;
    float rad = 9.f;
    if (b->style == S_PRIMARY) {
        fill = pressed ? ACCENT_DK : (b->hot ? ACCENT_HI : ACCENT); border = fill; text = Color(255,255,255,255);
    } else if (b->style == S_DANGER) {
        fill = pressed ? REDc_DK : (b->hot ? Color(255,245,110,100) : Color(255,210,70,62));
        border = fill; text = Color(255,255,255,255);
    } else if (b->style == S_GHOST) {
        fill = b->hot ? Color(255,26,40,68) : CARD; border = b->hot ? ACCENT : CARD_BRD; text = TXT;
    } else if (b->style == S_SEGMENT) {
        if (b->checked) { fill = ACCENT; border = ACCENT; text = Color(255,255,255,255); }
        else { fill = b->hot ? Color(255,26,40,68) : CARD; border = CARD_BRD; text = TXT_MUTE; }
    } else if (b->style == S_TOGGLE) {
        fill = b->hot ? Color(255,26,40,68) : CARD; border = b->checked ? ACCENT : CARD_BRD; text = TXT;
    }
    if (b->style == S_PRIMARY) {
        if (b->hot && !pressed) thui::Glow(g, r, rad, Color(120,56,128,255), 11, 7);
        thui::GradFill(g, r, rad, pressed?ACCENT_DK:(b->hot?ACCENT_HI:ACCENT), pressed?ACCENT_DK:TH_ACC_DK);
        thui::Stroke(g, r, rad, TH_ACCENT2, 1.0f);
    } else if (b->style == S_DANGER) {
        if (b->hot && !pressed) thui::Glow(g, r, rad, Color(95,240,82,82), 11, 7);
        thui::GradFill(g, r, rad, fill, Color(255,150,42,40));
        thui::Stroke(g, r, rad, Color(255,255,120,112), 1.0f);
    } else if (b->style == S_SEGMENT && b->checked) {
        thui::GradFill(g, r, rad, ACCENT, TH_ACC_DK);
        thui::Stroke(g, r, rad, TH_ACCENT2, 1.0f);
    } else {
        FillRound(g, r, rad, fill);
        StrokeRound(g, r, rad, border, 1.2f);
    }

    const Font* f = (b->style==S_PRIMARY||b->style==S_DANGER) ? g_fBtnB : g_fBtn;
    if (b->style == S_TOGGLE) {
        // label left, ON/OFF pill right
        RectF tr(r.X+14, r.Y, r.Width-70, r.Height);
        DrawText(g, b->text.c_str(), tr, *f, text, StringAlignmentNear);
        RectF pill(r.GetRight()-52, r.Y + r.Height/2 - 11, 40, 22);
        if (b->checked) { thui::Glow(g, pill, 11, Color(90,56,128,255), 6, 5); thui::GradFill(g, pill, 11, ACCENT, TH_ACC_DK); }
        else FillRound(g, pill, 11, Color(255,40,56,88));
        REAL knobx = b->checked ? pill.GetRight()-19.f : pill.X+1.f;
        SolidBrush kb(Color(255,255,255,255)); g.FillEllipse(&kb, knobx, pill.Y+1.f, 20.f, 20.f);
    } else {
        DrawText(g, b->text.c_str(), r, *f, text);
    }
}

// ---------------------------------------------------------------------------
//  window painting (chrome)
// ---------------------------------------------------------------------------
static Font *g_fH1=nullptr, *g_fLbl=nullptr, *g_fPath=nullptr, *g_fSec=nullptr,
            *g_fPill=nullptr, *g_fHint=nullptr;
static Bitmap* g_chrome = nullptr;   // cached static chrome (everything but the tiles)
static Bitmap* g_back   = nullptr;   // reused back buffer
static bool    g_chromeDirty = true;

// ---- gallery geometry ----
static int TileW()  { return (GW - (TILE_COLS-1)*TILE_GAP) / TILE_COLS; }   // 293
static int TileH()  { return TileW() * 9 / 16; }                            // 165
static int CellH()  { return TileH() + 26 + TILE_GAP; }                     // tile + name + gap
static int ContentH(){ int rows = ((int)g_lib.size() + TILE_COLS-1) / TILE_COLS; return rows * CellH(); }
static int MaxScroll(){ int vh = GB - GY, c = ContentH(); return c > vh ? c - vh : 0; }
static void ClampScroll(){ if (g_scroll < 0) g_scroll = 0; int m = MaxScroll(); if (g_scroll > m) g_scroll = m; }
static RECT TileRect(int k) {
    int col = k % TILE_COLS, row = k / TILE_COLS;
    int x = GX + col * (TileW() + TILE_GAP);
    int y = GY - g_scroll + row * CellH();
    return RECT{ x, y, x + TileW(), y + TileH() };
}
static int TileHit(POINT p) {
    if (p.x < GX || p.x > GX + GW || p.y < GY || p.y > GB) return -1;
    for (size_t k = 0; k < g_lib.size(); ++k) {
        RECT r = TileRect((int)k);
        if (p.x >= r.left && p.x < r.right && p.y >= r.top && p.y < r.bottom) return (int)k;
    }
    return -1;
}
static void SetAnim(HWND h, bool on) {
    if (on == g_animOn) return; g_animOn = on;
    if (on) SetTimer(h, TMR_ANIM, 66, nullptr); else KillTimer(h, TMR_ANIM);  // ~15 fps, one tile
}
// Invalidate just one tile (plus room for its glow + name label).
static void InvalidateTile(HWND h, int k) {
    if (k < 0 || k >= (int)g_lib.size()) return;
    RECT r = TileRect(k);
    RECT inv{ r.left - 14, r.top - 14, r.right + 14, r.bottom + 30 };
    InvalidateRect(h, &inv, FALSE);
}

// Pre-scale a source preview frame to the exact tile size (cover: center-crop to
// the tile aspect) ONCE at load time, so animation is a cheap 1:1 blit.
static Bitmap* MakeTileBitmap(Bitmap& src) {
    int TW = TileW(), TH = TileH();
    Bitmap* out = new Bitmap(TW, TH, PixelFormat32bppPARGB);
    if (out->GetLastStatus() != Ok) return out;
    Graphics g(out);
    g.SetInterpolationMode(InterpolationModeHighQualityBicubic);
    g.SetPixelOffsetMode(PixelOffsetModeHalf);
    REAL iw = (REAL)src.GetWidth(), ih = (REAL)src.GetHeight();
    REAL ia = iw / ih, da = (REAL)TW / TH, sx, sy, sw, sh;
    if (ia > da) { sh = ih; sw = ih * da; sx = (iw - sw) / 2; sy = 0; }
    else         { sw = iw; sh = iw / da; sx = 0; sy = (ih - sh) / 2; }
    g.DrawImage(&src, RectF(0, 0, (REAL)TW, (REAL)TH), sx, sy, sw, sh, UnitPixel);
    return out;
}

// Build the static chrome once (background, header, left-rail labels, security,
// gallery header). The owner-drawn buttons and the animated tiles sit on top.
static void BuildChrome(int cw, int ch) {
    if (g_chrome) { delete g_chrome; g_chrome = nullptr; }
    g_chrome = new Bitmap(cw, ch, PixelFormat32bppPARGB);
    Graphics g(g_chrome);
    g.SetSmoothingMode(SmoothingModeAntiAlias);
    g.SetTextRenderingHint(TextRenderingHintClearTypeGridFit);
    LinearGradientBrush bgbr(PointF(0,0), PointF(0,(REAL)ch), BG, BG2);
    g.FillRectangle(&bgbr, 0, 0, cw, ch);
    { GraphicsPath gp; gp.AddEllipse((REAL)cw*0.30f-230.f, -175.f, 460.f, 330.f);
      PathGradientBrush pg(&gp); pg.SetCenterColor(Color(64,56,128,255));
      Color edge(0,56,128,255); int n=1; pg.SetSurroundColors(&edge,&n); g.FillPath(&pg,&gp); }
    thui::MeshBand(g, (REAL)cw, 152.f, CYAN);
    LinearGradientBrush accentLine(PointF(0,66), PointF((REAL)cw,68), ACCENT, CYAN);
    g.FillRectangle(&accentLine, 0, 66, cw, 2);
    // a faint vertical divider between the control rail and the library
    { LinearGradientBrush dv(PointF((REAL)GX-13,72), PointF((REAL)GX-13,(REAL)ch),
          Color(60,120,150,190), Color(8,60,110,160));
      g.FillRectangle(&dv, (REAL)GX-13, 84.f, 1.4f, (REAL)ch-108.f); }
    thui::CubeMark(g, (float)PAD+13, 34.f, 27.f);
    DrawText(g, L"SECURE WALLPAPER", RectF(PAD+40, 18, 360, 34), *g_fH1, TXT, StringAlignmentNear);
    // status pill (right)
    RectF pill((REAL)cw-150, 22, 120, 26);
    thui::Glow(g, pill, 13, g_running ? Color(70,52,211,153) : Color(50,240,82,82), 7, 5);
    FillRound(g, pill, 13, g_running ? Color(255,16,40,32) : Color(255,36,24,26));
    StrokeRound(g, pill, 13, g_running ? GREEN : REDc, 1.1f);
    SolidBrush sd(g_running ? GREEN : Color(255,180,90,90));
    g.FillEllipse(&sd, pill.X+14.f, pill.Y+9.f, 8.f, 8.f);
    DrawText(g, g_running ? L"RUNNING" : L"STOPPED", RectF(pill.X+24, pill.Y, 90, 26), *g_fPill,
             g_running ? GREEN : Color(255,200,120,120), StringAlignmentNear);
    // left-rail section labels
    DrawText(g, L"DISPLAY",  RectF(LX, 84,  200, 20), *g_fSec, CYAN, StringAlignmentNear);
    DrawText(g, L"BEHAVIOR", RectF(LX, 306, 200, 20), *g_fSec, CYAN, StringAlignmentNear);
    DrawText(g, L"On close (X):", RectF(LX+92, 306, 160, 20), *g_fPath, TXT_MUTE, StringAlignmentNear);
    DrawText(g, L"SECURITY", RectF(LX, 430, 200, 20), *g_fSec, CYAN, StringAlignmentNear);
    struct Line { const wchar_t* k; const wchar_t* v; } lines[] = {
        { L"Sandbox",  L"AppContainer \u00b7 no net" },
        { L"Source",   L"sanitized copy only" },
        { L"Previews", L"safe PNG \u00b7 no live decode" },
    };
    float ly = 456;
    for (auto& ln : lines) {
        Pen cp(GREEN, 2.0f);
        g.DrawLine(&cp, (REAL)LX+1, ly+9, (REAL)LX+5, ly+13);
        g.DrawLine(&cp, (REAL)LX+5, ly+13, (REAL)LX+12, ly+4);
        DrawText(g, ln.k, RectF(LX+22, ly, 78, 20), *g_fPath, TXT_MUTE, StringAlignmentNear);
        DrawText(g, ln.v, RectF(LX+100, ly, LW-100, 20), *g_fPath, TXT, StringAlignmentNear);
        ly += 26;
    }
    // library header
    DrawText(g, L"LIBRARY", RectF(GX, 84, 200, 20), *g_fSec, CYAN, StringAlignmentNear);
    DrawText(g, L"Tap a preview to set it \u00b7 animated from the sanitized copy",
             RectF(GX, 104, GW-180, 18), *g_fHint, TXT_MUTE, StringAlignmentNear);
    g_chromeDirty = false;
}

// Draw the animated library tiles (+ scrollbar / empty state) over the chrome.
static void DrawGallery(Graphics& g) {
    RectF viewport((REAL)GX, (REAL)GY, (REAL)GW, (REAL)(GB - GY));
    if (g_lib.empty()) {
        Pen dash(CARD_BRD, 1.4f); REAL dp[] = { 5, 4 }; dash.SetDashPattern(dp, 2);
        GraphicsPath pp; RoundRectPath(pp, RectF(viewport.X, viewport.Y, viewport.Width, 156), 12);
        g.DrawPath(&dash, &pp);
        DrawText(g, L"No wallpapers yet", RectF(viewport.X, viewport.Y+56, viewport.Width, 24), *g_fLbl, TXT);
        DrawText(g, L"Click  \u201c+ Add wallpaper\u201d  to sanitize and import one",
                 RectF(viewport.X, viewport.Y+84, viewport.Width, 20), *g_fHint, TXT_MUTE);
        return;
    }
    GraphicsState vs = g.Save();
    g.SetClip(viewport, CombineModeIntersect);
    for (size_t k = 0; k < g_lib.size(); ++k) {
        RECT ri = TileRect((int)k);
        if (ri.bottom < GY - 4 || ri.top > GB + 4) continue;
        WpEntry& e = g_lib[k];
        EnsureFrames(e);
        RectF tf((REAL)ri.left, (REAL)ri.top, (REAL)(ri.right-ri.left), (REAL)(ri.bottom-ri.top));
        bool applied = (e.id == g_appliedId);
        bool hot = ((int)k == g_hoverTile);
        if (applied)   thui::Glow(g, tf, 12, Color(96,52,211,153), 10, 6);
        else if (hot)  thui::Glow(g, tf, 12, Color(78,56,128,255), 10, 6);
        GraphicsState s = g.Save();
        GraphicsPath tp; RoundRectPath(tp, tf, 11);
        g.SetClip(&tp, CombineModeIntersect);
        if (!e.fr.empty()) {
            // Only the hovered tile animates; the rest hold a still poster frame.
            size_t fi = hot ? ((size_t)g_animIdx % e.fr.size()) : (e.fr.size() / 2);
            g.DrawImage(e.fr[fi], ri.left, ri.top, TileW(), TileH());   // 1:1, pre-scaled
        } else {
            SolidBrush pb(CARD); g.FillRectangle(&pb, tf);
            DrawText(g, L"preview unavailable", tf, *g_fHint, TXT_MUTE);
        }
        g.Restore(s);
        StrokeRound(g, tf, 11, applied ? ACCENT : (hot ? TH_ACCENT2 : CARD_BRD), applied ? 1.9f : 1.2f);
        RectF nr((REAL)ri.left+2, (REAL)ri.bottom+4, (REAL)(ri.right-ri.left)-4, 20);
        DrawText(g, e.name.c_str(), nr, *g_fPath, applied ? TXT : TXT_MUTE, StringAlignmentNear);
        if (applied) {
            RectF bd(tf.X+8, tf.Y+8, 82, 22);
            thui::GradFill(g, bd, 11, ACCENT, TH_ACC_DK); thui::Stroke(g, bd, 11, TH_ACCENT2, 1.0f);
            DrawText(g, L"APPLIED", bd, *g_fPill, Color(255,255,255,255));
        } else if (hot) {
            RectF bd(tf.X + tf.Width/2 - 36, tf.Y + tf.Height/2 - 14, 72, 28);
            thui::Glow(g, bd, 14, Color(120,56,128,255), 8, 5);
            thui::GradFill(g, bd, 14, ACCENT, TH_ACC_DK); thui::Stroke(g, bd, 14, TH_ACCENT2, 1.0f);
            DrawText(g, L"Set", bd, *g_fPill, Color(255,255,255,255));
        }
    }
    g.Restore(vs);
    int ms = MaxScroll();
    if (ms > 0) {
        REAL vh = (REAL)(GB - GY), ch = (REAL)ContentH(), th = vh * vh / ch; if (th < 30) th = 30;
        REAL ty = (REAL)GY + (REAL)g_scroll * (vh - th) / (REAL)ms;
        FillRound(g, RectF((REAL)(GX+GW+6), (REAL)GY, 4, vh), 2, Color(36,120,140,170));
        FillRound(g, RectF((REAL)(GX+GW+6), ty, 4, th), 2, ACCENT);
    }
}

static void Paint(HDC hdc, RECT rc) {
    if (g_chromeDirty || !g_chrome) BuildChrome(rc.right, rc.bottom);
    if (!g_back) g_back = new Bitmap(rc.right, rc.bottom, PixelFormat32bppPARGB);
    // Always compose a COMPLETE frame into the back buffer (chrome + every tile),
    // then blit it; the HDC is already clipped to the update rect, so only the
    // invalid region reaches the screen. Composing the whole frame (rather than
    // clipping the drawing to the dirty rect) guarantees no stale/ghosted tiles
    // when scrolling.
    Graphics g(g_back);
    g.SetSmoothingMode(SmoothingModeAntiAlias);
    g.SetTextRenderingHint(TextRenderingHintClearTypeGridFit);
    if (g_chrome) g.DrawImage(g_chrome, 0, 0);
    DrawGallery(g);
    Graphics gs(hdc); gs.DrawImage(g_back, 0, 0);
}

// ---------------------------------------------------------------------------
//  layout: create the owner-drawn buttons
// ---------------------------------------------------------------------------
static HWND hAdd,hMon,hCover,hContain,hLoop,hPause,hTray,hQuit,hStart,hStop;

static std::wstring MonLabel() {
    if (g_monitorIndex == -2) return L"Monitor:  All monitors";
    if (g_monitorIndex == -1) return L"Monitor:  Primary";
    return L"Monitor:  Monitor " + std::to_wstring(g_monitorIndex+1);
}
static void SetBtnText(HWND h, const std::wstring& t) {
    Btn* b = (Btn*)GetWindowLongPtrW(h, GWLP_USERDATA); if (b){ b->text=t; InvalidateRect(h,nullptr,FALSE);} }
static void SetChecked(HWND h, bool c) {
    Btn* b = (Btn*)GetWindowLongPtrW(h, GWLP_USERDATA); if (b){ b->checked=c; InvalidateRect(h,nullptr,FALSE);} }

static void CreateControls() {
    int halfL = (LW - 10) / 2;
    hAdd     = MakeButton(IDC_ADD,     S_GHOST,  L"+  Add wallpaper", GX+GW-168, 82, 168, 32);
    hMon     = MakeButton(IDC_MON,     S_GHOST,  MonLabel().c_str(), LX, 108, LW, 38);
    hCover   = MakeButton(IDC_COVER,   S_SEGMENT,L"Cover",   LX, 154, halfL, 36, g_fit==0);
    hContain = MakeButton(IDC_CONTAIN, S_SEGMENT,L"Contain", LX+halfL+10, 154, halfL, 36, g_fit==1);
    hLoop    = MakeButton(IDC_LOOP,    S_TOGGLE, L"Loop", LX, 200, LW, 40, g_loop);
    hPause   = MakeButton(IDC_PAUSE,   S_TOGGLE, L"Save power", LX, 248, LW, 40, g_pause);
    hTray    = MakeButton(IDC_TRAY,    S_SEGMENT,L"Minimize to tray", LX, 330, halfL, 36, g_onCloseTray);
    hQuit    = MakeButton(IDC_QUITSET, S_SEGMENT,L"Quit on close",    LX+halfL+10, 330, halfL, 36, !g_onCloseTray);
    hStart   = MakeButton(IDC_START,   S_PRIMARY,L"START", LX, 566, halfL, 52);
    hStop    = MakeButton(IDC_STOP,    S_DANGER, L"STOP",  LX+halfL+10, 566, halfL, 52);
}

static void RefreshRunState() {
    bool r = EngineRunning() || g_pendingStart;     // keep showing RUNNING across a switch
    if (r != g_running) { g_running = r; g_chromeDirty = true; InvalidateRect(g_main, nullptr, FALSE); }
    EnableWindow(hStart, TRUE);
    EnableWindow(hStop, g_running);
}

// ---- system tray ----
static void AddTray(HWND h) {
    if (g_trayShown) return;
    g_nid.cbSize = sizeof(g_nid); g_nid.hWnd = h; g_nid.uID = 1;
    g_nid.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP; g_nid.uCallbackMessage = WM_TRAY;
    g_nid.hIcon = LoadIconW(GetModuleHandleW(nullptr), MAKEINTRESOURCEW(1));
    wcscpy_s(g_nid.szTip, L"Secure Wallpaper — running (double-click to open)");
    Shell_NotifyIconW(NIM_ADD, &g_nid); g_trayShown = true;
}
static void RemoveTray() { if (g_trayShown) { Shell_NotifyIconW(NIM_DELETE, &g_nid); g_trayShown = false; } }
static void ShowPanel(HWND h) {
    RemoveTray(); ShowWindow(h, SW_SHOW); SetForegroundWindow(h);
    g_hoverTile = -1; SetAnim(h, false);     // previews play on hover only
    InvalidateRect(h, nullptr, FALSE);
}

// ---------------------------------------------------------------------------
//  window proc
// ---------------------------------------------------------------------------
static LRESULT CALLBACK WndProc(HWND h, UINT m, WPARAM w, LPARAM l) {
    switch (m) {
    case WM_CREATE: {
        g_main = h;   // the window handle is valid here (CreateWindowEx hasn't returned yet)
        g_fH1   = new Font(L"Segoe UI Semibold", 15, FontStyleBold, UnitPixel);
        g_fSec  = new Font(L"Segoe UI", 10, FontStyleBold, UnitPixel);
        g_fLbl  = new Font(L"Segoe UI Semibold", 13, FontStyleBold, UnitPixel);
        g_fPath = new Font(L"Segoe UI", 12, FontStyleRegular, UnitPixel);
        g_fPill = new Font(L"Segoe UI Semibold", 10, FontStyleBold, UnitPixel);
        g_fHint = new Font(L"Segoe UI", 11, FontStyleRegular, UnitPixel);
        g_fBtn  = new Font(L"Segoe UI", 12, FontStyleRegular, UnitPixel);
        g_fBtnB = new Font(L"Segoe UI Semibold", 14, FontStyleBold, UnitPixel);
        CreateControls();
        ScanLibrary();
        SetTimer(h, TMR_STATUS, 1000, nullptr);
        return 0;
    }
    case WM_ERASEBKGND: return 1;
    case WM_PAINT: {
        PAINTSTRUCT ps; HDC hdc = BeginPaint(h, &ps);
        RECT rc; GetClientRect(h, &rc); Paint(hdc, rc);
        EndPaint(h, &ps); return 0;
    }
    case WM_DRAWITEM: DrawButton((DRAWITEMSTRUCT*)l); return TRUE;
    case WM_TIMER:
        if (w == TMR_STATUS) RefreshRunState();
        else if (w == TMR_ANIM) {
            if (g_hoverTile >= 0) { ++g_animIdx; InvalidateTile(h, g_hoverTile); }
            else SetAnim(h, false);
        }
        else if (w == TMR_PENDING) {
            // Relaunch the engine the instant the old one releases its mutex.
            if (!EngineRunning()) {
                KillTimer(h, TMR_PENDING);
                if (g_pendingStart) { g_pendingStart = false; RunEngine(L""); RefreshRunState(); }
            } else if (++g_pendTicks > 90) { KillTimer(h, TMR_PENDING); }   // safety (~7s)
        }
        return 0;
    case WM_LBUTTONDOWN: {
        POINT pt{ GET_X_LPARAM(l), GET_Y_LPARAM(l) };
        int k = TileHit(pt); if (k >= 0) ApplyEntry((size_t)k);
        return 0;
    }
    case WM_MOUSEMOVE: {
        POINT pt{ GET_X_LPARAM(l), GET_Y_LPARAM(l) };
        int k = TileHit(pt);
        if (k != g_hoverTile) {
            int prev = g_hoverTile;
            g_hoverTile = k;
            if (k >= 0) { g_animIdx = 0; SetAnim(h, true); }   // play only the hovered tile
            else SetAnim(h, false);
            InvalidateTile(h, prev); InvalidateTile(h, k);
            TRACKMOUSEEVENT tme{ sizeof(tme), TME_LEAVE, h, 0 }; TrackMouseEvent(&tme);
        }
        return 0;
    }
    case WM_MOUSELEAVE:
        if (g_hoverTile != -1) { int prev = g_hoverTile; g_hoverTile = -1; SetAnim(h, false); InvalidateTile(h, prev); }
        return 0;
    case WM_SETCURSOR:
        if (LOWORD(l) == HTCLIENT) {
            POINT pt; GetCursorPos(&pt); ScreenToClient(h, &pt);
            if (TileHit(pt) >= 0) { SetCursor(LoadCursorW(nullptr, IDC_HAND)); return TRUE; }
        }
        break;
    case WM_MOUSEWHEEL: {
        int d = GET_WHEEL_DELTA_WPARAM(w);
        g_scroll -= (d / WHEEL_DELTA) * 54; ClampScroll();
        RECT gr{ GX-10, 78, WINW, GB+6 }; InvalidateRect(h, &gr, FALSE);
        return 0;
    }
    case WM_RBUTTONUP: {
        POINT pt{ GET_X_LPARAM(l), GET_Y_LPARAM(l) };
        int k = TileHit(pt);
        if (k >= 0) {
            HMENU mnu = CreatePopupMenu();
            AppendMenuW(mnu, MF_STRING, 10, (g_lib[k].id==g_appliedId) ? L"Re-apply" : L"Set as wallpaper");
            AppendMenuW(mnu, MF_STRING, 11, L"Open file location");
            AppendMenuW(mnu, MF_SEPARATOR, 0, nullptr);
            AppendMenuW(mnu, MF_STRING, 12, L"Remove from library");
            POINT sp = pt; ClientToScreen(h, &sp); SetForegroundWindow(h);
            int cmd = TrackPopupMenu(mnu, TPM_RETURNCMD|TPM_RIGHTBUTTON, sp.x, sp.y, 0, h, nullptr);
            DestroyMenu(mnu);
            if (cmd == 10) ApplyEntry((size_t)k);
            else if (cmd == 11) { std::wstring a = L"/select,\"" + g_lib[k].cleanPath + L"\"";
                ShellExecuteW(h, L"open", L"explorer.exe", a.c_str(), nullptr, SW_SHOWNORMAL); }
            else if (cmd == 12) {
                std::wstring rm = L"Remove \"" + g_lib[k].name + L"\" from the library?\n"
                                  L"The clean copy and its preview frames will be deleted.";
                if (MessageBoxW(h, rm.c_str(), L"Remove wallpaper", MB_YESNO|MB_ICONQUESTION) == IDYES) {
                    RemoveEntry((size_t)k);
                    g_chromeDirty = true; g_hoverTile = -1; SetAnim(h, false);
                    InvalidateRect(h, nullptr, FALSE);
                }
            }
        }
        return 0;
    }
    case WM_SIZE:
        if (w == SIZE_MINIMIZED) { g_hoverTile = -1; SetAnim(h, false); }
        return 0;
    case WM_COMMAND: {
        int id = LOWORD(w);
        if (id == IDC_ADD) {
            std::wstring sel;
            if (PickVideo(sel)) {
                HCURSOR old = SetCursor(LoadCursorW(nullptr, IDC_WAIT));
                EnableWindow(h, FALSE);
                bool ok = AddToLibrary(sel);      // sanitize (sandboxed) + build preview
                EnableWindow(h, TRUE); SetCursor(old);
                if (ok) {
                    ScanLibrary();
                    g_chromeDirty = true;
                    g_scroll = MaxScroll();        // scroll to reveal the new tile
                    g_hoverTile = -1; SetAnim(h, false);
                    InvalidateRect(h, nullptr, FALSE);
                } else {
                    MessageBoxW(h, (L"Could not add this video.\n" + g_sanMsg).c_str(),
                                L"Add failed", MB_OK|MB_ICONWARNING);
                }
            }
        } else if (id == IDC_MON) {
            // cycle: all -> primary -> each monitor -> all
            if (g_monitorIndex == -2) g_monitorIndex = -1;
            else if (g_monitorIndex == -1) g_monitorIndex = (g_monCount>0)? 0 : -2;
            else if (g_monitorIndex < g_monCount-1) g_monitorIndex++;
            else g_monitorIndex = -2;
            SetBtnText(hMon, MonLabel());
        } else if (id == IDC_COVER) { g_fit=0; SetChecked(hCover,true); SetChecked(hContain,false); }
        else if (id == IDC_CONTAIN) { g_fit=1; SetChecked(hCover,false); SetChecked(hContain,true); }
        else if (id == IDC_LOOP) { g_loop=!g_loop; SetChecked(hLoop,g_loop); }
        else if (id == IDC_PAUSE){ g_pause=!g_pause; SetChecked(hPause,g_pause); }
        else if (id == IDC_TRAY)    { g_onCloseTray=true;  SetChecked(hTray,true);  SetChecked(hQuit,false); SaveConfig(); }
        else if (id == IDC_QUITSET) { g_onCloseTray=false; SetChecked(hTray,false); SetChecked(hQuit,true);  SaveConfig(); }
        else if (id == IDC_START){ if (g_videoPath.empty()) { MessageBoxW(h,L"Choose a video first.",L"No video",MB_OK|MB_ICONINFORMATION); }
                                   else { RequestStart(); RefreshRunState(); } }
        else if (id == IDC_STOP) { StopEngine(); RefreshRunState(); }
        return 0;
    }
    case WM_CTLCOLORBTN: return (LRESULT)GetStockObject(BLACK_BRUSH);
    case WM_TRAY:
        if (LOWORD(l)==WM_LBUTTONDBLCLK || LOWORD(l)==WM_LBUTTONUP) ShowPanel(h);
        else if (LOWORD(l)==WM_RBUTTONUP) {
            POINT pt; GetCursorPos(&pt);
            HMENU mnu=CreatePopupMenu();
            AppendMenuW(mnu,MF_STRING,1,L"Show panel");
            AppendMenuW(mnu,MF_STRING,2,L"Quit (stop wallpaper)");
            SetForegroundWindow(h);
            int cmd=TrackPopupMenu(mnu,TPM_RETURNCMD|TPM_RIGHTBUTTON,pt.x,pt.y,0,h,nullptr);
            DestroyMenu(mnu);
            if (cmd==1) ShowPanel(h);
            else if (cmd==2) DestroyWindow(h);   // -> WM_DESTROY stops everything
        }
        return 0;
    case WM_UIRESTORE: ShowPanel(h); return 0;
    case WM_CLOSE:
        // X: either minimize to the tray (wallpaper keeps running, previews pause)
        // or quit fully, per the "On close" setting. Quit happens in WM_DESTROY.
        if (g_onCloseTray) { g_hoverTile = -1; SetAnim(h, false); ShowWindow(h, SW_HIDE); AddTray(h); return 0; }
        DestroyWindow(h);
        return 0;
    case WM_DESTROY:
        RemoveTray(); StopEngine();
        KillTimer(h, TMR_STATUS); SetAnim(h, false);
        FreeLib();
        if (g_chrome) { delete g_chrome; g_chrome = nullptr; }
        if (g_back)   { delete g_back;   g_back   = nullptr; }
        PostQuitMessage(0); return 0;
    }
    return DefWindowProcW(h, m, w, l);
}

static BOOL CALLBACK CountMon(HMONITOR, HDC, LPRECT, LPARAM lp) { (*(int*)lp)++; return TRUE; }

int WINAPI wWinMain(HINSTANCE hInst, HINSTANCE, LPWSTR, int) {
    SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
    // Headless sanitize mode (no window): secure-wallpaper-ui.exe --sanitize <in> <out>
    { int argc=0; LPWSTR* argv=CommandLineToArgvW(GetCommandLineW(), &argc);
      if (argc>=4 && !wcscmp(argv[1], L"--sanitize")) {
          std::wstring in=argv[2], out=argv[3], sum; int fr=0; bool au=false;
          bool ok = mp4::Sanitize(in, out, sum, fr, au);
          if (argv) LocalFree(argv);
          return ok ? 0 : 1;
      }
      if (argv) LocalFree(argv);
    }
    // Single instance: if a panel is already running (maybe hidden in the tray),
    // bring it to the front and exit instead of opening a second window.
    HANDLE uiMutex = CreateMutexW(nullptr, TRUE, kUiMutex);
    if (uiMutex && GetLastError() == ERROR_ALREADY_EXISTS) {
        HWND ex = FindWindowW(L"secure-wallpaper-ui", nullptr);
        if (ex) PostMessageW(ex, WM_UIRESTORE, 0, 0);
        return 0;
    }
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    GdiplusStartupInput gi; GdiplusStartup(&g_gdip, &gi, nullptr);
    g_exeDir = ExeDir();
    LoadConfig();
    g_monCount = 0; EnumDisplayMonitors(nullptr, nullptr, CountMon, (LPARAM)&g_monCount);
    g_running = EngineRunning();

    WNDCLASSW wc{}; wc.lpfnWndProc = WndProc; wc.hInstance = hInst;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hIcon = LoadIconW(hInst, MAKEINTRESOURCEW(1));   // app icon (wireframe cube)
    wc.lpszClassName = L"secure-wallpaper-ui";
    wc.hbrBackground = nullptr;
    RegisterClassW(&wc);

    // WS_CLIPCHILDREN keeps the animated gallery repaint from painting over the
    // owner-drawn child buttons (e.g. "Add wallpaper") that sit inside its region.
    RECT r{ 0,0,WINW,WINH };
    DWORD st = WS_OVERLAPPED|WS_CAPTION|WS_SYSMENU|WS_MINIMIZEBOX|WS_CLIPCHILDREN;
    AdjustWindowRect(&r, st, FALSE);
    int ww = r.right-r.left, wh = r.bottom-r.top;
    int sx = (GetSystemMetrics(SM_CXSCREEN)-ww)/2, sy = (GetSystemMetrics(SM_CYSCREEN)-wh)/2;
    g_main = CreateWindowExW(0, wc.lpszClassName, L"Secure Wallpaper", st,
                             sx, sy, ww, wh, nullptr, nullptr, hInst, nullptr);
    // dark title bar (Win10 2004+/Win11)
    BOOL dark = TRUE; DwmSetWindowAttribute(g_main, 20, &dark, sizeof(dark));
    ShowWindow(g_main, SW_SHOW); UpdateWindow(g_main);

    // Opening the panel turns the wallpaper on (if a video is set and it is not
    // already running). Closing the panel turns it off. No boot autostart.
    if (!g_running && !g_videoPath.empty() && PathFileExistsW(g_videoPath.c_str())) {
        RequestStart();
        g_running = EngineRunning() || g_pendingStart;
        InvalidateRect(g_main, nullptr, FALSE);
    }

    MSG msg;
    while (GetMessageW(&msg, nullptr, 0, 0)) { TranslateMessage(&msg); DispatchMessageW(&msg); }
    GdiplusShutdown(g_gdip); CoUninitialize();
    return 0;
}
