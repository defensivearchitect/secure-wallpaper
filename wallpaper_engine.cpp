// =============================================================================
//  secure-wallpaper  -  a hardened, offline video wallpaper engine for Windows
// -----------------------------------------------------------------------------
//  Design goals (in priority order):
//    1. SECURITY / AUDITABILITY
//         - Single source file, no third-party libraries, no package manager.
//           Everything used is a Windows OS component that is already installed
//           and patched by Windows Update (Win32, Direct3D 11, DXGI, Media
//           Foundation, Direct3D shader compiler).
//         - Zero network code. The engine never opens a socket. (An optional,
//           user-controlled firewall rule in the installer makes this provable.)
//         - Runs as the invoking standard user (asInvoker). No admin, no driver,
//           no kernel component. Worst realistic failure = this process exits.
//         - Applies Win32 process-mitigation policies at startup and locks the
//           DLL search path to System32 to prevent DLL-planting.
//         - No persistence of its own. Autostart is a separate, visible, opt-in
//           installer step the user controls.
//    2. PERFORMANCE
//         - Hardware H.264 decode via Media Foundation (DXVA). NV12 stays on the
//           GPU; conversion to RGB happens in a pixel shader. No CPU readback.
//         - Renders only when a new frame is due (paced to the video's fps), and
//           fully pauses decode+present when the desktop is covered, the session
//           is locked, or the monitor is powered off.
//    3. QUALITY
//         - The original stream is displayed as-is. No re-encoding, no scaling of
//           the source. Correct BT.709 limited-range YUV->RGB conversion.
//
//  Usage:
//     secure-wallpaper.exe                 run using config.ini next to the exe
//     secure-wallpaper.exe --video <path>  override video path
//     secure-wallpaper.exe --monitor <n>   target monitor index (0-based)
//     secure-wallpaper.exe --stop          ask a running instance to exit
//
//  This file is intentionally written to be read top-to-bottom by a human who
//  wants to be sure it does nothing it should not.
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
#include <shellapi.h>
#include <shlwapi.h>
#include <shlobj.h>          // SHQueryUserNotificationState
#include <wtsapi32.h>        // session (lock/unlock) notifications
#include <d3d11.h>
#include <dxgi1_2.h>
#include <d3dcompiler.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mfreadwrite.h>
#include <mferror.h>
#include <wrl/client.h>      // Microsoft::WRL::ComPtr (header-only, part of the SDK)

#include <string>
#include <vector>
#include <atomic>
#include <thread>
#include <chrono>
#include <algorithm>
#include <iterator>
#include <cstdio>
#include <cstdarg>
#include <cstdint>

#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "shlwapi.lib")
#pragma comment(lib, "wtsapi32.lib")
#pragma comment(lib, "d3d11.lib")
#pragma comment(lib, "dxgi.lib")
#pragma comment(lib, "d3dcompiler.lib")
#pragma comment(lib, "mf.lib")
#pragma comment(lib, "mfplat.lib")
#pragma comment(lib, "mfreadwrite.lib")
#pragma comment(lib, "mfuuid.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "advapi32.lib")

using Microsoft::WRL::ComPtr;

// -----------------------------------------------------------------------------
//  Section 0:  small utilities (logging, error handling, string helpers)
// -----------------------------------------------------------------------------

namespace {

std::wstring g_exeDir;                 // directory the .exe lives in
std::wstring g_logPath;                // <exeDir>\secure-wallpaper.log
std::atomic<bool> g_running{true};     // cleared to request shutdown

void Log(const wchar_t* fmt, ...) {
    wchar_t buf[1024];
    va_list ap; va_start(ap, fmt);
    _vsnwprintf_s(buf, _TRUNCATE, fmt, ap);
    va_end(ap);

    SYSTEMTIME st; GetLocalTime(&st);
    wchar_t line[1200];
    _snwprintf_s(line, _TRUNCATE, L"[%02d:%02d:%02d.%03d] %s\r\n",
                 st.wHour, st.wMinute, st.wSecond, st.wMilliseconds, buf);

    OutputDebugStringW(line);

    if (!g_logPath.empty()) {
        HANDLE h = CreateFileW(g_logPath.c_str(), FILE_APPEND_DATA,
                               FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                               OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h != INVALID_HANDLE_VALUE) {
            // Write UTF-8 so the log is portable and small.
            int n = WideCharToMultiByte(CP_UTF8, 0, line, -1, nullptr, 0, nullptr, nullptr);
            if (n > 1) {
                std::vector<char> u8(n);
                WideCharToMultiByte(CP_UTF8, 0, line, -1, u8.data(), n, nullptr, nullptr);
                DWORD wr = 0;
                WriteFile(h, u8.data(), (DWORD)(n - 1), &wr, nullptr);
            }
            CloseHandle(h);
        }
    }
}

// Human-readable HRESULT for the log.
std::wstring HrStr(HRESULT hr) {
    wchar_t* msg = nullptr;
    FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM |
                   FORMAT_MESSAGE_IGNORE_INSERTS, nullptr, hr,
                   MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
                   (LPWSTR)&msg, 0, nullptr);
    std::wstring s;
    wchar_t code[32]; _snwprintf_s(code, _TRUNCATE, L"0x%08X ", (unsigned)hr);
    s = code;
    if (msg) { s += msg; LocalFree(msg); }
    // strip trailing CRLF
    while (!s.empty() && (s.back() == L'\r' || s.back() == L'\n')) s.pop_back();
    return s;
}

#define HR(call)                                                               \
    do {                                                                       \
        HRESULT _hr = (call);                                                  \
        if (FAILED(_hr)) {                                                     \
            Log(L"FAILED %S -> %s", #call, HrStr(_hr).c_str());                \
            return _hr;                                                        \
        }                                                                      \
    } while (0)

std::wstring ExeDir() {
    wchar_t path[MAX_PATH];
    DWORD n = GetModuleFileNameW(nullptr, path, MAX_PATH);
    std::wstring s(path, n);
    size_t slash = s.find_last_of(L'\\');
    return (slash == std::wstring::npos) ? L"." : s.substr(0, slash);
}

std::wstring Trim(const std::wstring& s) {
    size_t a = s.find_first_not_of(L" \t\r\n");
    size_t b = s.find_last_not_of(L" \t\r\n");
    return (a == std::wstring::npos) ? L"" : s.substr(a, b - a + 1);
}

} // namespace

// -----------------------------------------------------------------------------
//  Section 1:  configuration (tiny INI parser, no dependencies)
// -----------------------------------------------------------------------------

struct Config {
    std::wstring videoPath;          // required
    int   monitorIndex   = -1;       // -1 = primary
    bool  pauseWhenCovered = true;   // stop rendering when desktop is occluded
    bool  pauseOnBattery   = false;  // (desktops have no battery; off by default)
    double fpsCap          = 0.0;    // 0 = use the video's own frame rate
    int   fit            = 0;        // 0 = cover (fill+crop), 1 = contain (letterbox)
    bool  loop           = true;
};

static std::wstring ReadWholeFileW(const std::wstring& path) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return L"";
    LARGE_INTEGER sz; GetFileSizeEx(h, &sz);
    std::vector<char> raw((size_t)sz.QuadPart);
    DWORD rd = 0; ReadFile(h, raw.data(), (DWORD)raw.size(), &rd, nullptr);
    CloseHandle(h);
    // Treat the INI as UTF-8 (skip a BOM if present).
    size_t off = (rd >= 3 && (unsigned char)raw[0] == 0xEF) ? 3 : 0;
    int n = MultiByteToWideChar(CP_UTF8, 0, raw.data() + off, (int)(rd - off), nullptr, 0);
    std::wstring w(n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, raw.data() + off, (int)(rd - off), &w[0], n);
    return w;
}

static Config LoadConfig(const std::wstring& iniPath) {
    Config c;
    std::wstring text = ReadWholeFileW(iniPath);
    size_t pos = 0;
    while (pos < text.size()) {
        size_t eol = text.find(L'\n', pos);
        if (eol == std::wstring::npos) eol = text.size();
        std::wstring line = Trim(text.substr(pos, eol - pos));
        pos = eol + 1;
        if (line.empty() || line[0] == L'#' || line[0] == L';' || line[0] == L'[') continue;
        size_t eq = line.find(L'=');
        if (eq == std::wstring::npos) continue;
        std::wstring key = Trim(line.substr(0, eq));
        std::wstring val = Trim(line.substr(eq + 1));
        if (key == L"video")            c.videoPath = val;
        else if (key == L"monitor")     c.monitorIndex = _wtoi(val.c_str());
        else if (key == L"pauseWhenCovered") c.pauseWhenCovered = (val == L"1" || val == L"true");
        else if (key == L"pauseOnBattery")   c.pauseOnBattery   = (val == L"1" || val == L"true");
        else if (key == L"fpsCap")      c.fpsCap = _wtof(val.c_str());
        else if (key == L"fit")         c.fit = (val == L"contain" || val == L"1") ? 1 : 0;
        else if (key == L"loop")        c.loop = !(val == L"0" || val == L"false");
    }
    return c;
}

// -----------------------------------------------------------------------------
//  Section 2:  security hardening applied at process start
// -----------------------------------------------------------------------------
//
//  These are defence-in-depth measures. None of them is load-bearing for
//  correctness; each shrinks the attack surface or the blast radius.
//
//  NOT enabled, deliberately (documented in THREAT_MODEL.md):
//    - ProcessSignaturePolicy (MicrosoftSignedOnly): would block the GPU user-
//      mode driver (nvwgf2umx.dll / amdxc64.dll) which is vendor-signed, not
//      Microsoft-signed, and D3D would fail. Left off.
//    - ProcessDynamicCodePolicy (ProhibitDynamicCode): GPU drivers and the
//      shader compiler allocate executable memory (JIT). Left off.
//
static void ApplySecurityHardening() {
    // (a) Never load DLLs from the current directory or the exe directory by
    //     name; only from System32. Defeats classic DLL-planting attacks where
    //     a malicious "version.dll" is dropped next to the exe.
    SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
    SetDllDirectoryW(L"");

    // (b) Data Execution Prevention is permanent on x64, but make the intent
    //     explicit and forbid ATL thunk emulation.
    SetProcessDEPPolicy(PROCESS_DEP_ENABLE | PROCESS_DEP_DISABLE_ATL_THUNK_EMULATION);

    // (c) Address-space layout randomisation: force bottom-up + high-entropy.
    PROCESS_MITIGATION_ASLR_POLICY aslr{};
    aslr.EnableBottomUpRandomization = 1;
    aslr.EnableForceRelocateImages   = 1;
    aslr.EnableHighEntropy           = 1;
    SetProcessMitigationPolicy(ProcessASLRPolicy, &aslr, sizeof(aslr));

    // (d) Image-load restrictions: no DLLs from a remote (UNC) path, no DLLs
    //     with a low mandatory label (e.g. dropped by a low-integrity process),
    //     prefer System32.
    PROCESS_MITIGATION_IMAGE_LOAD_POLICY img{};
    img.NoRemoteImages        = 1;
    img.NoLowMandatoryLabelImages = 1;
    img.PreferSystem32Images  = 1;
    SetProcessMitigationPolicy(ProcessImageLoadPolicy, &img, sizeof(img));

    // (e) Block legacy extension-point DLL injection (AppInit_DLLs, SetWindowsHookEx
    //     global hooks, IME, etc.) into this process.
    PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY ext{};
    ext.DisableExtensionPoints = 1;
    SetProcessMitigationPolicy(ProcessExtensionPointDisablePolicy, &ext, sizeof(ext));

    // (f) This process never needs to create a child process. Forbidding it
    //     means that even if the engine were somehow exploited it cannot be
    //     used as a launcher for other programs.
    PROCESS_MITIGATION_CHILD_PROCESS_POLICY child{};
    child.NoChildProcessCreation = 1;
    // Best-effort: if a component legitimately needed a child this would fail,
    // in which case we simply continue without the restriction.
    SetProcessMitigationPolicy(ProcessChildProcessPolicy, &child, sizeof(child));

    Log(L"security: DLL search locked to System32; ASLR/image-load/extension-point/"
        L"child-process mitigations applied.");
}

// -----------------------------------------------------------------------------
//  Section 3:  locate the WorkerW we are allowed to draw the wallpaper into
// -----------------------------------------------------------------------------
//
//  Windows paints the desktop wallpaper into a window called "WorkerW" (or into
//  Progman directly). The supported trick to get a dedicated WorkerW behind the
//  desktop icons is to send Progman the undocumented 0x052C message, which asks
//  Explorer to spawn a WorkerW that sits *behind* the icon host (SHELLDLL_DefView).
//  This is the same mechanism used by essentially every video-wallpaper tool; it
//  does not inject code into Explorer, it only asks Explorer (via a window
//  message) to create its own child window, which we then render into.
//
struct FindData { HWND defViewHost; HWND workerw; };

static BOOL CALLBACK EnumForWorkerW(HWND top, LPARAM lp) {
    auto* fd = reinterpret_cast<FindData*>(lp);
    // A WorkerW/Progman that hosts SHELLDLL_DefView is the icon layer.
    HWND shell = FindWindowExW(top, nullptr, L"SHELLDLL_DefView", nullptr);
    if (shell) {
        fd->defViewHost = top;
        // Classic layout: the render WorkerW is the *sibling* right after it.
        HWND sib = FindWindowExW(nullptr, top, L"WorkerW", nullptr);
        if (sib) fd->workerw = sib;
    }
    return TRUE;
}

static HWND FindWallpaperTarget() {
    HWND progman = FindWindowW(L"Progman", nullptr);
    if (!progman) { Log(L"WorkerW: Progman not found"); return nullptr; }

    // Ask Explorer to create the WorkerW layer. Two wParam/lParam variants exist
    // across Windows builds; send both, harmlessly.
    DWORD_PTR res = 0;
    SendMessageTimeoutW(progman, 0x052C, 0xD, 0x1, SMTO_NORMAL, 1000, &res);
    SendMessageTimeoutW(progman, 0x052C, 0x0, 0x0, SMTO_NORMAL, 1000, &res);
    Sleep(120);

    // Strategy A (newer Windows): a WorkerW child of Progman that does NOT host
    // the icons is our target.
    {
        HWND child = nullptr;
        while ((child = FindWindowExW(progman, child, L"WorkerW", nullptr)) != nullptr) {
            if (!FindWindowExW(child, nullptr, L"SHELLDLL_DefView", nullptr)) {
                Log(L"WorkerW: using Progman child 0x%p", (void*)child);
                return child;
            }
        }
    }

    // Strategy B (classic): top-level WorkerW sibling after the DefView host.
    {
        FindData fd{};
        EnumWindows(EnumForWorkerW, reinterpret_cast<LPARAM>(&fd));
        if (fd.workerw) {
            Log(L"WorkerW: using sibling 0x%p (defViewHost 0x%p)",
                (void*)fd.workerw, (void*)fd.defViewHost);
            return fd.workerw;
        }
    }

    // Strategy C (fallback): draw straight into Progman. Works, but the engine's
    // surface then sits in front of the icons, so we only use it as a last resort.
    Log(L"WorkerW: falling back to Progman 0x%p", (void*)progman);
    return progman;
}

// -----------------------------------------------------------------------------
//  Section 4:  monitor geometry relative to the wallpaper window
// -----------------------------------------------------------------------------

struct MonitorRect { RECT r; bool primary; };

static std::vector<MonitorRect> g_monitors;

static BOOL CALLBACK EnumMon(HMONITOR h, HDC, LPRECT, LPARAM) {
    MONITORINFO mi{ sizeof(mi) };
    GetMonitorInfoW(h, &mi);
    g_monitors.push_back({ mi.rcMonitor, (mi.dwFlags & MONITORINFOF_PRIMARY) != 0 });
    return TRUE;
}

// -----------------------------------------------------------------------------
//  Section 5:  the renderer + decoder (Direct3D 11 + Media Foundation)
// -----------------------------------------------------------------------------

class Engine {
public:
    HRESULT Init(HWND target, const Config& cfg);
    void    RunDecodeLoop();     // runs on a worker thread until g_running is false
    void    Shutdown();

private:
    HRESULT CreateDevice();
    HRESULT CreateSwapChain(HWND target);
    HRESULT CreateShaders();
    HRESULT OpenVideo(const std::wstring& path);
    HRESULT EnsureNV12(UINT w, UINT h);
    HRESULT UploadSample(IMFSample* sample);
    void    ComputeRects();      // fill m_dstRect / m_srcRect constant buffer
    void    RenderFrame();
    bool    ShouldPause();

    Config  m_cfg;
    HWND    m_target = nullptr;
    UINT    m_surfW = 0, m_surfH = 0;  // wallpaper window client size (spans monitors)
    RECT    m_mon{};                   // chosen monitor rect, relative to the surface
    RECT    m_monScreen{};             // chosen monitor rect, in screen coordinates
    RECT    m_monWork{};               // chosen monitor WORK area (excludes taskbar)
    HMONITOR m_hmon = nullptr;         // the monitor the video is shown on

    // D3D
    ComPtr<ID3D11Device>           m_dev;
    ComPtr<ID3D11DeviceContext>    m_ctx;
    ComPtr<IDXGISwapChain1>        m_swap;
    ComPtr<ID3D11RenderTargetView> m_rtv;
    ComPtr<ID3D11VertexShader>     m_vs;
    ComPtr<ID3D11PixelShader>      m_ps;
    ComPtr<ID3D11SamplerState>     m_samp;
    ComPtr<ID3D11Buffer>           m_cb;

    // NV12 frame (our own texture; decoder output is copied into this)
    ComPtr<ID3D11Texture2D>        m_nv12;
    ComPtr<ID3D11ShaderResourceView> m_srvY, m_srvUV;
    UINT m_vidW = 0, m_vidH = 0;

    // Media Foundation
    ComPtr<IMFSourceReader>        m_reader;
    ComPtr<IMFDXGIDeviceManager>  m_devMgr;
    UINT m_resetToken = 0;
    double m_fps = 30.0;

    // session/power state
    std::atomic<bool> m_sessionLocked{false};
    std::atomic<bool> m_displayOff{false};

    struct CB { float dst[4]; float src[4]; };  // matches the HLSL cbuffer
    CB m_cbData{};

public:
    void OnSessionLock(bool locked) { m_sessionLocked = locked; }
    void OnDisplayOff(bool off)     { m_displayOff = off; }
};

static Engine* g_engine = nullptr;

// -- HLSL ---------------------------------------------------------------------
// A fullscreen-triangle vertex shader plus an NV12 -> RGB (BT.709 limited range)
// pixel shader. The source frame is mapped only into the chosen monitor's sub-
// rectangle of the (possibly multi-monitor) wallpaper surface; everything else
// is cleared to black.
static const char* kHLSL = R"HLSL(
cbuffer CB : register(b0) {
    float4 dst;   // monitor rect inside the surface, in 0..1 surface-UV (x,y,w,h)
    float4 src;   // source sampling rect in 0..1 video-UV (x,y,w,h) for cover/contain
};
Texture2D<float>  texY  : register(t0);
Texture2D<float2> texUV : register(t1);
SamplerState samp : register(s0);

struct VSOut { float4 pos : SV_POSITION; float2 uv : TEXCOORD0; };

VSOut VSMain(uint id : SV_VertexID) {
    VSOut o;
    float2 t = float2((id << 1) & 2, id & 2);   // (0,0),(2,0),(0,2)
    o.uv  = t;                                   // 0..1 across the surface
    o.pos = float4(t * float2(2, -2) + float2(-1, 1), 0, 1);
    return o;
}

float4 PSMain(VSOut i) : SV_Target {
    float2 d = (i.uv - dst.xy) / dst.zw;         // 0..1 within the monitor
    if (d.x < 0 || d.x > 1 || d.y < 0 || d.y > 1)
        return float4(0, 0, 0, 1);               // outside target monitor -> black
    float2 vuv = src.xy + d * src.zw;            // map into video, honouring fit
    if (vuv.x < 0 || vuv.x > 1 || vuv.y < 0 || vuv.y > 1)
        return float4(0, 0, 0, 1);               // letterbox bars (contain mode)

    float  Y  = texY.Sample(samp, vuv);
    float2 uv = texUV.Sample(samp, vuv) - float2(0.5, 0.5);

    // BT.709, limited (studio) range -> full range.
    Y = (Y - 16.0 / 255.0) * (255.0 / 219.0);
    float U = uv.x * (255.0 / 224.0);
    float V = uv.y * (255.0 / 224.0);
    float r = Y + 1.5748 * V;
    float g = Y - 0.1873 * U - 0.4681 * V;
    float b = Y + 1.8556 * U;
    return float4(saturate(float3(r, g, b)), 1.0);
}
)HLSL";

HRESULT Engine::CreateDevice() {
    UINT flags = D3D11_CREATE_DEVICE_BGRA_SUPPORT | D3D11_CREATE_DEVICE_VIDEO_SUPPORT;
#ifdef _DEBUG
    // Only if the SDK debug layer is present; harmless to request.
    flags |= D3D11_CREATE_DEVICE_DEBUG;
#endif
    D3D_FEATURE_LEVEL want[] = { D3D_FEATURE_LEVEL_11_1, D3D_FEATURE_LEVEL_11_0 };
    D3D_FEATURE_LEVEL got{};
    HRESULT hr = D3D11CreateDevice(nullptr, D3D_DRIVER_TYPE_HARDWARE, nullptr, flags,
                                   want, (UINT)std::size(want), D3D11_SDK_VERSION,
                                   &m_dev, &got, &m_ctx);
    if (hr == DXGI_ERROR_SDK_COMPONENT_MISSING || (FAILED(hr) && (flags & D3D11_CREATE_DEVICE_DEBUG))) {
        flags &= ~D3D11_CREATE_DEVICE_DEBUG;
        hr = D3D11CreateDevice(nullptr, D3D_DRIVER_TYPE_HARDWARE, nullptr, flags,
                               want, (UINT)std::size(want), D3D11_SDK_VERSION,
                               &m_dev, &got, &m_ctx);
    }
    HR(hr);

    // D3D11 objects are touched from both the decode thread and MF's internal
    // threads, so enable the device's multithread protection.
    ComPtr<ID3D10Multithread> mt;
    if (SUCCEEDED(m_dev.As(&mt))) mt->SetMultithreadProtected(TRUE);

    Log(L"d3d11: device created (feature level 0x%X)", got);
    return S_OK;
}

HRESULT Engine::CreateSwapChain(HWND target) {
    RECT rc{}; GetClientRect(target, &rc);
    m_surfW = (UINT)std::max<LONG>(1, rc.right - rc.left);
    m_surfH = (UINT)std::max<LONG>(1, rc.bottom - rc.top);

    ComPtr<IDXGIDevice> dxgiDev;
    HR(m_dev.As(&dxgiDev));
    ComPtr<IDXGIAdapter> adapter;
    HR(dxgiDev->GetAdapter(&adapter));
    ComPtr<IDXGIFactory2> factory;
    HR(adapter->GetParent(IID_PPV_ARGS(&factory)));

    DXGI_SWAP_CHAIN_DESC1 sd{};
    sd.Width       = m_surfW;
    sd.Height      = m_surfH;
    sd.Format      = DXGI_FORMAT_B8G8R8A8_UNORM;
    sd.SampleDesc  = { 1, 0 };
    sd.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
    sd.BufferCount = 2;
    sd.SwapEffect  = DXGI_SWAP_EFFECT_FLIP_DISCARD;  // modern, low-overhead
    sd.Scaling     = DXGI_SCALING_STRETCH;
    sd.AlphaMode   = DXGI_ALPHA_MODE_IGNORE;

    HRESULT hr = factory->CreateSwapChainForHwnd(m_dev.Get(), target, &sd, nullptr, nullptr, &m_swap);
    if (FAILED(hr)) {
        // Some desktop composition states reject flip-model on the WorkerW; fall
        // back to the classic (always-supported) swap effect.
        sd.SwapEffect  = DXGI_SWAP_EFFECT_DISCARD;
        sd.BufferCount = 1;
        HR(factory->CreateSwapChainForHwnd(m_dev.Get(), target, &sd, nullptr, nullptr, &m_swap));
        Log(L"d3d11: using legacy swap effect (flip-model unavailable)");
    }

    // Do not let DXGI intercept Alt+Enter etc. on the wallpaper window.
    factory->MakeWindowAssociation(target, DXGI_MWA_NO_ALT_ENTER | DXGI_MWA_NO_WINDOW_CHANGES);

    ComPtr<ID3D11Texture2D> back;
    HR(m_swap->GetBuffer(0, IID_PPV_ARGS(&back)));
    HR(m_dev->CreateRenderTargetView(back.Get(), nullptr, &m_rtv));
    Log(L"d3d11: swapchain %ux%u on 0x%p", m_surfW, m_surfH, (void*)target);
    return S_OK;
}

HRESULT Engine::CreateShaders() {
    ComPtr<ID3DBlob> vsb, psb, err;
    UINT fl = D3DCOMPILE_ENABLE_STRICTNESS | D3DCOMPILE_OPTIMIZATION_LEVEL3;

    HRESULT hr = D3DCompile(kHLSL, strlen(kHLSL), "vs", nullptr, nullptr,
                            "VSMain", "vs_5_0", fl, 0, &vsb, &err);
    if (FAILED(hr)) { if (err) Log(L"vs compile: %S", (char*)err->GetBufferPointer()); return hr; }

    hr = D3DCompile(kHLSL, strlen(kHLSL), "ps", nullptr, nullptr,
                    "PSMain", "ps_5_0", fl, 0, &psb, &err);
    if (FAILED(hr)) { if (err) Log(L"ps compile: %S", (char*)err->GetBufferPointer()); return hr; }

    HR(m_dev->CreateVertexShader(vsb->GetBufferPointer(), vsb->GetBufferSize(), nullptr, &m_vs));
    HR(m_dev->CreatePixelShader (psb->GetBufferPointer(), psb->GetBufferSize(), nullptr, &m_ps));

    D3D11_SAMPLER_DESC smp{};
    smp.Filter   = D3D11_FILTER_MIN_MAG_MIP_LINEAR;
    smp.AddressU = smp.AddressV = smp.AddressW = D3D11_TEXTURE_ADDRESS_CLAMP;
    smp.MaxLOD   = D3D11_FLOAT32_MAX;
    HR(m_dev->CreateSamplerState(&smp, &m_samp));

    D3D11_BUFFER_DESC cbd{};
    cbd.ByteWidth      = sizeof(CB);
    cbd.Usage          = D3D11_USAGE_DYNAMIC;
    cbd.BindFlags      = D3D11_BIND_CONSTANT_BUFFER;
    cbd.CPUAccessFlags = D3D11_CPU_ACCESS_WRITE;
    HR(m_dev->CreateBuffer(&cbd, nullptr, &m_cb));
    return S_OK;
}

HRESULT Engine::OpenVideo(const std::wstring& path) {
    // Route Media Foundation's decoder onto our D3D11 device so decoding is
    // hardware-accelerated and frames land in GPU textures.
    HR(MFCreateDXGIDeviceManager(&m_resetToken, &m_devMgr));
    HR(m_devMgr->ResetDevice(m_dev.Get(), m_resetToken));

    ComPtr<IMFAttributes> attr;
    HR(MFCreateAttributes(&attr, 4));
    attr->SetUnknown(MF_SOURCE_READER_D3D_MANAGER, m_devMgr.Get());
    attr->SetUINT32(MF_SOURCE_READER_ENABLE_ADVANCED_VIDEO_PROCESSING, TRUE);
    attr->SetUINT32(MF_READWRITE_ENABLE_HARDWARE_TRANSFORMS, TRUE);
    // Do NOT enable any network/streaming features; this reads a local file only.

    HRESULT hr = MFCreateSourceReaderFromURL(path.c_str(), attr.Get(), &m_reader);
    if (FAILED(hr)) { Log(L"mf: cannot open video '%s' -> %s", path.c_str(), HrStr(hr).c_str()); return hr; }

    // Use only the first video stream; disable audio entirely (silent wallpaper,
    // and no audio device is opened).
    m_reader->SetStreamSelection((DWORD)MF_SOURCE_READER_ALL_STREAMS, FALSE);
    m_reader->SetStreamSelection((DWORD)MF_SOURCE_READER_FIRST_VIDEO_STREAM, TRUE);

    // Ask for NV12 output (the native 4:2:0 layout H.264 decodes to).
    ComPtr<IMFMediaType> nv12;
    HR(MFCreateMediaType(&nv12));
    nv12->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Video);
    nv12->SetGUID(MF_MT_SUBTYPE, MFVideoFormat_NV12);
    HR(m_reader->SetCurrentMediaType((DWORD)MF_SOURCE_READER_FIRST_VIDEO_STREAM, nullptr, nv12.Get()));

    ComPtr<IMFMediaType> cur;
    HR(m_reader->GetCurrentMediaType((DWORD)MF_SOURCE_READER_FIRST_VIDEO_STREAM, &cur));
    UINT32 w = 0, h = 0;
    MFGetAttributeSize(cur.Get(), MF_MT_FRAME_SIZE, &w, &h);
    m_vidW = w; m_vidH = h;
    UINT32 num = 30, den = 1;
    if (SUCCEEDED(MFGetAttributeRatio(cur.Get(), MF_MT_FRAME_RATE, &num, &den)) && den)
        m_fps = (double)num / (double)den;
    if (m_cfg.fpsCap > 0.0 && m_cfg.fpsCap < m_fps) m_fps = m_cfg.fpsCap;

    Log(L"mf: video %ux%u @ %.3f fps", m_vidW, m_vidH, m_fps);
    return EnsureNV12(m_vidW, m_vidH);
}

HRESULT Engine::EnsureNV12(UINT w, UINT h) {
    if (m_nv12 && w == m_vidW && h == m_vidH && m_srvY && m_srvUV) return S_OK;
    m_srvY.Reset(); m_srvUV.Reset(); m_nv12.Reset();

    D3D11_TEXTURE2D_DESC td{};
    td.Width = w; td.Height = h; td.MipLevels = 1; td.ArraySize = 1;
    td.Format = DXGI_FORMAT_NV12;
    td.SampleDesc = { 1, 0 };
    td.Usage = D3D11_USAGE_DEFAULT;
    td.BindFlags = D3D11_BIND_SHADER_RESOURCE;
    HR(m_dev->CreateTexture2D(&td, nullptr, &m_nv12));

    D3D11_SHADER_RESOURCE_VIEW_DESC yv{};
    yv.Format = DXGI_FORMAT_R8_UNORM;        // luma plane
    yv.ViewDimension = D3D11_SRV_DIMENSION_TEXTURE2D;
    yv.Texture2D.MipLevels = 1;
    HR(m_dev->CreateShaderResourceView(m_nv12.Get(), &yv, &m_srvY));

    D3D11_SHADER_RESOURCE_VIEW_DESC uvv{};
    uvv.Format = DXGI_FORMAT_R8G8_UNORM;     // interleaved chroma plane (half res)
    uvv.ViewDimension = D3D11_SRV_DIMENSION_TEXTURE2D;
    uvv.Texture2D.MipLevels = 1;
    HR(m_dev->CreateShaderResourceView(m_nv12.Get(), &uvv, &m_srvUV));
    return S_OK;
}

HRESULT Engine::UploadSample(IMFSample* sample) {
    ComPtr<IMFMediaBuffer> buf;
    HR(sample->ConvertToContiguousBuffer(&buf));

    // Fast path: the decoded frame is already a D3D11 texture on our device.
    ComPtr<IMFDXGIBuffer> dxgi;
    if (SUCCEEDED(buf.As(&dxgi))) {
        ComPtr<ID3D11Texture2D> srcTex;
        if (SUCCEEDED(dxgi->GetResource(IID_PPV_ARGS(&srcTex)))) {
            UINT sub = 0; dxgi->GetSubresourceIndex(&sub);
            D3D11_TEXTURE2D_DESC sd{}; srcTex->GetDesc(&sd);
            EnsureNV12(sd.Width, sd.Height);
            // Copy the decoder's (possibly array) texture into our clean,
            // shader-readable NV12 texture. One on-GPU copy of ~3 MB.
            m_ctx->CopySubresourceRegion(m_nv12.Get(), 0, 0, 0, 0, srcTex.Get(), sub, nullptr);
            return S_OK;
        }
    }

    // Fallback path: decoder produced a system-memory buffer. Upload it.
    BYTE* data = nullptr; DWORD len = 0;
    HR(buf->Lock(&data, nullptr, &len));
    // NV12 is a Y plane (vidH rows of vidW) followed by interleaved UV (vidH/2
    // rows of vidW). Row pitch equals width for MF's contiguous NV12 buffer.
    D3D11_BOX box{}; // full update
    m_ctx->UpdateSubresource(m_nv12.Get(), 0, nullptr, data, m_vidW, m_vidW * m_vidH);
    buf->Unlock();
    return S_OK;
}

void Engine::ComputeRects() {
    // dst: the chosen monitor's rectangle, expressed in 0..1 of the surface.
    float sx = (float)m_surfW, sy = (float)m_surfH;
    float mx = (float)m_mon.left, my = (float)m_mon.top;
    float mw = (float)(m_mon.right - m_mon.left), mh = (float)(m_mon.bottom - m_mon.top);
    m_cbData.dst[0] = mx / sx; m_cbData.dst[1] = my / sy;
    m_cbData.dst[2] = mw / sx; m_cbData.dst[3] = mh / sy;

    // src: cover (fill, crop overflow) or contain (fit, letterbox).
    float videoAR = (float)m_vidW / (float)m_vidH;
    float monAR   = mw / mh;
    float sxr = 1.f, syr = 1.f, oxr = 0.f, oyr = 0.f;
    if (m_cfg.fit == 0) {          // cover
        if (videoAR > monAR) { sxr = monAR / videoAR; oxr = (1.f - sxr) * 0.5f; }
        else                 { syr = videoAR / monAR; oyr = (1.f - syr) * 0.5f; }
    } else {                        // contain  (invert: expand sampling beyond 0..1 -> bars)
        if (videoAR > monAR) { syr = videoAR / monAR; oyr = (1.f - syr) * 0.5f; }
        else                 { sxr = monAR / videoAR; oxr = (1.f - sxr) * 0.5f; }
    }
    m_cbData.src[0] = oxr; m_cbData.src[1] = oyr;
    m_cbData.src[2] = sxr; m_cbData.src[3] = syr;
}

void Engine::RenderFrame() {
    D3D11_MAPPED_SUBRESOURCE m{};
    if (SUCCEEDED(m_ctx->Map(m_cb.Get(), 0, D3D11_MAP_WRITE_DISCARD, 0, &m))) {
        memcpy(m.pData, &m_cbData, sizeof(CB));
        m_ctx->Unmap(m_cb.Get(), 0);
    }

    D3D11_VIEWPORT vp{ 0, 0, (float)m_surfW, (float)m_surfH, 0, 1 };
    m_ctx->RSSetViewports(1, &vp);
    ID3D11RenderTargetView* rtv = m_rtv.Get();
    m_ctx->OMSetRenderTargets(1, &rtv, nullptr);

    m_ctx->IASetPrimitiveTopology(D3D11_PRIMITIVE_TOPOLOGY_TRIANGLELIST);
    m_ctx->VSSetShader(m_vs.Get(), nullptr, 0);
    m_ctx->PSSetShader(m_ps.Get(), nullptr, 0);
    ID3D11Buffer* cb = m_cb.Get();
    m_ctx->PSSetConstantBuffers(0, 1, &cb);
    ID3D11ShaderResourceView* srv[2] = { m_srvY.Get(), m_srvUV.Get() };
    m_ctx->PSSetShaderResources(0, 2, srv);
    ID3D11SamplerState* smp = m_samp.Get();
    m_ctx->PSSetSamplers(0, 1, &smp);

    m_ctx->Draw(3, 0);

    // Detach SRVs so next frame's CopySubresourceRegion isn't blocked by a bound view.
    ID3D11ShaderResourceView* none[2] = { nullptr, nullptr };
    m_ctx->PSSetShaderResources(0, 2, none);

    m_swap->Present(0, 0);  // DWM composites the desktop; no need to block on vsync
}

bool Engine::ShouldPause() {
    if (m_sessionLocked || m_displayOff) return true;
    if (!m_cfg.pauseWhenCovered) return false;

    // (1) Pause under full-screen apps / exclusive D3D / presentations.
    QUERY_USER_NOTIFICATION_STATE st{};
    if (SUCCEEDED(SHQueryUserNotificationState(&st))) {
        if (st == QUNS_BUSY || st == QUNS_RUNNING_D3D_FULL_SCREEN || st == QUNS_PRESENTATION_MODE)
            return true;
    }

    // (2) Pause when the monitor showing the video is fully covered by the
    //     foreground window (e.g. a maximised editor or browser). The wallpaper
    //     is invisible then, so there is no reason to decode it. We only consider
    //     a window ON THE SAME monitor as the video; a maximised window on the
    //     other monitor leaves our wallpaper visible and must not pause it.
    HWND fg = GetForegroundWindow();
    if (fg) {
        wchar_t cls[64] = {};
        GetClassNameW(fg, cls, 63);
        // The desktop/shell itself does not count as "covering" the wallpaper.
        if (lstrcmpW(cls, L"Progman") != 0 && lstrcmpW(cls, L"WorkerW") != 0 &&
            lstrcmpW(cls, L"Shell_TrayWnd") != 0) {
            if (MonitorFromWindow(fg, MONITOR_DEFAULTTONULL) == m_hmon && IsWindowVisible(fg)) {
                RECT fr{};
                // Compare against the WORK AREA (monitor minus taskbar): a
                // maximised window fills the work area exactly, and the wallpaper
                // behind the taskbar is not visible anyway.
                if (GetWindowRect(fg, &fr) &&
                    fr.left <= m_monWork.left && fr.top <= m_monWork.top &&
                    fr.right >= m_monWork.right && fr.bottom >= m_monWork.bottom) {
                    return true;   // visible wallpaper area fully covered -> pause
                }
            }
        }
    }
    return false;
}

HRESULT Engine::Init(HWND target, const Config& cfg) {
    m_cfg = cfg; m_target = target;
    HR(CreateDevice());
    HR(CreateSwapChain(target));
    HR(CreateShaders());
    HR(OpenVideo(cfg.videoPath));

    // Choose the monitor rectangle, translated so it is relative to the
    // wallpaper surface's top-left (the surface spans the whole virtual desktop
    // area that the WorkerW covers).
    POINT surfOrigin{ 0, 0 };
    ClientToScreen(target, &surfOrigin);
    RECT chosen = g_monitors.empty() ? RECT{0,0,(LONG)m_surfW,(LONG)m_surfH} : g_monitors[0].r;
    if (cfg.monitorIndex >= 0 && cfg.monitorIndex < (int)g_monitors.size())
        chosen = g_monitors[cfg.monitorIndex].r;
    else
        for (auto& mm : g_monitors) if (mm.primary) { chosen = mm.r; break; }

    m_mon = { chosen.left - surfOrigin.x, chosen.top - surfOrigin.y,
              chosen.right - surfOrigin.x, chosen.bottom - surfOrigin.y };
    m_monScreen = chosen;
    m_hmon = MonitorFromRect(&chosen, MONITOR_DEFAULTTOPRIMARY);
    m_monWork = chosen;
    { MONITORINFO mi{ sizeof(mi) }; if (m_hmon && GetMonitorInfoW(m_hmon, &mi)) m_monWork = mi.rcWork; }
    ComputeRects();
    Log(L"engine: target monitor rect (surface-relative) = (%ld,%ld,%ld,%ld)",
        m_mon.left, m_mon.top, m_mon.right, m_mon.bottom);
    return S_OK;
}

void Engine::RunDecodeLoop() {
    using clock = std::chrono::steady_clock;
    const double frameMs = 1000.0 / (m_fps > 0 ? m_fps : 30.0);
    auto next = clock::now();
    bool haveFrame = false;

    while (g_running.load()) {
        if (ShouldPause()) {
            // Idle cheaply; do not touch the GPU while covered/locked.
            std::this_thread::sleep_for(std::chrono::milliseconds(200));
            next = clock::now();
            continue;
        }

        DWORD streamFlags = 0; LONGLONG ts = 0;
        ComPtr<IMFSample> sample;
        HRESULT hr = m_reader->ReadSample((DWORD)MF_SOURCE_READER_FIRST_VIDEO_STREAM, 0,
                                          nullptr, &streamFlags, &ts, &sample);
        if (FAILED(hr)) { Log(L"mf: ReadSample -> %s", HrStr(hr).c_str()); break; }

        if (streamFlags & MF_SOURCE_READERF_ENDOFSTREAM) {
            if (!m_cfg.loop) { Log(L"mf: end of stream, loop disabled"); break; }
            PROPVARIANT z; PropVariantInit(&z); z.vt = VT_I8; z.hVal.QuadPart = 0;
            m_reader->SetCurrentPosition(GUID_NULL, z);
            PropVariantClear(&z);
            continue;
        }

        if (sample) {
            if (SUCCEEDED(UploadSample(sample.Get()))) haveFrame = true;
        }

        if (haveFrame) RenderFrame();

        // Pace to the video frame rate with a steady accumulator (no drift).
        next += std::chrono::microseconds((long long)(frameMs * 1000.0));
        auto now = clock::now();
        if (next > now) std::this_thread::sleep_for(next - now);
        else            next = now;  // we fell behind; resync
    }
    Log(L"engine: decode loop exited");
}

void Engine::Shutdown() {
    if (m_ctx) m_ctx->ClearState();
    m_reader.Reset();
    m_devMgr.Reset();
    // Present a final black frame so no stale video lingers.
    if (m_rtv && m_ctx && m_swap) {
        const float black[4] = { 0, 0, 0, 1 };
        m_ctx->ClearRenderTargetView(m_rtv.Get(), black);
        m_swap->Present(0, 0);
    }
}

// -----------------------------------------------------------------------------
//  Section 6:  hidden message window (session-lock / power / shutdown signals)
// -----------------------------------------------------------------------------

static HPOWERNOTIFY g_powerNotify = nullptr;

static LRESULT CALLBACK MsgWndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_WTSSESSION_CHANGE:
        if (g_engine) {
            if (wp == WTS_SESSION_LOCK)   g_engine->OnSessionLock(true);
            if (wp == WTS_SESSION_UNLOCK) g_engine->OnSessionLock(false);
        }
        return 0;
    case WM_POWERBROADCAST:
        if (wp == PBT_POWERSETTINGCHANGE && g_engine) {
            auto* p = reinterpret_cast<POWERBROADCAST_SETTING*>(lp);
            if (p && IsEqualGUID(p->PowerSetting, GUID_CONSOLE_DISPLAY_STATE)) {
                DWORD state = p->Data[0];        // 0 = off, 1 = on, 2 = dimmed
                g_engine->OnDisplayOff(state == 0);
            }
        }
        return TRUE;
    case WM_ENDSESSION:
    case WM_CLOSE:
    case WM_QUERYENDSESSION:
        g_running.store(false);
        return (msg == WM_QUERYENDSESSION) ? TRUE : 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

// -----------------------------------------------------------------------------
//  Section 7:  single-instance guard + --stop signalling
// -----------------------------------------------------------------------------

static const wchar_t* kMutexName = L"Local\\secure-wallpaper.single-instance";
static const wchar_t* kStopEvent = L"Local\\secure-wallpaper.stop";

// -----------------------------------------------------------------------------
//  Section 8:  entry point
// -----------------------------------------------------------------------------

int WINAPI wWinMain(HINSTANCE hInst, HINSTANCE, LPWSTR, int) {
    g_exeDir = ExeDir();
    g_logPath = g_exeDir + L"\\secure-wallpaper.log";

    // Harden the process before doing anything that loads additional DLLs.
    ApplySecurityHardening();

    // ---- parse command line ----
    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    std::wstring overrideVideo; int overrideMon = INT_MIN; bool doStop = false;
    for (int i = 1; i < argc; ++i) {
        std::wstring a = argv[i];
        if (a == L"--stop") doStop = true;
        else if (a == L"--video" && i + 1 < argc) overrideVideo = argv[++i];
        else if (a == L"--monitor" && i + 1 < argc) overrideMon = _wtoi(argv[++i]);
    }
    if (argv) LocalFree(argv);

    // ---- --stop: signal a running instance and exit ----
    if (doStop) {
        HANDLE ev = OpenEventW(EVENT_MODIFY_STATE, FALSE, kStopEvent);
        if (ev) { SetEvent(ev); CloseHandle(ev); Log(L"stop: signalled running instance"); }
        else    { Log(L"stop: no running instance found"); }
        return 0;
    }

    // ---- single instance ----
    HANDLE mutex = CreateMutexW(nullptr, TRUE, kMutexName);
    if (mutex && GetLastError() == ERROR_ALREADY_EXISTS) {
        Log(L"another instance is already running; exiting");
        return 0;
    }
    HANDLE stopEvent = CreateEventW(nullptr, TRUE, FALSE, kStopEvent);

    // ---- COM + Media Foundation ----
    HRESULT hrInit = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    if (FAILED(hrInit)) { Log(L"CoInitializeEx -> %s", HrStr(hrInit).c_str()); return 1; }
    HRESULT hrMf = MFStartup(MF_VERSION, MFSTARTUP_LITE);
    if (FAILED(hrMf)) { Log(L"MFStartup -> %s", HrStr(hrMf).c_str()); CoUninitialize(); return 1; }

    // ---- config ----
    Config cfg = LoadConfig(g_exeDir + L"\\config.ini");
    if (!overrideVideo.empty()) cfg.videoPath = overrideVideo;
    if (overrideMon != INT_MIN) cfg.monitorIndex = overrideMon;
    if (cfg.videoPath.empty()) {
        Log(L"no video configured. Set 'video=' in config.ini or pass --video <path>.");
        MFShutdown(); CoUninitialize(); return 2;
    }
    // Normalise/validate the path and make sure it exists before we touch the desktop.
    if (!PathFileExistsW(cfg.videoPath.c_str())) {
        Log(L"video file not found: %s", cfg.videoPath.c_str());
        MFShutdown(); CoUninitialize(); return 2;
    }

    // ---- enumerate monitors ----
    g_monitors.clear();
    EnumDisplayMonitors(nullptr, nullptr, EnumMon, 0);
    Log(L"monitors: %zu detected", g_monitors.size());

    // ---- hidden message-only window for session/power/shutdown events ----
    WNDCLASSW wc{}; wc.lpfnWndProc = MsgWndProc; wc.hInstance = hInst;
    wc.lpszClassName = L"secure-wallpaper-msg";
    RegisterClassW(&wc);
    HWND msgWnd = CreateWindowExW(0, wc.lpszClassName, L"", 0, 0, 0, 0, 0,
                                  HWND_MESSAGE, nullptr, hInst, nullptr);
    WTSRegisterSessionNotification(msgWnd, NOTIFY_FOR_THIS_SESSION);
    g_powerNotify = RegisterPowerSettingNotification(msgWnd, &GUID_CONSOLE_DISPLAY_STATE,
                                                     DEVICE_NOTIFY_WINDOW_HANDLE);

    // ---- attach to the desktop wallpaper layer ----
    HWND target = FindWallpaperTarget();
    if (!target) {
        Log(L"could not locate the wallpaper window");
        MFShutdown(); CoUninitialize(); return 3;
    }

    // ---- build the engine ----
    Engine engine; g_engine = &engine;
    HRESULT hr = engine.Init(target, cfg);
    if (FAILED(hr)) {
        Log(L"engine init failed -> %s", HrStr(hr).c_str());
        g_engine = nullptr; MFShutdown(); CoUninitialize(); return 4;
    }

    // ---- run: decode/render on a worker thread, pump messages on the main thread ----
    std::thread worker([&] { engine.RunDecodeLoop(); });

    MSG m{};
    while (g_running.load()) {
        // Wake on either a window message or the stop event.
        DWORD w = MsgWaitForMultipleObjects(1, &stopEvent, FALSE, INFINITE, QS_ALLINPUT);
        if (w == WAIT_OBJECT_0) { g_running.store(false); break; }
        while (PeekMessageW(&m, nullptr, 0, 0, PM_REMOVE)) {
            if (m.message == WM_QUIT) { g_running.store(false); break; }
            TranslateMessage(&m); DispatchMessageW(&m);
        }
    }

    g_running.store(false);
    if (worker.joinable()) worker.join();
    engine.Shutdown();
    g_engine = nullptr;

    // ---- clean teardown ----
    if (g_powerNotify) UnregisterPowerSettingNotification(g_powerNotify);
    WTSUnRegisterSessionNotification(msgWnd);
    if (msgWnd) DestroyWindow(msgWnd);
    MFShutdown();
    CoUninitialize();
    if (stopEvent) CloseHandle(stopEvent);
    if (mutex) { ReleaseMutex(mutex); CloseHandle(mutex); }

    // Ask Explorer to repaint the desktop so no black frame lingers.
    SystemParametersInfoW(SPI_SETDESKWALLPAPER, 0, nullptr, SPIF_SENDCHANGE);
    Log(L"exited cleanly");
    return 0;
}
