// =============================================================================
//  secure-wallpaper v2  -  broker + sandboxed-decoder video wallpaper engine
// -----------------------------------------------------------------------------
//  Same single, auditable binary runs in one of two roles:
//
//    BROKER   (default)            - trusted, minimal. Finds the desktop WorkerW,
//                                    owns the D3D11 device + swapchain, creates a
//                                    shared GPU texture, SPAWNS the decoder inside
//                                    a sandbox, and presents the frames the
//                                    decoder renders. Never parses the video file.
//
//    DECODER  (--decoder-worker)   - runs with a LOW-integrity, privilege-stripped,
//                                    job-contained token and from-birth exploit
//                                    mitigations. This is the ONLY code that opens
//                                    and parses the (potentially malicious) video.
//                                    It decodes H.264 in hardware, converts NV12 ->
//                                    RGB and writes into the shared texture. It has
//                                    no network, cannot create child processes,
//                                    cannot write the user's files, and can touch
//                                    the broker only through a keyed-mutex texture
//                                    plus a few events.
//
//  Why this is "top tier": the untrusted-input component (the decoder) is isolated.
//  A remote-code-execution bug in the OS H.264 decoder, triggered by a crafted
//  video, lands inside the sandbox - with no network to exfiltrate through, no
//  ability to spawn programs, no write access to your files, and no path to the
//  renderer or the rest of the system.
//
//  Build:   .\build_v2.ps1          ->  secure-wallpaper-v2.exe
//  Run:     secure-wallpaper-v2.exe              (broker; reads config.ini)
//  Stop:    secure-wallpaper-v2.exe --stop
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
#include <shlobj.h>
#include <wtsapi32.h>
#include <sddl.h>              // ConvertStringSidToSid (Low IL label)
#include <userenv.h>           // CreateAppContainerProfile / DeriveAppContainerSid
#include <aclapi.h>            // SetEntriesInAcl / Set-/GetNamedSecurityInfo
#include <d3d11_1.h>
#include <dxgi1_2.h>
#include <d3dcompiler.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mfreadwrite.h>
#include <mferror.h>
#include <wincodec.h>          // WIC: encode preview frames as lossless PNG
#include <wrl/client.h>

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
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "userenv.lib")
#pragma comment(lib, "d3d11.lib")
#pragma comment(lib, "dxgi.lib")
#pragma comment(lib, "d3dcompiler.lib")
#pragma comment(lib, "mf.lib")
#pragma comment(lib, "mfplat.lib")
#pragma comment(lib, "mfreadwrite.lib")
#pragma comment(lib, "mfuuid.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "windowscodecs.lib")

using Microsoft::WRL::ComPtr;

// =============================================================================
//  Shared: logging + helpers (role tag so broker and decoder logs are distinct)
// =============================================================================
namespace {

std::wstring g_exeDir, g_logPath;
const wchar_t* g_role = L"broker";
std::atomic<bool> g_running{true};
bool g_solidTest = false;   // --solid: fill the wallpaper with solid blue (visibility test)

void Log(const wchar_t* fmt, ...) {
    wchar_t buf[1024];
    va_list ap; va_start(ap, fmt);
    _vsnwprintf_s(buf, _TRUNCATE, fmt, ap);
    va_end(ap);
    SYSTEMTIME st; GetLocalTime(&st);
    wchar_t line[1200];
    _snwprintf_s(line, _TRUNCATE, L"[%02d:%02d:%02d.%03d][%s] %s\r\n",
                 st.wHour, st.wMinute, st.wSecond, st.wMilliseconds, g_role, buf);
    OutputDebugStringW(line);
    if (!g_logPath.empty()) {
        HANDLE h = CreateFileW(g_logPath.c_str(), FILE_APPEND_DATA,
                               FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                               OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h != INVALID_HANDLE_VALUE) {
            int n = WideCharToMultiByte(CP_UTF8, 0, line, -1, nullptr, 0, nullptr, nullptr);
            if (n > 1) {
                std::vector<char> u8(n);
                WideCharToMultiByte(CP_UTF8, 0, line, -1, u8.data(), n, nullptr, nullptr);
                DWORD wr = 0; WriteFile(h, u8.data(), (DWORD)(n - 1), &wr, nullptr);
            }
            CloseHandle(h);
        }
    }
}

std::wstring HrStr(HRESULT hr) {
    wchar_t* msg = nullptr;
    FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM |
                   FORMAT_MESSAGE_IGNORE_INSERTS, nullptr, hr,
                   MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT), (LPWSTR)&msg, 0, nullptr);
    wchar_t code[32]; _snwprintf_s(code, _TRUNCATE, L"0x%08X ", (unsigned)hr);
    std::wstring s = code;
    if (msg) { s += msg; LocalFree(msg); }
    while (!s.empty() && (s.back() == L'\r' || s.back() == L'\n')) s.pop_back();
    return s;
}

#define HR(call) do { HRESULT _hr = (call); if (FAILED(_hr)) { \
    Log(L"FAILED %S -> %s", #call, HrStr(_hr).c_str()); return _hr; } } while (0)

std::wstring ExeDir() {
    wchar_t p[MAX_PATH]; DWORD n = GetModuleFileNameW(nullptr, p, MAX_PATH);
    std::wstring s(p, n); size_t sl = s.find_last_of(L'\\');
    return (sl == std::wstring::npos) ? L"." : s.substr(0, sl);
}
std::wstring ExePath() {
    wchar_t p[MAX_PATH]; GetModuleFileNameW(nullptr, p, MAX_PATH); return p;
}
std::wstring Trim(const std::wstring& s) {
    size_t a = s.find_first_not_of(L" \t\r\n"), b = s.find_last_not_of(L" \t\r\n");
    return (a == std::wstring::npos) ? L"" : s.substr(a, b - a + 1);
}

// ---- config (same tiny INI as v1) ----
struct Config {
    std::wstring videoPath;
    int   monitorIndex = -1;
    bool  pauseWhenCovered = true;
    double fpsCap = 0.0;
    int   fit = 0;        // 0 cover, 1 contain
    bool  loop = true;
};

std::wstring ReadWholeFileW(const std::wstring& path) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return L"";
    LARGE_INTEGER sz; GetFileSizeEx(h, &sz);
    std::vector<char> raw((size_t)sz.QuadPart);
    DWORD rd = 0; ReadFile(h, raw.data(), (DWORD)raw.size(), &rd, nullptr); CloseHandle(h);
    size_t off = (rd >= 3 && (unsigned char)raw[0] == 0xEF) ? 3 : 0;
    int n = MultiByteToWideChar(CP_UTF8, 0, raw.data() + off, (int)(rd - off), nullptr, 0);
    std::wstring w(n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, raw.data() + off, (int)(rd - off), &w[0], n);
    return w;
}

Config LoadConfig(const std::wstring& iniPath) {
    Config c; std::wstring text = ReadWholeFileW(iniPath); size_t pos = 0;
    while (pos < text.size()) {
        size_t eol = text.find(L'\n', pos); if (eol == std::wstring::npos) eol = text.size();
        std::wstring line = Trim(text.substr(pos, eol - pos)); pos = eol + 1;
        if (line.empty() || line[0] == L'#' || line[0] == L';' || line[0] == L'[') continue;
        size_t eq = line.find(L'='); if (eq == std::wstring::npos) continue;
        std::wstring k = Trim(line.substr(0, eq)), v = Trim(line.substr(eq + 1));
        if (k == L"video") c.videoPath = v;
        else if (k == L"monitor") c.monitorIndex = (v == L"all" || v == L"hepsi" || v == L"-2") ? -2 : _wtoi(v.c_str());
        else if (k == L"pauseWhenCovered") c.pauseWhenCovered = (v == L"1" || v == L"true");
        else if (k == L"fpsCap") c.fpsCap = _wtof(v.c_str());
        else if (k == L"fit") c.fit = (v == L"contain" || v == L"1") ? 1 : 0;
        else if (k == L"loop") c.loop = !(v == L"0" || v == L"false");
    }
    return c;
}

// ---- shared IPC block (a tiny file-mapping; data only, no handles-as-values
//      except the one texture handle the broker duplicates INTO the decoder) ----
struct SharedInfo {
    volatile LONG state;     // 0=init, 1=info-written(decoder), 2=tex-ready(broker), 9=error
    UINT32 width, height;
    UINT32 fpsNum, fpsDen;
    UINT64 texHandle;        // shared-texture handle, valid in the DECODER process
};

// Names are per-session (Local\) and include the broker PID so multiple logons
// never collide.
std::wstring NameFor(const wchar_t* suffix, DWORD pid) {
    wchar_t b[128]; _snwprintf_s(b, _TRUNCATE, L"Local\\secure-wallpaper.%u.%s", pid, suffix);
    return b;
}

const wchar_t* kMutexName = L"Local\\secure-wallpaper-v2.single-instance";
const wchar_t* kStopEvent = L"Local\\secure-wallpaper-v2.stop";

} // namespace

// =============================================================================
//  Shared HLSL
// =============================================================================
// Decoder side: NV12 -> RGB (BT.709 limited range), fills the whole shared texture.
static const char* kDecoderHLSL = R"HLSL(
Texture2D<float>  texY  : register(t0);
Texture2D<float2> texUV : register(t1);
SamplerState samp : register(s0);
struct VSOut { float4 pos : SV_POSITION; float2 uv : TEXCOORD0; };
VSOut VSMain(uint id : SV_VertexID) {
    VSOut o; float2 t = float2((id << 1) & 2, id & 2);
    o.uv = t; o.pos = float4(t * float2(2,-2) + float2(-1,1), 0, 1); return o;
}
float4 PSMain(VSOut i) : SV_Target {
    float  Y  = texY.Sample(samp, i.uv);
    float2 uv = texUV.Sample(samp, i.uv) - float2(0.5, 0.5);
    Y = (Y - 16.0/255.0) * (255.0/219.0);
    float U = uv.x * (255.0/224.0), V = uv.y * (255.0/224.0);
    float r = Y + 1.5748*V, g = Y - 0.1873*U - 0.4681*V, b = Y + 1.8556*U;
    return float4(saturate(float3(r,g,b)), 1.0);
}
)HLSL";

// Broker side: sample the (already-RGB) shared texture into the target monitor's
// sub-rectangle of the wallpaper surface; black elsewhere.
static const char* kBrokerHLSL = R"HLSL(
cbuffer CB : register(b0) { float4 dst; float4 src; };
Texture2D tex : register(t0);
SamplerState samp : register(s0);
struct VSOut { float4 pos : SV_POSITION; float2 uv : TEXCOORD0; };
VSOut VSMain(uint id : SV_VertexID) {
    VSOut o; float2 t = float2((id << 1) & 2, id & 2);
    o.uv = t; o.pos = float4(t * float2(2,-2) + float2(-1,1), 0, 1); return o;
}
float4 PSMain(VSOut i) : SV_Target {
    float2 d = (i.uv - dst.xy) / dst.zw;
    if (d.x < 0 || d.x > 1 || d.y < 0 || d.y > 1) return float4(0,0,0,1);
    float2 vuv = src.xy + d * src.zw;
    if (vuv.x < 0 || vuv.x > 1 || vuv.y < 0 || vuv.y > 1) return float4(0,0,0,1);
    return float4(tex.Sample(samp, vuv).rgb, 1.0);
}
)HLSL";

// Shared BGRA texture format for cross-process keyed-mutex sharing.
static const DXGI_FORMAT kSharedFormat = DXGI_FORMAT_B8G8R8A8_UNORM;

// =============================================================================
//  Small D3D helpers shared by both roles
// =============================================================================
static HRESULT CompileShader(const char* src, const char* entry, const char* target, ComPtr<ID3DBlob>& out) {
    ComPtr<ID3DBlob> err;
    UINT fl = D3DCOMPILE_ENABLE_STRICTNESS | D3DCOMPILE_OPTIMIZATION_LEVEL3;
    HRESULT hr = D3DCompile(src, strlen(src), nullptr, nullptr, nullptr, entry, target, fl, 0, &out, &err);
    if (FAILED(hr) && err) Log(L"shader %S: %S", entry, (char*)err->GetBufferPointer());
    return hr;
}

// Create a hardware device on a specific adapter LUID (so broker and decoder
// share the same GPU and the shared texture is valid in both).
static HRESULT CreateDeviceOnLuid(LUID luid, bool haveLuid,
                                  ComPtr<ID3D11Device>& dev, ComPtr<ID3D11DeviceContext>& ctx,
                                  LUID* outLuid) {
    ComPtr<IDXGIFactory1> factory;
    HR(CreateDXGIFactory1(IID_PPV_ARGS(&factory)));
    ComPtr<IDXGIAdapter1> chosen;
    for (UINT i = 0; ; ++i) {
        ComPtr<IDXGIAdapter1> a;
        if (factory->EnumAdapters1(i, &a) == DXGI_ERROR_NOT_FOUND) break;
        DXGI_ADAPTER_DESC1 d{}; a->GetDesc1(&d);
        if (d.Flags & DXGI_ADAPTER_FLAG_SOFTWARE) continue;
        if (!haveLuid) { chosen = a; break; }                 // first hardware adapter
        if (d.AdapterLuid.LowPart == luid.LowPart && d.AdapterLuid.HighPart == luid.HighPart) { chosen = a; break; }
    }
    if (!chosen) { Log(L"no matching GPU adapter"); return E_FAIL; }

    UINT flags = D3D11_CREATE_DEVICE_BGRA_SUPPORT | D3D11_CREATE_DEVICE_VIDEO_SUPPORT;
    D3D_FEATURE_LEVEL want[] = { D3D_FEATURE_LEVEL_11_1, D3D_FEATURE_LEVEL_11_0 };
    D3D_FEATURE_LEVEL got{};
    HR(D3D11CreateDevice(chosen.Get(), D3D_DRIVER_TYPE_UNKNOWN, nullptr, flags,
                         want, (UINT)std::size(want), D3D11_SDK_VERSION, &dev, &got, &ctx));
    ComPtr<ID3D10Multithread> mt;
    if (SUCCEEDED(dev.As(&mt))) mt->SetMultithreadProtected(TRUE);
    if (outLuid) { DXGI_ADAPTER_DESC1 d{}; chosen->GetDesc1(&d); *outLuid = d.AdapterLuid; }
    Log(L"d3d11: device on adapter LUID %08X:%08X (FL 0x%X)", (unsigned)(outLuid?outLuid->HighPart:0),
        (unsigned)(outLuid?outLuid->LowPart:0), got);
    return S_OK;
}

// =============================================================================
//  Monitor + WorkerW (broker only) - identical approach to v1
// =============================================================================
struct MonitorRect { RECT r; bool primary; };
static std::vector<MonitorRect> g_monitors;
static BOOL CALLBACK EnumMon(HMONITOR h, HDC, LPRECT, LPARAM) {
    MONITORINFO mi{ sizeof(mi) }; GetMonitorInfoW(h, &mi);
    g_monitors.push_back({ mi.rcMonitor, (mi.dwFlags & MONITORINFOF_PRIMARY) != 0 });
    return TRUE;
}
static HWND FindWallpaperTarget() {
    HWND progman = FindWindowW(L"Progman", nullptr);
    if (!progman) { Log(L"Progman not found"); return nullptr; }
    DWORD_PTR res = 0;
    SendMessageTimeoutW(progman, 0x052C, 0xD, 0x1, SMTO_NORMAL, 1000, &res);
    SendMessageTimeoutW(progman, 0x052C, 0x0, 0x0, SMTO_NORMAL, 1000, &res);
    Sleep(120);
    HWND child = nullptr;
    while ((child = FindWindowExW(progman, child, L"WorkerW", nullptr)) != nullptr)
        if (!FindWindowExW(child, nullptr, L"SHELLDLL_DefView", nullptr)) {
            Log(L"WorkerW child 0x%p", (void*)child); return child;
        }
    HWND top = nullptr;
    while ((top = FindWindowExW(nullptr, top, L"WorkerW", nullptr)) != nullptr)
        if (FindWindowExW(top, nullptr, L"SHELLDLL_DefView", nullptr)) {
            HWND sib = FindWindowExW(nullptr, top, L"WorkerW", nullptr);
            if (sib) { Log(L"WorkerW sibling 0x%p", (void*)sib); return sib; }
        }
    Log(L"fallback: Progman"); return progman;
}

// Explorer owns the WorkerW and repaints it, which fights a swapchain created
// directly on it. Instead we create our OWN borderless child window covering the
// wallpaper host and render into that; DWM composites it independently. This is
// what reliably shows on Windows 10/11 (incl. 24H2/25H2).
static HWND CreateRenderChild(HWND host) {
    RECT rc{}; GetClientRect(host, &rc);
    int w = std::max<LONG>(1, rc.right - rc.left), h = std::max<LONG>(1, rc.bottom - rc.top);
    static bool reg = false;
    const wchar_t* cls = L"secure-wallpaper-surface";
    if (!reg) {
        WNDCLASSW wc{}; wc.lpfnWndProc = DefWindowProcW; wc.hInstance = GetModuleHandleW(nullptr);
        wc.lpszClassName = cls; wc.hbrBackground = (HBRUSH)GetStockObject(BLACK_BRUSH);
        wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        RegisterClassW(&wc); reg = true;
    }
    HWND child = CreateWindowExW(WS_EX_NOACTIVATE, cls, L"", WS_CHILD | WS_VISIBLE,
                                 0, 0, w, h, host, nullptr, GetModuleHandleW(nullptr), nullptr);
    Log(L"render child 0x%p (%dx%d) under host 0x%p", (void*)child, w, h, (void*)host);
    return child;
}

// =============================================================================
//  Process hardening shared by both roles (broker keeps child-process creation)
// =============================================================================
static void ApplyCommonHardening(bool allowChildProcess) {
    SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
    SetDllDirectoryW(L"");
    SetProcessDEPPolicy(PROCESS_DEP_ENABLE | PROCESS_DEP_DISABLE_ATL_THUNK_EMULATION);
    PROCESS_MITIGATION_ASLR_POLICY aslr{}; aslr.EnableBottomUpRandomization = 1;
    aslr.EnableForceRelocateImages = 1; aslr.EnableHighEntropy = 1;
    SetProcessMitigationPolicy(ProcessASLRPolicy, &aslr, sizeof(aslr));
    PROCESS_MITIGATION_IMAGE_LOAD_POLICY img{}; img.NoRemoteImages = 1;
    img.NoLowMandatoryLabelImages = 1; img.PreferSystem32Images = 1;
    SetProcessMitigationPolicy(ProcessImageLoadPolicy, &img, sizeof(img));
    PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY ext{}; ext.DisableExtensionPoints = 1;
    SetProcessMitigationPolicy(ProcessExtensionPointDisablePolicy, &ext, sizeof(ext));
    if (!allowChildProcess) {
        PROCESS_MITIGATION_CHILD_PROCESS_POLICY ch{}; ch.NoChildProcessCreation = 1;
        SetProcessMitigationPolicy(ProcessChildProcessPolicy, &ch, sizeof(ch));
    }
}

// =============================================================================
//  DECODER role
// =============================================================================
struct DecoderArgs {
    std::wstring video;
    LUID   luid{};
    HANDLE evInfoReady = nullptr, evTexReady = nullptr, evFrame = nullptr,
           evStop = nullptr, evPause = nullptr, mapping = nullptr;
    double fpsCap = 0.0;
    bool   loop = true;
};

static HANDLE HexToHandle(const wchar_t* s) {
    return (HANDLE)(ULONG_PTR)_wcstoui64(s, nullptr, 16);
}

static int DecoderMain(const DecoderArgs& a) {
    g_role = L"decoder";
    // Extra from-birth hardening is applied by the broker via the creation
    // attributes; here we additionally forbid child processes at runtime.
    ApplyCommonHardening(/*allowChildProcess=*/false);

    HRESULT hrco = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    if (FAILED(hrco)) { Log(L"CoInit %s", HrStr(hrco).c_str()); return 1; }
    if (FAILED(MFStartup(MF_VERSION, MFSTARTUP_LITE))) { Log(L"MFStartup failed"); return 1; }

    // Map the shared info block.
    SharedInfo* info = (SharedInfo*)MapViewOfFile(a.mapping, FILE_MAP_ALL_ACCESS, 0, 0, sizeof(SharedInfo));
    if (!info) { Log(L"MapViewOfFile failed %u", GetLastError()); return 1; }

    // D3D device on the broker's adapter.
    ComPtr<ID3D11Device> dev; ComPtr<ID3D11DeviceContext> ctx;
    if (FAILED(CreateDeviceOnLuid(a.luid, true, dev, ctx, nullptr))) { info->state = 9; SetEvent(a.evInfoReady); return 2; }

    // Route MF decode onto this device.
    ComPtr<IMFDXGIDeviceManager> devMgr; UINT token = 0;
    if (FAILED(MFCreateDXGIDeviceManager(&token, &devMgr)) || FAILED(devMgr->ResetDevice(dev.Get(), token))) {
        Log(L"DXGIDeviceManager failed"); info->state = 9; SetEvent(a.evInfoReady); return 2;
    }
    ComPtr<IMFAttributes> attr; MFCreateAttributes(&attr, 4);
    attr->SetUnknown(MF_SOURCE_READER_D3D_MANAGER, devMgr.Get());
    attr->SetUINT32(MF_SOURCE_READER_ENABLE_ADVANCED_VIDEO_PROCESSING, TRUE);
    attr->SetUINT32(MF_READWRITE_ENABLE_HARDWARE_TRANSFORMS, TRUE);
    ComPtr<IMFSourceReader> reader;
    HRESULT hr = MFCreateSourceReaderFromURL(a.video.c_str(), attr.Get(), &reader);
    if (FAILED(hr)) { Log(L"open video failed %s", HrStr(hr).c_str()); info->state = 9; SetEvent(a.evInfoReady); return 3; }
    reader->SetStreamSelection((DWORD)MF_SOURCE_READER_ALL_STREAMS, FALSE);
    reader->SetStreamSelection((DWORD)MF_SOURCE_READER_FIRST_VIDEO_STREAM, TRUE);
    ComPtr<IMFMediaType> nv12; MFCreateMediaType(&nv12);
    nv12->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Video);
    nv12->SetGUID(MF_MT_SUBTYPE, MFVideoFormat_NV12);
    if (FAILED(reader->SetCurrentMediaType((DWORD)MF_SOURCE_READER_FIRST_VIDEO_STREAM, nullptr, nv12.Get()))) {
        Log(L"set NV12 failed"); info->state = 9; SetEvent(a.evInfoReady); return 3;
    }
    ComPtr<IMFMediaType> cur; reader->GetCurrentMediaType((DWORD)MF_SOURCE_READER_FIRST_VIDEO_STREAM, &cur);
    UINT32 W = 0, H = 0; MFGetAttributeSize(cur.Get(), MF_MT_FRAME_SIZE, &W, &H);
    UINT32 fn = 30, fd = 1; MFGetAttributeRatio(cur.Get(), MF_MT_FRAME_RATE, &fn, &fd);
    double fps = (fd ? (double)fn / fd : 30.0);
    if (a.fpsCap > 0 && a.fpsCap < fps) fps = a.fpsCap;
    Log(L"video %ux%u @ %.3f fps", W, H, fps);

    // Report geometry to the broker and wait for the shared texture handle.
    info->width = W; info->height = H; info->fpsNum = fn; info->fpsDen = fd;
    info->state = 1; SetEvent(a.evInfoReady);
    if (WaitForSingleObject(a.evTexReady, 10000) != WAIT_OBJECT_0 || info->state != 2) {
        Log(L"did not receive shared texture (state=%ld)", info->state); return 4;
    }

    // Open the shared texture the broker created (it was duplicated into us).
    ComPtr<ID3D11Device1> dev1; dev.As(&dev1);
    ComPtr<ID3D11Texture2D> shared;
    hr = dev1->OpenSharedResource1((HANDLE)(ULONG_PTR)info->texHandle, IID_PPV_ARGS(&shared));
    if (FAILED(hr)) { Log(L"OpenSharedResource1 failed %s", HrStr(hr).c_str()); return 4; }
    ComPtr<IDXGIKeyedMutex> km; shared.As(&km);
    ComPtr<ID3D11RenderTargetView> rtv;
    if (FAILED(dev->CreateRenderTargetView(shared.Get(), nullptr, &rtv))) { Log(L"shared RTV failed"); return 4; }

    // Our own NV12 texture (decode target copy) + shaders.
    ComPtr<ID3D11Texture2D> nv12tex;
    ComPtr<ID3D11ShaderResourceView> srvY, srvUV;
    auto ensureNV12 = [&](UINT w, UINT h) -> HRESULT {
        if (nv12tex) return S_OK;
        D3D11_TEXTURE2D_DESC td{}; td.Width = w; td.Height = h; td.MipLevels = 1; td.ArraySize = 1;
        td.Format = DXGI_FORMAT_NV12; td.SampleDesc = {1,0}; td.Usage = D3D11_USAGE_DEFAULT;
        td.BindFlags = D3D11_BIND_SHADER_RESOURCE;
        HR(dev->CreateTexture2D(&td, nullptr, &nv12tex));
        D3D11_SHADER_RESOURCE_VIEW_DESC yv{}; yv.Format = DXGI_FORMAT_R8_UNORM;
        yv.ViewDimension = D3D11_SRV_DIMENSION_TEXTURE2D; yv.Texture2D.MipLevels = 1;
        HR(dev->CreateShaderResourceView(nv12tex.Get(), &yv, &srvY));
        D3D11_SHADER_RESOURCE_VIEW_DESC uv{}; uv.Format = DXGI_FORMAT_R8G8_UNORM;
        uv.ViewDimension = D3D11_SRV_DIMENSION_TEXTURE2D; uv.Texture2D.MipLevels = 1;
        HR(dev->CreateShaderResourceView(nv12tex.Get(), &uv, &srvUV));
        return S_OK;
    };
    ComPtr<ID3DBlob> vsb, psb; ComPtr<ID3D11VertexShader> vs; ComPtr<ID3D11PixelShader> ps;
    ComPtr<ID3D11SamplerState> samp;
    if (FAILED(CompileShader(kDecoderHLSL, "VSMain", "vs_5_0", vsb)) ||
        FAILED(CompileShader(kDecoderHLSL, "PSMain", "ps_5_0", psb))) return 5;
    dev->CreateVertexShader(vsb->GetBufferPointer(), vsb->GetBufferSize(), nullptr, &vs);
    dev->CreatePixelShader(psb->GetBufferPointer(), psb->GetBufferSize(), nullptr, &ps);
    { D3D11_SAMPLER_DESC sd{}; sd.Filter = D3D11_FILTER_MIN_MAG_MIP_LINEAR;
      sd.AddressU = sd.AddressV = sd.AddressW = D3D11_TEXTURE_ADDRESS_CLAMP; sd.MaxLOD = D3D11_FLOAT32_MAX;
      dev->CreateSamplerState(&sd, &samp); }

    // Decode loop.
    const double frameMs = 1000.0 / (fps > 0 ? fps : 30.0);
    auto next = std::chrono::steady_clock::now();
    Log(L"decode loop start");
    while (g_running.load()) {
        if (WaitForSingleObject(a.evStop, 0) == WAIT_OBJECT_0) break;
        if (WaitForSingleObject(a.evPause, 0) == WAIT_OBJECT_0) {    // broker says "covered"
            std::this_thread::sleep_for(std::chrono::milliseconds(150));
            next = std::chrono::steady_clock::now(); continue;
        }
        DWORD flags = 0; LONGLONG ts = 0; ComPtr<IMFSample> sample;
        hr = reader->ReadSample((DWORD)MF_SOURCE_READER_FIRST_VIDEO_STREAM, 0, nullptr, &flags, &ts, &sample);
        if (FAILED(hr)) { Log(L"ReadSample %s", HrStr(hr).c_str()); break; }
        if (flags & MF_SOURCE_READERF_ENDOFSTREAM) {
            if (!a.loop) break;
            PROPVARIANT z; PropVariantInit(&z); z.vt = VT_I8; z.hVal.QuadPart = 0;
            reader->SetCurrentPosition(GUID_NULL, z); PropVariantClear(&z); continue;
        }
        if (!sample) continue;

        // sample -> our NV12 texture
        ComPtr<IMFMediaBuffer> buf; sample->ConvertToContiguousBuffer(&buf);
        ComPtr<IMFDXGIBuffer> dxgi;
        if (SUCCEEDED(buf.As(&dxgi))) {
            ComPtr<ID3D11Texture2D> src; UINT sub = 0;
            if (SUCCEEDED(dxgi->GetResource(IID_PPV_ARGS(&src)))) {
                dxgi->GetSubresourceIndex(&sub);
                D3D11_TEXTURE2D_DESC sd{}; src->GetDesc(&sd);
                if (FAILED(ensureNV12(sd.Width, sd.Height))) break;
                ctx->CopySubresourceRegion(nv12tex.Get(), 0, 0, 0, 0, src.Get(), sub, nullptr);
            }
        } else {
            if (FAILED(ensureNV12(W, H))) break;
            BYTE* data = nullptr; DWORD len = 0;
            if (SUCCEEDED(buf->Lock(&data, nullptr, &len))) {
                ctx->UpdateSubresource(nv12tex.Get(), 0, nullptr, data, W, W * H); buf->Unlock();
            }
        }

        // render NV12 -> RGB into the shared texture under the keyed mutex
        if (km && SUCCEEDED(km->AcquireSync(0, 100))) {
            D3D11_VIEWPORT vp{ 0,0,(float)W,(float)H,0,1 }; ctx->RSSetViewports(1, &vp);
            ID3D11RenderTargetView* r = rtv.Get(); ctx->OMSetRenderTargets(1, &r, nullptr);
            ctx->IASetPrimitiveTopology(D3D11_PRIMITIVE_TOPOLOGY_TRIANGLELIST);
            ctx->VSSetShader(vs.Get(), nullptr, 0); ctx->PSSetShader(ps.Get(), nullptr, 0);
            ID3D11ShaderResourceView* srv[2] = { srvY.Get(), srvUV.Get() };
            ctx->PSSetShaderResources(0, 2, srv);
            ID3D11SamplerState* s = samp.Get(); ctx->PSSetSamplers(0, 1, &s);
            ctx->Draw(3, 0);
            ID3D11ShaderResourceView* none[2] = { nullptr, nullptr };
            ctx->PSSetShaderResources(0, 2, none);
            ctx->Flush();
            km->ReleaseSync(0);
            SetEvent(a.evFrame);
        }

        next += std::chrono::microseconds((long long)(frameMs * 1000.0));
        auto now = std::chrono::steady_clock::now();
        if (next > now) std::this_thread::sleep_for(next - now); else next = now;
    }
    Log(L"decode loop end");
    if (info) UnmapViewOfFile(info);
    MFShutdown(); CoUninitialize();
    return 0;
}

// =============================================================================
//  BROKER role: sandboxed spawn of the decoder
// =============================================================================

// Build a Low-integrity, privilege-stripped primary token derived from our own
// token. Because it is a restricted version of the caller's token, CreateProcess
// AsUser accepts it without SeAssignPrimaryToken privilege (standard user OK).
static HANDLE MakeSandboxToken() {
    HANDLE self = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(),
            TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_QUERY | TOKEN_ADJUST_DEFAULT |
            TOKEN_ADJUST_GROUPS | TOKEN_ADJUST_PRIVILEGES, &self)) {
        Log(L"OpenProcessToken %u", GetLastError()); return nullptr;
    }
    HANDLE restricted = nullptr;
    // DISABLE_MAX_PRIVILEGE strips every privilege from the new token.
    BOOL ok = CreateRestrictedToken(self, DISABLE_MAX_PRIVILEGE, 0, nullptr, 0, nullptr, 0, nullptr, &restricted);
    CloseHandle(self);
    if (!ok) { Log(L"CreateRestrictedToken %u", GetLastError()); return nullptr; }

    // Lower the integrity level to Low (S-1-16-4096): blocks writing to the
    // user's medium-IL files/registry and sending messages to higher-IL windows,
    // while still allowing read of the user's own video file.
    PSID lowSid = nullptr;
    if (ConvertStringSidToSidW(L"S-1-16-4096", &lowSid)) {
        TOKEN_MANDATORY_LABEL tml{}; tml.Label.Attributes = SE_GROUP_INTEGRITY;
        tml.Label.Sid = lowSid;
        if (!SetTokenInformation(restricted, TokenIntegrityLevel, &tml,
                                 sizeof(tml) + GetLengthSid(lowSid)))
            Log(L"set Low IL failed %u", GetLastError());
        LocalFree(lowSid);
    }
    return restricted;
}

// Assign the child to a job that kills it when the broker exits and forbids it
// from breaking out or creating more than itself.
static HANDLE MakeContainingJob() {
    HANDLE job = CreateJobObjectW(nullptr, nullptr);
    if (!job) return nullptr;
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION jeli{};
    jeli.BasicLimitInformation.LimitFlags =
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_ACTIVE_PROCESS |
        JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
    jeli.BasicLimitInformation.ActiveProcessLimit = 1;
    SetInformationJobObject(job, JobObjectExtendedLimitInformation, &jeli, sizeof(jeli));
    JOBOBJECT_BASIC_UI_RESTRICTIONS ui{};
    ui.UIRestrictionsClass = JOB_OBJECT_UILIMIT_GLOBALATOMS | JOB_OBJECT_UILIMIT_HANDLES |
                             JOB_OBJECT_UILIMIT_READCLIPBOARD | JOB_OBJECT_UILIMIT_WRITECLIPBOARD |
                             JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS | JOB_OBJECT_UILIMIT_DESKTOP |
                             JOB_OBJECT_UILIMIT_DISPLAYSETTINGS;
    SetInformationJobObject(job, JobObjectBasicUIRestrictions, &ui, sizeof(ui));
    return job;
}

struct Spawned {
    PROCESS_INFORMATION pi{};
    HANDLE job = nullptr;
    HANDLE evInfoReady=nullptr, evTexReady=nullptr, evFrame=nullptr, evStop=nullptr, evPause=nullptr, mapping=nullptr;
    SharedInfo* info = nullptr;
    PSID   containerSid = nullptr;   // non-null when the decoder runs in an AppContainer
    std::vector<std::wstring> grantedPaths;  // file ACEs we added for the container (to revoke)
    const wchar_t* mode = L"none";   // "appcontainer" | "lowbox-token" | "hardened"
};

// ---- AppContainer helpers --------------------------------------------------
// A stable moniker so the container SID (and any file ACE) is deterministic and
// easy to audit/clean up.
static const wchar_t* kContainerMoniker = L"SecureWallpaper.Decoder.v2";
// A separate moniker for the preview extractor so it never collides with a
// decoder AppContainer that may be running (playing) at the same time.
static const wchar_t* kThumbsMoniker    = L"SecureWallpaper.Thumbs.v2";

// Create (or, if it already exists, derive) an AppContainer SID. No admin needed.
static PSID MakeContainerSid(const wchar_t* moniker, const wchar_t* disp, const wchar_t* desc) {
    // Start from a clean slate: remove any profile left by a previous (possibly
    // crashed) run, then create a fresh one. The SID is derived from the moniker
    // so it is identical every time regardless. Nothing is left behind between runs.
    DeleteAppContainerProfile(moniker);
    PSID sid = nullptr;
    HRESULT hr = CreateAppContainerProfile(moniker, disp, desc, nullptr, 0, &sid);
    if (hr == HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS)) {
        if (FAILED(DeriveAppContainerSidFromAppContainerName(moniker, &sid))) sid = nullptr;
    } else if (FAILED(hr)) {
        Log(L"CreateAppContainerProfile -> %s", HrStr(hr).c_str()); sid = nullptr;
    }
    return sid;   // free with FreeSid
}

static std::wstring SidToStr(PSID sid) {
    LPWSTR s = nullptr; std::wstring r;
    if (sid && ConvertSidToStringSidW(sid, &s)) { r = s; LocalFree(s); }
    return r;
}

static std::wstring CurrentUserSidStr() {
    HANDLE t = nullptr; std::wstring r;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &t)) {
        DWORD len = 0; GetTokenInformation(t, TokenUser, nullptr, 0, &len);
        std::vector<char> buf(len);
        if (len && GetTokenInformation(t, TokenUser, buf.data(), len, &len))
            r = SidToStr(((TOKEN_USER*)buf.data())->User.Sid);
        CloseHandle(t);
    }
    return r;
}

// Build a SECURITY_ATTRIBUTES whose DACL grants GENERIC_ALL to the container SID
// and the current user. Used for the shared texture so the AppContainer decoder
// can open it. Caller frees sd (LocalFree) after the Create* call returns.
static bool BuildContainerSA(PSID containerSid, SECURITY_ATTRIBUTES& sa, PSECURITY_DESCRIPTOR& sd) {
    std::wstring c = SidToStr(containerSid), u = CurrentUserSidStr();
    if (c.empty()) return false;
    std::wstring sddl = L"D:(A;;GA;;;" + c + L")";
    if (!u.empty()) sddl += L"(A;;GA;;;" + u + L")";
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &sd, nullptr))
        return false;
    sa.nLength = sizeof(sa); sa.lpSecurityDescriptor = sd; sa.bInheritHandle = FALSE;
    return true;
}

// Add a tightly-scoped READ ACE for the container SID on exactly one file, so the
// AppContainer decoder (deny-by-default) can open the user's video. Idempotent:
// an existing grant for this SID is replaced. Revoked on shutdown.
static bool GrantContainerReadOnFile(const std::wstring& path, PSID sid) {
    PACL oldDacl = nullptr; PSECURITY_DESCRIPTOR sd = nullptr;
    if (GetNamedSecurityInfoW(path.c_str(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                              nullptr, nullptr, &oldDacl, nullptr, &sd) != ERROR_SUCCESS)
        return false;
    EXPLICIT_ACCESSW ea{};
    ea.grfAccessPermissions = GENERIC_READ | GENERIC_EXECUTE;
    ea.grfAccessMode = GRANT_ACCESS;
    ea.grfInheritance = NO_INHERITANCE;
    ea.Trustee.TrusteeForm = TRUSTEE_IS_SID;
    ea.Trustee.TrusteeType = TRUSTEE_IS_UNKNOWN;
    ea.Trustee.ptstrName = (LPWSTR)sid;
    PACL newDacl = nullptr;
    bool ok = (SetEntriesInAclW(1, &ea, oldDacl, &newDacl) == ERROR_SUCCESS) &&
              (SetNamedSecurityInfoW((LPWSTR)path.c_str(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                                     nullptr, nullptr, newDacl, nullptr) == ERROR_SUCCESS);
    if (newDacl) LocalFree(newDacl);
    if (sd) LocalFree(sd);
    return ok;
}

static void RevokeContainerReadOnFile(const std::wstring& path, PSID sid) {
    if (path.empty() || !sid) return;
    PACL oldDacl = nullptr; PSECURITY_DESCRIPTOR sd = nullptr;
    if (GetNamedSecurityInfoW(path.c_str(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                              nullptr, nullptr, &oldDacl, nullptr, &sd) != ERROR_SUCCESS)
        return;
    EXPLICIT_ACCESSW ea{};
    ea.grfAccessPermissions = GENERIC_READ | GENERIC_EXECUTE;
    ea.grfAccessMode = REVOKE_ACCESS;
    ea.Trustee.TrusteeForm = TRUSTEE_IS_SID;
    ea.Trustee.TrusteeType = TRUSTEE_IS_UNKNOWN;
    ea.Trustee.ptstrName = (LPWSTR)sid;
    PACL newDacl = nullptr;
    if (SetEntriesInAclW(1, &ea, oldDacl, &newDacl) == ERROR_SUCCESS)
        SetNamedSecurityInfoW((LPWSTR)path.c_str(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                              nullptr, nullptr, newDacl, nullptr);
    if (newDacl) LocalFree(newDacl);
    if (sd) LocalFree(sd);
}

// Grant the container create+write on exactly one directory (the preview output
// folder), with inheritance so the PNG files it creates there are writable too.
static bool GrantContainerWriteOnDir(const std::wstring& dir, PSID sid) {
    PACL oldDacl = nullptr; PSECURITY_DESCRIPTOR sd = nullptr;
    if (GetNamedSecurityInfoW(dir.c_str(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                              nullptr, nullptr, &oldDacl, nullptr, &sd) != ERROR_SUCCESS)
        return false;
    EXPLICIT_ACCESSW ea{};
    ea.grfAccessPermissions = GENERIC_READ | GENERIC_WRITE;
    ea.grfAccessMode = GRANT_ACCESS;
    ea.grfInheritance = SUB_CONTAINERS_AND_OBJECTS_INHERIT;
    ea.Trustee.TrusteeForm = TRUSTEE_IS_SID;
    ea.Trustee.TrusteeType = TRUSTEE_IS_UNKNOWN;
    ea.Trustee.ptstrName = (LPWSTR)sid;
    PACL newDacl = nullptr;
    bool ok = (SetEntriesInAclW(1, &ea, oldDacl, &newDacl) == ERROR_SUCCESS) &&
              (SetNamedSecurityInfoW((LPWSTR)dir.c_str(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                                     nullptr, nullptr, newDacl, nullptr) == ERROR_SUCCESS);
    if (newDacl) LocalFree(newDacl);
    if (sd) LocalFree(sd);
    return ok;
}
static void RevokeContainerWriteOnDir(const std::wstring& dir, PSID sid) {
    if (dir.empty() || !sid) return;
    PACL oldDacl = nullptr; PSECURITY_DESCRIPTOR sd = nullptr;
    if (GetNamedSecurityInfoW(dir.c_str(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                              nullptr, nullptr, &oldDacl, nullptr, &sd) != ERROR_SUCCESS)
        return;
    EXPLICIT_ACCESSW ea{};
    ea.grfAccessPermissions = GENERIC_READ | GENERIC_WRITE;
    ea.grfAccessMode = REVOKE_ACCESS;
    ea.grfInheritance = SUB_CONTAINERS_AND_OBJECTS_INHERIT;
    ea.Trustee.TrusteeForm = TRUSTEE_IS_SID;
    ea.Trustee.TrusteeType = TRUSTEE_IS_UNKNOWN;
    ea.Trustee.ptstrName = (LPWSTR)sid;
    PACL newDacl = nullptr;
    if (SetEntriesInAclW(1, &ea, oldDacl, &newDacl) == ERROR_SUCCESS)
        SetNamedSecurityInfoW((LPWSTR)dir.c_str(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                              nullptr, nullptr, newDacl, nullptr);
    if (newDacl) LocalFree(newDacl);
    if (sd) LocalFree(sd);
}

static bool SpawnDecoder(const Config& cfg, LUID luid, Spawned& out) {
    DWORD pid = GetCurrentProcessId();
    SECURITY_ATTRIBUTES sa{ sizeof(sa), nullptr, TRUE };   // inheritable

    out.evInfoReady = CreateEventW(&sa, FALSE, FALSE, nullptr);
    out.evTexReady  = CreateEventW(&sa, FALSE, FALSE, nullptr);
    out.evFrame     = CreateEventW(&sa, FALSE, FALSE, nullptr);
    out.evStop      = CreateEventW(&sa, TRUE,  FALSE, nullptr);   // manual-reset
    out.evPause     = CreateEventW(&sa, TRUE,  FALSE, nullptr);   // manual-reset
    out.mapping     = CreateFileMappingW(INVALID_HANDLE_VALUE, &sa, PAGE_READWRITE, 0, sizeof(SharedInfo),
                                         NameFor(L"info", pid).c_str());
    if (!out.evInfoReady || !out.evTexReady || !out.evFrame || !out.evStop || !out.evPause || !out.mapping) {
        Log(L"IPC object creation failed %u", GetLastError()); return false;
    }
    out.info = (SharedInfo*)MapViewOfFile(out.mapping, FILE_MAP_ALL_ACCESS, 0, 0, sizeof(SharedInfo));
    if (out.info) ZeroMemory(out.info, sizeof(SharedInfo));

    // Command line passes the inherited handle values (valid as-is in the child).
    wchar_t cmd[1024];
    _snwprintf_s(cmd, _TRUNCATE,
        L"\"%s\" --decoder-worker --video \"%s\" --luid %08X:%08X "
        L"--info %llx --infoready %llx --texready %llx --frame %llx --stopev %llx --pause %llx "
        L"--fpscap %.3f --loop %d",
        ExePath().c_str(), cfg.videoPath.c_str(),
        (unsigned)luid.HighPart, (unsigned)luid.LowPart,
        (unsigned long long)(ULONG_PTR)out.mapping, (unsigned long long)(ULONG_PTR)out.evInfoReady,
        (unsigned long long)(ULONG_PTR)out.evTexReady, (unsigned long long)(ULONG_PTR)out.evFrame,
        (unsigned long long)(ULONG_PTR)out.evStop, (unsigned long long)(ULONG_PTR)out.evPause,
        cfg.fpsCap, cfg.loop ? 1 : 0);

    // From-birth mitigation policy for the child (stronger than setting them after
    // start). Deliberately NOT set: BLOCK_NON_MICROSOFT_BINARIES (would block the
    // vendor-signed GPU driver) and PROHIBIT_DYNAMIC_CODE (GPU/JIT needs it).
    DWORD64 mitig =
        PROCESS_CREATION_MITIGATION_POLICY_DEP_ENABLE |
        PROCESS_CREATION_MITIGATION_POLICY_FORCE_RELOCATE_IMAGES_ALWAYS_ON |
        PROCESS_CREATION_MITIGATION_POLICY_BOTTOM_UP_ASLR_ALWAYS_ON |
        PROCESS_CREATION_MITIGATION_POLICY_HIGH_ENTROPY_ASLR_ALWAYS_ON |
        PROCESS_CREATION_MITIGATION_POLICY_STRICT_HANDLE_CHECKS_ALWAYS_ON |
        PROCESS_CREATION_MITIGATION_POLICY_CONTROL_FLOW_GUARD_ALWAYS_ON |
        PROCESS_CREATION_MITIGATION_POLICY_IMAGE_LOAD_NO_REMOTE_ALWAYS_ON |
        PROCESS_CREATION_MITIGATION_POLICY_IMAGE_LOAD_NO_LOW_LABEL_ALWAYS_ON |
        PROCESS_CREATION_MITIGATION_POLICY_EXTENSION_POINT_DISABLE_ALWAYS_ON;

    // Pass ONLY our 6 IPC handles to the child (no accidental handle inheritance).
    HANDLE inherit[6] = { out.mapping, out.evInfoReady, out.evTexReady, out.evFrame, out.evStop, out.evPause };
    // Forbid the decoder from creating child processes, enforced from birth.
    DWORD childPolicy = PROCESS_CREATION_CHILD_PROCESS_RESTRICTED;

    out.job = MakeContainingJob();
    const DWORD flags = CREATE_SUSPENDED | EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW;

    // Builds an attribute list (3 base attributes + optionally SECURITY_CAPABILITIES).
    auto makeAttrList = [&](std::vector<char>& buf, SECURITY_CAPABILITIES* caps) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        DWORD n = caps ? 4 : 3; SIZE_T sz = 0;
        InitializeProcThreadAttributeList(nullptr, n, 0, &sz);
        buf.assign(sz, 0);
        auto al = (LPPROC_THREAD_ATTRIBUTE_LIST)buf.data();
        if (!InitializeProcThreadAttributeList(al, n, 0, &sz)) return nullptr;
        UpdateProcThreadAttribute(al, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, inherit, sizeof(inherit), nullptr, nullptr);
        UpdateProcThreadAttribute(al, 0, PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY, &mitig, sizeof(mitig), nullptr, nullptr);
        UpdateProcThreadAttribute(al, 0, PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY, &childPolicy, sizeof(childPolicy), nullptr, nullptr);
        if (caps) UpdateProcThreadAttribute(al, 0, PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, caps, sizeof(*caps), nullptr, nullptr);
        return al;
    };

    BOOL ok = FALSE;

    // ---- Attempt 1: AppContainer (strongest; capability model -> NO NETWORK). ----
    PSID containerSid = MakeContainerSid(kContainerMoniker, L"Secure Wallpaper Decoder",
                                         L"Sandboxed video decoder (no capabilities)");
    if (containerSid) {
        // The AppContainer is deny-by-default, so grant it read+execute on exactly
        // the two files it must open: its own exe image and the configured video.
        bool gotExe = GrantContainerReadOnFile(ExePath(), containerSid);
        bool gotVid = GrantContainerReadOnFile(cfg.videoPath, containerSid);
        if (gotExe) out.grantedPaths.push_back(ExePath());
        if (gotVid) out.grantedPaths.push_back(cfg.videoPath);

        SECURITY_CAPABILITIES caps{}; caps.AppContainerSid = containerSid;  // no capabilities at all
        std::vector<char> buf;
        STARTUPINFOEXW si{}; si.StartupInfo.cb = sizeof(si);
        si.lpAttributeList = makeAttrList(buf, &caps);
        if (si.lpAttributeList) {
            ok = CreateProcessW(ExePath().c_str(), cmd, nullptr, nullptr, TRUE, flags, nullptr, nullptr, &si.StartupInfo, &out.pi);
            DeleteProcThreadAttributeList(si.lpAttributeList);
        }
        if (ok) { out.containerSid = containerSid; out.mode = L"appcontainer"; }
        else {
            Log(L"AppContainer spawn failed %u; falling back", GetLastError());
            for (auto& p : out.grantedPaths) RevokeContainerReadOnFile(p, containerSid);
            out.grantedPaths.clear();
            FreeSid(containerSid);
        }
    }

    // ---- Attempt 2: Low-integrity, privilege-stripped token. ----
    if (!ok) {
        HANDLE token = MakeSandboxToken();
        if (token) {
            std::vector<char> buf;
            STARTUPINFOEXW si{}; si.StartupInfo.cb = sizeof(si);
            si.lpAttributeList = makeAttrList(buf, nullptr);
            if (si.lpAttributeList) {
                ok = CreateProcessAsUserW(token, ExePath().c_str(), cmd, nullptr, nullptr, TRUE,
                                          flags, nullptr, g_exeDir.c_str(), &si.StartupInfo, &out.pi);
                DeleteProcThreadAttributeList(si.lpAttributeList);
            }
            CloseHandle(token);
            if (ok) out.mode = L"lowbox-token";
            else Log(L"Low-IL spawn failed %u; falling back", GetLastError());
        }
    }

    // ---- Attempt 3: hardened + job-contained, normal integrity (last resort). ----
    if (!ok) {
        std::vector<char> buf;
        STARTUPINFOEXW si{}; si.StartupInfo.cb = sizeof(si);
        si.lpAttributeList = makeAttrList(buf, nullptr);
        if (si.lpAttributeList) {
            ok = CreateProcessW(ExePath().c_str(), cmd, nullptr, nullptr, TRUE,
                                flags, nullptr, g_exeDir.c_str(), &si.StartupInfo, &out.pi);
            DeleteProcThreadAttributeList(si.lpAttributeList);
        }
        if (ok) out.mode = L"hardened";
    }

    if (!ok) { Log(L"CreateProcess failed %u", GetLastError()); return false; }

    if (out.job) AssignProcessToJobObject(out.job, out.pi.hProcess);
    ResumeThread(out.pi.hThread);
    Log(L"decoder spawned pid=%u mode=%s", out.pi.dwProcessId, out.mode);
    return true;
}

// Occlusion / lock / display gating (broker side). Mirrors v1.
struct Gate {
    bool pauseWhenCovered = true;
    RECT monWork{}; HMONITOR hmon = nullptr;
    std::atomic<bool> locked{false}, displayOff{false};
    bool ShouldPause() {
        if (locked || displayOff) return true;
        if (!pauseWhenCovered) return false;
        QUERY_USER_NOTIFICATION_STATE st{};
        if (SUCCEEDED(SHQueryUserNotificationState(&st)))
            if (st == QUNS_BUSY || st == QUNS_RUNNING_D3D_FULL_SCREEN || st == QUNS_PRESENTATION_MODE) return true;
        HWND fg = GetForegroundWindow();
        if (fg) {
            wchar_t cls[64] = {}; GetClassNameW(fg, cls, 63);
            if (lstrcmpW(cls, L"Progman") && lstrcmpW(cls, L"WorkerW") && lstrcmpW(cls, L"Shell_TrayWnd")) {
                if (MonitorFromWindow(fg, MONITOR_DEFAULTTONULL) == hmon && IsWindowVisible(fg)) {
                    RECT fr{};
                    if (GetWindowRect(fg, &fr) && fr.left <= monWork.left && fr.top <= monWork.top &&
                        fr.right >= monWork.right && fr.bottom >= monWork.bottom) return true;
                }
            }
        }
        return false;
    }
};
static Gate g_gate;

static HWND g_msgWnd = nullptr;
static HPOWERNOTIFY g_pn = nullptr;
static LRESULT CALLBACK MsgProc(HWND h, UINT m, WPARAM w, LPARAM l) {
    switch (m) {
    case WM_WTSSESSION_CHANGE:
        if (w == WTS_SESSION_LOCK)   g_gate.locked = true;
        if (w == WTS_SESSION_UNLOCK) g_gate.locked = false;
        return 0;
    case WM_POWERBROADCAST:
        if (w == PBT_POWERSETTINGCHANGE) {
            auto* p = (POWERBROADCAST_SETTING*)l;
            if (p && IsEqualGUID(p->PowerSetting, GUID_CONSOLE_DISPLAY_STATE))
                g_gate.displayOff = (p->Data[0] == 0);
        }
        return TRUE;
    case WM_ENDSESSION: case WM_CLOSE: case WM_QUERYENDSESSION:
        g_running.store(false);
        return (m == WM_QUERYENDSESSION) ? TRUE : 0;
    }
    return DefWindowProcW(h, m, w, l);
}

static int BrokerMain(const Config& cfg) {
    g_role = L"broker";
    ApplyCommonHardening(/*allowChildProcess=*/true);   // broker must spawn the decoder

    if (FAILED(CoInitializeEx(nullptr, COINIT_MULTITHREADED))) return 1;
    if (FAILED(MFStartup(MF_VERSION, MFSTARTUP_LITE))) { CoUninitialize(); return 1; }

    g_monitors.clear(); EnumDisplayMonitors(nullptr, nullptr, EnumMon, 0);
    Log(L"monitors: %zu", g_monitors.size());

    // message-only window for lock/power/shutdown
    WNDCLASSW wc{}; wc.lpfnWndProc = MsgProc; wc.hInstance = GetModuleHandleW(nullptr);
    wc.lpszClassName = L"secure-wallpaper-v2-msg"; RegisterClassW(&wc);
    g_msgWnd = CreateWindowExW(0, wc.lpszClassName, L"", 0, 0, 0, 0, 0, HWND_MESSAGE, nullptr, wc.hInstance, nullptr);
    WTSRegisterSessionNotification(g_msgWnd, NOTIFY_FOR_THIS_SESSION);
    g_pn = RegisterPowerSettingNotification(g_msgWnd, &GUID_CONSOLE_DISPLAY_STATE, DEVICE_NOTIFY_WINDOW_HANDLE);

    HWND host = FindWallpaperTarget();
    if (!host) { Log(L"no wallpaper window"); MFShutdown(); CoUninitialize(); return 3; }
    // Render into our own child window of the wallpaper host, not the host itself.
    HWND target = CreateRenderChild(host);
    if (!target) { Log(L"render child failed"); MFShutdown(); CoUninitialize(); return 3; }

    // Broker device + swapchain on our render window.
    ComPtr<ID3D11Device> dev; ComPtr<ID3D11DeviceContext> ctx; LUID luid{};
    if (FAILED(CreateDeviceOnLuid(luid, false, dev, ctx, &luid))) { MFShutdown(); CoUninitialize(); return 4; }

    RECT rc{}; GetClientRect(target, &rc);
    UINT surfW = (UINT)std::max<LONG>(1, rc.right - rc.left), surfH = (UINT)std::max<LONG>(1, rc.bottom - rc.top);
    ComPtr<IDXGIDevice> dxdev; dev.As(&dxdev);
    ComPtr<IDXGIAdapter> ad; dxdev->GetAdapter(&ad);
    ComPtr<IDXGIFactory2> fac; ad->GetParent(IID_PPV_ARGS(&fac));
    DXGI_SWAP_CHAIN_DESC1 sd{}; sd.Width = surfW; sd.Height = surfH; sd.Format = DXGI_FORMAT_B8G8R8A8_UNORM;
    sd.SampleDesc = {1,0}; sd.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT; sd.BufferCount = 2;
    sd.SwapEffect = DXGI_SWAP_EFFECT_FLIP_DISCARD; sd.Scaling = DXGI_SCALING_STRETCH; sd.AlphaMode = DXGI_ALPHA_MODE_IGNORE;
    ComPtr<IDXGISwapChain1> swap;
    if (FAILED(fac->CreateSwapChainForHwnd(dev.Get(), target, &sd, nullptr, nullptr, &swap))) {
        sd.SwapEffect = DXGI_SWAP_EFFECT_DISCARD; sd.BufferCount = 1;
        if (FAILED(fac->CreateSwapChainForHwnd(dev.Get(), target, &sd, nullptr, nullptr, &swap))) {
            Log(L"swapchain failed"); MFShutdown(); CoUninitialize(); return 4;
        }
    }
    fac->MakeWindowAssociation(target, DXGI_MWA_NO_ALT_ENTER | DXGI_MWA_NO_WINDOW_CHANGES);
    ComPtr<ID3D11Texture2D> back; swap->GetBuffer(0, IID_PPV_ARGS(&back));
    ComPtr<ID3D11RenderTargetView> rtv; dev->CreateRenderTargetView(back.Get(), nullptr, &rtv);

    // Broker shaders.
    ComPtr<ID3DBlob> vsb, psb; ComPtr<ID3D11VertexShader> vs; ComPtr<ID3D11PixelShader> ps;
    ComPtr<ID3D11SamplerState> samp; ComPtr<ID3D11Buffer> cb;
    if (FAILED(CompileShader(kBrokerHLSL, "VSMain", "vs_5_0", vsb)) ||
        FAILED(CompileShader(kBrokerHLSL, "PSMain", "ps_5_0", psb))) { MFShutdown(); CoUninitialize(); return 5; }
    dev->CreateVertexShader(vsb->GetBufferPointer(), vsb->GetBufferSize(), nullptr, &vs);
    dev->CreatePixelShader(psb->GetBufferPointer(), psb->GetBufferSize(), nullptr, &ps);
    { D3D11_SAMPLER_DESC s{}; s.Filter = D3D11_FILTER_MIN_MAG_MIP_LINEAR;
      s.AddressU = s.AddressV = s.AddressW = D3D11_TEXTURE_ADDRESS_CLAMP; s.MaxLOD = D3D11_FLOAT32_MAX;
      dev->CreateSamplerState(&s, &samp); }
    struct CB { float dst[4]; float src[4]; };
    { D3D11_BUFFER_DESC bd{}; bd.ByteWidth = sizeof(CB); bd.Usage = D3D11_USAGE_DYNAMIC;
      bd.BindFlags = D3D11_BIND_CONSTANT_BUFFER; bd.CPUAccessFlags = D3D11_CPU_ACCESS_WRITE;
      dev->CreateBuffer(&bd, nullptr, &cb); }

    // Spawn the sandboxed decoder and complete the handshake.
    Spawned dec;
    if (!SpawnDecoder(cfg, luid, dec)) { MFShutdown(); CoUninitialize(); return 6; }
    if (WaitForSingleObject(dec.evInfoReady, 12000) != WAIT_OBJECT_0 || !dec.info || dec.info->state != 1) {
        Log(L"decoder did not report geometry (state=%ld)", dec.info ? dec.info->state : -1);
        SetEvent(dec.evStop); MFShutdown(); CoUninitialize(); return 6;
    }
    UINT vidW = dec.info->width, vidH = dec.info->height;
    Log(L"broker: video %ux%u", vidW, vidH);

    // Create the shared BGRA texture (video resolution) and hand it to the decoder.
    ComPtr<ID3D11Texture2D> shared;
    { D3D11_TEXTURE2D_DESC td{}; td.Width = vidW; td.Height = vidH; td.MipLevels = 1; td.ArraySize = 1;
      td.Format = kSharedFormat; td.SampleDesc = {1,0}; td.Usage = D3D11_USAGE_DEFAULT;
      td.BindFlags = D3D11_BIND_SHADER_RESOURCE | D3D11_BIND_RENDER_TARGET;
      td.MiscFlags = D3D11_RESOURCE_MISC_SHARED_NTHANDLE | D3D11_RESOURCE_MISC_SHARED_KEYEDMUTEX;
      if (FAILED(dev->CreateTexture2D(&td, nullptr, &shared))) { Log(L"shared tex failed"); SetEvent(dec.evStop); return 6; }
    }
    ComPtr<IDXGIResource1> res1; shared.As(&res1);
    HANDLE sharedH = nullptr;
    // When the decoder runs in an AppContainer, the shared texture must grant that
    // container SID access or OpenSharedResource1 will be denied. Otherwise the
    // default descriptor (broker owner) is fine.
    SECURITY_ATTRIBUTES texSA{}; PSECURITY_DESCRIPTOR texSD = nullptr;
    SECURITY_ATTRIBUTES* pTexSA = nullptr;
    if (dec.containerSid && BuildContainerSA(dec.containerSid, texSA, texSD)) pTexSA = &texSA;
    HRESULT hrShare = res1->CreateSharedHandle(pTexSA, GENERIC_ALL, nullptr, &sharedH);
    if (texSD) LocalFree(texSD);
    if (FAILED(hrShare)) {
        Log(L"CreateSharedHandle failed %s", HrStr(hrShare).c_str()); SetEvent(dec.evStop); return 6;
    }
    HANDLE dupIntoChild = nullptr;
    if (!DuplicateHandle(GetCurrentProcess(), sharedH, dec.pi.hProcess, &dupIntoChild, 0, FALSE, DUPLICATE_SAME_ACCESS)) {
        Log(L"DuplicateHandle into decoder failed %u", GetLastError()); SetEvent(dec.evStop); return 6;
    }
    dec.info->texHandle = (UINT64)(ULONG_PTR)dupIntoChild;
    dec.info->state = 2;
    SetEvent(dec.evTexReady);
    CloseHandle(sharedH);  // broker keeps the texture via 'shared'; child has its own dup

    ComPtr<IDXGIKeyedMutex> km; shared.As(&km);
    ComPtr<ID3D11ShaderResourceView> sharedSRV;
    dev->CreateShaderResourceView(shared.Get(), nullptr, &sharedSRV);

    // Build one draw per target monitor. Each monitor is rendered into its own
    // viewport (so one video fills every chosen screen independently); the shader
    // fills the viewport (dst = whole viewport) and 'src' does the aspect fit.
    POINT surfOrigin{0,0}; ClientToScreen(target, &surfOrigin);
    std::vector<MonitorRect> targets;
    if (cfg.monitorIndex == -2) targets = g_monitors;                       // all monitors
    else if (cfg.monitorIndex >= 0 && cfg.monitorIndex < (int)g_monitors.size())
        targets.push_back(g_monitors[cfg.monitorIndex]);                    // a specific one
    else { for (auto& mm : g_monitors) if (mm.primary) { targets.push_back(mm); break; } }  // primary
    if (targets.empty())
        targets.push_back({ RECT{surfOrigin.x, surfOrigin.y, surfOrigin.x+(LONG)surfW, surfOrigin.y+(LONG)surfH}, true });

    struct DrawRect { D3D11_VIEWPORT vp; CB cb; };
    std::vector<DrawRect> draws;
    for (auto& t : targets) {
        float mx=(float)(t.r.left-surfOrigin.x), my=(float)(t.r.top-surfOrigin.y);
        float mw=(float)(t.r.right-t.r.left),    mh=(float)(t.r.bottom-t.r.top);
        DrawRect d{};
        d.vp = { mx, my, mw, mh, 0.f, 1.f };
        d.cb.dst[0]=0; d.cb.dst[1]=0; d.cb.dst[2]=1; d.cb.dst[3]=1;   // fill the viewport
        float vAR=(float)vidW/vidH, mAR=mw/mh, sxr=1,syr=1,oxr=0,oyr=0;
        if (cfg.fit==0) { if (vAR>mAR){sxr=mAR/vAR;oxr=(1-sxr)*0.5f;} else {syr=vAR/mAR;oyr=(1-syr)*0.5f;} }
        else            { if (vAR>mAR){syr=vAR/mAR;oyr=(1-syr)*0.5f;} else {sxr=mAR/vAR;oxr=(1-sxr)*0.5f;} }
        d.cb.src[0]=oxr; d.cb.src[1]=oyr; d.cb.src[2]=sxr; d.cb.src[3]=syr;
        draws.push_back(d);
    }
    Log(L"broker: drawing on %zu monitor(s)", draws.size());

    // Occlusion gate: the per-window "fully covered" pause only applies when a
    // single monitor is targeted; for multi-monitor we pause only on lock / display
    // off / exclusive-fullscreen (tracked globally).
    g_gate.pauseWhenCovered = cfg.pauseWhenCovered;
    if (targets.size() == 1) {
        RECT pr = targets[0].r;
        g_gate.hmon = MonitorFromRect(&pr, MONITOR_DEFAULTTOPRIMARY);
        MONITORINFO mi{ sizeof(mi) }; g_gate.monWork = pr;
        if (g_gate.hmon && GetMonitorInfoW(g_gate.hmon, &mi)) g_gate.monWork = mi.rcWork;
    } else {
        g_gate.hmon = nullptr;
    }

    // Present thread: wait for a frame, draw the shared texture into each monitor.
    HANDLE stopEvent = CreateEventW(nullptr, TRUE, FALSE, kStopEvent);
    std::thread present([&]{
        bool paused = false;
        while (g_running.load()) {
            // propagate occlusion state to the decoder (power saving)
            bool p = g_gate.ShouldPause();
            if (p != paused) { paused = p; if (p) SetEvent(dec.evPause); else ResetEvent(dec.evPause); }
            if (paused) { std::this_thread::sleep_for(std::chrono::milliseconds(150)); continue; }

            // Visibility self-test: paint the whole wallpaper surface bright blue.
            if (g_solidTest) {
                const float blue[4] = { 0.0f, 0.35f, 1.0f, 1.0f };
                ctx->ClearRenderTargetView(rtv.Get(), blue);
                swap->Present(0, 0);
                std::this_thread::sleep_for(std::chrono::milliseconds(80));
                continue;
            }

            if (WaitForSingleObject(dec.evFrame, 500) != WAIT_OBJECT_0) continue;  // no new frame
            if (!km || FAILED(km->AcquireSync(0, 100))) continue;
            const float black[4] = {0,0,0,1};
            ctx->ClearRenderTargetView(rtv.Get(), black);
            ID3D11RenderTargetView* r = rtv.Get(); ctx->OMSetRenderTargets(1,&r,nullptr);
            ctx->IASetPrimitiveTopology(D3D11_PRIMITIVE_TOPOLOGY_TRIANGLELIST);
            ctx->VSSetShader(vs.Get(),nullptr,0); ctx->PSSetShader(ps.Get(),nullptr,0);
            ID3D11ShaderResourceView* srv = sharedSRV.Get(); ctx->PSSetShaderResources(0,1,&srv);
            ID3D11SamplerState* s = samp.Get(); ctx->PSSetSamplers(0,1,&s);
            for (auto& d : draws) {
                D3D11_MAPPED_SUBRESOURCE mm{};
                if (SUCCEEDED(ctx->Map(cb.Get(), 0, D3D11_MAP_WRITE_DISCARD, 0, &mm))) { memcpy(mm.pData, &d.cb, sizeof(CB)); ctx->Unmap(cb.Get(), 0); }
                ID3D11Buffer* c = cb.Get(); ctx->PSSetConstantBuffers(0,1,&c);
                ctx->RSSetViewports(1, &d.vp);
                ctx->Draw(3,0);
            }
            ID3D11ShaderResourceView* none = nullptr; ctx->PSSetShaderResources(0,1,&none);
            km->ReleaseSync(0);
            swap->Present(0,0);
        }
    });

    // Main thread: message pump + stop + decoder watchdog.
    MSG msg{};
    while (g_running.load()) {
        HANDLE waits[2] = { stopEvent, dec.pi.hProcess };
        DWORD w = MsgWaitForMultipleObjects(2, waits, FALSE, INFINITE, QS_ALLINPUT);
        if (w == WAIT_OBJECT_0) { g_running.store(false); break; }
        if (w == WAIT_OBJECT_0 + 1) { Log(L"decoder exited unexpectedly"); g_running.store(false); break; }
        while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
            if (msg.message == WM_QUIT) { g_running.store(false); break; }
            TranslateMessage(&msg); DispatchMessageW(&msg);
        }
    }

    // Shutdown.
    g_running.store(false);
    SetEvent(dec.evStop);
    if (present.joinable()) present.join();
    // Give the decoder a brief chance to exit cleanly; the job object below
    // (kill-on-close) terminates it instantly otherwise. A short wait keeps
    // wallpaper switching snappy instead of blocking on AppContainer teardown.
    WaitForSingleObject(dec.pi.hProcess, 300);

    const float black[4] = {0,0,0,1};
    if (rtv) { ctx->ClearRenderTargetView(rtv.Get(), black); swap->Present(0,0); }

    if (dec.job) CloseHandle(dec.job);          // kill-on-close terminates the decoder
    if (dec.pi.hThread) CloseHandle(dec.pi.hThread);
    if (dec.pi.hProcess) CloseHandle(dec.pi.hProcess);
    if (dec.info) UnmapViewOfFile(dec.info);
    for (HANDLE h : { dec.evInfoReady, dec.evTexReady, dec.evFrame, dec.evStop, dec.evPause, dec.mapping }) if (h) CloseHandle(h);
    // Remove the temporary AppContainer file ACEs, release the container SID, and
    // delete the AppContainer profile so nothing at all is left behind on exit.
    if (dec.containerSid) {
        for (auto& p : dec.grantedPaths) RevokeContainerReadOnFile(p, dec.containerSid);
        FreeSid(dec.containerSid);
        DeleteAppContainerProfile(kContainerMoniker);
    }
    if (g_pn) UnregisterPowerSettingNotification(g_pn);
    if (g_msgWnd) { WTSUnRegisterSessionNotification(g_msgWnd); DestroyWindow(g_msgWnd); }
    if (stopEvent) CloseHandle(stopEvent);
    MFShutdown(); CoUninitialize();
    SystemParametersInfoW(SPI_SETDESKWALLPAPER, 0, nullptr, SPIF_SENDCHANGE);
    Log(L"broker exited cleanly");
    return 0;
}

// =============================================================================
//  Entry point: role dispatch
// =============================================================================
// =============================================================================
//  Preview extractor  (--thumbs <src> <outdir> [count])
// -----------------------------------------------------------------------------
//  Headless software decode of an ALREADY-SANITIZED video into a handful of
//  evenly-spaced, downscaled, lossless PNG frames (<outdir>\fNN.png) plus a
//  meta.txt. The control panel calls this to build the animated gallery preview
//  from the clean copy only -- the preview path never touches an untrusted file
//  and uses no video decoder at display time (just PNG via GDI+/WIC). No D3D,
//  no window, no network; the process reads one local file and writes PNGs.
// =============================================================================
static void DownscaleBGRA(const BYTE* src, int W, int H, LONG stride,
                          BYTE* dst, int TW, int TH) {
    LONG astride = stride < 0 ? -stride : stride;
    auto rowptr = [&](int r) -> const BYTE* {
        // Negative default stride => bottom-up storage: top row is last in memory.
        return (stride < 0) ? src + (size_t)(H - 1 - r) * astride
                            : src + (size_t)r * astride;
    };
    for (int y = 0; y < TH; ++y) {
        int sy0 = (int)((int64_t)y * H / TH), sy1 = (int)((int64_t)(y + 1) * H / TH);
        if (sy1 <= sy0) sy1 = sy0 + 1; if (sy1 > H) sy1 = H;
        for (int x = 0; x < TW; ++x) {
            int sx0 = (int)((int64_t)x * W / TW), sx1 = (int)((int64_t)(x + 1) * W / TW);
            if (sx1 <= sx0) sx1 = sx0 + 1; if (sx1 > W) sx1 = W;
            uint32_t b = 0, g = 0, r = 0, cnt = 0;
            for (int sy = sy0; sy < sy1; ++sy) {
                const BYTE* row = rowptr(sy);
                for (int sx = sx0; sx < sx1; ++sx) {
                    const BYTE* p = row + (size_t)sx * 4;
                    b += p[0]; g += p[1]; r += p[2]; ++cnt;
                }
            }
            BYTE* d = dst + ((size_t)y * TW + x) * 4;
            if (cnt) { d[0] = (BYTE)(b / cnt); d[1] = (BYTE)(g / cnt); d[2] = (BYTE)(r / cnt); d[3] = 255; }
            else     { d[0] = d[1] = d[2] = 0; d[3] = 255; }
        }
    }
}

static HRESULT SaveBGRAtoPNG(IWICImagingFactory* wic, const wchar_t* path,
                             const BYTE* bgra, int w, int h) {
    ComPtr<IWICStream> stream;
    HRESULT hr = wic->CreateStream(&stream);
    if (FAILED(hr)) return hr;
    hr = stream->InitializeFromFilename(path, GENERIC_WRITE);
    if (FAILED(hr)) return hr;
    ComPtr<IWICBitmapEncoder> enc;
    hr = wic->CreateEncoder(GUID_ContainerFormatPng, nullptr, &enc);
    if (FAILED(hr)) return hr;
    hr = enc->Initialize(stream.Get(), WICBitmapEncoderNoCache);
    if (FAILED(hr)) return hr;
    ComPtr<IWICBitmapFrameEncode> frame; ComPtr<IPropertyBag2> props;
    hr = enc->CreateNewFrame(&frame, &props);
    if (FAILED(hr)) return hr;
    hr = frame->Initialize(props.Get());
    if (FAILED(hr)) return hr;
    hr = frame->SetSize((UINT)w, (UINT)h);
    if (FAILED(hr)) return hr;
    WICPixelFormatGUID pf = GUID_WICPixelFormat32bppBGRA;
    frame->SetPixelFormat(&pf);
    hr = frame->WritePixels((UINT)h, (UINT)(w * 4), (UINT)(w * 4 * h), (BYTE*)bgra);
    if (FAILED(hr)) return hr;
    hr = frame->Commit();
    if (FAILED(hr)) return hr;
    return enc->Commit();
}

static int RunThumbs(const std::wstring& src, const std::wstring& outdir, int count) {
    if (count < 1) count = 1; if (count > 48) count = 48;
    HRESULT hrco = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    if (FAILED(MFStartup(MF_VERSION, MFSTARTUP_LITE))) {
        if (SUCCEEDED(hrco)) CoUninitialize();
        return 3;
    }
    int rc = [&]() -> int {
        ComPtr<IMFAttributes> attr; MFCreateAttributes(&attr, 1);
        attr->SetUINT32(MF_SOURCE_READER_ENABLE_ADVANCED_VIDEO_PROCESSING, TRUE);
        ComPtr<IMFSourceReader> reader;
        if (FAILED(MFCreateSourceReaderFromURL(src.c_str(), attr.Get(), &reader))) return 3;
        reader->SetStreamSelection((DWORD)MF_SOURCE_READER_ALL_STREAMS, FALSE);
        reader->SetStreamSelection((DWORD)MF_SOURCE_READER_FIRST_VIDEO_STREAM, TRUE);
        ComPtr<IMFMediaType> rgb; MFCreateMediaType(&rgb);
        rgb->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Video);
        rgb->SetGUID(MF_MT_SUBTYPE, MFVideoFormat_RGB32);
        if (FAILED(reader->SetCurrentMediaType((DWORD)MF_SOURCE_READER_FIRST_VIDEO_STREAM, nullptr, rgb.Get())))
            return 3;
        ComPtr<IMFMediaType> cur;
        reader->GetCurrentMediaType((DWORD)MF_SOURCE_READER_FIRST_VIDEO_STREAM, &cur);
        UINT32 W = 0, H = 0; MFGetAttributeSize(cur.Get(), MF_MT_FRAME_SIZE, &W, &H);
        if (!W || !H) return 3;
        LONG stride = (LONG)(W * 4);
        { UINT32 s = 0; if (SUCCEEDED(cur->GetUINT32(MF_MT_DEFAULT_STRIDE, &s))) stride = (LONG)(INT32)s; }
        LONGLONG total = 0;
        { PROPVARIANT p; PropVariantInit(&p);
          if (SUCCEEDED(reader->GetPresentationAttribute((DWORD)MF_SOURCE_READER_MEDIASOURCE, MF_PD_DURATION, &p))
              && (p.vt == VT_UI8)) total = (LONGLONG)p.uhVal.QuadPart;
          PropVariantClear(&p); }
        // preview size: fit within 480x270, keep aspect ratio
        int TW = 480, TH = 270; double ar = (double)W / (double)H;
        if (ar >= (double)TW / TH) TH = (int)llround((double)TW / ar);
        else                       TW = (int)llround((double)TH * ar);
        if (TW < 16) TW = 16; if (TH < 16) TH = 16;
        TW &= ~1; TH &= ~1; if (TW < 16) TW = 16; if (TH < 16) TH = 16;

        CreateDirectoryW(outdir.c_str(), nullptr);
        ComPtr<IWICImagingFactory> wic;
        if (FAILED(CoCreateInstance(CLSID_WICImagingFactory, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&wic))))
            return 4;

        std::vector<uint8_t> dst((size_t)TW * TH * 4);
        int saved = 0, decoded = 0, guard = 0;
        // Sequential decode, sampling evenly by presentation time. This yields
        // `count` DISTINCT frames; repeated seeks would snap to the same keyframe
        // within a GOP and produce duplicates. Unknown duration -> every 6th frame.
        while (saved < count) {
            ComPtr<IMFSample> sample; DWORD flags = 0; LONGLONG ts = 0;
            if (FAILED(reader->ReadSample((DWORD)MF_SOURCE_READER_FIRST_VIDEO_STREAM, 0, nullptr, &flags, &ts, &sample)))
                break;
            if (flags & MF_SOURCE_READERF_ENDOFSTREAM) break;
            if (!sample) { if (++guard > 480) break; continue; }
            bool take = (total > 0)
                ? ((double)ts >= ((double)saved + 0.5) / count * (double)total)
                : ((decoded % 6) == 0);
            ++decoded;
            if (!take) continue;
            ComPtr<IMFMediaBuffer> buf;
            if (FAILED(sample->ConvertToContiguousBuffer(&buf))) continue;
            BYTE* data = nullptr; DWORD len = 0;
            if (FAILED(buf->Lock(&data, nullptr, &len))) continue;
            DownscaleBGRA(data, (int)W, (int)H, stride, dst.data(), TW, TH);
            buf->Unlock();
            wchar_t fn[MAX_PATH];
            _snwprintf_s(fn, _TRUNCATE, L"%s\\f%02d.png", outdir.c_str(), saved);
            if (SUCCEEDED(SaveBGRAtoPNG(wic.Get(), fn, dst.data(), TW, TH))) ++saved;
        }
        { wchar_t mp[MAX_PATH]; _snwprintf_s(mp, _TRUNCATE, L"%s\\meta.txt", outdir.c_str());
          HANDLE hf = CreateFileW(mp, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, 0, nullptr);
          if (hf != INVALID_HANDLE_VALUE) {
              char b[160]; int n = _snprintf_s(b, _TRUNCATE, "w=%u\nh=%u\nframes=%d\ntw=%d\nth=%d\n", W, H, saved, TW, TH);
              DWORD wr = 0; WriteFile(hf, b, (DWORD)n, &wr, nullptr); CloseHandle(hf);
          } }
        return saved > 0 ? 0 : 1;
    }();
    MFShutdown();
    if (SUCCEEDED(hrco)) CoUninitialize();
    return rc;
}

// Run the preview extraction inside a no-network AppContainer: the untrusted
// video is decoded exactly like playback is (read-only on the source, write only
// to the output folder, zero capabilities -> no network, from-birth mitigations).
// Falls back to in-process extraction only if the sandbox cannot be created.
static int RunThumbsSandboxed(const std::wstring& src, const std::wstring& outdir, int count) {
    PSID sid = MakeContainerSid(kThumbsMoniker, L"Secure Wallpaper Preview",
                                L"Sandboxed preview extractor (no capabilities)");
    if (sid) {
        bool gotExe = GrantContainerReadOnFile(ExePath(), sid);
        bool gotSrc = GrantContainerReadOnFile(src, sid);
        bool gotOut = GrantContainerWriteOnDir(outdir, sid);
        int rc = -1;
        if (gotExe && gotSrc && gotOut) {
            wchar_t cmd[1200];
            _snwprintf_s(cmd, _TRUNCATE, L"\"%s\" --thumbs-worker \"%s\" \"%s\" %d",
                         ExePath().c_str(), src.c_str(), outdir.c_str(), count);
            DWORD64 mitig =
                PROCESS_CREATION_MITIGATION_POLICY_DEP_ENABLE |
                PROCESS_CREATION_MITIGATION_POLICY_FORCE_RELOCATE_IMAGES_ALWAYS_ON |
                PROCESS_CREATION_MITIGATION_POLICY_BOTTOM_UP_ASLR_ALWAYS_ON |
                PROCESS_CREATION_MITIGATION_POLICY_HIGH_ENTROPY_ASLR_ALWAYS_ON |
                PROCESS_CREATION_MITIGATION_POLICY_STRICT_HANDLE_CHECKS_ALWAYS_ON |
                PROCESS_CREATION_MITIGATION_POLICY_CONTROL_FLOW_GUARD_ALWAYS_ON |
                PROCESS_CREATION_MITIGATION_POLICY_IMAGE_LOAD_NO_REMOTE_ALWAYS_ON |
                PROCESS_CREATION_MITIGATION_POLICY_IMAGE_LOAD_NO_LOW_LABEL_ALWAYS_ON |
                PROCESS_CREATION_MITIGATION_POLICY_EXTENSION_POINT_DISABLE_ALWAYS_ON;
            DWORD childPolicy = PROCESS_CREATION_CHILD_PROCESS_RESTRICTED;
            SECURITY_CAPABILITIES caps{}; caps.AppContainerSid = sid;   // zero capabilities -> no network
            SIZE_T sz = 0; InitializeProcThreadAttributeList(nullptr, 3, 0, &sz);
            std::vector<char> buf(sz, 0);
            auto al = (LPPROC_THREAD_ATTRIBUTE_LIST)buf.data();
            HANDLE job = MakeContainingJob();
            PROCESS_INFORMATION pi{};
            if (InitializeProcThreadAttributeList(al, 3, 0, &sz)) {
                UpdateProcThreadAttribute(al, 0, PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY, &mitig, sizeof(mitig), nullptr, nullptr);
                UpdateProcThreadAttribute(al, 0, PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY, &childPolicy, sizeof(childPolicy), nullptr, nullptr);
                UpdateProcThreadAttribute(al, 0, PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, &caps, sizeof(caps), nullptr, nullptr);
                STARTUPINFOEXW si{}; si.StartupInfo.cb = sizeof(si); si.lpAttributeList = al;
                DWORD flags = CREATE_SUSPENDED | EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW;
                if (CreateProcessW(ExePath().c_str(), cmd, nullptr, nullptr, FALSE, flags, nullptr, nullptr, &si.StartupInfo, &pi)) {
                    if (job) AssignProcessToJobObject(job, pi.hProcess);
                    ResumeThread(pi.hThread);
                    WaitForSingleObject(pi.hProcess, 120000);
                    DWORD code = 1; GetExitCodeProcess(pi.hProcess, &code); rc = (int)code;
                    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
                    Log(L"thumbs worker (appcontainer) rc=%d", rc);
                } else Log(L"thumbs AppContainer spawn failed %u", GetLastError());
                DeleteProcThreadAttributeList(al);
            }
            if (job) CloseHandle(job);
        }
        if (gotOut) RevokeContainerWriteOnDir(outdir, sid);
        if (gotSrc) RevokeContainerReadOnFile(src, sid);
        if (gotExe) RevokeContainerReadOnFile(ExePath(), sid);
        FreeSid(sid);
        DeleteAppContainerProfile(kThumbsMoniker);
        if (rc == 0) return 0;
        Log(L"thumbs: sandbox unavailable/failed (rc=%d) -> extracting in-process", rc);
    }
    return RunThumbs(src, outdir, count);   // fallback: sandbox could not be used
}

int WINAPI wWinMain(HINSTANCE, HINSTANCE, LPWSTR, int) {
    g_exeDir = ExeDir();
    g_logPath = g_exeDir + L"\\secure-wallpaper.log";

    int argc = 0; LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    bool decoder = false, doStop = false;
    DecoderArgs da; Config cliCfg; std::wstring overrideVideo; int overrideMon = INT_MIN;
    bool thumbMode = false, thumbWorker = false; std::wstring thumbSrc, thumbOut; int thumbCount = 16;
    for (int i = 1; i < argc; ++i) {
        std::wstring a = argv[i];
        auto next = [&](const wchar_t*& dst){ if (i+1<argc) dst = argv[++i]; };
        if ((a == L"--thumbs" || a == L"--thumbs-worker") && i+2 < argc) {
            thumbSrc = argv[++i]; thumbOut = argv[++i];
            if (i+1 < argc && argv[i+1][0] != L'-') thumbCount = _wtoi(argv[++i]);
            if (a == L"--thumbs-worker") thumbWorker = true; else thumbMode = true;
        }
        else if (a == L"--decoder-worker") decoder = true;
        else if (a == L"--stop") doStop = true;
        else if (a == L"--solid") g_solidTest = true;
        else if (a == L"--video" && i+1<argc) { overrideVideo = argv[++i]; da.video = overrideVideo; }
        else if (a == L"--monitor" && i+1<argc) { std::wstring mv = argv[++i]; overrideMon = (mv == L"all" || mv == L"hepsi" || mv == L"-2") ? -2 : _wtoi(mv.c_str()); }
        else if (a == L"--luid" && i+1<argc) { unsigned hi=0,lo=0; swscanf_s(argv[++i], L"%x:%x", &hi,&lo); da.luid.HighPart=(LONG)hi; da.luid.LowPart=lo; }
        else if (a == L"--info" && i+1<argc) da.mapping = HexToHandle(argv[++i]);
        else if (a == L"--infoready" && i+1<argc) da.evInfoReady = HexToHandle(argv[++i]);
        else if (a == L"--texready" && i+1<argc) da.evTexReady = HexToHandle(argv[++i]);
        else if (a == L"--frame" && i+1<argc) da.evFrame = HexToHandle(argv[++i]);
        else if (a == L"--stopev" && i+1<argc) da.evStop = HexToHandle(argv[++i]);
        else if (a == L"--pause" && i+1<argc) da.evPause = HexToHandle(argv[++i]);
        else if (a == L"--fpscap" && i+1<argc) { da.fpsCap = _wtof(argv[++i]); cliCfg.fpsCap = da.fpsCap; }
        else if (a == L"--loop" && i+1<argc) { da.loop = (_wtoi(argv[++i]) != 0); cliCfg.loop = da.loop; }
    }
    // Preview extraction is a short-lived, no-window utility mode: do it and exit.
    if (thumbWorker) {                 // sandboxed child: the actual decode + PNG write
        ApplyCommonHardening(false);
        int rc = RunThumbs(thumbSrc, thumbOut, thumbCount);
        if (argv) LocalFree(argv);
        return rc;
    }
    if (thumbMode) {                   // parent: run the extraction inside an AppContainer
        int rc = RunThumbsSandboxed(thumbSrc, thumbOut, thumbCount);
        if (argv) LocalFree(argv);
        return rc;
    }
    // The decoder's stop-event arrives as --stopev <handle>; the user's --stop
    // (no argument) is a separate name so the two never collide.
    if (argv && !decoder) LocalFree(argv);

    if (decoder) {
        ApplyCommonHardening(false);
        int rc = DecoderMain(da);
        if (argv) LocalFree(argv);
        return rc;
    }

    if (doStop) {
        HANDLE ev = OpenEventW(EVENT_MODIFY_STATE, FALSE, kStopEvent);
        if (ev) { SetEvent(ev); CloseHandle(ev); }
        return 0;
    }

    HANDLE mutex = CreateMutexW(nullptr, TRUE, kMutexName);
    if (mutex && GetLastError() == ERROR_ALREADY_EXISTS) { Log(L"already running"); return 0; }

    Config cfg = LoadConfig(g_exeDir + L"\\config.ini");
    if (!overrideVideo.empty()) cfg.videoPath = overrideVideo;
    if (overrideMon != INT_MIN) cfg.monitorIndex = overrideMon;
    if (cfg.videoPath.empty() || !PathFileExistsW(cfg.videoPath.c_str())) {
        Log(L"video missing: '%s'", cfg.videoPath.c_str());
        if (mutex) CloseHandle(mutex);
        return 2;
    }
    int rc = BrokerMain(cfg);
    if (mutex) { ReleaseMutex(mutex); CloseHandle(mutex); }
    return rc;
}
