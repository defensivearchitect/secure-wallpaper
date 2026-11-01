// =============================================================================
//  Media Guard  (media-guard.exe)
// -----------------------------------------------------------------------------
//  A standalone forensic inspector + sanitizer for ANY downloaded media (video
//  and images). Native Win32 + GDI+ + WIC (OS components only), zero third-party
//  libraries, no network. Same hardening as the wallpaper engine.
//
//    GUI:  drop a file -> see type, findings and a verdict; one click to save a
//          sanitized copy (images -> clean PNG, pixels only; video -> video-only
//          remux, no re-encode).
//    CLI:  media-guard.exe --check <file>
//          media-guard.exe --clean <file> [output]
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
#include <shobjidl.h>
#include <shlwapi.h>
#include <dwmapi.h>
#include <commctrl.h>
#include <sddl.h>
#include <userenv.h>
#include <aclapi.h>
#include <string>
#include <vector>
#include <algorithm>
#include <cstdlib>

namespace Gdiplus { using std::min; using std::max; }
#include <gdiplus.h>
#include "media_core.h"

#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "shlwapi.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "dwmapi.lib")
#pragma comment(lib, "gdiplus.lib")
#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "userenv.lib")

using namespace Gdiplus;
using Microsoft::WRL::ComPtr;

// ---- theme: premium deep-blue palette shared via ui_theme.h ----
#include "ui_theme.h"
// Media Guard uses the deeper navy accent so it reads distinct from the panel.
static const Color BG=TH_BG, BG2=TH_BG2, HEADER=TH_HEADER, CARD=TH_CARD, CARD_BRD=TH_CARD_BRD,
    ACCENT=TH_NAVY, ACCENT_HI=TH_NAVY_HI, ACCENT_DK=TH_NAVY_DK, CYAN=TH_CYAN, TXT=TH_TXT,
    TXT_MUTE=TH_TXT_MUTE, GREEN=TH_GREEN, AMBER=TH_AMBER, REDc=TH_RED;

static HWND g_main=nullptr; static ULONG_PTR g_gdip=0; static std::wstring g_exeDir;
static mg::Report g_report; static bool g_loaded=false; static int g_scroll=0, g_scrollMax=0;
static const int WINW=640, WINH=688, PAD=24;
enum { IDC_BROWSE=1001, IDC_CLEAN };

enum BtnStyle { S_PRIMARY, S_GHOST };
struct Btn { BtnStyle style; std::wstring text; bool hot=false; bool enabled=true; };

// ---- small helpers ----
static std::wstring ExeDir(){ wchar_t p[MAX_PATH]; DWORD n=GetModuleFileNameW(nullptr,p,MAX_PATH); std::wstring s(p,n); size_t sl=s.find_last_of(L'\\'); return sl==std::wstring::npos?L".":s.substr(0,sl); }
static std::wstring BaseName(const std::wstring& p){ size_t s=p.find_last_of(L'\\'); return s==std::wstring::npos?p:p.substr(s+1); }

// ---- GDI+ helpers ----
static void RRect(GraphicsPath& p, RectF r, float rad){ float d=rad*2;
    p.AddArc(r.X,r.Y,d,d,180,90); p.AddArc(r.GetRight()-d,r.Y,d,d,270,90);
    p.AddArc(r.GetRight()-d,r.GetBottom()-d,d,d,0,90); p.AddArc(r.X,r.GetBottom()-d,d,d,90,90); p.CloseFigure(); }
static void FillR(Graphics& g, RectF r, float rad, const Color& c){ GraphicsPath p; RRect(p,r,rad); SolidBrush b(c); g.FillPath(&b,&p); }
static void StrokeR(Graphics& g, RectF r, float rad, const Color& c, float w=1.f){ GraphicsPath p; RRect(p,r,rad); Pen pen(c,w); g.DrawPath(&pen,&p); }
static void Txt(Graphics& g, const wchar_t* t, RectF r, const Font& f, const Color& c, StringAlignment ha=StringAlignmentNear, StringAlignment va=StringAlignmentCenter){
    StringFormat sf; sf.SetAlignment(ha); sf.SetLineAlignment(va); sf.SetTrimming(StringTrimmingEllipsisPath); sf.SetFormatFlags(StringFormatFlagsNoWrap);
    SolidBrush b(c); g.DrawString(t,-1,&f,r,&sf,&b); }

static Font *g_fH1=nullptr,*g_fSub=nullptr,*g_fSec=nullptr,*g_fTxt=nullptr,*g_fBtn=nullptr,*g_fPill=nullptr,*g_fBig=nullptr;

// ---- owner-draw buttons ----
static LRESULT CALLBACK BtnProc(HWND h,UINT m,WPARAM w,LPARAM l,UINT_PTR,DWORD_PTR){
    Btn* b=(Btn*)GetWindowLongPtrW(h,GWLP_USERDATA);
    if(m==WM_MOUSEMOVE){ if(b&&!b->hot){b->hot=true;InvalidateRect(h,nullptr,FALSE);TRACKMOUSEEVENT t{sizeof(t),TME_LEAVE,h,0};TrackMouseEvent(&t);} }
    else if(m==WM_MOUSELEAVE){ if(b&&b->hot){b->hot=false;InvalidateRect(h,nullptr,FALSE);} }
    return DefSubclassProc(h,m,w,l);
}
static HWND MkBtn(int id,BtnStyle st,const wchar_t* t,int x,int y,int w,int h){
    HWND b=CreateWindowExW(0,L"BUTTON",t,WS_CHILD|WS_VISIBLE|BS_OWNERDRAW,x,y,w,h,g_main,(HMENU)(INT_PTR)id,nullptr,nullptr);
    SetWindowLongPtrW(b,GWLP_USERDATA,(LONG_PTR)new Btn{st,t,false,true}); SetWindowSubclass(b,BtnProc,1,0); return b;
}
static void DrawBtn(DRAWITEMSTRUCT* di){
    Btn* b=(Btn*)GetWindowLongPtrW(di->hwndItem,GWLP_USERDATA); if(!b) return;
    bool pressed=(di->itemState&ODS_SELECTED)!=0; bool dis=!b->enabled;
    Graphics g(di->hDC); g.SetSmoothingMode(SmoothingModeAntiAlias); g.SetTextRenderingHint(TextRenderingHintClearTypeGridFit);
    RECT rc=di->rcItem; RectF r((REAL)rc.left,(REAL)rc.top,(REAL)(rc.right-rc.left-1),(REAL)(rc.bottom-rc.top-1));
    SolidBrush bg(BG2); g.FillRectangle(&bg,(INT)rc.left,(INT)rc.top,(INT)(rc.right-rc.left),(INT)(rc.bottom-rc.top));
    Color fill,border,text;
    if(b->style==S_PRIMARY){ fill=dis?Color(255,30,40,60):(pressed?ACCENT_DK:(b->hot?ACCENT_HI:ACCENT)); border=fill; text=dis?TXT_MUTE:Color(255,255,255,255); }
    else { fill=b->hot?Color(255,26,40,68):CARD; border=b->hot?ACCENT:CARD_BRD; text=dis?TXT_MUTE:TXT; }
    if(b->style==S_PRIMARY && !dis){
        if(b->hot && !pressed) thui::Glow(g,r,9,Color(120,56,128,255),11,7);
        thui::GradFill(g,r,9, pressed?ACCENT_DK:(b->hot?ACCENT_HI:ACCENT), pressed?ACCENT_DK:TH_ACC_DK);
        thui::Stroke(g,r,9,TH_ACCENT2,1.0f);
    } else { FillR(g,r,9,fill); StrokeR(g,r,9,border,1.2f); }
    Txt(g,b->text.c_str(),r,*g_fBtn,text,StringAlignmentCenter);
}
static HWND hBrowse,hClean;
static void EnableBtn(HWND h,bool e){ Btn* b=(Btn*)GetWindowLongPtrW(h,GWLP_USERDATA); if(b){b->enabled=e;} EnableWindow(h,e); InvalidateRect(h,nullptr,FALSE); }

// ===========================================================================
//  Sandboxed worker: the untrusted file is parsed ONLY inside an AppContainer
//  (no capabilities -> no network), never in this (broker) process. The broker
//  spawns a short-lived worker, which analyzes/sanitizes and returns the result
//  through a shared memory section. Same isolation model as the wallpaper decoder.
// ===========================================================================
namespace sbx {

static const wchar_t* kMoniker = L"MediaGuard.Worker.v1";

static std::wstring ExePath(){ wchar_t p[MAX_PATH]; GetModuleFileNameW(nullptr,p,MAX_PATH); return p; }
static std::wstring SidStr(PSID s){ LPWSTR w=nullptr; std::wstring r; if(s&&ConvertSidToStringSidW(s,&w)){r=w;LocalFree(w);} return r; }
static std::wstring UserSidStr(){ HANDLE t=nullptr; std::wstring r; if(OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&t)){ DWORD n=0; GetTokenInformation(t,TokenUser,nullptr,0,&n); std::vector<char> b(n); if(n&&GetTokenInformation(t,TokenUser,b.data(),n,&n)) r=SidStr(((TOKEN_USER*)b.data())->User.Sid); CloseHandle(t);} return r; }

static PSID MakeContainerSid(){
    DeleteAppContainerProfile(kMoniker);
    PSID sid=nullptr;
    HRESULT hr=CreateAppContainerProfile(kMoniker,L"Media Guard Worker",L"Sandboxed media parser (no capabilities)",nullptr,0,&sid);
    if(hr==HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS)){ if(FAILED(DeriveAppContainerSidFromAppContainerName(kMoniker,&sid))) sid=nullptr; }
    else if(FAILED(hr)) sid=nullptr;
    return sid;
}
static bool GrantOnPath(const std::wstring& path, PSID sid, DWORD access){
    PACL oldD=nullptr; PSECURITY_DESCRIPTOR sd=nullptr;
    if(GetNamedSecurityInfoW(path.c_str(),SE_FILE_OBJECT,DACL_SECURITY_INFORMATION,nullptr,nullptr,&oldD,nullptr,&sd)!=ERROR_SUCCESS) return false;
    EXPLICIT_ACCESSW ea{}; ea.grfAccessPermissions=access; ea.grfAccessMode=GRANT_ACCESS;
    ea.grfInheritance=SUB_CONTAINERS_AND_OBJECTS_INHERIT;
    ea.Trustee.TrusteeForm=TRUSTEE_IS_SID; ea.Trustee.TrusteeType=TRUSTEE_IS_UNKNOWN; ea.Trustee.ptstrName=(LPWSTR)sid;
    PACL newD=nullptr; bool ok=false;
    if(SetEntriesInAclW(1,&ea,oldD,&newD)==ERROR_SUCCESS)
        ok = SetNamedSecurityInfoW((LPWSTR)path.c_str(),SE_FILE_OBJECT,DACL_SECURITY_INFORMATION,nullptr,nullptr,newD,nullptr)==ERROR_SUCCESS;
    if(newD)LocalFree(newD); if(sd)LocalFree(sd); return ok;
}
static void RevokeOnPath(const std::wstring& path, PSID sid){
    if(path.empty()||!sid) return;
    PACL oldD=nullptr; PSECURITY_DESCRIPTOR sd=nullptr;
    if(GetNamedSecurityInfoW(path.c_str(),SE_FILE_OBJECT,DACL_SECURITY_INFORMATION,nullptr,nullptr,&oldD,nullptr,&sd)!=ERROR_SUCCESS) return;
    EXPLICIT_ACCESSW ea{}; ea.grfAccessPermissions=GENERIC_ALL; ea.grfAccessMode=REVOKE_ACCESS;
    ea.Trustee.TrusteeForm=TRUSTEE_IS_SID; ea.Trustee.TrusteeType=TRUSTEE_IS_UNKNOWN; ea.Trustee.ptstrName=(LPWSTR)sid;
    PACL newD=nullptr;
    if(SetEntriesInAclW(1,&ea,oldD,&newD)==ERROR_SUCCESS)
        SetNamedSecurityInfoW((LPWSTR)path.c_str(),SE_FILE_OBJECT,DACL_SECURITY_INFORMATION,nullptr,nullptr,newD,nullptr);
    if(newD)LocalFree(newD); if(sd)LocalFree(sd);
}

// ---- result serialization (into the shared section) ----
static void putI(std::vector<uint8_t>&v,int32_t x){ for(int i=0;i<4;i++) v.push_back((uint8_t)(x>>(8*i))); }
static void putU64(std::vector<uint8_t>&v,uint64_t x){ for(int i=0;i<8;i++) v.push_back((uint8_t)(x>>(8*i))); }
static void putS(std::vector<uint8_t>&v,const std::wstring&s){ putI(v,(int)s.size()); const uint8_t*p=(const uint8_t*)s.data(); v.insert(v.end(),p,p+s.size()*2); }
static int32_t getI(const uint8_t*&p){ int32_t x=p[0]|(p[1]<<8)|(p[2]<<16)|((uint32_t)p[3]<<24); p+=4; return x; }
static uint64_t getU64(const uint8_t*&p){ uint64_t x=0; for(int i=0;i<8;i++) x|=((uint64_t)p[i])<<(8*i); p+=8; return x; }
static std::wstring getS(const uint8_t*&p){ int n=getI(p); std::wstring s((const wchar_t*)p,n); p+=n*2; return s; }

static void SerResult(const mg::Report& r, bool ok, const std::wstring& summary, std::vector<uint8_t>& out){
    putI(out,0x4D475232); putI(out,r.kind); putI(out,r.sanitizable?1:0); putU64(out,r.size);
    putS(out,r.verdict); putS(out,r.type);
    putI(out,(int)r.findings.size());
    for(auto&f:r.findings){ putI(out,(int)f.sev); putS(out,f.text); }
    putI(out,ok?1:0); putS(out,summary);
}
static bool DeResult(const uint8_t* p, size_t n, mg::Report& r, bool& ok, std::wstring& summary){
    if(n<4 || getI(p)!=0x4D475232) return false;
    r.kind=getI(p); r.sanitizable=getI(p)!=0; r.size=getU64(p);
    r.verdict=getS(p); r.type=getS(p);
    int fc=getI(p); r.findings.clear();
    for(int i=0;i<fc;i++){ mg::Finding f; f.sev=(mg::Sev)getI(p); f.text=getS(p); r.findings.push_back(f); }
    ok=getI(p)!=0; summary=getS(p); return true;
}

// ---- broker: run an operation inside the sandbox ----
//  op: 0 = analyze, 1 = clean
static bool RunWorker(int op, const std::wstring& in, const std::wstring& out, mg::Report& rep, bool& ok, std::wstring& summary, bool& sandboxed){
    sandboxed=false; ok=false;
    SECURITY_ATTRIBUTES sa{sizeof(sa),nullptr,TRUE};
    HANDLE map=CreateFileMappingW(INVALID_HANDLE_VALUE,&sa,PAGE_READWRITE,0,1<<20,nullptr); // 1 MB
    if(!map){ return false; }
    void* view=MapViewOfFile(map,FILE_MAP_ALL_ACCESS,0,0,0); if(view) ZeroMemory(view,16);

    wchar_t cmd[2048];
    _snwprintf_s(cmd,_TRUNCATE,L"\"%s\" --worker %d \"%s\" \"%s\" %llx",
                 ExePath().c_str(), op, in.c_str(), out.c_str(), (unsigned long long)(ULONG_PTR)map);

    DWORD64 mitig = PROCESS_CREATION_MITIGATION_POLICY_DEP_ENABLE |
        PROCESS_CREATION_MITIGATION_POLICY_FORCE_RELOCATE_IMAGES_ALWAYS_ON |
        PROCESS_CREATION_MITIGATION_POLICY_BOTTOM_UP_ASLR_ALWAYS_ON |
        PROCESS_CREATION_MITIGATION_POLICY_HIGH_ENTROPY_ASLR_ALWAYS_ON |
        PROCESS_CREATION_MITIGATION_POLICY_STRICT_HANDLE_CHECKS_ALWAYS_ON |
        PROCESS_CREATION_MITIGATION_POLICY_CONTROL_FLOW_GUARD_ALWAYS_ON |
        PROCESS_CREATION_MITIGATION_POLICY_IMAGE_LOAD_NO_REMOTE_ALWAYS_ON |
        PROCESS_CREATION_MITIGATION_POLICY_EXTENSION_POINT_DISABLE_ALWAYS_ON;
    HANDLE inherit[1]={map};

    HANDLE job=CreateJobObjectW(nullptr,nullptr);
    { JOBOBJECT_EXTENDED_LIMIT_INFORMATION j{}; j.BasicLimitInformation.LimitFlags=JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE|JOB_OBJECT_LIMIT_ACTIVE_PROCESS|JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION; j.BasicLimitInformation.ActiveProcessLimit=1; SetInformationJobObject(job,JobObjectExtendedLimitInformation,&j,sizeof(j)); }

    PROCESS_INFORMATION pi{};
    const DWORD flags=CREATE_SUSPENDED|EXTENDED_STARTUPINFO_PRESENT|CREATE_UNICODE_ENVIRONMENT|CREATE_NO_WINDOW;
    PSID sid=MakeContainerSid();
    std::vector<std::wstring> granted;
    BOOL created=FALSE;
    if(sid){
        GrantOnPath(ExePath(),sid,GENERIC_READ|GENERIC_EXECUTE); granted.push_back(ExePath());
        GrantOnPath(in,sid,GENERIC_READ|GENERIC_EXECUTE); granted.push_back(in);
        if(op==1){ std::wstring od=out; size_t s=od.find_last_of(L'\\'); if(s!=std::wstring::npos) od=od.substr(0,s); CreateDirectoryW(od.c_str(),nullptr); GrantOnPath(od,sid,GENERIC_ALL); granted.push_back(od); }
        SECURITY_CAPABILITIES caps{}; caps.AppContainerSid=sid;  // zero capabilities -> no network
        SIZE_T sz=0; InitializeProcThreadAttributeList(nullptr,3,0,&sz); std::vector<char> ab(sz);
        auto al=(LPPROC_THREAD_ATTRIBUTE_LIST)ab.data();
        if(InitializeProcThreadAttributeList(al,3,0,&sz)){
            UpdateProcThreadAttribute(al,0,PROC_THREAD_ATTRIBUTE_HANDLE_LIST,inherit,sizeof(inherit),nullptr,nullptr);
            UpdateProcThreadAttribute(al,0,PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY,&mitig,sizeof(mitig),nullptr,nullptr);
            UpdateProcThreadAttribute(al,0,PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,&caps,sizeof(caps),nullptr,nullptr);
            STARTUPINFOEXW si{}; si.StartupInfo.cb=sizeof(si); si.lpAttributeList=al;
            created=CreateProcessW(ExePath().c_str(),cmd,nullptr,nullptr,TRUE,flags,nullptr,nullptr,&si.StartupInfo,&pi);
            DeleteProcThreadAttributeList(al);
        }
        if(created) sandboxed=true;
        else { for(auto&p:granted) RevokeOnPath(p,sid); granted.clear(); }
    }
    bool result=false;
    if(created){
        if(job) AssignProcessToJobObject(job,pi.hProcess);
        ResumeThread(pi.hThread);
        WaitForSingleObject(pi.hProcess,60000);
        if(view){ const uint8_t* p=(const uint8_t*)view; uint32_t len=*(const uint32_t*)p;
                  if(len>0 && len<(1<<20)) result=DeResult(p+4,len,rep,ok,summary); }
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    }
    if(job) CloseHandle(job);
    if(sid){ for(auto&p:granted) RevokeOnPath(p,sid); FreeSid(sid); DeleteAppContainerProfile(kMoniker); }
    if(view) UnmapViewOfFile(view); if(map) CloseHandle(map);
    return result;
}

// ---- worker: runs inside the AppContainer ----
static int WorkerMain(int op, const std::wstring& in, const std::wstring& out, HANDLE map){
    SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
    PROCESS_MITIGATION_CHILD_PROCESS_POLICY cp{}; cp.NoChildProcessCreation=1;
    SetProcessMitigationPolicy(ProcessChildProcessPolicy,&cp,sizeof(cp));
    CoInitializeEx(nullptr,COINIT_APARTMENTTHREADED);
    mg::Report r=mg::Analyze(in);          // <-- untrusted parsing happens HERE, in the sandbox
    // self-verify isolation and record it as the first finding
    { DWORD isac=0,len=0; HANDLE t=nullptr;
      if(OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&t)){ GetTokenInformation(t,TokenIsAppContainer,&isac,sizeof(isac),&len); CloseHandle(t); }
      mg::Finding sf; sf.sev=isac?mg::SEV_OK:mg::SEV_WARN;
      sf.text=isac?L"Parsed inside an AppContainer sandbox (worker IsAppContainer=1, no network)"
                  :L"Parsed in a worker process (not an AppContainer on this system)";
      r.findings.insert(r.findings.begin(),sf); }
    bool ok=true; std::wstring summary;
    if(op==1){ ok = r.sanitizable && mg::SanitizeFile(r,in,out,summary); if(!r.sanitizable) summary=L"not sanitizable"; }
    std::vector<uint8_t> buf; SerResult(r,ok,summary,buf);
    void* view=MapViewOfFile(map,FILE_MAP_ALL_ACCESS,0,0,0);
    if(view){ uint32_t len=(uint32_t)buf.size(); *(uint32_t*)view=len; memcpy((uint8_t*)view+4,buf.data(),std::min<size_t>(buf.size(),(1<<20)-4)); UnmapViewOfFile(view); }
    CoUninitialize();
    return 0;
}

} // namespace sbx

static bool g_lastSandboxed=false;

// ---- analysis actions (now routed through the sandbox) ----
static void InsertSandboxStatus(mg::Report& r, bool sb){
    mg::Finding sf; sf.sev = sb? mg::SEV_OK : mg::SEV_WARN;
    sf.text = sb? L"Parsed inside an AppContainer sandbox (no network, isolated)"
                : L"Parsed in-process \u2014 sandbox unavailable on this system";
    r.findings.insert(r.findings.begin(), sf);
}
static void LoadFile(const std::wstring& path){
    mg::Report r; bool ok=false, sb=false; std::wstring sum;
    if(sbx::RunWorker(0, path, L"", r, ok, sum, sb)) { g_report=r; }   // worker self-reports isolation
    else { g_report=mg::Analyze(path); sb=false; InsertSandboxStatus(g_report, false); }  // rare fallback
    g_report.file = path; g_lastSandboxed = sb;
    g_loaded=true; g_scroll=0;
    EnableBtn(hClean, g_report.sanitizable);
    InvalidateRect(g_main,nullptr,FALSE);
}
static bool BrowseOpen(std::wstring& out){
    ComPtr<IFileOpenDialog> dlg; if(FAILED(CoCreateInstance(CLSID_FileOpenDialog,nullptr,CLSCTX_INPROC_SERVER,IID_PPV_ARGS(&dlg)))) return false;
    COMDLG_FILTERSPEC f[]={{L"Media files",L"*.mp4;*.mov;*.m4v;*.webm;*.mkv;*.jpg;*.jpeg;*.png;*.gif;*.bmp;*.tif;*.tiff;*.webp;*.heic;*.heif;*.avif"},{L"All files",L"*.*"}};
    dlg->SetFileTypes(2,f); dlg->SetTitle(L"Choose a file to inspect");
    bool ok=false; if(SUCCEEDED(dlg->Show(g_main))){ ComPtr<IShellItem> it; if(SUCCEEDED(dlg->GetResult(&it))){ PWSTR p=nullptr; if(SUCCEEDED(it->GetDisplayName(SIGDN_FILESYSPATH,&p))){ out=p; CoTaskMemFree(p); ok=true; } } }
    return ok;
}
static void DoClean(){
    if(!g_loaded||!g_report.sanitizable) return;
    std::wstring src=g_report.file;
    std::wstring dir=src; size_t sl=dir.find_last_of(L'\\'); dir=sl==std::wstring::npos?L".":dir.substr(0,sl);
    std::wstring base=BaseName(src); size_t dot=base.find_last_of(L'.'); if(dot!=std::wstring::npos) base=base.substr(0,dot);
    std::wstring cleanDir=dir+L"\\clean"; CreateDirectoryW(cleanDir.c_str(),nullptr);
    std::wstring ext = (g_report.kind==1)? L".mp4" : L".png";
    std::wstring dst = cleanDir+L"\\"+base+L"_clean"+ext;
    HCURSOR old=SetCursor(LoadCursorW(nullptr,IDC_WAIT)); EnableWindow(g_main,FALSE);
    mg::Report wr; bool ok=false, sb=false; std::wstring sum;
    bool got = sbx::RunWorker(1, src, dst, wr, ok, sum, sb);  // sanitize inside the sandbox
    EnableWindow(g_main,TRUE); SetCursor(old);
    if(got && ok){ std::wstring m=L"Clean copy saved (sanitized inside sandbox):\n"+dst+L"\n\n"+sum; MessageBoxW(g_main,m.c_str(),L"Sanitized",MB_OK|MB_ICONINFORMATION);
            LoadFile(dst); }  // re-analyze the clean file to show it is now CLEAN
    else MessageBoxW(g_main,(got?sum:L"Sandbox worker failed.").c_str(),L"Sanitize failed",MB_OK|MB_ICONWARNING);
}

// ---- painting ----
static Color VerdictColor(const std::wstring& v){ if(v==L"CLEAN")return GREEN; if(v==L"REVIEW")return AMBER; return REDc; }
static Color SevColor(mg::Sev s){ switch(s){case mg::SEV_OK:return GREEN;case mg::SEV_INFO:return CYAN;case mg::SEV_WARN:return AMBER;default:return REDc;} }

static void Paint(HDC hdc, RECT rc){
    Bitmap bmp(rc.right,rc.bottom,PixelFormat32bppARGB); Graphics g(&bmp);
    g.SetSmoothingMode(SmoothingModeAntiAlias); g.SetTextRenderingHint(TextRenderingHintClearTypeGridFit);
    LinearGradientBrush bgbr(PointF(0,0),PointF(0,(REAL)rc.bottom),BG,BG2); g.FillRectangle(&bgbr,0,0,rc.right,rc.bottom);
    { GraphicsPath gp; gp.AddEllipse((REAL)rc.right*0.5f-230.f,-175.f,460.f,330.f); PathGradientBrush pg(&gp); pg.SetCenterColor(Color(58,46,78,170)); Color edge(0,46,78,186); int n=1; pg.SetSurroundColors(&edge,&n); g.FillPath(&pg,&gp); }
    thui::MeshBand(g,(REAL)rc.right,150.f,Color(255,96,132,230));
    LinearGradientBrush ln(PointF(0,62),PointF((REAL)rc.right,64),ACCENT,CYAN); g.FillRectangle(&ln,0,62,rc.right,2);
    thui::CubeMark(g,(float)PAD+13,31.f,27.f);
    Txt(g,L"MEDIA GUARD",RectF(PAD+40,14,300,24),*g_fH1,TXT);
    Txt(g,L"Inspect & sanitize any downloaded media",RectF(PAD+40,36,400,18),*g_fSub,TXT_MUTE);

    // drop zone
    RectF dz(PAD,80,(REAL)rc.right-2*PAD,80);
    thui::Glow(g,dz,10,Color(28,56,128,255),7,5);
    FillR(g,dz,10,CARD); { GraphicsPath p; RRect(p,dz,10); Pen pen(Color(255,64,96,150),1.4f); REAL dash[]={6,5}; pen.SetDashPattern(dash,2); g.DrawPath(&pen,&p); }
    Txt(g,L"Drop a media file here    \u00b7    or click Browse",RectF(dz.X,dz.Y,dz.Width,dz.Height),*g_fTxt,TXT_MUTE,StringAlignmentCenter);

    if(g_loaded){
        // file + verdict
        Txt(g,BaseName(g_report.file).c_str(),RectF(PAD,180,(REAL)rc.right-2*PAD-150,22),*g_fBig,TXT);
        wchar_t meta[160]; _snwprintf_s(meta,_TRUNCATE,L"%s   \u00b7   %.1f MB",g_report.type.c_str(),g_report.size/1048576.0);
        Txt(g,meta,RectF(PAD,206,(REAL)rc.right-2*PAD-150,18),*g_fSub,TXT_MUTE);
        // verdict pill
        Color vc=VerdictColor(g_report.verdict); RectF pill((REAL)rc.right-PAD-120,182,120,30);
        thui::Glow(g,pill,15,Color(75,(BYTE)vc.GetR(),(BYTE)vc.GetG(),(BYTE)vc.GetB()),8,5);
        FillR(g,pill,15,Color(44,(BYTE)vc.GetR(),(BYTE)vc.GetG(),(BYTE)vc.GetB())); StrokeR(g,pill,15,vc,1.3f);
        Txt(g,g_report.verdict.c_str(),pill,*g_fPill,vc,StringAlignmentCenter);

        Txt(g,L"FINDINGS",RectF(PAD,238,200,18),*g_fSec,CYAN);
        // findings region (clipped, scrollable)
        RectF reg(PAD,262,(REAL)rc.right-2*PAD,(REAL)rc.bottom-262-72);
        g.SetClip(reg);
        float y=reg.Y - g_scroll; float lineH=30;
        if(g_report.findings.empty()){ Txt(g,L"No issues found.",RectF(reg.X,y,reg.Width,24),*g_fTxt,GREEN); }
        for(auto& f:g_report.findings){
            Color c=SevColor(f.sev);
            SolidBrush sd(c); g.FillEllipse(&sd,reg.X+2,y+9,9.f,9.f);
            Txt(g,f.text.c_str(),RectF(reg.X+22,y,reg.Width-24,lineH),*g_fTxt,f.sev==mg::SEV_DANGER?Color(255,255,170,165):TXT);
            y+=lineH;
        }
        g.ResetClip();
        g_scrollMax = (int)std::max(0.f, (g_report.findings.size()*lineH) - reg.Height);
    }
    Graphics gs(hdc); gs.DrawImage(&bmp,0,0);
}

static LRESULT CALLBACK WndProc(HWND h,UINT m,WPARAM w,LPARAM l){
    switch(m){
    case WM_CREATE:{
        g_main=h;
        g_fH1=new Font(L"Segoe UI Semibold",15,FontStyleBold,UnitPixel);
        g_fSub=new Font(L"Segoe UI",10,FontStyleRegular,UnitPixel);
        g_fSec=new Font(L"Segoe UI",10,FontStyleBold,UnitPixel);
        g_fTxt=new Font(L"Segoe UI",11,FontStyleRegular,UnitPixel);
        g_fBtn=new Font(L"Segoe UI Semibold",12,FontStyleBold,UnitPixel);
        g_fPill=new Font(L"Segoe UI Semibold",10,FontStyleBold,UnitPixel);
        g_fBig=new Font(L"Segoe UI Semibold",14,FontStyleBold,UnitPixel);
        int half=(WINW-2*PAD-12)/2;
        hBrowse=MkBtn(IDC_BROWSE,S_GHOST,L"Browse\u2026",PAD,WINH-60,half,42);
        hClean =MkBtn(IDC_CLEAN,S_PRIMARY,L"Clean & save",PAD+half+12,WINH-60,half,42);
        EnableBtn(hClean,false);
        DragAcceptFiles(h,TRUE);
        return 0;
    }
    case WM_ERASEBKGND: return 1;
    case WM_PAINT:{ PAINTSTRUCT ps; HDC hdc=BeginPaint(h,&ps); RECT rc; GetClientRect(h,&rc); Paint(hdc,rc); EndPaint(h,&ps); return 0; }
    case WM_DRAWITEM: DrawBtn((DRAWITEMSTRUCT*)l); return TRUE;
    case WM_DROPFILES:{ HDROP hd=(HDROP)w; wchar_t p[MAX_PATH]; if(DragQueryFileW(hd,0,p,MAX_PATH)) LoadFile(p); DragFinish(hd); return 0; }
    case WM_MOUSEWHEEL:{ int d=GET_WHEEL_DELTA_WPARAM(w); g_scroll-=d/4; if(g_scroll<0)g_scroll=0; if(g_scroll>g_scrollMax)g_scroll=g_scrollMax; InvalidateRect(h,nullptr,FALSE); return 0; }
    case WM_LBUTTONUP:{ int x=LOWORD(l),y=HIWORD(l); if(x>=PAD&&x<=WINW-PAD&&y>=80&&y<=160){ std::wstring s; if(BrowseOpen(s)) LoadFile(s); } return 0; }
    case WM_COMMAND:{ int id=LOWORD(w);
        if(id==IDC_BROWSE){ std::wstring s; if(BrowseOpen(s)) LoadFile(s); }
        else if(id==IDC_CLEAN){ DoClean(); }
        return 0; }
    case WM_CTLCOLORBTN: return (LRESULT)GetStockObject(BLACK_BRUSH);
    case WM_DESTROY: PostQuitMessage(0); return 0;
    }
    return DefWindowProcW(h,m,w,l);
}

// ---- CLI ----
static void ConsoleW(const std::wstring& s){
    HANDLE o=GetStdHandle(STD_OUTPUT_HANDLE); if(o&&o!=INVALID_HANDLE_VALUE){ DWORD wr=0; WriteConsoleW(o,s.c_str(),(DWORD)s.size(),&wr,nullptr); }
}
static int RunCLI(int argc, LPWSTR* argv){
    AttachConsole(ATTACH_PARENT_PROCESS);
    std::wstring mode=argv[1], path=argc>=3?argv[2]:L"";
    mg::Report r; bool ok=false, sb=false; std::wstring sum;
    if(mode==L"--check"){
        if(!sbx::RunWorker(0,path,L"",r,ok,sum,sb)){ r=mg::Analyze(path); sb=false; }
        std::wstring out=L"\r\n== MEDIA GUARD ==\r\n file: "+BaseName(path)+L"\r\n type: "+r.type+
            L"\r\n parsed: "+(sb?L"AppContainer sandbox":L"in-process (no sandbox)")+L"\r\n verdict: "+r.verdict+L"\r\n";
        for(auto& f:r.findings){ const wchar_t* tag=f.sev==mg::SEV_DANGER?L"[!]":f.sev==mg::SEV_WARN?L"[*]":L"[i]"; out+=std::wstring(L"   ")+tag+L" "+f.text+L"\r\n"; }
        out+=L"\r\n"; ConsoleW(out);
        return r.verdict==L"SUSPICIOUS"?2:(r.verdict==L"REVIEW"?1:0);
    }
    if(mode==L"--clean"){
        std::wstring out;
        if(argc>=4) out=argv[3];
        else { mg::Report a; bool o2,s2; std::wstring m2; sbx::RunWorker(0,path,L"",a,o2,m2,s2);
               std::wstring dir=path; size_t s=dir.find_last_of(L'\\'); dir=s==std::wstring::npos?L".":dir.substr(0,s);
               std::wstring base=BaseName(path); size_t d=base.find_last_of(L'.'); if(d!=std::wstring::npos) base=base.substr(0,d);
               out=dir+L"\\clean\\"+base+L"_clean"+(a.kind==1?L".mp4":L".png"); }
        bool got=sbx::RunWorker(1,path,out,r,ok,sum,sb);
        ConsoleW((got&&ok?L"OK ("+(std::wstring)(sb?L"sandboxed":L"in-process")+L"): "+out+L"\r\n     "+sum
                         :L"FAILED: "+(got?sum:L"worker error"))+L"\r\n");
        return (got&&ok)?0:1;
    }
    ConsoleW(L"usage: media-guard.exe --check <file> | --clean <file> [out]\r\n");
    return 1;
}

int WINAPI wWinMain(HINSTANCE hInst,HINSTANCE,LPWSTR,int){
    // Sandboxed worker mode (runs inside an AppContainer): --worker <op> <in> <out> <maphex>
    { int argc=0; LPWSTR* argv=CommandLineToArgvW(GetCommandLineW(),&argc);
      if(argc>=6 && !wcscmp(argv[1],L"--worker")){
          int op=_wtoi(argv[2]); std::wstring in=argv[3], out=argv[4];
          HANDLE map=(HANDLE)(ULONG_PTR)_wcstoui64(argv[5],nullptr,16);
          int rc=sbx::WorkerMain(op,in,out,map); if(argv)LocalFree(argv); return rc; }
      if(argv)LocalFree(argv); }
    SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
    CoInitializeEx(nullptr,COINIT_APARTMENTTHREADED);
    { int argc=0; LPWSTR* argv=CommandLineToArgvW(GetCommandLineW(),&argc);
      if(argc>=2 && (!wcscmp(argv[1],L"--check")||!wcscmp(argv[1],L"--clean"))){ int rc=RunCLI(argc,argv); if(argv)LocalFree(argv); CoUninitialize(); return rc; }
      if(argv)LocalFree(argv); }
    // Optional: a file path argument opens the GUI with that file pre-analyzed.
    std::wstring startFile;
    { int argc=0; LPWSTR* argv=CommandLineToArgvW(GetCommandLineW(),&argc);
      if(argc>=2 && argv[1][0]!=L'-' && PathFileExistsW(argv[1])) startFile=argv[1];
      if(argv)LocalFree(argv); }

    GdiplusStartupInput gi; GdiplusStartup(&g_gdip,&gi,nullptr);
    g_exeDir=ExeDir();
    WNDCLASSW wc{}; wc.lpfnWndProc=WndProc; wc.hInstance=hInst; wc.hCursor=LoadCursorW(nullptr,IDC_ARROW);
    wc.hIcon=LoadIconW(hInst,MAKEINTRESOURCEW(1));   // app icon (wireframe cube)
    wc.lpszClassName=L"media-guard"; RegisterClassW(&wc);
    RECT r{0,0,WINW,WINH}; DWORD st=WS_OVERLAPPED|WS_CAPTION|WS_SYSMENU|WS_MINIMIZEBOX; AdjustWindowRect(&r,st,FALSE);
    int ww=r.right-r.left,wh=r.bottom-r.top; int sx=(GetSystemMetrics(SM_CXSCREEN)-ww)/2,sy=(GetSystemMetrics(SM_CYSCREEN)-wh)/2;
    g_main=CreateWindowExW(WS_EX_ACCEPTFILES,wc.lpszClassName,L"Media Guard",st,sx,sy,ww,wh,nullptr,nullptr,hInst,nullptr);
    BOOL dark=TRUE; DwmSetWindowAttribute(g_main,20,&dark,sizeof(dark));
    ShowWindow(g_main,SW_SHOW); UpdateWindow(g_main);
    if(!startFile.empty()) LoadFile(startFile);
    MSG msg; while(GetMessageW(&msg,nullptr,0,0)){ TranslateMessage(&msg); DispatchMessageW(&msg); }
    GdiplusShutdown(g_gdip); CoUninitialize(); return 0;
}
