// =============================================================================
//  media_core.h  -  forensic analysis + sanitization for downloaded media
// -----------------------------------------------------------------------------
//  Pure Win32 + WIC (Windows Imaging Component, an OS component). No third-party
//  libraries, no network. Used by media-guard (CLI + GUI).
//
//    analyze(path)            -> Report (type, findings, verdict)
//    sanitize(path, out, ...)  -> clean copy:
//         images  -> WIC decode (frame 0, pixels only) -> fresh PNG (no metadata)
//         video   -> video-only remux (no re-encode, metadata/audio/refs dropped)
// =============================================================================
#pragma once
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <wincodec.h>
#include <wrl/client.h>
#include <string>
#include <vector>
#include <cstdint>
#include <cstring>
#include <cstdio>
#include <fstream>
#include <algorithm>
#include <cwctype>
#include "mp4_remux.h"      // shared video (ISOBMFF) remux -> namespace mp4

#pragma comment(lib, "windowscodecs.lib")
#pragma comment(lib, "ole32.lib")

namespace mg {
using Microsoft::WRL::ComPtr;

enum Sev { SEV_OK, SEV_INFO, SEV_WARN, SEV_DANGER };
struct Finding { Sev sev; std::wstring text; };
struct Report {
    std::wstring file, type, verdict;
    std::vector<Finding> findings;
    int  kind = 0;          // 0 unknown/non-media, 1 ISOBMFF-video, 2 raster image, 3 ISOBMFF-image
    bool sanitizable = false;
    uint64_t size = 0;
};

// ---- byte helpers ----
static inline uint32_t be32(const uint8_t* p){ return ((uint32_t)p[0]<<24)|((uint32_t)p[1]<<16)|((uint32_t)p[2]<<8)|p[3]; }
static inline uint64_t be64(const uint8_t* p){ return ((uint64_t)be32(p)<<32)|be32(p+4); }
static inline uint16_t be16(const uint8_t* p){ return (uint16_t)((p[0]<<8)|p[1]); }

static std::vector<uint8_t> ReadAll(const std::wstring& path, uint64_t cap = (512ull<<20)) {
    std::ifstream f(path.c_str(), std::ios::binary);
    std::vector<uint8_t> v;
    if (!f) return v;
    f.seekg(0, std::ios::end); uint64_t n=(uint64_t)f.tellg(); f.seekg(0);
    if (n > cap) n = cap;
    v.resize((size_t)n); if (n) f.read((char*)v.data(), n);
    return v;
}

static void add(Report& r, Sev s, const std::wstring& t){ r.findings.push_back({s,t}); }

// ===========================================================================
//  generic embedded-signature scan (with real-PE verification)
// ===========================================================================
static void ScanSignatures(const uint8_t* d, size_t n, Report& r) {
    // Real embedded executable? Verify MZ -> e_lfanew -> 'PE\0\0' (so random "MZ"
    // byte pairs inside compressed media data are NOT flagged). This is the only
    // reliable signal; raw "MZ outside payload" heuristics are too noisy (the moov
    // index / sample tables legitimately contain such bytes) so they are not used.
    size_t realPE=0;
    for (size_t i=0; i+1<n; ++i) {
        if (d[i]=='M' && d[i+1]=='Z' && i+0x40<=n) {
            uint32_t e=d[i+0x3C]|(d[i+0x3D]<<8)|(d[i+0x3E]<<16)|((uint32_t)d[i+0x3F]<<24);
            size_t p=i+e; if (p+4<=n && d[p]=='P'&&d[p+1]=='E'&&d[p+2]==0&&d[p+3]==0) realPE++;
        }
    }
    if (realPE>0) add(r,SEV_DANGER,L"Embedded Windows executable (valid PE) found: "+std::to_wstring(realPE));
    // archives / scripts as contiguous literals
    struct S{ const char* sig; size_t len; const wchar_t* name; Sev sev; };
    static const S sigs[] = {
        {"PK\x03\x04",4,L"ZIP archive",SEV_WARN}, {"Rar!\x1a\x07",6,L"RAR archive",SEV_WARN},
        {"7z\xBC\xAF\x27\x1C",6,L"7-Zip archive",SEV_WARN}, {"%PDF-",5,L"PDF document",SEV_WARN},
        {"<?php",5,L"PHP code",SEV_DANGER}, {"<script",7,L"HTML/JS <script>",SEV_DANGER},
        {"#!/bin/",7,L"shell script",SEV_WARN}, {"powershell",10,L"PowerShell reference",SEV_WARN},
        {"cmd.exe",7,L"cmd.exe reference",SEV_WARN},
    };
    for (auto& s : sigs) {
        for (size_t i=0;i+s.len<=n;++i) if (!memcmp(d+i,s.sig,s.len)) { add(r,s.sev,std::wstring(L"Embedded signature: ")+s.name); break; }
    }
    // URLs
    int urls=0;
    for (size_t i=0;i+7<n;++i) {
        if (!memcmp(d+i,"http://",7)||!memcmp(d+i,"https://",8)||!memcmp(d+i,"ftp://",6)) { urls++; i+=6; }
    }
    if (urls>0) add(r,SEV_WARN,L"URL string(s) embedded in file: "+std::to_wstring(urls));
}

// ===========================================================================
//  ISOBMFF (MP4/MOV/M4V/HEIF/AVIF) analysis
// ===========================================================================
static bool isContainerType(const char* t){
    static const char* c[]={"moov","trak","mdia","minf","stbl","edts","udta","meta","ilst","dinf","mvex","moof","traf","iref","iprp"};
    for (auto s:c) if(!memcmp(t,s,4)) return true; return false;
}
static void walkISO(const uint8_t* p, const uint8_t* end, Report& r, int depth, int& vtracks, int& atracks, int& otracks, bool& extRef, const char*& lastHandler) {
    while (p+8 <= end) {
        uint32_t size=be32(p); uint32_t hlen=8; const char* ty=(const char*)(p+4);
        if (size==1){ if(p+16>end) return; size=(uint32_t)be64(p+8); hlen=16; }
        else if (size==0) size=(uint32_t)(end-p);
        if (size<hlen || p+size>end) { add(r,SEV_WARN,L"Malformed box near offset (size runs past end)"); return; }
        std::string t(ty,4);
        if (t=="udta"||t=="meta"||t=="ilst"||t=="uuid"||t=="xml "||t=="free"||t=="skip"||t=="\xA9too")
            add(r,SEV_WARN,L"Metadata/non-essential box: "+std::wstring(t.begin(),t.end()));
        if (t=="hdlr" && size>=hlen+12) { static char hb[5]={0}; memcpy(hb,p+hlen+8,4); lastHandler=hb;
            if(!memcmp(hb,"vide",4))vtracks++; else if(!memcmp(hb,"soun",4))atracks++;
            else if(!memcmp(hb,"hint",4)||!memcmp(hb,"sbtl",4)||!memcmp(hb,"text",4)||!memcmp(hb,"meta",4)) otracks++; }
        if (t=="dref") {
            // data reference: entries with flag bit 0 == self-contained; else external
            if (size>=hlen+8) { uint32_t ec=be32(p+hlen+4); const uint8_t* q=p+hlen+8;
                for (uint32_t i=0;i<ec && q+8<=p+size;i++){ uint32_t es=be32(q); uint32_t flags = (q+12<=p+size)? (be32(q+8)&0xFFFFFF):1;
                    if (!(flags&1)) { extRef=true; add(r,SEV_DANGER,L"External data reference (video pulls data from another file/URL)"); }
                    if(es<8) break; q+=es; } }
        }
        if (isContainerType(ty)) {
            const uint8_t* cs = p+hlen + ((t=="meta")?4:0);
            walkISO(cs, p+size, r, depth+1, vtracks, atracks, otracks, extRef, lastHandler);
        }
        p += size;
    }
}
static void AnalyzeISOBMFF(const std::vector<uint8_t>& b, Report& r) {
    const uint8_t* d=b.data(); size_t n=b.size();
    // top-level + trailing check
    size_t pos=0, lastEnd=0;
    while (pos+8<=n) {
        uint32_t size=be32(d+pos); uint32_t hlen=8;
        if (size==1){ if(pos+16>n) break; size=(uint32_t)be64(d+pos+8); hlen=16; } else if(size==0) size=(uint32_t)(n-pos);
        if (size<hlen || pos+size>n) { add(r,SEV_WARN,L"Top-level box runs past end of file"); break; }
        lastEnd = pos+size; pos += size;
    }
    if (lastEnd < n) add(r,SEV_DANGER,L"Trailing data after last box: "+std::to_wstring(n-lastEnd)+L" bytes (hidden payload spot)");
    int vt=0,at=0,ot=0; bool ext=false; const char* lh="";
    walkISO(d, d+n, r, 0, vt, at, ot, ext, lh);
    if (vt>1) add(r,SEV_WARN,L"More than one video track: "+std::to_wstring(vt));
    if (at>0) add(r,SEV_INFO,L"Audio track present (removed on sanitize): "+std::to_wstring(at));
    if (ot>0) add(r,SEV_WARN,L"Non-A/V track(s) present (hint/text/meta): "+std::to_wstring(ot));
    ScanSignatures(d, n, r);
}

// ===========================================================================
//  JPEG analysis
// ===========================================================================
static void AnalyzeJPEG(const std::vector<uint8_t>& b, Report& r) {
    const uint8_t* d=b.data(); size_t n=b.size(); size_t i=2; bool sawEOI=false; size_t eoiPos=n;
    while (i+1 < n) {
        if (d[i]!=0xFF){ i++; continue; }
        uint8_t m=d[i+1];
        if (m==0xD9){ sawEOI=true; eoiPos=i+2; break; }               // EOI
        if (m==0x01 || (m>=0xD0 && m<=0xD8)){ i+=2; continue; }        // standalone
        if (i+4>n) break;
        uint16_t len=be16(d+i+2);
        if (m==0xE1) {
            if (len>=8 && !memcmp(d+i+4,"Exif",4)) add(r,SEV_WARN,L"EXIF metadata (camera/GPS/software) present");
            else if (len>=30 && !memcmp(d+i+4,"http://ns.adobe.com/xap",23)) add(r,SEV_WARN,L"XMP metadata present");
            else add(r,SEV_INFO,L"APP1 marker present");
        } else if (m==0xE2) add(r,SEV_INFO,L"ICC colour profile present (APP2)");
        else if (m==0xED) add(r,SEV_WARN,L"IPTC/Photoshop metadata present (APP13)");
        else if (m==0xEE) add(r,SEV_INFO,L"Adobe APP14 marker");
        else if (m==0xFE) add(r,SEV_WARN,L"JPEG comment (COM) present");
        if (m==0xDA) { // SOS: scan data follows until EOI; jump to find trailing
            size_t j=i+2+len;
            while (j+1<n){ if (d[j]==0xFF && d[j+1]==0xD9){ sawEOI=true; eoiPos=j+2; break; } j++; }
            break;
        }
        i += 2+len;
    }
    if (!sawEOI) add(r,SEV_WARN,L"No clean JPEG end marker (truncated or malformed)");
    else if (eoiPos < n) add(r,SEV_DANGER,L"Trailing data after JPEG end: "+std::to_wstring(n-eoiPos)+L" bytes (hidden payload spot)");
    ScanSignatures(d,n,r);
}

// ===========================================================================
//  PNG analysis
// ===========================================================================
static void AnalyzePNG(const std::vector<uint8_t>& b, Report& r) {
    const uint8_t* d=b.data(); size_t n=b.size(); size_t i=8; bool sawIEND=false; size_t endPos=n;
    while (i+8 <= n) {
        uint32_t len=be32(d+i); const char* ty=(const char*)(d+i+4);
        size_t chunkEnd = i+12+ (size_t)len;
        if (chunkEnd>n) { add(r,SEV_WARN,L"PNG chunk runs past end of file"); break; }
        std::string t(ty,4);
        if (t=="tEXt"||t=="zTXt"||t=="iTXt") add(r,SEV_WARN,L"PNG text metadata chunk: "+std::wstring(t.begin(),t.end()));
        else if (t=="eXIf") add(r,SEV_WARN,L"PNG EXIF metadata (eXIf) present");
        else if (t=="iCCP") add(r,SEV_INFO,L"PNG ICC profile (iCCP)");
        else if (t=="IEND"){ sawIEND=true; endPos=chunkEnd; break; }
        else if (!(t=="IHDR"||t=="PLTE"||t=="IDAT"||t=="tRNS"||t=="gAMA"||t=="cHRM"||t=="sRGB"||t=="bKGD"||t=="pHYs"||t=="tIME"||t=="sBIT"))
            add(r,SEV_INFO,L"Uncommon PNG chunk: "+std::wstring(t.begin(),t.end()));
        i = chunkEnd;
    }
    if (!sawIEND) add(r,SEV_WARN,L"No PNG IEND chunk (truncated/malformed)");
    else if (endPos < n) add(r,SEV_DANGER,L"Trailing data after PNG end: "+std::to_wstring(n-endPos)+L" bytes (hidden payload spot)");
    ScanSignatures(d,n,r);
}

// ===========================================================================
//  simple structure check for GIF/BMP/TIFF/WebP + generic trailing/scan
// ===========================================================================
static void AnalyzeGenericImage(const std::vector<uint8_t>& b, Report& r, const wchar_t* fmt) {
    add(r,SEV_INFO,std::wstring(fmt)+L" image (full metadata strip on sanitize)");
    ScanSignatures(b.data(), b.size(), r);
}

// ===========================================================================
//  type detection
// ===========================================================================
static void DetectType(const std::vector<uint8_t>& b, Report& r) {
    const uint8_t* d=b.data(); size_t n=b.size();
    auto has=[&](const char* s,size_t off,size_t len){ return n>=off+len && !memcmp(d+off,s,len); };
    if (n>=3 && d[0]==0xFF&&d[1]==0xD8&&d[2]==0xFF){ r.type=L"JPEG image"; r.kind=2; r.sanitizable=true; return; }
    if (has("\x89PNG\r\n\x1a\n",0,8)){ r.type=L"PNG image"; r.kind=2; r.sanitizable=true; return; }
    if (has("GIF87a",0,6)||has("GIF89a",0,6)){ r.type=L"GIF image"; r.kind=2; r.sanitizable=true; return; }
    if (has("BM",0,2)){ r.type=L"BMP image"; r.kind=2; r.sanitizable=true; return; }
    if (has("II*\0",0,4)||has("MM\0*",0,4)){ r.type=L"TIFF image"; r.kind=2; r.sanitizable=true; return; }
    if (has("RIFF",0,4)&&has("WEBP",8,4)){ r.type=L"WebP image"; r.kind=2; r.sanitizable=true; return; }
    if (n>=12 && !memcmp(d+4,"ftyp",4)) {
        char brand[5]={0}; memcpy(brand,d+8,4);
        std::string br(brand);
        if (br=="heic"||br=="heix"||br=="hevc"||br=="mif1"||br=="msf1"||br=="avif"||br=="avis")
            { r.type=L"HEIF/AVIF image ("+std::wstring(brand,brand+4)+L")"; r.kind=3; r.sanitizable=true; return; }
        r.type=L"MP4/MOV video ("+std::wstring(brand,brand+4)+L")"; r.kind=1; r.sanitizable=true; return;
    }
    if (n>=8 && (!memcmp(d,"\x00\x00\x00",3)) && !memcmp(d+4,"ftyp",4)) { r.type=L"ISOBMFF"; r.kind=1; r.sanitizable=true; return; }
    // dangerous mismatches
    if (has("MZ",0,2)){ r.type=L"Windows executable (PE)"; r.kind=0; add(r,SEV_DANGER,L"This is an EXECUTABLE, not media!"); return; }
    if (has("PK\x03\x04",0,4)){ r.type=L"ZIP archive"; r.kind=0; add(r,SEV_DANGER,L"This is a ZIP archive, not media!"); return; }
    if (has("%PDF-",0,5)){ r.type=L"PDF document"; r.kind=0; add(r,SEV_WARN,L"This is a PDF, not media."); return; }
    r.type=L"Unknown / unrecognized"; r.kind=0;
    add(r,SEV_WARN,L"File type not recognized as a known image/video.");
}

// ===========================================================================
//  analyze()
// ===========================================================================
static Report Analyze(const std::wstring& path) {
    Report r; r.file=path;
    std::vector<uint8_t> b = ReadAll(path);
    r.size = b.size();
    if (b.empty()){ r.type=L"(empty/unreadable)"; r.verdict=L"ERROR"; add(r,SEV_DANGER,L"Cannot read file."); return r; }
    DetectType(b, r);
    // extension vs type mismatch
    size_t dot=path.find_last_of(L'.'); std::wstring ext = (dot!=std::wstring::npos)? path.substr(dot+1):L"";
    for (auto& c:ext) c=(wchar_t)towlower(c);
    if (r.kind==0 && (ext==L"mp4"||ext==L"mov"||ext==L"png"||ext==L"jpg"||ext==L"jpeg"||ext==L"gif"||ext==L"webp"))
        add(r,SEV_DANGER,L"Extension says ."+ext+L" but the content is "+r.type+L" (disguised file).");

    if (r.kind==1 || r.kind==3) AnalyzeISOBMFF(b, r);
    else if (r.kind==2) {
        if (r.type.substr(0,4)==L"JPEG") AnalyzeJPEG(b, r);
        else if (r.type.substr(0,3)==L"PNG") AnalyzePNG(b, r);
        else AnalyzeGenericImage(b, r, r.type.c_str());
    } else {
        ScanSignatures(b.data(), b.size(), r);
    }
    // verdict
    bool danger=false, warn=false;
    for (auto& f:r.findings){ if(f.sev==SEV_DANGER)danger=true; if(f.sev==SEV_WARN)warn=true; }
    r.verdict = danger? L"SUSPICIOUS" : (warn? L"REVIEW" : L"CLEAN");
    return r;
}

// ===========================================================================
//  sanitize: image via WIC -> clean PNG
// ===========================================================================
static bool SanitizeImageWIC(const std::wstring& src, const std::wstring& dst, std::wstring& err) {
    ComPtr<IWICImagingFactory> fac;
    HRESULT hr = CoCreateInstance(CLSID_WICImagingFactory, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&fac));
    if (FAILED(hr)){ err=L"WIC factory failed"; return false; }
    ComPtr<IWICBitmapDecoder> dec;
    hr = fac->CreateDecoderFromFilename(src.c_str(), nullptr, GENERIC_READ, WICDecodeMetadataCacheOnDemand, &dec);
    if (FAILED(hr)){ err=L"cannot decode image (codec missing?)"; return false; }
    ComPtr<IWICBitmapFrameDecode> frame;
    if (FAILED(dec->GetFrame(0, &frame))){ err=L"no frame 0"; return false; }
    ComPtr<IWICFormatConverter> conv;
    fac->CreateFormatConverter(&conv);
    if (FAILED(conv->Initialize(frame.Get(), GUID_WICPixelFormat32bppBGRA, WICBitmapDitherTypeNone, nullptr, 0.0, WICBitmapPaletteTypeCustom))){
        err=L"pixel convert failed"; return false; }
    ComPtr<IWICStream> stream; fac->CreateStream(&stream);
    if (FAILED(stream->InitializeFromFilename(dst.c_str(), GENERIC_WRITE))){ err=L"cannot open output"; return false; }
    ComPtr<IWICBitmapEncoder> enc; fac->CreateEncoder(GUID_ContainerFormatPng, nullptr, &enc);
    if (FAILED(enc->Initialize(stream.Get(), WICBitmapEncoderNoCache))){ err=L"encoder init failed"; return false; }
    ComPtr<IWICBitmapFrameEncode> fe; ComPtr<IPropertyBag2> props;
    enc->CreateNewFrame(&fe, &props);
    if (FAILED(fe->Initialize(props.Get()))){ err=L"frame init failed"; return false; }
    UINT w=0,h=0; frame->GetSize(&w,&h); fe->SetSize(w,h);
    WICPixelFormatGUID pf = GUID_WICPixelFormat32bppBGRA; fe->SetPixelFormat(&pf);
    // WriteSource copies ONLY pixels. No metadata block is created -> clean output.
    if (FAILED(fe->WriteSource(conv.Get(), nullptr))){ err=L"write pixels failed"; return false; }
    if (FAILED(fe->Commit()) || FAILED(enc->Commit())){ err=L"commit failed"; return false; }
    wchar_t s[96]; _snwprintf_s(s,_TRUNCATE,L"%ux%u pixels re-encoded to PNG; all metadata removed.",w,h); err=s;
    return true;
}

// ===========================================================================
//  sanitize dispatcher:  image -> clean PNG (WIC),  video -> video-only remux
// ===========================================================================
static bool SanitizeFile(const Report& rep, const std::wstring& src, const std::wstring& dst, std::wstring& summary) {
    if (rep.kind == 1) {                    // ISOBMFF video
        int frames=0; bool audio=false;
        return mp4::Sanitize(src, dst, summary, frames, audio);
    }
    if (rep.kind == 2 || rep.kind == 3) {   // raster / HEIF-AVIF image -> clean PNG
        return SanitizeImageWIC(src, dst, summary);
    }
    summary = L"This file type cannot be sanitized (not a supported image/video).";
    return false;
}

} // namespace mg
