// ===========================================================================
//  mp4_remux.h  -  native MP4/MOV sanitizer (shared by the engine UI and
//  media-guard). Copies ONLY the video bitstream into a fresh minimal container
//  (ftyp + mdat + moov, one video track). No re-encoding -> zero quality loss.
//  Audio, edit lists, iods, metadata, trailing data are all dropped.
//  Pure standard library; no third-party dependencies.
// ===========================================================================
#pragma once
#include <string>
#include <vector>
#include <cstdint>
#include <cstring>
#include <cstdio>
#include <fstream>

namespace mp4 {

static uint32_t rd32(const uint8_t* p){ return ((uint32_t)p[0]<<24)|((uint32_t)p[1]<<16)|((uint32_t)p[2]<<8)|p[3]; }
static uint64_t rd64(const uint8_t* p){ return ((uint64_t)rd32(p)<<32)|rd32(p+4); }
static void p32(std::vector<uint8_t>&v,uint32_t x){ v.push_back((uint8_t)(x>>24)); v.push_back((uint8_t)(x>>16)); v.push_back((uint8_t)(x>>8)); v.push_back((uint8_t)x); }
static void praw(std::vector<uint8_t>&v,const uint8_t*p,size_t n){ v.insert(v.end(),p,p+n); }
static void ptype(std::vector<uint8_t>&v,const char*t){ v.insert(v.end(),t,t+4); }

static std::vector<uint8_t> mkbox(const char* type, const std::vector<uint8_t>& pl){
    std::vector<uint8_t> v; p32(v,(uint32_t)(8+pl.size())); ptype(v,type); praw(v,pl.data(),pl.size()); return v;
}
static std::vector<uint8_t> mkfbox(const char* type, uint8_t ver, uint32_t flags, const std::vector<uint8_t>& pl){
    std::vector<uint8_t> p; p.push_back(ver); p.push_back((uint8_t)(flags>>16)); p.push_back((uint8_t)(flags>>8)); p.push_back((uint8_t)flags); praw(p,pl.data(),pl.size()); return mkbox(type,p);
}

struct Ref { const uint8_t* p=nullptr; uint32_t n=0; };
struct Trak {
    std::string handler;
    Ref mdhd,tkhd,stsd,stts,stss,stsz,stsc,stco,co64;
};

static bool isContainer(const char* t){
    static const char* c[]={"moov","trak","mdia","minf","stbl","edts"};
    for (auto s:c) if (!memcmp(t,s,4)) return true; return false;
}

// Walk boxes inside [p,end) of the in-memory moov, filling the current trak.
static void walkTrak(const uint8_t* p, const uint8_t* end, Trak& t){
    while (p+8 <= end){
        uint32_t size = rd32(p); uint32_t hlen=8; const char* ty=(const char*)(p+4);
        if (size==1){ if (p+16>end) return; size=(uint32_t)rd64(p+8); hlen=16; }
        else if (size==0) size=(uint32_t)(end-p);
        if (size<hlen || p+size>end) return;
        if (isContainer(ty)) walkTrak(p+hlen, p+size, t);
        else {
            Ref r{p,size};
            if      (!memcmp(ty,"mdhd",4)) t.mdhd=r;
            else if (!memcmp(ty,"tkhd",4)) t.tkhd=r;
            else if (!memcmp(ty,"stsd",4)) t.stsd=r;
            else if (!memcmp(ty,"stts",4)) t.stts=r;
            else if (!memcmp(ty,"stss",4)) t.stss=r;
            else if (!memcmp(ty,"stsz",4)) t.stsz=r;
            else if (!memcmp(ty,"stsc",4)) t.stsc=r;
            else if (!memcmp(ty,"stco",4)) t.stco=r;
            else if (!memcmp(ty,"co64",4)) t.co64=r;
            else if (!memcmp(ty,"hdlr",4) && size>=hlen+12) t.handler=std::string((const char*)(p+hlen+8),4);
        }
        p += size;
    }
}

// returns true on success; fills summary; frames/hadAudio out.
static bool Sanitize(const std::wstring& src, const std::wstring& dst, std::wstring& err, int& frames, bool& hadAudio){
    frames=0; hadAudio=false;
    try {
    std::ifstream f(src.c_str(), std::ios::binary);
    if (!f){ err=L"cannot open source"; return false; }
    f.seekg(0, std::ios::end); uint64_t fsize=(uint64_t)f.tellg(); f.seekg(0);
    uint64_t pos=0, moovPos=0, moovSize=0; uint32_t moovHlen=8;
    while (pos+8<=fsize){
        uint8_t hd[16]; f.seekg(pos); f.read((char*)hd,8); if(!f) break;
        uint32_t size=rd32(hd); uint32_t hlen=8;
        if (size==1){ f.read((char*)hd+8,8); size=(uint32_t)rd64(hd+8); hlen=16; }
        else if (size==0) size=(uint32_t)(fsize-pos);
        if (size<hlen) break;
        if (!memcmp(hd+4,"moov",4)){ moovPos=pos; moovSize=size; moovHlen=hlen; }
        pos += size;
    }
    if (!moovSize){ err=L"no moov box (not an MP4/MOV?)"; return false; }
    if (moovSize > fsize || moovSize > (256u<<20)){ err=L"moov box too large (malformed)"; return false; }
    std::vector<uint8_t> moov((size_t)moovSize);
    f.seekg(moovPos); f.read((char*)moov.data(), moovSize);

    Trak vt; bool found=false;
    const uint8_t* mp=moov.data()+moovHlen; const uint8_t* me=moov.data()+moovSize;
    while (mp+8<=me){
        uint32_t size=rd32(mp); uint32_t hlen=8; const char* ty=(const char*)(mp+4);
        if (size==1){ size=(uint32_t)rd64(mp+8); hlen=16; } else if(size==0) size=(uint32_t)(me-mp);
        if (size<hlen || mp+size>me) break;
        if (!memcmp(ty,"trak",4)){
            Trak t; walkTrak(mp+hlen, mp+size, t);
            if (t.handler=="vide" && !found){ vt=t; found=true; }
            else if (t.handler=="soun") hadAudio=true;
        }
        mp += size;
    }
    if (!found || !vt.stsz.p || !vt.stsc.p || (!vt.stco.p && !vt.co64.p) || !vt.stsd.p || !vt.stts.p || !vt.mdhd.p || !vt.tkhd.p){
        err=L"no usable video track"; return false;
    }

    uint32_t timescale, duration;
    { const uint8_t* b=vt.mdhd.p; uint8_t ver=b[8];
      if (ver==1){ timescale=rd32(b+12+16); duration=(uint32_t)rd64(b+12+20); }
      else       { timescale=rd32(b+12+8);  duration=rd32(b+12+12); } }
    uint32_t width = rd32(vt.tkhd.p + vt.tkhd.n - 8) >> 16;
    uint32_t height= rd32(vt.tkhd.p + vt.tkhd.n - 4) >> 16;

    std::vector<uint32_t> sizes;
    { const uint8_t* s=vt.stsz.p;
      if (vt.stsz.n < 20){ err=L"truncated stsz box"; return false; }
      uint32_t ssz=rd32(s+12), cnt=rd32(s+16);
      if (cnt > 50000000u){ err=L"stsz sample count unreasonable (malformed)"; return false; }
      if (ssz==0 && (uint64_t)cnt*4 > (uint64_t)(vt.stsz.n-20)){ err=L"stsz count exceeds box (malformed)"; return false; }
      sizes.resize(cnt);
      if (ssz) { for (uint32_t i=0;i<cnt;i++) sizes[i]=ssz; }
      else { const uint8_t* q=s+20; for (uint32_t i=0;i<cnt;i++){ sizes[i]=rd32(q); q+=4; } }
    }
    uint32_t N=(uint32_t)sizes.size(); frames=(int)N;

    struct SC{uint32_t first,spc,sdi;}; std::vector<SC> stsc;
    { const uint8_t* s=vt.stsc.p; if (vt.stsc.n < 16){ err=L"truncated stsc box"; return false; }
      uint32_t ec=rd32(s+12);
      if ((uint64_t)ec*12 > (uint64_t)(vt.stsc.n-16)){ err=L"stsc count exceeds box (malformed)"; return false; }
      const uint8_t* q=s+16;
      for (uint32_t i=0;i<ec;i++){ stsc.push_back({rd32(q),rd32(q+4),rd32(q+8)}); q+=12; } }
    std::vector<uint64_t> chunks;
    if (vt.co64.p){ const uint8_t* s=vt.co64.p; if (vt.co64.n<16){ err=L"truncated co64"; return false; }
      uint32_t ec=rd32(s+12); if ((uint64_t)ec*8 > (uint64_t)(vt.co64.n-16)){ err=L"co64 count exceeds box"; return false; }
      const uint8_t* q=s+16; for (uint32_t i=0;i<ec;i++){ chunks.push_back(rd64(q)); q+=8; } }
    else          { const uint8_t* s=vt.stco.p; if (vt.stco.n<16){ err=L"truncated stco"; return false; }
      uint32_t ec=rd32(s+12); if ((uint64_t)ec*4 > (uint64_t)(vt.stco.n-16)){ err=L"stco count exceeds box"; return false; }
      const uint8_t* q=s+16; for (uint32_t i=0;i<ec;i++){ chunks.push_back(rd32(q)); q+=4; } }
    uint32_t nch=(uint32_t)chunks.size();

    std::vector<uint32_t> spc(nch+2,0);
    for (size_t i=0;i<stsc.size();i++){
        uint32_t first=stsc[i].first, s=stsc[i].spc;
        uint32_t last = (i+1<stsc.size()) ? stsc[i+1].first-1 : nch;
        for (uint32_t c=first;c<=last && c<=nch;c++) if(c>=1) spc[c]=s;
    }
    std::vector<uint64_t> offs; offs.reserve(N); uint32_t si=0;
    for (uint32_t c=1;c<=nch;c++){ uint64_t o=chunks[c-1]; for (uint32_t k=0;k<spc[c];k++){ if(si>=N) break; offs.push_back(o); o+=sizes[si]; si++; } }
    if (offs.size()!=N){ err=L"sample map mismatch"; return false; }

    std::vector<uint8_t> ftypPl; ftypPl.insert(ftypPl.end(),{'i','s','o','m'}); p32(ftypPl,0x200);
    ftypPl.insert(ftypPl.end(),{'i','s','o','m','i','s','o','2','a','v','c','1','m','p','4','1'});
    std::vector<uint8_t> ftyp = mkbox("ftyp", ftypPl);

    uint64_t mdatPayload=0; for (auto s:sizes) mdatPayload+=s;
    uint32_t mdatHlen = (mdatPayload+8 < 0x100000000ULL) ? 8 : 16;
    uint64_t dataOff = ftyp.size() + mdatHlen;

    std::vector<uint8_t> matrix; { uint32_t m[9]={0x10000,0,0,0,0x10000,0,0,0,0x40000000}; for(int i=0;i<9;i++) p32(matrix,m[i]); }
    std::vector<uint8_t> stscPl; p32(stscPl,1); p32(stscPl,1); p32(stscPl,N); p32(stscPl,1);
    std::vector<uint8_t> stsc_n = mkfbox("stsc",0,0,stscPl);
    std::vector<uint8_t> stcoPl; p32(stcoPl,1); p32(stcoPl,(uint32_t)dataOff);
    std::vector<uint8_t> stco_n = mkfbox("stco",0,0,stcoPl);
    std::vector<uint8_t> stblPl;
    praw(stblPl,vt.stsd.p,vt.stsd.n); praw(stblPl,vt.stts.p,vt.stts.n);
    if (vt.stss.p) praw(stblPl,vt.stss.p,vt.stss.n);
    praw(stblPl,stsc_n.data(),stsc_n.size()); praw(stblPl,vt.stsz.p,vt.stsz.n); praw(stblPl,stco_n.data(),stco_n.size());
    std::vector<uint8_t> stbl = mkbox("stbl",stblPl);
    std::vector<uint8_t> url = mkfbox("url ",0,1,{});
    std::vector<uint8_t> drefPl; p32(drefPl,1); praw(drefPl,url.data(),url.size());
    std::vector<uint8_t> dinf = mkbox("dinf", mkfbox("dref",0,0,drefPl));
    std::vector<uint8_t> vmhd = mkfbox("vmhd",0,1,{0,0,0,0,0,0,0,0});
    std::vector<uint8_t> minfPl; praw(minfPl,vmhd.data(),vmhd.size()); praw(minfPl,dinf.data(),dinf.size()); praw(minfPl,stbl.data(),stbl.size());
    std::vector<uint8_t> minf = mkbox("minf",minfPl);
    std::vector<uint8_t> hdlrPl; p32(hdlrPl,0); hdlrPl.insert(hdlrPl.end(),{'v','i','d','e'}); for(int i=0;i<12;i++) hdlrPl.push_back(0); const char* vn="Video"; hdlrPl.insert(hdlrPl.end(),vn,vn+5); hdlrPl.push_back(0);
    std::vector<uint8_t> hdlr = mkfbox("hdlr",0,0,hdlrPl);
    std::vector<uint8_t> mdhdPl; p32(mdhdPl,0); p32(mdhdPl,0); p32(mdhdPl,timescale); p32(mdhdPl,duration); mdhdPl.push_back(0x55); mdhdPl.push_back(0xc4); mdhdPl.push_back(0); mdhdPl.push_back(0);
    std::vector<uint8_t> mdia = mkbox("mdia", [&]{ std::vector<uint8_t> v; auto mh=mkfbox("mdhd",0,0,mdhdPl); praw(v,mh.data(),mh.size()); praw(v,hdlr.data(),hdlr.size()); praw(v,minf.data(),minf.size()); return v; }());
    std::vector<uint8_t> tkhdPl; p32(tkhdPl,0); p32(tkhdPl,0); p32(tkhdPl,1); p32(tkhdPl,0); p32(tkhdPl,duration);
    for(int i=0;i<8;i++) tkhdPl.push_back(0); for(int i=0;i<8;i++) tkhdPl.push_back(0);
    praw(tkhdPl,matrix.data(),matrix.size()); p32(tkhdPl,width<<16); p32(tkhdPl,height<<16);
    std::vector<uint8_t> tkhd = mkfbox("tkhd",0,7,tkhdPl);
    std::vector<uint8_t> trak = mkbox("trak", [&]{ std::vector<uint8_t> v; praw(v,tkhd.data(),tkhd.size()); praw(v,mdia.data(),mdia.size()); return v; }());
    std::vector<uint8_t> mvhdPl; p32(mvhdPl,0); p32(mvhdPl,0); p32(mvhdPl,timescale); p32(mvhdPl,duration);
    p32(mvhdPl,0x10000); mvhdPl.push_back(1); mvhdPl.push_back(0); for(int i=0;i<10;i++) mvhdPl.push_back(0);
    praw(mvhdPl,matrix.data(),matrix.size()); for(int i=0;i<24;i++) mvhdPl.push_back(0); p32(mvhdPl,2);
    std::vector<uint8_t> moovOut = mkbox("moov", [&]{ std::vector<uint8_t> v; auto mv=mkfbox("mvhd",0,0,mvhdPl); praw(v,mv.data(),mv.size()); praw(v,trak.data(),trak.size()); return v; }());

    std::ofstream o(dst.c_str(), std::ios::binary|std::ios::trunc);
    if (!o){ err=L"cannot open output"; return false; }
    o.write((const char*)ftyp.data(), ftyp.size());
    if (mdatHlen==8){ uint8_t h[8]; uint32_t ms=(uint32_t)(8+mdatPayload); h[0]=(uint8_t)(ms>>24);h[1]=(uint8_t)(ms>>16);h[2]=(uint8_t)(ms>>8);h[3]=(uint8_t)ms; memcpy(h+4,"mdat",4); o.write((char*)h,8); }
    else { uint8_t h[16]={0,0,0,1,'m','d','a','t'}; uint64_t ms=16+mdatPayload; for(int i=0;i<8;i++) h[8+i]=(uint8_t)(ms>>(56-8*i)); o.write((char*)h,16); }
    std::vector<char> buf;
    for (uint32_t i=0;i<N;i++){
        if ((uint64_t)offs[i] + sizes[i] > fsize){ err=L"sample points outside file (malformed)"; return false; }
        if (sizes[i]>buf.size()) buf.resize(sizes[i]);
        f.seekg(offs[i]); f.read(buf.data(), sizes[i]);
        if (!f){ err=L"read error on sample"; return false; }
        o.write(buf.data(), sizes[i]);
    }
    o.write((const char*)moovOut.data(), moovOut.size());
    o.close();
    wchar_t s[128]; _snwprintf_s(s,_TRUNCATE,L"%d frames kept; %s removed; quality unchanged.",
                                 frames, hadAudio? L"audio + metadata" : L"metadata"); err=s;
    return true;
    } catch (...) { err=L"malformed or unsupported file (parse error)"; return false; }
}

} // namespace mp4
