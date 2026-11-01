#!/usr/bin/env python3
# =============================================================================
#  sanitize_video.py  -  inspect an MP4/MOV and write a clean, video-only copy
# -----------------------------------------------------------------------------
#  1) Inspects: atom tree anomalies, metadata atoms, extra/audio tracks,
#     trailing data, and embedded executable/script/archive/URL signatures -
#     and VERIFIES whether signature hits are real payloads or (as is normal
#     for compressed video) random byte coincidences inside the picture data.
#  2) Re-muxes ONLY the video bitstream into a fresh container
#     (ftyp + mdat + moov, single video track). No re-encoding -> zero quality
#     loss. Audio, edit lists, iods, metadata, trailing data are all dropped.
#
#  Usage:   python sanitize_video.py <input> [output]
#  Pure standard library. No network, no third-party packages.
# =============================================================================
import struct, sys, os, re

# ---------- atom parsing ----------
def read_atoms(f, start, end):
    pos = start
    while pos + 8 <= end:
        f.seek(pos); hdr = f.read(8)
        if len(hdr) < 8: return
        size, typ = struct.unpack('>I4s', hdr); hlen = 8
        if size == 1:
            size = struct.unpack('>Q', f.read(8))[0]; hlen = 16
        elif size == 0:
            size = end - pos
        if size < hlen or pos + size > end:
            yield typ, pos, end - pos, hlen, False; return
        yield typ, pos, size, hlen, True
        pos += size

CONTAINERS = {b'moov', b'trak', b'mdia', b'minf', b'stbl', b'edts', b'udta', b'meta', b'ilst'}
SUSPICIOUS = {b'udta', b'meta', b'uuid', b'free', b'skip', b'wide', b'pnot', b'ilst',
              b'xml ', b'name', b'SDLN', b'url ', b'\xa9too'}

# ---------- inspection ----------
SIGS = [(b'MZ', 'EXE/PE header'), (b'PK\x03\x04', 'ZIP'), (b'Rar!', 'RAR'),
        (b'7z\xbc\xaf\x27\x1c', '7-Zip'), (b'%PDF', 'PDF'), (b'<script', 'JS/HTML script'),
        (b'<?php', 'PHP'), (b'powershell', 'PowerShell'), (b'cmd.exe', 'cmd.exe'),
        (b'http://', 'http URL'), (b'https://', 'https URL')]

def mdat_range(path):
    size = os.path.getsize(path)
    with open(path, 'rb') as f:
        for typ, pos, s, hl, ok in read_atoms(f, 0, size):
            if typ == b'mdat': return pos + hl, pos + s
    return 0, 0

def inspect(path):
    size = os.path.getsize(path)
    print('=' * 70)
    print('INCELEME:', os.path.basename(path), f'({size/1048576:.1f} MB)')
    issues = []
    with open(path, 'rb') as f:
        top = list(read_atoms(f, 0, size))
        names = [t[0] for t in top]
        print('  ust atomlar:', ' '.join(n.decode('latin1', 'replace') for n in names))
        # metadata / suspicious atoms anywhere
        def scan(s, e):
            for typ, pos, sz, hl, ok in read_atoms(f, s, e):
                if typ in SUSPICIOUS: issues.append(f'metadata/ek atom: {typ.decode("latin1","replace")} @{pos}')
                if not ok: issues.append(f'bozuk atom: {typ.decode("latin1","replace")} @{pos}')
                if typ in CONTAINERS and ok:
                    cs = pos + hl + (4 if typ == b'meta' else 0)
                    scan(cs, pos + sz)
        scan(0, size)
        if top:
            last = top[-1]; endlast = last[1] + last[2]
            if endlast < size: issues.append(f'TRAILING veri: {size-endlast} bayt (son atomdan sonra)')
        # tracks
        handlers = []
        moov = [t for t in top if t[0] == b'moov']
        if moov:
            mp, ms, mh = moov[0][1], moov[0][2], moov[0][3]
            for typ, pos, sz, hl, ok in read_atoms(f, mp + mh, mp + ms):
                if typ == b'trak':
                    h = ['?']
                    def wk(s, e):
                        for t2, p2, s2, h2, _ in read_atoms(f, s, e):
                            if t2 == b'hdlr': f.seek(p2 + h2 + 8); h[0] = f.read(4).decode('latin1', 'replace')
                            if t2 in CONTAINERS: wk(p2 + h2 + (4 if t2 == b'meta' else 0), p2 + s2)
                    wk(pos + hl, pos + sz); handlers.append(h[0])
            print('  track turleri:', handlers)
            if handlers.count('vide') != 1: issues.append(f'video track sayisi={handlers.count("vide")}')
            if 'soun' in handlers: issues.append('ses track(leri) var (atilacak)')
            for h in handlers:
                if h not in ('vide', 'soun'): issues.append(f'alisilmadik track: {h}')

    # signature scan + verification
    data = open(path, 'rb').read(); n = len(data)
    md0, md1 = mdat_range(path)
    real_pe = 0; mz = 0; i = 0
    while True:
        i = data.find(b'MZ', i)
        if i < 0: break
        mz += 1
        if i + 0x40 <= n:
            e = struct.unpack('<I', data[i+0x3C:i+0x40])[0]; p = i + e
            if 0 <= p <= n-4 and data[p:p+4] == b'PE\x00\x00': real_pe += 1
        i += 1
    other = {}
    for sig, desc in SIGS:
        if sig == b'MZ': continue
        c = data.count(sig)
        if c: other[desc] = c
    print(f'  imza taramasi: "MZ" x{mz} (gercek .exe: {real_pe}), ' +
          (', '.join(f'{k} x{v}' for k, v in other.items()) if other else 'baska imza yok'))
    if real_pe > 0: issues.append(f'GERCEK PE/exe gomulu: {real_pe} adet  <-- CIDDI')
    # confirm all MZ inside mdat
    outside = sum(1 for m in re.finditer(b'MZ', data) if not (md0 <= m.start() < md1))
    verdict_fp = (real_pe == 0 and outside == 0)
    print(f'  "MZ" hepsi video-verisi (mdat) icinde mi: {"EVET (tesadufi, zararsiz)" if outside==0 else f"HAYIR ({outside} disarida)"}')

    print('  --> ' + ('TEMIZ: sadece video, calistirilabilir gercek payload yok.'
                       if (not issues and verdict_fp) else
                       'Dikkat edilecekler: ' + '; '.join(issues) if issues else
                       'yapisal olarak temiz (imza uyarilari tesadufi).'))
    return issues

# ---------- remux (video-only) ----------
def _one(info, name):
    l = info.get(name); return l[0] if l else None

def remux(src, dst):
    size = os.path.getsize(src)
    with open(src, 'rb') as f:
        top = {}
        for typ, pos, s, hl, ok in read_atoms(f, 0, size): top.setdefault(typ, []).append((pos, s, hl))
        mpos, msize, mhlen = top[b'moov'][0]
        tpos = tsize = thlen = None; info = {}
        for typ, pos, s, hl, ok in read_atoms(f, mpos + mhlen, mpos + msize):
            if typ == b'trak':
                handler = [None]; inf = {}
                def desc(s2, e2):
                    for t2, p2, s2b, h2, _ in read_atoms(f, s2, e2):
                        if t2 == b'hdlr': f.seek(p2 + h2 + 8); handler[0] = f.read(4)
                        if t2 in CONTAINERS: desc(p2 + h2 + (4 if t2 == b'meta' else 0), p2 + s2b)
                        inf.setdefault(t2, []).append((p2, s2b, h2))
                desc(pos + hl, pos + s)
                if handler[0] == b'vide': tpos, tsize, thlen, info = pos, s, hl, inf; break
        if tpos is None: raise SystemExit('video track bulunamadi')

        def rawb(b): f.seek(b[0]); return f.read(b[1])
        mdhd = rawb(_one(info, b'mdhd')); ver = mdhd[8]
        if ver == 1:
            timescale = struct.unpack('>I', mdhd[28:32])[0]; duration = struct.unpack('>Q', mdhd[32:40])[0]
        else:
            timescale = struct.unpack('>I', mdhd[20:24])[0]; duration = struct.unpack('>I', mdhd[24:28])[0]
        tkhd = rawb(_one(info, b'tkhd'))
        width = struct.unpack('>I', tkhd[-8:-4])[0] >> 16; height = struct.unpack('>I', tkhd[-4:])[0] >> 16
        stsd_b = rawb(_one(info, b'stsd')); stts_b = rawb(_one(info, b'stts'))
        stss_b = rawb(_one(info, b'stss')) if _one(info, b'stss') else b''
        stsz_b = rawb(_one(info, b'stsz')); stsc_b = rawb(_one(info, b'stsc'))
        is64 = _one(info, b'co64') is not None
        chunk_b = rawb(_one(info, b'co64') or _one(info, b'stco'))

        cnt = struct.unpack('>I', stsz_b[16:20])[0]; ss = struct.unpack('>I', stsz_b[12:16])[0]
        sizes = [ss]*cnt if ss else list(struct.unpack('>%dI' % cnt, stsz_b[20:20+4*cnt]))
        sc = struct.unpack('>I', stsc_b[12:16])[0]
        stsc = [struct.unpack('>III', stsc_b[16+12*i:28+12*i]) for i in range(sc)]
        cc = struct.unpack('>I', chunk_b[12:16])[0]
        chunks = list(struct.unpack('>%d%s' % (cc, 'Q' if is64 else 'I'), chunk_b[16:16+(8 if is64 else 4)*cc]))
        nchunks = len(chunks); spc = [0]*(nchunks+2)
        for i in range(len(stsc)):
            first = stsc[i][0]; s = stsc[i][1]
            last = stsc[i+1][0]-1 if i+1 < len(stsc) else nchunks
            for c in range(first, last+1):
                if 1 <= c <= nchunks: spc[c] = s
        offs = []; si = 0
        for c in range(1, nchunks+1):
            o = chunks[c-1]
            for _ in range(spc[c]):
                if si >= cnt: break
                offs.append(o); o += sizes[si]; si += 1
        mdat_data = bytearray()
        for i in range(cnt): f.seek(offs[i]); mdat_data += f.read(sizes[i])

    def box(t, p): return struct.pack('>I', 8+len(p)) + t + p
    def fbox(t, v, fl, p): return box(t, bytes([v]) + fl.to_bytes(3, 'big') + p)
    ftyp = box(b'ftyp', b'isom' + struct.pack('>I', 0x200) + b'isomiso2avc1mp41')
    hdr = 8 if len(mdat_data)+8 < (1 << 32) else 16
    doff = len(ftyp) + hdr
    stsc_n = fbox(b'stsc', 0, 0, struct.pack('>IIII', 1, 1, cnt, 1))
    stco_n = fbox(b'stco', 0, 0, struct.pack('>II', 1, doff))
    stbl = box(b'stbl', stsd_b + stts_b + stss_b + stsc_n + stsz_b + stco_n)
    dinf = box(b'dinf', fbox(b'dref', 0, 0, struct.pack('>I', 1) + fbox(b'url ', 0, 1, b'')))
    minf = box(b'minf', fbox(b'vmhd', 0, 1, b'\x00'*8) + dinf + stbl)
    hdlr = fbox(b'hdlr', 0, 0, struct.pack('>I', 0) + b'vide' + b'\x00'*12 + b'Video\x00')
    mdia = box(b'mdia', fbox(b'mdhd', 0, 0, struct.pack('>IIII', 0, 0, timescale, duration) + struct.pack('>HH', 0x55c4, 0)) + hdlr + minf)
    mat = struct.pack('>9I', 0x10000, 0, 0, 0, 0x10000, 0, 0, 0, 0x40000000)
    tkhd_n = fbox(b'tkhd', 0, 7, struct.pack('>IIIII', 0, 0, 1, 0, duration) + b'\x00'*8 + struct.pack('>HHHH', 0, 0, 0, 0) + mat + struct.pack('>II', width << 16, height << 16))
    trak = box(b'trak', tkhd_n + mdia)
    mvhd = fbox(b'mvhd', 0, 0, struct.pack('>IIII', 0, 0, timescale, duration) + struct.pack('>I', 0x10000) + struct.pack('>H', 0x100) + b'\x00'*10 + mat + b'\x00'*24 + struct.pack('>I', 2))
    moov = box(b'moov', mvhd + trak)
    mdat = (struct.pack('>I', 8+len(mdat_data)) + b'mdat' + bytes(mdat_data)) if hdr == 8 else (struct.pack('>I', 1) + b'mdat' + struct.pack('>Q', 16+len(mdat_data)) + bytes(mdat_data))
    with open(dst, 'wb') as o: o.write(ftyp); o.write(mdat); o.write(moov)
    print(f'  TEMIZLENDI -> {os.path.basename(dst)}  ({cnt} kare, ses/metadata atildi, kalite ayni)')

def main():
    if len(sys.argv) < 2:
        print('Kullanim: python sanitize_video.py <video> [cikti]'); return
    src = sys.argv[1]
    if not os.path.isfile(src): print('dosya yok:', src); return
    if len(sys.argv) >= 3:
        dst = sys.argv[2]
    else:
        d = os.path.join(os.path.dirname(os.path.abspath(src)), 'clean')
        os.makedirs(d, exist_ok=True)
        base = os.path.splitext(os.path.basename(src))[0]
        dst = os.path.join(d, base + '_clean.mp4')
    inspect(src)
    print('-' * 70)
    remux(src, dst)
    print('-' * 70)
    print('Dogrulama (temiz dosya):')
    inspect(dst)

if __name__ == '__main__':
    main()
