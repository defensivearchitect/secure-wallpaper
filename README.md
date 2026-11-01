# secure-wallpaper

A **security-focused, offline** video wallpaper engine for Windows — plus **Media Guard**,
a forensic inspector/sanitizer for any downloaded media. Native Win32 + Direct3D 11 +
Media Foundation + WIC. **Zero third-party libraries, zero network code.**

> 🇹🇷 Türkçe: see [README.tr.md](README.tr.md)

Unlike commercial video-wallpaper apps, this one has **no embedded browser, no workshop /
downloaded content, no scripting, no network.** It plays *your* local video using the OS's
own hardware decoder, and the untrusted part (video decoding) runs inside an **AppContainer
sandbox**. Full design notes: [THREAT_MODEL.md](THREAT_MODEL.md) (Turkish) · security summary:
[SECURITY.md](SECURITY.md).

> ⚠️ **Honest status:** security-*focused* and sandboxed by design, but **not independently
> audited**, **not code-signed**, and so far **tested on a single machine**
> (one consumer PC with integrated graphics, Windows 11). Treat it as a careful hobby/portfolio project, not a hardened
> product. Testing on other GPUs / Windows versions is very welcome — see [Known limitations](#known-limitations).

---

## What's in here

| Component | What it does |
|---|---|
| **Engine** (`secure-wallpaper-v2.exe`) | Plays a video as the desktop wallpaper. Broker + **AppContainer decoder** (no network), auto-pause when covered, multi-monitor. |
| **Control panel** (`secure-wallpaper-ui.exe`) | Deep-blue GUI with a **wallpaper library**: import a video (it's sanitized into the library), then **click an animated preview to apply it**. Monitor/fit/loop and close-behaviour (minimize-to-tray or quit) settings, live status. Opening it starts the wallpaper; closing it stops everything (no persistence). |
| **Media Guard** (`media-guard.exe`) | Inspect & sanitize any downloaded video/image. Drag-drop → CLEAN / REVIEW / SUSPICIOUS + one-click clean copy. All untrusted parsing runs in an **AppContainer sandbox**. |
| `secure-wallpaper.exe` | v1: a simpler single-process engine (kept as a fallback). |

### Wallpaper library & safe previews

Add a video once; it is sanitized (in the AppContainer sandbox) and copied into a local
`library/`. The panel shows each wallpaper as a tile — **hover a tile to play a short animated
preview**, click it to apply that wallpaper. The previews are **lossless PNG frames**: the
one-time extraction decodes the video **inside the same no-network AppContainer as playback**,
and the gallery then renders only those PNGs (no decoder at display time). So no video is ever
decoded outside the sandbox, and dropping a look-alike file into some folder can't change what
is shown or played. Only the hovered tile animates, and previews stop entirely when the window
is minimized or in the tray (zero idle cost).

## Build

Requirements: Visual Studio Build Tools (MSVC x64) + Windows SDK. No packages to restore.

```powershell
powershell -ExecutionPolicy Bypass -File .\build_v2.ps1     # engine
powershell -ExecutionPolicy Bypass -File .\build_ui.ps1     # control panel
powershell -ExecutionPolicy Bypass -File .\build_media.ps1  # Media Guard
```

All binaries are built with exploit-mitigation flags (CFG, DEP, high-entropy ASLR, CET).

## Use

Build first (see **Build**); you then have the three `.exe` files in the folder.

1. **Open the panel** — run `secure-wallpaper-ui.exe` (or `BASLAT.bat`).
2. **Add a wallpaper** — click **“+ Add wallpaper”** and pick a video. It is sanitized (in the
   sandbox) and copied into a local `library/`, and a short animated preview is built from the
   clean copy.
3. **Apply it** — **click a preview tile**; the wallpaper switches right away. Hover a tile to
   preview it in motion (only the hovered one plays). Press **Win+D** to see the desktop.
4. **Manage** — click another tile to switch; right-click a tile for *Set / Open file location / Remove*.

**Good to know**
- Opening the panel starts the wallpaper; **closing it stops everything** — no autostart, no
  background service, nothing left behind.
- **On close (X)** is your choice: *Minimize to tray* (keeps playing; right-click the tray icon
  to quit) or *Quit on close*.
- Monitor / fit / loop / power-save are set in the panel and saved to `config.ini` automatically
  (`config.example.ini` documents every key for manual editing).
- To **inspect or clean a downloaded file** without using it as a wallpaper, run `media-guard.exe`
  and drag the file in (CLEAN / REVIEW / SUSPICIOUS verdict + one-click clean copy).

CLI:
```powershell
secure-wallpaper-v2.exe --stop            # stop the wallpaper
media-guard.exe --check  "file"           # exit 0=CLEAN 1=REVIEW 2=SUSPICIOUS
media-guard.exe --clean  "in" "out"       # write a sanitized copy
```

## Security model (short)

- **No network** anywhere. The sandboxed worker/decoder has **zero capabilities**, so the OS
  denies all network access — no admin or firewall needed.
- **Untrusted input is isolated.** Video decoding (engine) and all media parsing / sanitization
  (Media Guard, incl. WIC image decode) run in an **AppContainer** — no network, job-contained,
  from-birth exploit mitigations, read access to only the one input file, write only to the
  chosen output. A parser/codec zero-day is contained there; the main process never parses the
  untrusted file.
- **No persistence.** Nothing auto-starts at boot, nothing survives exit (sandbox profile and
  temporary file ACLs are removed on close).
- **Content-Disarm-and-Reconstruction** sanitization: images are re-encoded pixel-only to a
  clean PNG; videos are remuxed video-only (no re-encode → no quality loss). Malformed inputs
  are bounds-checked and rejected cleanly (no crash).
- **Safe previews.** Library previews are lossless PNG frames. The one-time extraction decodes
  the video inside the **same no-network AppContainer** as playback (read-only on the source,
  write only to the output folder); the gallery then renders only PNGs, so no video is ever
  decoded outside the sandbox and a swapped look-alike can neither be previewed nor played.
- **Auditable:** single, dependency-free source files; one shared `mp4_remux.h`.

See [SECURITY.md](SECURITY.md) for the honest limitations.

## Known limitations

- **Not code-signed** → Windows SmartScreen will warn on other machines until a certificate is added.
- **Tested on one machine only.** The WorkerW + D3D11 + Media Foundation chain can behave
  differently on other GPUs, driver versions, Windows builds, and mixed-DPI
  multi-monitor setups. Reports/PRs from other hardware are welcome.
- **No decoder-CVE awareness, no steganalysis, limited container coverage** (deep parsing for
  ISOBMFF/JPEG/PNG; WebM/MKV not parsed). Media Guard is a solid first-line tool, not an
  enterprise CDR platform.
- **Lock screen is intentionally unsupported** (would require a persistent SYSTEM service — against the design).

## License

[MIT](LICENSE).
