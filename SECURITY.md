# Security posture — honest summary

This project is **security-focused by design**, but you should calibrate your trust: it has
**not been independently audited**, is **not code-signed**, and has so far been **tested on one
machine**. The detailed (Turkish) threat model is in [THREAT_MODEL.md](THREAT_MODEL.md).

## What the design actually does

- **No network code.** No sockets, no update checks, no telemetry. The sandboxed worker/decoder
  is given **zero AppContainer capabilities**, so the OS itself denies network access (no admin,
  no firewall rule required).
- **Untrusted input is sandboxed.** The only untrusted input is a media file. All parsing of it —
  the engine's video decode, and Media Guard's analysis + sanitization (including Windows WIC
  image decoding, historically a real vulnerability surface) — runs inside a **Low-integrity
  AppContainer**: no network, job-contained (killed with its parent), from-birth exploit
  mitigations (DEP, ASLR, CFG, strict handle checks), cannot create child processes, and is
  granted read access to **only the one input file** and write access to **only the chosen
  output**. The broker (GUI/CLI) process never parses the untrusted file. Self-verified at
  runtime (`IsAppContainer = 1`).
- **No persistence.** No autostart, no service, no registry run keys. On exit the AppContainer
  profile and the temporary file ACLs are removed — nothing is left behind.
- **Hardened binaries.** Built with `/guard:cf /GS /sdl` and linked with
  `/DYNAMICBASE /HIGHENTROPYVA /NXCOMPAT /GUARD:CF /CETCOMPAT` (verified with `dumpbin`).
- **Content-Disarm-and-Reconstruction.** Sanitization rebuilds files rather than scrubbing them:
  images are decoded and re-encoded pixel-only to a fresh PNG (all metadata / trailing data /
  hidden chunks gone); videos are remuxed video-only (no re-encode → no quality loss; audio,
  edit lists, metadata, external data references and trailing data dropped).
- **Defensive parsing.** All sizes/counts read from a file are bounds-checked against the file
  and box sizes, and the parser is exception-guarded, so malformed inputs are rejected cleanly
  instead of crashing (verified against crafted huge-count / oversized-box / garbage inputs).

## What it does NOT do (limitations — be honest with users)

- **Not code-signed.** SmartScreen will warn ("unknown publisher") on other machines. Needs an
  Authenticode certificate before wide distribution.
- **Not audited; single-machine testing.** Only run on a single machine (integrated GPU, Windows 11).
  The desktop-wallpaper mechanism (WorkerW) and the D3D11 / Media Foundation chain are known to
  vary across GPUs, drivers, Windows versions and mixed-DPI multi-monitor setups.
- **No decoder-CVE knowledge base, no fuzzing-grade validation, no steganalysis.** Steganography
  hidden in actual pixel/coefficient values survives a faithful (lossless) sanitize; in-video-
  stream payloads survive a stream-copy remux (removing those would require re-encoding).
- **Limited container coverage.** Deep parsing for ISOBMFF (MP4/MOV/HEIF) and JPEG/PNG; GIF/BMP/
  TIFF/WebP get a generic scan; WebM/MKV (EBML) are not parsed.
- **The signature scan is heuristic** and may miss obfuscated/encoded payloads.

## What is verified vs. assumed

- Verified (measured this project): AppContainer isolation (`IsAppContainer=1`, 0 capabilities),
  no residue after exit, malformed-file crash-resistance, sanitize correctness (byte-identical
  across implementations), disguised-executable detection.
- Assumed / not verified: behaviour on other hardware/OS; resistance to a determined attacker
  crafting inputs against the OS decoders or this project's own parsers.

## Reporting

If you find a security issue, please open an issue (or contact the maintainer) with a
reproducer. There is no warranty (see [LICENSE](LICENSE)).

## Roadmap to raise the bar

Code-signing · multi-hardware testing · a fuzz harness for the parsers (the single most valuable
test for the security claim) · broader container coverage · CI build + signing pipeline.
