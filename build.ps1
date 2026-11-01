# =============================================================================
#  build.ps1 - compile secure-wallpaper with MSVC + full exploit-mitigation flags
# -----------------------------------------------------------------------------
#  No network access, no package restore, no external libraries. Uses only the
#  Visual Studio Build Tools + Windows SDK already installed on this machine.
#
#  Usage:   powershell -ExecutionPolicy Bypass -File .\build.ps1
#           powershell -ExecutionPolicy Bypass -File .\build.ps1 -Debug
# =============================================================================
param(
    [switch]$Debug,
    [switch]$Run
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $root

# ---- locate the MSVC build environment via vswhere -------------------------
$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
if (-not (Test-Path $vswhere)) { throw "vswhere.exe not found - install VS Build Tools." }

$vsPath = & $vswhere -latest -products * `
    -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 `
    -property installationPath
if (-not $vsPath) { throw "No MSVC x64 toolset found." }

$vcvars = Join-Path $vsPath 'VC\Auxiliary\Build\vcvars64.bat'
if (-not (Test-Path $vcvars)) { throw "vcvars64.bat not found at $vcvars" }
Write-Host "MSVC: $vsPath" -ForegroundColor Cyan

# ---- compiler / linker flags ------------------------------------------------
#  Security-relevant flags:
#    /guard:cf      Control Flow Guard (indirect-call target validation)
#    /GS            stack buffer-overrun (canary) checks
#    /sdl           additional security checks, a few promoted to errors
#    /DYNAMICBASE   ASLR
#    /HIGHENTROPYVA 64-bit high-entropy ASLR
#    /NXCOMPAT      DEP
#    /CETCOMPAT     Intel CET shadow-stack compatible
#    /GUARD:CF      CFG metadata in the image
#  Note: /Qspectre is intentionally omitted because the Spectre-mitigated
#  runtime libraries are not installed on this machine (documented in
#  THREAT_MODEL.md); adding it would fail the link.
$common = @(
    '/nologo','/std:c++17','/EHsc','/W4','/permissive-',
    '/DUNICODE','/D_UNICODE','/DWIN32','/D_WIN32_WINNT=0x0A00',
    '/guard:cf','/GS','/sdl','/Gy','/utf-8'
)
if ($Debug) {
    $cflags = $common + @('/Od','/Zi','/MDd','/D_DEBUG')
    $out    = 'secure-wallpaper-debug.exe'
} else {
    $cflags = $common + @('/O2','/GL','/MD','/DNDEBUG')
    $out    = 'secure-wallpaper.exe'
}

$ldflags = @(
    '/SUBSYSTEM:WINDOWS','/DYNAMICBASE','/NXCOMPAT','/HIGHENTROPYVA',
    '/GUARD:CF','/CETCOMPAT',
    "/MANIFEST:EMBED","/MANIFESTINPUT:$root\app.manifest",
    "/OUT:$out"
)
if (-not $Debug) { $ldflags += '/LTCG' }

$libs = @('user32.lib','gdi32.lib','shell32.lib','shlwapi.lib','wtsapi32.lib',
          'd3d11.lib','dxgi.lib','d3dcompiler.lib',
          'mf.lib','mfplat.lib','mfreadwrite.lib','mfuuid.lib',
          'ole32.lib','advapi32.lib')

# ---- build a temporary batch that sets up vcvars then runs cl --------------
$clLine = "cl " + ($cflags -join ' ') + " wallpaper_engine.cpp /link " +
          ($ldflags -join ' ') + ' ' + ($libs -join ' ')

$bat = Join-Path $env:TEMP "sw_build_$PID.bat"
@"
@echo off
call "$vcvars" >nul
if errorlevel 1 exit /b 1
cd /d "$root"
echo === compiling ===
$clLine
exit /b %errorlevel%
"@ | Set-Content -Encoding ascii $bat

Write-Host "=== flags ===" -ForegroundColor DarkGray
Write-Host ($cflags -join ' ')
Write-Host ($ldflags -join ' ')

& cmd.exe /c $bat
$code = $LASTEXITCODE
Remove-Item $bat -ErrorAction SilentlyContinue

# tidy intermediate files
Remove-Item (Join-Path $root 'wallpaper_engine.obj') -ErrorAction SilentlyContinue

if ($code -ne 0) { Write-Host "BUILD FAILED ($code)" -ForegroundColor Red; exit $code }

$exe = Join-Path $root $out
Write-Host "BUILD OK -> $exe" -ForegroundColor Green

# ---- verify the mitigation flags actually made it into the binary ----------
Write-Host "`n=== image characteristics (dumpbin) ===" -ForegroundColor Cyan
$check = Join-Path $env:TEMP "sw_check_$PID.bat"
@"
@echo off
call "$vcvars" >nul
dumpbin /headers "$exe" | findstr /i "NX High Entropy Dynamic base"
dumpbin /loadconfig "$exe" | findstr /i "Guard CF CET shadow"
"@ | Set-Content -Encoding ascii $check
& cmd.exe /c $check
Remove-Item $check -ErrorAction SilentlyContinue

if ($Run) {
    Write-Host "`nLaunching..." -ForegroundColor Yellow
    Start-Process -FilePath $exe
}
