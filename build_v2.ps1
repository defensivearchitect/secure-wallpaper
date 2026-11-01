# =============================================================================
#  build_v2.ps1 - compile secure-wallpaper v2 (broker + sandboxed decoder)
#  Same hardening flags as build.ps1; different source/output.
#    powershell -ExecutionPolicy Bypass -File .\build_v2.ps1
# =============================================================================
param([switch]$Debug, [switch]$Run)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $root
$src = 'wallpaper_engine_v2.cpp'

$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
if (-not (Test-Path $vswhere)) { throw "vswhere.exe not found - install VS Build Tools." }
$vsPath = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if (-not $vsPath) { throw "No MSVC x64 toolset found." }
$vcvars = Join-Path $vsPath 'VC\Auxiliary\Build\vcvars64.bat'
if (-not (Test-Path $vcvars)) { throw "vcvars64.bat not found." }
Write-Host "MSVC: $vsPath" -ForegroundColor Cyan

$common = @('/nologo','/std:c++17','/EHsc','/W4','/permissive-',
    '/DUNICODE','/D_UNICODE','/DWIN32','/D_WIN32_WINNT=0x0A00',
    '/guard:cf','/GS','/sdl','/Gy','/utf-8')
if ($Debug) { $cflags = $common + @('/Od','/Zi','/MDd','/D_DEBUG'); $out = 'secure-wallpaper-v2-debug.exe' }
else        { $cflags = $common + @('/O2','/GL','/MD','/DNDEBUG');  $out = 'secure-wallpaper-v2.exe' }

$ldflags = @('/SUBSYSTEM:WINDOWS','/DYNAMICBASE','/NXCOMPAT','/HIGHENTROPYVA',
    '/GUARD:CF','/CETCOMPAT',"/MANIFEST:EMBED","/MANIFESTINPUT:$root\app.manifest","/OUT:$out")
if (-not $Debug) { $ldflags += '/LTCG' }

$libs = @('user32.lib','gdi32.lib','shell32.lib','shlwapi.lib','wtsapi32.lib','advapi32.lib',
          'd3d11.lib','dxgi.lib','d3dcompiler.lib','mf.lib','mfplat.lib','mfreadwrite.lib','mfuuid.lib','ole32.lib')

$clLine = "cl " + ($cflags -join ' ') + " $src app.res /link " + ($ldflags -join ' ') + ' ' + ($libs -join ' ')
$bat = Join-Path $env:TEMP "sw2_build_$PID.bat"
@"
@echo off
set "PATH=%PATH%;${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer"
call "$vcvars" >nul
if errorlevel 1 exit /b 1
cd /d "$root"
if exist app.rc rc /nologo /fo app.res app.rc
echo === compiling v2 ===
$clLine
exit /b %errorlevel%
"@ | Set-Content -Encoding ascii $bat

Write-Host ($cflags -join ' ') -ForegroundColor DarkGray
& cmd.exe /c $bat
$code = $LASTEXITCODE
Remove-Item $bat -ErrorAction SilentlyContinue
Remove-Item (Join-Path $root 'wallpaper_engine_v2.obj') -ErrorAction SilentlyContinue
if ($code -ne 0) { Write-Host "BUILD FAILED ($code)" -ForegroundColor Red; exit $code }
$exe = Join-Path $root $out
Write-Host "BUILD OK -> $exe" -ForegroundColor Green

Write-Host "`n=== image characteristics ===" -ForegroundColor Cyan
$check = Join-Path $env:TEMP "sw2_check_$PID.bat"
@"
@echo off
set "PATH=%PATH%;${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer"
call "$vcvars" >nul
dumpbin /headers "$exe" | findstr /i "NX High Entropy Dynamic base"
dumpbin /loadconfig "$exe" | findstr /i "Guard CF CET shadow"
"@ | Set-Content -Encoding ascii $check
& cmd.exe /c $check
Remove-Item $check -ErrorAction SilentlyContinue
if ($Run) { Start-Process -FilePath $exe }
