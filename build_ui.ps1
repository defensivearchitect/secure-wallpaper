# build_ui.ps1 - compile the control panel (secure-wallpaper-ui.exe)
# Same hardening flags as the engine. Pure Win32 + GDI+ (OS components only).
param([switch]$Debug, [switch]$Run)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $root
$src = 'wallpaper_ui.cpp'

$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
if (-not (Test-Path $vswhere)) { throw "vswhere.exe not found." }
$vsPath = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
$vcvars = Join-Path $vsPath 'VC\Auxiliary\Build\vcvars64.bat'
if (-not (Test-Path $vcvars)) { throw "vcvars64.bat not found." }
Write-Host "MSVC: $vsPath" -ForegroundColor Cyan

$common = @('/nologo','/std:c++17','/EHsc','/W4','/permissive-','/DUNICODE','/D_UNICODE',
    '/DWIN32','/D_WIN32_WINNT=0x0A00','/guard:cf','/GS','/sdl','/Gy','/utf-8')
if ($Debug) { $cflags=$common+@('/Od','/Zi','/MDd','/D_DEBUG'); $out='secure-wallpaper-ui-debug.exe' }
else        { $cflags=$common+@('/O2','/GL','/MD','/DNDEBUG');  $out='secure-wallpaper-ui.exe' }

$ldflags = @('/SUBSYSTEM:WINDOWS','/DYNAMICBASE','/NXCOMPAT','/HIGHENTROPYVA','/GUARD:CF','/CETCOMPAT',
    "/MANIFEST:EMBED","/MANIFESTINPUT:$root\app.manifest","/OUT:$out")
if (-not $Debug) { $ldflags += '/LTCG' }

$clLine = "cl " + ($cflags -join ' ') + " $src app.res /link " + ($ldflags -join ' ')
$bat = Join-Path $env:TEMP "swui_$PID.bat"
@"
@echo off
set "PATH=%PATH%;${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer"
call "$vcvars" >nul
cd /d "$root"
if exist app.rc rc /nologo /fo app.res app.rc
echo === compiling UI ===
$clLine
exit /b %errorlevel%
"@ | Set-Content -Encoding ascii $bat
& cmd.exe /c $bat
$code = $LASTEXITCODE
Remove-Item $bat -ErrorAction SilentlyContinue
Remove-Item (Join-Path $root 'wallpaper_ui.obj') -ErrorAction SilentlyContinue
if ($code -ne 0) { Write-Host "BUILD FAILED ($code)" -ForegroundColor Red; exit $code }
Write-Host "BUILD OK -> $root\$out" -ForegroundColor Green
if ($Run) { Start-Process -FilePath (Join-Path $root $out) }
