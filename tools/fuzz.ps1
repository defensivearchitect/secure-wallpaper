# =============================================================================
#  fuzz.ps1 - dumb mutation fuzzer for the Media Guard / remux parsers.
#  Each mutated input is fed to media-guard.exe, which parses it inside a fresh
#  AppContainer worker process. A parser crash therefore cannot take down the
#  fuzzer - it just shows up as a non-clean exit code, which we report.
#
#  Usage:  powershell -ExecutionPolicy Bypass -File .\tools\fuzz.ps1 [-Iterations 200] [-Seed <file>]
#  A clean run prints "crashes: 0".
# =============================================================================
param(
    [int]$Iterations = 150,
    [string[]]$Seed  = @()
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$mg   = Join-Path $root 'media-guard.exe'
if (-not (Test-Path $mg)) { throw "media-guard.exe not found - build it first (build_media.ps1)." }

# pick seeds: caller-supplied, else any small media next to the project / desktop
if (-not $Seed -or $Seed.Count -eq 0) {
    $Seed = @(
        (Get-ChildItem "$env:USERPROFILE\Desktop","$env:USERPROFILE\Pictures","$root" -Include *.mp4,*.mov,*.png,*.jpg -File -Recurse -Depth 3 -ErrorAction SilentlyContinue |
         Sort-Object Length | Select-Object -First 3 -ExpandProperty FullName)
    )
}
# normalize: 'powershell -File ... -Seed a,b' arrives as one comma-joined string
$Seed = @($Seed | ForEach-Object { $_ -split ',' } | Where-Object { $_ -and (Test-Path $_) })
if (-not $Seed -or $Seed.Count -eq 0) { throw "No seed media found; pass -Seed <file>." }
Write-Host "seeds:" -ForegroundColor Cyan; $Seed | ForEach-Object { "  $_" }

$work = Join-Path $env:TEMP "mgfuzz_$PID"; New-Item -ItemType Directory -Force $work | Out-Null
$rng  = New-Object Random
$crashes = 0; $crashFiles = @()

function IsCrash([int]$code) {
    # clean, documented exit codes are 0/1/2; anything else (e.g. 0xC0000005 AV,
    # 0xC0000374 heap corruption, negative) means the process did not exit cleanly.
    return -not ($code -eq 0 -or $code -eq 1 -or $code -eq 2)
}

for ($i = 0; $i -lt $Iterations; $i++) {
    $src = $Seed[$rng.Next($Seed.Count)]
    $b = [IO.File]::ReadAllBytes($src)
    if ($b.Length -lt 64) { continue }
    # mutation: flip a handful of random bytes, biased to the first/last 16 KB
    # (where the container structure / moov index live).
    $muts = 1 + $rng.Next(40)
    for ($m = 0; $m -lt $muts; $m++) {
        $zone = $rng.Next(3)
        if     ($zone -eq 0) { $pos = $rng.Next([Math]::Min(16384, $b.Length)) }                                  # head
        elseif ($zone -eq 1) { $pos = [Math]::Max(0, $b.Length - 1 - $rng.Next([Math]::Min(16384, $b.Length))) }  # tail (moov)
        else                 { $pos = $rng.Next($b.Length) }                                                       # anywhere
        $b[$pos] = [byte]$rng.Next(256)
    }
    $ext = [IO.Path]::GetExtension($src)
    $f = Join-Path $work "m$i$ext"
    [IO.File]::WriteAllBytes($f, $b)
    $op = if ($rng.Next(2) -eq 0) { '--check' } else { '--clean' }
    $mgArgs = if ($op -eq '--clean') { @($op, $f, (Join-Path $work "o$i.out")) } else { @($op, $f) }
    $code = (Start-Process -FilePath $mg -ArgumentList $mgArgs -Wait -PassThru).ExitCode
    if (IsCrash $code) {
        $crashes++; $keep = Join-Path $work "CRASH_$i$ext"; Copy-Item $f $keep -Force; $crashFiles += $keep
        Write-Host ("  [CRASH] iter $i  op=$op  exit=0x{0:X8}  saved: $keep" -f $code) -ForegroundColor Red
    }
    if (($i % 25) -eq 0) { Write-Host "  ...$i/$Iterations (crashes: $crashes)" -ForegroundColor DarkGray }
    Remove-Item $f,(Join-Path $work "o$i.out") -ErrorAction SilentlyContinue
}

Write-Host ""
$col = if ($crashes -eq 0) { 'Green' } else { 'Red' }
Write-Host "==== fuzz done: $Iterations iterations, crashes: $crashes ====" -ForegroundColor $col
if ($crashes -gt 0) { Write-Host "repro files:"; $crashFiles | ForEach-Object { "  $_" } } else { Remove-Item $work -Recurse -Force -ErrorAction SilentlyContinue }
exit $crashes
