# =============================================================================
#  install.ps1 - optional, transparent setup for secure-wallpaper
# -----------------------------------------------------------------------------
#  This script changes NOTHING by itself beyond what you ask for with switches.
#  Everything it does is visible and reversible with uninstall.ps1.
#
#    .\install.ps1                 # firewall block rule only (needs admin)
#    .\install.ps1 -Autostart      # + start the wallpaper at every logon
#    .\install.ps1 -NoFirewall     # skip the firewall rule
#    .\install.ps1 -Autostart -NoFirewall
#
#  Design choices, on purpose:
#   * Autostart (if you ask for it) is a plain SHORTCUT in your Startup folder -
#     the most visible, easiest-to-audit autostart there is (open shell:startup
#     and you will see it). No hidden Run keys, no scheduled tasks, no services.
#   * The firewall rule BLOCKS all inbound and outbound traffic for the exe.
#     The engine has no network code at all; this rule makes "offline" provable
#     and permanent even if the binary were ever replaced.
# =============================================================================
param(
    [switch]$Autostart,
    [switch]$NoFirewall,
    [switch]$FirewallOnly
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path

# Prefer the v2 (sandboxed broker+decoder) build; fall back to v1.
$exe = Join-Path $root 'secure-wallpaper-v2.exe'
if (-not (Test-Path $exe)) { $exe = Join-Path $root 'secure-wallpaper.exe' }
if (-not (Test-Path $exe)) { throw "No engine exe found. Build it first: .\build_v2.ps1 (or .\build.ps1)" }

# Every engine exe present (v1 broker, v2 broker+decoder share one path each).
$allExes = @('secure-wallpaper.exe','secure-wallpaper-v2.exe') |
    ForEach-Object { Join-Path $root $_ } | Where-Object { Test-Path $_ }

function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    (New-Object Security.Principal.WindowsPrincipal $id).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
}

$ruleName = 'secure-wallpaper (block all - offline)'

# ---- firewall rule (needs admin) -------------------------------------------
if (-not $NoFirewall) {
    if (-not (Test-Admin)) {
        Write-Host "The firewall rule needs Administrator rights." -ForegroundColor Yellow
        Write-Host "Run this once in an elevated PowerShell:" -ForegroundColor Yellow
        Write-Host "    powershell -ExecutionPolicy Bypass -File `"$PSCommandPath`" -FirewallOnly" -ForegroundColor Cyan
    } else {
        Get-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue | Remove-NetFirewallRule
        foreach ($e in $allExes) {
            # A program-path rule covers every role that runs from this binary -
            # for v2 that is BOTH the broker and the sandboxed decoder.
            New-NetFirewallRule -DisplayName $ruleName -Direction Outbound -Program $e `
                -Action Block -Profile Any -Enabled True | Out-Null
            New-NetFirewallRule -DisplayName $ruleName -Direction Inbound  -Program $e `
                -Action Block -Profile Any -Enabled True | Out-Null
            Write-Host "Firewall: inbound + outbound BLOCK for $e" -ForegroundColor Green
        }
    }
}

if ($FirewallOnly) { return }

# ---- autostart shortcut (no admin needed) ----------------------------------
$startup = [Environment]::GetFolderPath('Startup')
$lnk     = Join-Path $startup 'secure-wallpaper.lnk'
if ($Autostart) {
    $sh = New-Object -ComObject WScript.Shell
    $s  = $sh.CreateShortcut($lnk)
    $s.TargetPath       = $exe
    $s.WorkingDirectory = $root
    $s.WindowStyle      = 7           # minimised; the engine has no window anyway
    $s.Description      = 'Secure offline video wallpaper'
    $s.Save()
    Write-Host "Autostart: shortcut created at $lnk" -ForegroundColor Green
    Write-Host "           (open 'shell:startup' any time to see or delete it)" -ForegroundColor DarkGray
} else {
    Write-Host "Autostart: NOT enabled (manual launch). Re-run with -Autostart to enable." -ForegroundColor DarkGray
}

Write-Host "`nStart now with:  `"$exe`"" -ForegroundColor Cyan
Write-Host "Stop     with:  `"$exe`" --stop" -ForegroundColor Cyan
