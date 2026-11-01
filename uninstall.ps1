# =============================================================================
#  uninstall.ps1 - undo everything install.ps1 did, and stop the engine
# -----------------------------------------------------------------------------
#    .\uninstall.ps1        # stop engine + remove autostart (+ firewall if admin)
# =============================================================================
param([switch]$KeepFirewall)

$ErrorActionPreference = 'SilentlyContinue'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$exe  = Join-Path $root 'secure-wallpaper.exe'
$ruleName = 'secure-wallpaper (block all - offline)'

function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    (New-Object Security.Principal.WindowsPrincipal $id).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
}

# ---- stop a running instance (v1 and/or v2) --------------------------------
foreach ($name in 'secure-wallpaper-v2.exe','secure-wallpaper.exe') {
    $p = Join-Path $root $name
    if (Test-Path $p) { & $p --stop 2>$null; Start-Sleep -Milliseconds 600 }
}
Get-Process -Name 'secure-wallpaper','secure-wallpaper-v2' -ErrorAction SilentlyContinue | Stop-Process -Force
Write-Host "Engine stopped." -ForegroundColor Green

# ---- remove autostart shortcut ---------------------------------------------
$lnk = Join-Path ([Environment]::GetFolderPath('Startup')) 'secure-wallpaper.lnk'
if (Test-Path $lnk) { Remove-Item $lnk -Force; Write-Host "Autostart shortcut removed." -ForegroundColor Green }
else { Write-Host "No autostart shortcut found." -ForegroundColor DarkGray }

# ---- remove firewall rule (admin) ------------------------------------------
if (-not $KeepFirewall) {
    if (Test-Admin) {
        $r = Get-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue
        if ($r) { $r | Remove-NetFirewallRule; Write-Host "Firewall rule removed." -ForegroundColor Green }
        else    { Write-Host "No firewall rule found." -ForegroundColor DarkGray }
    } else {
        Write-Host "Firewall rule left in place (run as admin to remove it, or use -KeepFirewall)." -ForegroundColor Yellow
    }
}

# ---- restore the normal desktop wallpaper ----------------------------------
rundll32.exe user32.dll, UpdatePerUserSystemParameters
Write-Host "Done. Desktop restored." -ForegroundColor Cyan
