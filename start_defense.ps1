<#
.SYNOPSIS
  One-click startup for thesis defense: hotspot + OpenVPN + web panel.

  Double-click: START_DEFENSE.bat  (or ZAPUSK_ZASHCHITA.bat)
  Before run: Settings -> Network -> Mobile hotspot -> On
  Do not run OpenVPN GUI on this laptop (breaks management port).
#>
param(
    [switch]$NoElevate,
    [switch]$SkipOvpnRebuild,
    [switch]$FullOvpnRebuild
)

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot ".")).Path
$HotspotIp = "192.168.137.1"
$PanelPort = 5000

function Test-IsAdmin {
    $p = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Write-Step([string]$Text, [string]$Color = "White") { Write-Host $Text -ForegroundColor $Color }
function Write-Ok([string]$Text)   { Write-Step "  [OK] $Text" "Green" }
function Write-Warn([string]$Text)  { Write-Step "  [!]  $Text" "Yellow" }
function Write-Fail([string]$Text) { Write-Step "  [X]  $Text" "Red" }

if (-not (Test-IsAdmin) -and -not $NoElevate) {
    Write-Step ""
    Write-Step "=== VPN Management - defense startup ===" "Cyan"
    Write-Warn "Administrator rights required. Approve UAC prompt..."
    $argList = "-NoProfile -ExecutionPolicy Bypass -File `"$RepoRoot\start_defense.ps1`" -NoElevate"
    if ($SkipOvpnRebuild) { $argList += " -SkipOvpnRebuild" }
    if ($FullOvpnRebuild) { $argList += " -FullOvpnRebuild" }
    Start-Process powershell.exe -Verb RunAs -ArgumentList $argList -WorkingDirectory $RepoRoot
    exit 0
}

Clear-Host
Write-Step "========================================" "Cyan"
Write-Step "   VPN Management - DEFENSE START" "Cyan"
Write-Step "========================================" "Cyan"
Write-Step ""

Set-Location $RepoRoot
$venvPy = Join-Path $RepoRoot ".venv\Scripts\python.exe"
$mainPy = Join-Path $RepoRoot "backend\main.py"

Write-Step "1. Environment check..." "Cyan"
if (-not (Test-Path $venvPy)) {
    Write-Fail "Python venv not found: $venvPy"
    Write-Step "Run: python -m venv .venv; pip install -r backend\requirements.txt" "Yellow"
    Read-Host "Press Enter to exit"
    exit 1
}
Write-Ok "Python venv"

$sql = Get-Service "MSSQL`$SQLEXPRESS" -ErrorAction SilentlyContinue
if ($sql) {
    if ($sql.Status -ne "Running") { Start-Service "MSSQL`$SQLEXPRESS"; Start-Sleep -Seconds 3 }
    Write-Ok "SQL Server Express"
} else { Write-Warn "SQL Server Express not found" }

Write-Step ""
Write-Step "2. OpenVPN..." "Cyan"
$gui = Get-Process openvpn-gui -ErrorAction SilentlyContinue
if ($gui) { $gui | Stop-Process -Force; Write-Ok "OpenVPN GUI closed" }
else { Write-Ok "OpenVPN GUI not running" }

$envPath = Join-Path $RepoRoot ".env"
if (-not (Test-Path $envPath)) { Copy-Item (Join-Path $RepoRoot ".env.example") $envPath; Write-Warn "Created .env from example" }
$content = Get-Content $envPath -Raw -Encoding UTF8
$content = $content -replace "OPENVPN_REMOTE_HOST=.*", "OPENVPN_REMOTE_HOST=$HotspotIp"
Set-Content -Path $envPath -Value ($content.TrimEnd() + "`n") -Encoding UTF8 -NoNewline
Write-Ok ".env -> OPENVPN_REMOTE_HOST=$HotspotIp"

& (Join-Path $RepoRoot "openvpn\windows_firewall_allow_openvpn.ps1") -UdpPort 1194 | Out-Null
$panelRule = "VPN-Management-Panel-Inbound-TCP"
Get-NetFirewallRule -DisplayName $panelRule -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
New-NetFirewallRule -DisplayName $panelRule -Direction Inbound -Action Allow -Protocol TCP -LocalPort $PanelPort -Profile Domain, Private, Public | Out-Null
Write-Ok "Firewall UDP/1194 + TCP/$PanelPort"

$ovpnDst = "C:\Program Files\OpenVPN\config-auto\server.ovpn"
Copy-Item -LiteralPath (Join-Path $RepoRoot "openvpn\server.conf") -Destination $ovpnDst -Force
$ovpnSvc = Get-Service OpenVPNService -ErrorAction SilentlyContinue
if ($ovpnSvc) {
    if ($ovpnSvc.Status -ne "Running") { Start-Service OpenVPNService } else { Restart-Service OpenVPNService -Force }
    Start-Sleep -Seconds 3
    Write-Ok "OpenVPNService"
} else { Write-Fail "OpenVPNService not installed" }

$env:PYTHONIOENCODING = "utf-8"

if (-not $SkipOvpnRebuild) {
    if ($FullOvpnRebuild) {
        Write-Step "  Rebuilding certificates (1-2 min, please wait)..." "Gray"
        & $venvPy (Join-Path $RepoRoot "backend\scripts\rebuild_all_ovpn.py")
    } else {
        Write-Step "  Updating remote in .ovpn files (a few seconds)..." "Gray"
        & $venvPy (Join-Path $RepoRoot "backend\scripts\patch_all_ovpn_remote.py")
    }
    if ($LASTEXITCODE -eq 0) { Write-Ok ".ovpn files updated (remote $HotspotIp)" }
    else { Write-Warn "Some .ovpn files failed (exit code $LASTEXITCODE)" }
} else { Write-Warn "Skipped .ovpn update" }

Write-Step ""
Write-Step "3. Mobile Hotspot..." "Cyan"
$hotspotUp = [bool](Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -eq $HotspotIp })
if ($hotspotUp) { Write-Ok "Hotspot active ($HotspotIp)" }
else {
    Write-Warn "Hotspot is OFF!"
    Write-Step "    Settings -> Network -> Mobile hotspot -> On" "Yellow"
}

Write-Step ""
Write-Step "4. Management..." "Cyan"
$mgmtOk = $false
try { $c = New-Object System.Net.Sockets.TcpClient; $c.Connect("127.0.0.1", 7505); $mgmtOk = $c.Connected; $c.Close() } catch { $mgmtOk = $false }
if ($mgmtOk) { Write-Ok "Management 127.0.0.1:7505" } else { Write-Warn "Management unavailable (close OpenVPN GUI)" }

Write-Step ""
Write-Step "5. Starting panel..." "Cyan"
Get-NetTCPConnection -LocalPort $PanelPort -State Listen -ErrorAction SilentlyContinue | ForEach-Object { Stop-Process -Id $_.OwningProcess -Force -ErrorAction SilentlyContinue }
Start-Sleep -Seconds 1

$panelTitle = "VPN Panel - DO NOT CLOSE"
$panelCmd = "`$Host.UI.RawUI.WindowTitle = '$panelTitle'; Set-Location '$RepoRoot'; `$env:PYTHONIOENCODING = 'utf-8'; Write-Host 'Panel (phone): http://${HotspotIp}:$PanelPort' -ForegroundColor Green; Write-Host 'Panel (local): http://127.0.0.1:$PanelPort' -ForegroundColor Gray; Write-Host 'Login: admin / admin123' -ForegroundColor Gray; & '$venvPy' '$mainPy'"
# Child of this elevated window inherits admin (needed to restart OpenVPN after delete).
Start-Process powershell.exe -ArgumentList "-NoExit","-NoProfile","-Command",$panelCmd -WorkingDirectory $RepoRoot
Start-Sleep -Seconds 4
try { $r = Invoke-WebRequest -Uri "http://127.0.0.1:$PanelPort/" -UseBasicParsing -TimeoutSec 8; if ($r.StatusCode -eq 200) { Write-Ok "Panel responds HTTP 200" } } catch { Write-Warn "Panel still starting up" }

Write-Step ""
Write-Step "========================================" "Green"
Write-Step "   READY FOR DEFENSE" "Green"
Write-Step "========================================" "Green"
Write-Step ""
Write-Step "  Panel (phone on hotspot): http://${HotspotIp}:$PanelPort" "Cyan"
Write-Step "  Panel (this laptop):      http://127.0.0.1:$PanelPort" "Cyan"
Write-Step "  Login: admin / admin123" "White"
Write-Step "  VPN:   ${HotspotIp}:1194 udp" "White"
Write-Step ""
Write-Step "  Demo: hotspot Wi-Fi -> panel -> new user -> .ovpn -> OpenVPN Connect" "Yellow"
Write-Step "  Keep the panel window open. Do not run OpenVPN GUI." "Yellow"
Write-Step ""
Read-Host "Press Enter to close this window (panel keeps running)"
