#Requires -RunAsAdministrator
<#
  Режим защиты диплома: ноут раздаёт Wi‑Fi (Mobile Hotspot).
  Клиенты подключаются к хотспоту и VPN на 192.168.137.1:1194.
  Панель: http://192.168.137.1:5000

  Запуск (от администратора):
    powershell -ExecutionPolicy Bypass -File C:\DP\openvpn\setup_hotspot_mode.ps1
#>
$ErrorActionPreference = "Stop"
$RepoRoot = "C:\DP"
$HotspotIp = "192.168.137.1"
Set-Location $RepoRoot

Write-Host "=== Режим Mobile Hotspot ($HotspotIp) ===" -ForegroundColor Cyan

# 1) .env
$envPath = Join-Path $RepoRoot ".env"
$content = Get-Content $envPath -Raw -Encoding UTF8
if ($content -match "OPENVPN_REMOTE_HOST=") {
    $content = $content -replace "OPENVPN_REMOTE_HOST=.*", "OPENVPN_REMOTE_HOST=$HotspotIp"
} else {
    $content += "`nOPENVPN_REMOTE_HOST=$HotspotIp`n"
}
Set-Content -Path $envPath -Value $content.TrimEnd() + "`n" -Encoding UTF8 -NoNewline
Write-Host "OK .env -> OPENVPN_REMOTE_HOST=$HotspotIp"

# 2) Firewall: OpenVPN + веб-панель (клиенты с хотспота)
& (Join-Path $RepoRoot "openvpn\windows_firewall_allow_openvpn.ps1") -UdpPort 1194
$panelRule = "VPN-Management-Panel-Inbound-TCP"
Get-NetFirewallRule -DisplayName $panelRule -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
New-NetFirewallRule -DisplayName $panelRule -Direction Inbound -Action Allow -Protocol TCP -LocalPort 5000 -Profile Domain, Private, Public | Out-Null
Write-Host "OK firewall: UDP/1194 (OpenVPN), TCP/5000 (панель)"

# 3) OpenVPN server config (без local — слушает все интерфейсы, в т.ч. хотспот)
$src = Join-Path $RepoRoot "openvpn\server.conf"
$dst = "C:\Program Files\OpenVPN\config-auto\server.ovpn"
Copy-Item -LiteralPath $src -Destination $dst -Force
Get-Process openvpn-gui -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Restart-Service OpenVPNService -Force
Start-Sleep -Seconds 3
Write-Host "OK OpenVPNService перезапущен"

# 4) Пересобрать .ovpn
$venvPy = Join-Path $RepoRoot ".venv\Scripts\python.exe"
$env:PYTHONIOENCODING = "utf-8"
& $venvPy (Join-Path $RepoRoot "backend\scripts\rebuild_all_ovpn.py")

# 5) Проверка хотспота
$hotspotUp = $false
try {
    $ips = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.IPAddress -eq $HotspotIp }
    $hotspotUp = [bool]$ips
} catch { }

Write-Host ""
if ($hotspotUp) {
    Write-Host "Хотспот активен ($HotspotIp)." -ForegroundColor Green
} else {
    Write-Host "Включите Mobile Hotspot в Windows (Параметры -> Сеть -> Мобильный хот-спот)." -ForegroundColor Yellow
    Write-Host "После включения IP ноутбука в сети хотспота будет $HotspotIp"
}
Write-Host ""
Write-Host "Панель:  http://${HotspotIp}:5000  (admin / admin123)"
Write-Host "VPN:     $HotspotIp`:1194 udp"
Write-Host "Клиенты: подключитесь к Wi‑Fi хотспота, затем импортируйте .ovpn из панели"
Write-Host ""
Write-Host "Запуск панели: $RepoRoot\start_panel.ps1"
