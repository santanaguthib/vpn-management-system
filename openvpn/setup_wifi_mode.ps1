#Requires -RunAsAdministrator
<#
  Вернуть OPENVPN_REMOTE_HOST на IP Wi‑Fi (домашняя/университетская сеть).
  powershell -ExecutionPolicy Bypass -File C:\DP\openvpn\setup_wifi_mode.ps1
#>
$ErrorActionPreference = "Stop"
$RepoRoot = "C:\DP"
Set-Location $RepoRoot

$lanIp = (
    Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Where-Object {
        $_.IPAddress -notlike "127.*" -and
        $_.IPAddress -notlike "10.8.*" -and
        $_.IPAddress -notlike "169.254.*" -and
        $_.IPAddress -ne "192.168.137.1"
    } |
    Select-Object -First 1 -ExpandProperty IPAddress
)
if (-not $lanIp) { throw "Не найден IP Wi‑Fi. Подключитесь к сети или укажите IP вручную в .env" }

$envPath = Join-Path $RepoRoot ".env"
$content = Get-Content $envPath -Raw -Encoding UTF8
$content = $content -replace "OPENVPN_REMOTE_HOST=.*", "OPENVPN_REMOTE_HOST=$lanIp"
Set-Content -Path $envPath -Value $content.TrimEnd() + "`n" -Encoding UTF8 -NoNewline

$venvPy = Join-Path $RepoRoot ".venv\Scripts\python.exe"
$env:PYTHONIOENCODING = "utf-8"
& $venvPy (Join-Path $RepoRoot "backend\scripts\rebuild_all_ovpn.py")

Write-Host "OK Wi‑Fi режим: OPENVPN_REMOTE_HOST=$lanIp"
Write-Host "Панель: http://${lanIp}:5000"
