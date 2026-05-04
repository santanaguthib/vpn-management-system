#Requires -RunAsAdministrator
$ErrorActionPreference = "Stop"
$src = Join-Path $PSScriptRoot "server.conf"
$dst = "C:\Program Files\OpenVPN\config-auto\server.ovpn"
if (-not (Test-Path $src)) { throw "Not found: $src" }
$dir = Split-Path $dst -Parent
if (-not (Test-Path $dir)) { throw "OpenVPN config-auto not found: $dir" }
Copy-Item -LiteralPath $src -Destination $dst -Force
Restart-Service -Name OpenVPNService -Force
Write-Host "OK: deployed to $dst and restarted OpenVPNService."
