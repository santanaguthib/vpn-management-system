#Requires -RunAsAdministrator
$ErrorActionPreference = "Stop"
Copy-Item -LiteralPath "C:\DP\openvpn\server.conf" -Destination "C:\Program Files\OpenVPN\config-auto\server.ovpn" -Force
Restart-Service OpenVPNService -Force
& "C:\DP\openvpn\windows_firewall_allow_openvpn.ps1"
Write-Host "OK: OpenVPN deployed and firewall configured"
