#Requires -RunAsAdministrator
$ErrorActionPreference = "Stop"
& "C:\DP\openvpn\windows_firewall_allow_openvpn.ps1" -UdpPort 1194
$panelRule = "VPN-Management-Panel-Inbound-TCP"
Get-NetFirewallRule -DisplayName $panelRule -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
New-NetFirewallRule -DisplayName $panelRule -Direction Inbound -Action Allow -Protocol TCP -LocalPort 5000 -Profile Domain, Private, Public | Out-Null
Copy-Item -LiteralPath "C:\DP\openvpn\server.conf" -Destination "C:\Program Files\OpenVPN\config-auto\server.ovpn" -Force
Get-Process openvpn-gui -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Restart-Service OpenVPNService -Force
Write-Host "OK: firewall + OpenVPN"
