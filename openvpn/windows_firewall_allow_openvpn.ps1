# OpenVPN server: allow inbound port in Windows Defender Firewall.
# Symptom without rule: client stays WAIT, then
# "TLS key negotiation failed to occur within 60 seconds".
#
# Run in elevated PowerShell (Administrator):
#   powershell -ExecutionPolicy Bypass -File C:\DP\openvpn\windows_firewall_allow_openvpn.ps1
#
# Optional TCP (e.g. second server instance):
#   .\windows_firewall_allow_openvpn.ps1 -UdpPort 1194 -TcpPort 443

[CmdletBinding()]
param(
    [int] $UdpPort = 1194,
    [int] $TcpPort = 0,
    [string] $RuleNameUdp = 'OpenVPN-Server-Inbound-UDP',
    [string] $RuleNameTcp = 'OpenVPN-Server-Inbound-TCP'
)

$ErrorActionPreference = 'Stop'

function Remove-RuleIfExists {
    param([string] $DisplayName)
    Get-NetFirewallRule -DisplayName $DisplayName -ErrorAction SilentlyContinue |
        Remove-NetFirewallRule -ErrorAction SilentlyContinue
}

Remove-RuleIfExists -DisplayName $RuleNameUdp
New-NetFirewallRule -DisplayName $RuleNameUdp -Direction Inbound -Action Allow -Protocol UDP -LocalPort $UdpPort -Profile Domain, Private, Public | Out-Null
Write-Host "OK: inbound UDP/$UdpPort rule created ($RuleNameUdp)"

if ($TcpPort -gt 0) {
    Remove-RuleIfExists -DisplayName $RuleNameTcp
    New-NetFirewallRule -DisplayName $RuleNameTcp -Direction Inbound -Action Allow -Protocol TCP -LocalPort $TcpPort -Profile Domain, Private, Public | Out-Null
    Write-Host "OK: inbound TCP/$TcpPort rule created ($RuleNameTcp)"
}

Write-Host "Done. No OpenVPN restart required; try the client again."
