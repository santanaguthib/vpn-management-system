# Restart OpenVPN Windows service via net.exe (runs elevated when called via elevate_restart_openvpn.ps1).
param(
    [Parameter(Mandatory = $false)]
    [string]$ServiceName = "OpenVPNService"
)

$src = "C:\DP\openvpn\server.conf"
$dst = "C:\Program Files\OpenVPN\config-auto\server.ovpn"
if (Test-Path -LiteralPath $src) {
    Copy-Item -LiteralPath $src -Destination $dst -Force
    Write-Host "OK: deployed server.conf -> $dst"
}

$p1 = Start-Process -FilePath "cmd.exe" `
    -ArgumentList "/c", "net", "stop", $ServiceName `
    -Wait -PassThru -WindowStyle Hidden
# STOP may fail if service is already stopped — continue
$p2 = Start-Process -FilePath "cmd.exe" `
    -ArgumentList "/c", "net", "start", $ServiceName `
    -Wait -PassThru -WindowStyle Hidden
if ($p2.ExitCode -ne 0) {
    Write-Host "ERROR: net start exit $($p2.ExitCode)"
    exit $p2.ExitCode
}
Write-Host "OK: $ServiceName restarted"
exit 0
