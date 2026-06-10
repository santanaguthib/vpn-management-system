# One-shot UAC elevation to run restart_openvpn_service.ps1 (for non-elevated panel process).
param(
    [Parameter(Mandatory = $false)]
    [string]$ServiceName = "OpenVPNService"
)

$inner = Join-Path $PSScriptRoot "restart_openvpn_service.ps1"
if (-not (Test-Path -LiteralPath $inner)) {
    Write-Error "Missing: $inner"
    exit 1
}
$proc = Start-Process -FilePath "powershell.exe" -ArgumentList @(
    "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", $inner,
    "-ServiceName", $ServiceName
) -Verb RunAs -Wait -PassThru
if (-not $proc) {
    exit 1
}
exit [int]$proc.ExitCode
