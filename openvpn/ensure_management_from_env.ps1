# Sync OpenVPN server "management" line with DP\.env so the panel can run kill/cn after regenerate.
#
# Typical issue: repo has correct openvpn/server.conf but OpenVPNService uses another file — no listener on OPENVPN_MANAGEMENT_PORT.
#
# Run elevated (Administrator):
#   powershell -ExecutionPolicy Bypass -File C:\DP\openvpn\ensure_management_from_env.ps1
#
# Optional — do not restart service:
#   .\ensure_management_from_env.ps1 -NoRestart
#
param(
    [switch]$NoRestart
)

$ErrorActionPreference = 'Stop'
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$EnvPath = Join-Path $RepoRoot '.env'

function Get-EnvKV {
    param([string]$Path)
    $map = @{}
    if (-not (Test-Path -LiteralPath $Path)) {
        Write-Warning "Missing .env: $Path"
        return $map
    }
    Get-Content -LiteralPath $Path | ForEach-Object {
        $line = $_.Trim()
        if (-not $line -or $line.StartsWith('#')) { return }
        $ix = $line.IndexOf('=')
        if ($ix -lt 1) { return }
        $k = $line.Substring(0, $ix).Trim()
        $v = $line.Substring($ix + 1).Trim()
        $map[$k] = $v
    }
    return $map
}

function Get-ConfigPathFromService {
    try {
        $svc = Get-CimInstance -ClassName Win32_Service -Filter "Name='OpenVPNService'" -ErrorAction Stop
    } catch {
        return $null
    }
    if (-not $svc) { return $null }
    $pn = $svc.PathName
    if (-not $pn) { return $null }
    $m = [regex]::Match($pn, '--config\s+"([^"]+)"')
    if ($m.Success) { return $m.Groups[1].Value }
    $m2 = [regex]::Match($pn, '--config\s+(\S+)')
    if ($m2.Success) { return $m2.Groups[1].Value.Trim('"') }
    return $null
}

function Set-ManagementLine {
    param(
        [string]$FilePath,
        [string]$HostName,
        [int]$Port
    )
    if (-not (Test-Path -LiteralPath $FilePath)) {
        throw "Config not found: $FilePath"
    }
    $lines = Get-Content -LiteralPath $FilePath
    $out = New-Object System.Collections.Generic.List[string]
    $inserted = $false
    $mgmt = "management $HostName $Port"
    foreach ($line in $lines) {
        $t = $line.TrimStart()
        if ($t.StartsWith('management ') -and -not $t.StartsWith('management-')) {
            continue
        }
        if (-not $inserted -and $t.StartsWith('verb ')) {
            $out.Add($mgmt)
            $inserted = $true
        }
        $out.Add($line)
    }
    if (-not $inserted) {
        $out.Add($mgmt)
    }
    Set-Content -LiteralPath $FilePath -Value $out -Encoding utf8
    Write-Host "OK: updated management in: $FilePath"
    Write-Host "    $mgmt"
}

$kv = Get-EnvKV -Path $EnvPath
$mh = if ($kv['OPENVPN_MANAGEMENT_HOST']) { $kv['OPENVPN_MANAGEMENT_HOST'] } else { '127.0.0.1' }
$mp = 7505
if ($kv['OPENVPN_MANAGEMENT_PORT']) {
    [int]$mp = [int]$kv['OPENVPN_MANAGEMENT_PORT']
}

$target = $null
if ($kv['OPENVPN_SERVER_CONFIG_PATH']) {
    $target = $kv['OPENVPN_SERVER_CONFIG_PATH'].Trim()
}
if (-not $target) {
    $target = Get-ConfigPathFromService
}
if (-not $target) {
    $auto = Join-Path ${env:ProgramFiles} 'OpenVPN\config-auto\server.ovpn'
    if (Test-Path -LiteralPath $auto) {
        $target = $auto
        Write-Host "INFO: OpenVPNService has no --config in PathName; using default: $target"
    }
}
if (-not $target) {
    $target = Join-Path $PSScriptRoot 'server.conf'
    Write-Host "INFO: no service/auto path; patching repo template: $target"
}

Set-ManagementLine -FilePath $target -HostName $mh -Port $mp

if (-not $NoRestart) {
    try {
        net stop OpenVPNService 2>$null | Out-Null
        net start OpenVPNService 2>$null | Out-Null
        Write-Host "OK: OpenVPNService restarted"
    } catch {
        Write-Warning "Restart failed (run as Administrator): $_"
    }
} else {
    Write-Host "Skip restart (-NoRestart)"
}

Write-Host "Done. Panel should reach management at ${mh}:${mp} on this machine."
