#Requires -RunAsAdministrator
$ErrorActionPreference = "Stop"
$RepoRoot = "C:\DP"
Set-Location $RepoRoot

Write-Host "=== VPN Management System: full setup ===" -ForegroundColor Cyan

# --- Directories ---
@(
    "$RepoRoot\openvpn",
    "$RepoRoot\logs",
    "$RepoRoot\logs\reports",
    "$env:USERPROFILE\OpenVPN\config"
) | ForEach-Object {
    if (-not (Test-Path $_)) { New-Item -ItemType Directory -Path $_ -Force | Out-Null }
}

# --- SQL Server: mixed mode + sa password ---
$saPassword = "VpnSql2026!"
$loginModePath = "HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\MSSQL16.SQLEXPRESS\MSSQLServer"
if (Test-Path $loginModePath) {
    Set-ItemProperty -Path $loginModePath -Name LoginMode -Value 2 -Type DWord
    Restart-Service MSSQL`$SQLEXPRESS -Force
    Start-Sleep -Seconds 8
}

$sqlSetup = @"
IF NOT EXISTS (SELECT * FROM sys.server_principals WHERE name = 'sa')
    CREATE LOGIN sa WITH PASSWORD = '$saPassword', CHECK_POLICY = OFF;
ELSE
    ALTER LOGIN sa WITH PASSWORD = '$saPassword', CHECK_POLICY = OFF;
ALTER LOGIN sa ENABLE;
"@
$sqlSetup | sqlcmd -S "localhost\SQLEXPRESS" -E -b
if ($LASTEXITCODE -ne 0) { throw "Failed to configure sa login" }

sqlcmd -S "localhost\SQLEXPRESS" -E -i "$RepoRoot\database\init_database.sql" -b
if ($LASTEXITCODE -ne 0) { throw "Failed to init database" }

# --- .env ---
$lanIp = (
    Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Where-Object { $_.IPAddress -notlike '127.*' -and $_.PrefixOrigin -ne 'WellKnown' } |
    Select-Object -First 1 -ExpandProperty IPAddress
)
if (-not $lanIp) { $lanIp = "127.0.0.1" }

$envContent = Get-Content "$RepoRoot\.env.example" -Raw
$envContent = $envContent -replace 'DB_SERVER=localhost', 'DB_SERVER=localhost\SQLEXPRESS'
$envContent = $envContent -replace 'DB_PASSWORD=your_password', "DB_PASSWORD=$saPassword"
$envContent = $envContent -replace 'FLASK_SECRET_KEY=change_me', "FLASK_SECRET_KEY=$([guid]::NewGuid().ToString('N'))"
$envContent = $envContent -replace 'OPENVPN_REMOTE_HOST=192.168.1.1', "OPENVPN_REMOTE_HOST=$lanIp"
Set-Content -Path "$RepoRoot\.env" -Value $envContent -Encoding UTF8
Write-Host "OK .env (DB_SERVER=localhost\SQLEXPRESS, OPENVPN_REMOTE_HOST=$lanIp)"

# --- EasyRSA PKI ---
$easySrc = "$RepoRoot\easy-rsa-src\EasyRSA-3.2.1"
$easyWork = "$RepoRoot\easy-rsa-work"
$venvPy = "$RepoRoot\.venv\Scripts\python.exe"

& $venvPy "$RepoRoot\backend\scripts\bootstrap_easyrsa_workdir.py" --source $easySrc --dest $easyWork
if ($LASTEXITCODE -ne 0) { throw "bootstrap_easyrsa_workdir failed" }

$sh = Join-Path $easyWork "bin\sh.exe"
$easyrsa = Join-Path $easyWork "easyrsa"
$env:EASYRSA_BATCH = "1"
$env:EASYRSA_SILENT = "1"
$env:PATH = "$easyWork\bin;C:\Program Files\OpenVPN\bin;$env:PATH"

foreach ($cmd in @(
    @("gen-dh"),
    @("build-server-full", "server", "nopass"),
    @("gen-crl")
)) {
    Write-Host "easyrsa $($cmd -join ' ')"
    & $sh $easyrsa @cmd
    if ($LASTEXITCODE -ne 0) { throw "easyrsa failed: $($cmd -join ' ')" }
}

$taKey = Join-Path $easyWork "ta.key"
if (-not (Test-Path $taKey)) {
    & "C:\Program Files\OpenVPN\bin\openvpn.exe" --genkey secret $taKey
}

# --- OpenVPN server config ---
$ovpnDst = "C:\Program Files\OpenVPN\config-auto\server.ovpn"
Copy-Item -LiteralPath "$RepoRoot\openvpn\server.conf" -Destination $ovpnDst -Force
Restart-Service OpenVPNService -Force
Start-Sleep -Seconds 3

# --- Firewall ---
& "$RepoRoot\openvpn\windows_firewall_allow_openvpn.ps1"

# --- Admin user ---
& $venvPy "$RepoRoot\backend\scripts\create_admin.py"

Write-Host ""
Write-Host "=== SETUP COMPLETE ===" -ForegroundColor Green
Write-Host "Panel:  http://127.0.0.1:5000"
Write-Host "Login:  admin / admin123"
Write-Host "SQL sa: $saPassword"
Write-Host "VPN remote: $lanIp`:1194 udp"
Write-Host ""
Write-Host "Start panel:  $RepoRoot\run_panel_elevated.ps1"
