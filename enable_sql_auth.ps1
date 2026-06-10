#Requires -RunAsAdministrator
$ErrorActionPreference = "Stop"
$saPassword = "VpnSql2026!"
$regPath = "HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\MSSQL16.SQLEXPRESS\MSSQLServer"
if (-not (Test-Path $regPath)) { throw "Registry path not found: $regPath" }
Set-ItemProperty -Path $regPath -Name LoginMode -Value 2 -Type DWord
Restart-Service MSSQL`$SQLEXPRESS -Force
Start-Sleep -Seconds 10
$srv = 'np:\\.\pipe\MSSQL$SQLEXPRESS\sql\query'
$sql = @"
IF NOT EXISTS (SELECT * FROM sys.server_principals WHERE name = 'sa')
    CREATE LOGIN sa WITH PASSWORD = '$saPassword', CHECK_POLICY = OFF;
ELSE
    ALTER LOGIN sa WITH PASSWORD = '$saPassword', CHECK_POLICY = OFF;
ALTER LOGIN sa ENABLE;
"@
$sql | sqlcmd -S $srv -E -b
Write-Host "OK: SQL mixed mode enabled, sa password set"
