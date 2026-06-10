# OpenVPN tls-verify hook (Windows). Args: <depth> <subject e.g. /CN=username>
# Exit 0 = allow, 1 = deny. Only depth 0 (client leaf) is checked against allowed_vpn_users.txt.
$depth = $args[0]
$subject = $args[1]
if ($depth -ne '0') { exit 0 }

if (-not $subject) { exit 1 }
if ($subject -notmatch '/CN=([^/]+)') { exit 1 }
$cn = $Matches[1].Trim()

$allowedFile = 'C:\DP\openvpn\allowed_vpn_users.txt'
if (-not (Test-Path -LiteralPath $allowedFile)) { exit 1 }

$allowed = Get-Content -LiteralPath $allowedFile -Encoding UTF8 |
    ForEach-Object { $_.Trim() } |
    Where-Object { $_ }

$ok = $allowed -contains $cn
try {
    Add-Content -LiteralPath 'C:\DP\openvpn\tls_verify.log' -Value "$cn`t$(if ($ok) { 'ALLOW' } else { 'DENY' })" -Encoding UTF8
} catch {}

if ($ok) { exit 0 }
exit 1
