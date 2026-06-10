# Start VPN Management (backend/main.py) with admin rights — allows net stop/start OpenVPNService from the panel UAC fallback.
param()

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '.')).Path
$venvPy = Join-Path $RepoRoot '.venv\Scripts\python.exe'
$py = if (Test-Path -LiteralPath $venvPy) { $venvPy } else { "python" }
$main = Join-Path $RepoRoot "backend\main.py"
Start-Process -FilePath $py -ArgumentList $main `
    -Verb RunAs -WorkingDirectory $RepoRoot
