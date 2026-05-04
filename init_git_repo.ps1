# Первичная инициализация Git в корне репозитория (запуск из C:\DP).
# Требуется Git for Windows: https://git-scm.com/download/win
param(
    [switch]$Commit,
    [string]$Message = "Initial commit: VPN Management System"
)

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot ".")).Path
Set-Location $RepoRoot

function Find-GitExe {
    $candidates = @(
        (Join-Path ${env:ProgramFiles} "Git\cmd\git.exe"),
        (Join-Path ${env:ProgramFiles} "Git\bin\git.exe"),
        (Join-Path ${env:ProgramFiles(x86)} "Git\cmd\git.exe")
    )
    foreach ($p in $candidates) {
        if (Test-Path -LiteralPath $p) { return $p }
    }
    $cmd = Get-Command git -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    return $null
}

$git = Find-GitExe
if (-not $git) {
    Write-Error "Git не найден. Установите Git for Windows и перезапустите PowerShell, либо добавьте git в PATH."
}

if (Test-Path (Join-Path $RepoRoot ".git")) {
    Write-Host "Репозиторий уже есть: $RepoRoot\.git"
} else {
    & $git -C $RepoRoot init
    Write-Host "OK: git init"
}

& $git -C $RepoRoot add -A
& $git -C $RepoRoot status

if ($Commit) {
    $hasHead = $false
    try {
        & $git -C $RepoRoot rev-parse HEAD 2>$null | Out-Null
        if ($LASTEXITCODE -eq 0) { $hasHead = $true }
    } catch { }

    if (-not $hasHead) {
        & $git -C $RepoRoot commit -m $Message
        Write-Host "OK: первый коммит создан."
    } else {
        Write-Host "Коммиты уже есть — пропуск commit (уберите -Commit или сделайте коммит вручную)."
    }
} else {
    Write-Host ""
    Write-Host "Чтобы создать первый коммит: .\init_git_repo.ps1 -Commit"
    Write-Host "Удалённый репозиторий: git remote add origin <URL> && git push -u origin main"
}
