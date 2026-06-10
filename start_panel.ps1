# Запуск веб-панели VPN Management System
Set-Location $PSScriptRoot
$venvPy = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
if (-not (Test-Path $venvPy)) { throw "Сначала выполните setup: pip install -r backend\requirements.txt" }
$env:PYTHONIOENCODING = 'utf-8'
Write-Host "Панель: http://127.0.0.1:5000  (admin / admin123)" -ForegroundColor Green
& $venvPy backend\main.py
