@echo off
title VPN Management - Defense Startup
cd /d "%~dp0"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0start_defense.ps1"
if errorlevel 1 pause
