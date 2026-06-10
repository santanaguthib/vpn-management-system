@echo off
REM OpenVPN tls-verify wrapper: only check client leaf cert (depth 0).
if not "%~1"=="0" exit /b 0
"C:\DP\.venv\Scripts\python.exe" "C:\DP\openvpn\tls_verify_cn.py" %1 %~2
exit /b %ERRORLEVEL%
