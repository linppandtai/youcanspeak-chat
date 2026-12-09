@echo off
cd /d "%~dp0"
netstat -ano | findstr ":3000" | findstr LISTENING >nul 2>&1
if not errorlevel 1 goto openonly
set OPEN_BROWSER=1
python server.py
echo.
echo Server stopped. Press any key to close.
pause >nul
exit /b
:openonly
echo Port 3000 is already in use. Opening the existing instance.
start "" http://127.0.0.1:3000
exit /b
