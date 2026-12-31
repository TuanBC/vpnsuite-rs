@echo off
rem Runs VPN Suite without installing it. Changing routes and DNS needs administrator
rem rights, so Windows asks for them. Close the window named "VPN Suite" to end it.
setlocal
cd /d "%~dp0"
set "VPNSUITE_SELF=%~f0"
net session >nul 2>&1
if errorlevel 1 (
    powershell -NoProfile -Command "Start-Process -Verb RunAs -FilePath $env:ComSpec -ArgumentList ('/c \"\"' + $env:VPNSUITE_SELF + '\"\"')"
    exit /b
)
title VPN Suite - close this window to disconnect and quit
sc query vpnsuite >nul 2>&1
if not errorlevel 1 (
    echo VPN Suite is installed on this computer. Use it from the Start menu instead.
    pause
    exit /b 1
)
echo VPN Suite is running. Close this window to disconnect and quit.
echo.
start "" "%~dp0vpn-gui.exe"
"%~dp0vpn-daemon.exe" run --console --keep-administrator
echo.
echo VPN Suite has ended.
pause
