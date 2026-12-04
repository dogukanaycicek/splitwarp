@echo off
rem Installs splitwarp for the current user: it starts at login and the system proxy setting
rem points at it. Windows asks for permission once. Keep this file next to splitwarp.exe.
cd /d "%~dp0"
if not exist splitwarp.exe (
    echo splitwarp.exe is not in this folder. Extract the whole zip and run this file again.
    pause
    exit /b 1
)
splitwarp.exe install
echo.
pause
