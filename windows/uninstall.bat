@echo off
rem Removes everything install set up. Windows asks for permission once. Your services and
rem WARP profile stay in %LOCALAPPDATA%\splitwarp; delete that folder to remove them too.
cd /d "%~dp0"
if not exist splitwarp.exe (
    echo splitwarp.exe is not in this folder. Extract the whole zip and run this file again.
    pause
    exit /b 1
)
splitwarp.exe uninstall
echo.
pause
