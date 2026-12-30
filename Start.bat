@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"
start "" powershell.exe -NoProfile -STA -ExecutionPolicy Bypass -WindowStyle Hidden -File "%~dp0TechCheck.ps1"
exit /b 0
