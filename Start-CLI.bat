@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"
echo Building the report, this takes a few seconds...
powershell.exe -NoProfile -STA -ExecutionPolicy Bypass -File "%~dp0TechCheck.ps1" -Cli
echo.
pause
