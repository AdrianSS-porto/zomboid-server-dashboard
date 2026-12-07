@echo off
rem Debug version: runs the dashboard in this window so errors are visible. Close the window to stop it.
cd /d "%~dp0"
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0dashboard.ps1"
pause
