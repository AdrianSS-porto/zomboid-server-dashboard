@echo off
rem Restarts ONLY the dashboard (never the game server). Use it after the dashboard files were updated.
cd /d "%~dp0"
powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "$port = 8088; try { $p = (Get-Content -LiteralPath 'config.json' -Raw | ConvertFrom-Json).port; if ($p) { $port = [int]$p } } catch { }; $c = Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue | Select-Object -First 1; if ($c) { $cmd = (Get-CimInstance Win32_Process -Filter ('ProcessId=' + $c.OwningProcess)).CommandLine; if ($cmd -match 'dashboard\.ps1') { Stop-Process -Id $c.OwningProcess -Force; Write-Host 'Stopped the old dashboard.'; Start-Sleep 2 } else { Write-Host 'The dashboard port is used by something else. Not touching it.'; exit 1 } } else { Write-Host 'No dashboard was running.' }"
if errorlevel 1 (
  echo Not restarted.
  timeout /t 5 >nul
  exit /b 1
)
call "%~dp0start_dashboard.bat"
