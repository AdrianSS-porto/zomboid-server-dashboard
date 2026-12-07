@echo off
rem Starts the PZ dashboard hidden. Does nothing if it is already running on its port.
cd /d "%~dp0"
powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "$port = 8088; try { $p = (Get-Content -LiteralPath 'config.json' -Raw | ConvertFrom-Json).port; if ($p) { $port = [int]$p } } catch { }; $c = Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue; if ($c) { Write-Host 'Dashboard is already running (PID' $c[0].OwningProcess ').'; Write-Host ('Open: http://localhost:' + $port + '/'); exit }; Start-Process powershell -WindowStyle Hidden -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-File','\"%~dp0dashboard.ps1\"'; Start-Sleep 4; if (Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue) { Write-Host 'Dashboard started.' } else { Write-Host 'Dashboard did not start. Run start_dashboard_visible.bat to see the error (or read startup-error.log).' }; Write-Host ('Open: http://localhost:' + $port + '/')"
timeout /t 5 >nul
