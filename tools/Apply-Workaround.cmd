@echo off
rem Double-click me. Optional argument: -Milliseconds 0   or   -Restore
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Set-ForegroundLockTimeout.ps1" %*
pause
