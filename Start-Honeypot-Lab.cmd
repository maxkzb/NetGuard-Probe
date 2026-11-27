@echo off
cd /d "%~dp0"
if exist "NetGuard.exe" (
  NetGuard.exe --lab
) else (
  python -m lab.run --open-browser
)
if errorlevel 1 pause
