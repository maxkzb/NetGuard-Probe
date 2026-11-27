@echo off
cd /d "%~dp0"
if exist "NetGuard.exe" (
  NetGuard.exe
  exit /b
)
where python >nul 2>nul
if errorlevel 1 (
  echo Python 3.10 or newer is required. Install Python and enable Add Python to PATH.
  pause
  exit /b 1
)
python run_triage.py --open-browser
if errorlevel 1 pause
