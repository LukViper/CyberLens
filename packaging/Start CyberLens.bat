@echo off
rem Start the CyberLens desktop app on Windows.
cd /d "%~dp0"
where py >nul 2>nul
if %errorlevel%==0 (
  py -3 cyberlens_app.py %*
) else (
  python cyberlens_app.py %*
)
if errorlevel 1 (
  echo.
  echo If Python is missing, install Python 3.10 or newer from https://www.python.org/downloads/
  pause
)
