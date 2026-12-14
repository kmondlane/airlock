@echo off
rem Windows launcher (PowerShell or cmd): bin\airlock.cmd serve
setlocal
set "AIRLOCK_ROOT=%~dp0.."
if defined PYTHONPATH (set "PYTHONPATH=%AIRLOCK_ROOT%;%PYTHONPATH%") else (set "PYTHONPATH=%AIRLOCK_ROOT%")
set "PYTHONUTF8=1"
where py >nul 2>nul
if %ERRORLEVEL%==0 (
  py -3 -m airlock %*
) else (
  python -m airlock %*
)
exit /b %ERRORLEVEL%
