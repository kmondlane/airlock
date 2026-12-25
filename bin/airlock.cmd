@echo off
rem Windows launcher (PowerShell or cmd): bin\airlock.cmd serve
setlocal
set "AIRLOCK_START=%~dp0..\airlock_start.py"
rem The current folder is whatever project you are in: don't run py or python from it, and (-I) don't
rem import modules from it.
set "NoDefaultCurrentDirectoryInExePath=1"
where py >nul 2>nul
if %ERRORLEVEL%==0 (
  py -3 -I -X utf8 "%AIRLOCK_START%" %*
) else (
  python -I -X utf8 "%AIRLOCK_START%" %*
)
exit /b %ERRORLEVEL%
