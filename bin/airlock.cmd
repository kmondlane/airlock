@echo off
rem Windows launcher (PowerShell or cmd): bin\airlock.cmd serve
setlocal
set "AIRLOCK_ROOT=%~dp0.."
rem The current folder is whatever project you are in: don't run py or python from it, and (-I) don't
rem import modules from it.
set "NoDefaultCurrentDirectoryInExePath=1"
set "AIRLOCK_START=import sys; sys.path.insert(0, sys.argv.pop(1)); from airlock.__main__ import main; sys.exit(main())"
where py >nul 2>nul
if %ERRORLEVEL%==0 (
  py -3 -I -X utf8 -c "%AIRLOCK_START%" "%AIRLOCK_ROOT%" %*
) else (
  python -I -X utf8 -c "%AIRLOCK_START%" "%AIRLOCK_ROOT%" %*
)
exit /b %ERRORLEVEL%
