@echo off
setlocal
"%~dp0CleanShare.LiveProbe.exe" receive
set "result=%ERRORLEVEL%"
pause
exit /b %result%
