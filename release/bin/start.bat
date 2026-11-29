@echo off
REM Launch the reconstructed InfoGateDaemon with a console (the original requires a console window).
cd /d "%~dp0"
if "%~1"=="" (
  console_launch.exe InfoGateDaemon.exe --text
) else (
  console_launch.exe InfoGateDaemon.exe --text %*
)
