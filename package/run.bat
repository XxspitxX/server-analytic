@echo off
REM server-analytic: scans THIS Windows machine. Run as Administrator.
REM   run.bat                 scan (read-only, no network); reports in .\reports\<host>-<date>\
REM   run.bat fix [FIX-ID]    open the fix plan; apply one fix at a time, with confirmation
REM   run.bat fix FIX-ID --steps   resolve one fix step by step
REM   run.bat console         analysis console in your browser (no Administrator needed)
setlocal EnableDelayedExpansion
set "DIR=%~dp0"
set "SA_LAUNCHER=run.bat"
set "MODE=scan"
if /I "%~1"=="fix" set "MODE=fix"
if /I "%~1"=="console" set "MODE=console"

if "%MODE%"=="scan" echo server-analytic: scanning this machine (read-only, no network).

set "ARCH=amd64"
if /I "%PROCESSOR_ARCHITECTURE%"=="x86" set "ARCH=386"
if /I "%PROCESSOR_ARCHITEW6432%"=="AMD64" set "ARCH=amd64"
if /I "%PROCESSOR_ARCHITECTURE%"=="ARM64" set "ARCH=arm64"

set "BIN=%DIR%bin\server-analytic_windows_%ARCH%.exe"
if not exist "%BIN%" (
  echo No binary for windows/%ARCH% in this package.
  pause
  exit /b 11
)

if "%MODE%"=="console" (
  "%BIN%" console --output-dir "%DIR%reports" --data-dir "%DIR%data" %2 %3 %4 %5
  exit /b %ERRORLEVEL%
)

if "%MODE%"=="fix" (
  "%BIN%" fix %2 %3 --output-dir "%DIR%reports" --data-dir "%DIR%data"
  exit /b %ERRORLEVEL%
)

net session >nul 2>&1
if errorlevel 1 (
  echo Not running as root/Administrator: some checks will be skipped. For a full scan: right-click run.bat ^> "Run as administrator".
  echo.
)

"%BIN%" scan --output-dir "%DIR%reports" --data-dir "%DIR%data" %*
set "RC=%ERRORLEVEL%"
echo.
echo Done. Reports are in: %DIR%reports
echo Open report.html in the most recent folder.
set "ANS="
set /p "ANS=Open the fix plan now? [y/N] "
if /I "!ANS!"=="y" "%BIN%" fix --output-dir "%DIR%reports" --data-dir "%DIR%data"
pause
exit /b %RC%
