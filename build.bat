@echo off
rem Builds CECI. Double-click it: a page opens in your browser and asks where
rem CECI will live, then makes one file to copy there, in the release folder.
rem   build.bat cli          the same questions in this window
rem   build.bat build -h     without questions, for scripts
setlocal
title CECI builder
cd /d "%~dp0"
rem Left over from building by hand, these would make the helper itself a Linux program.
set "GOOS="
set "GOARCH="
set "CGO_ENABLED=0"
rem A program installed a moment ago is not in this window's PATH yet.
set "PATH=%PATH%;%ProgramFiles%\Go\bin;%ProgramFiles%\nodejs"
if not "%~1"=="" goto run

where go >nul 2>&1
if errorlevel 1 call :get "Go" GoLang.Go https://go.dev/dl
where go >nul 2>&1
if errorlevel 1 goto missing
where npm.cmd >nul 2>&1
if errorlevel 1 call :get "Node.js" OpenJS.NodeJS.LTS https://nodejs.org
where npm.cmd >nul 2>&1
if errorlevel 1 goto missing

echo Starting. The first time takes a minute or two...
go run ./cmd/cecipack start
if errorlevel 1 pause
exit /b %errorlevel%

:run
where go >nul 2>&1
if errorlevel 1 (
  echo Go is not installed. Get it from https://go.dev/dl, then run this again.
  exit /b 1
)
go run ./cmd/cecipack %*
exit /b %errorlevel%

:missing
echo.
echo Something is still missing. Install it, then double-click build.bat again.
pause
exit /b 1

rem :get NAME WINGET-ID WEBSITE
:get
echo.
echo CECI needs %~1 to build, and this computer does not have it.
where winget >nul 2>&1
if errorlevel 1 (
  echo Get it from %3
  exit /b 1
)
choice /c YN /n /m "Install %~1 now? Press Y for yes or N for no: "
if errorlevel 2 (
  echo You can also get it from %3
  exit /b 1
)
winget install --id %2 --exact --source winget
exit /b
