@echo off
rem Builds CECI: asks a few questions (where it runs, address, port, features),
rem then makes one file to copy to the server, in the release folder.
rem Double-click it, or run it with flags:  build.bat build --target linux/amd64 --runner systemd
setlocal
cd /d "%~dp0"
rem Left over from building by hand, these would make the helper itself a Linux program.
set "GOOS="
set "GOARCH="
set "CGO_ENABLED=0"
where go >nul 2>&1
if errorlevel 1 goto nogo
if "%~1"=="" echo Starting. The first time takes a minute or two...
go run ./cmd/cecipack %*
set "RESULT=%errorlevel%"
goto end
:nogo
echo Go is not installed. Get it from https://go.dev/dl, then open this again.
set "RESULT=1"
:end
rem Double-clicked: keep the window open.
if "%~1"=="" pause
exit /b %RESULT%
