@echo off
rem Builds tokenleak_repro.exe with the newest installed MSVC (Build Tools or Visual Studio).
setlocal
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
for /f "usebackq delims=" %%i in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "VSDIR=%%i"
if not defined VSDIR (echo MSVC not found & exit /b 1)
call "%VSDIR%\VC\Auxiliary\Build\vcvars64.bat" >nul || exit /b 1
cd /d "%~dp0"
cl /nologo /O2 /W3 /MT tokenleak_repro.c user32.lib advapi32.lib
if errorlevel 1 exit /b 1
del tokenleak_repro.obj 2>nul
