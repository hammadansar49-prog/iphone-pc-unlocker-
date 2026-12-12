@echo off
rem Builds KeyLinkCP.dll and the graphical installer KeyLinkSetup.exe (DLL embedded) with VS 2022 Build Tools x64.
setlocal
where cl >nul 2>nul
if not errorlevel 1 goto build
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
for /f "usebackq tokens=*" %%i in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "VSDIR=%%i"
call "%VSDIR%\VC\Auxiliary\Build\vcvars64.bat" >nul
:build
cd /d "%~dp0"
if not exist out mkdir out
cl /nologo /O2 /EHsc /std:c++17 /utf-8 /W3 /MT /DUNICODE /D_UNICODE /LD src\provider.cpp /Fo:out\ /Fe:out\KeyLinkCP.dll /link /DEF:src\provider.def || exit /b 1
rc /nologo /fo out\setup.res src\setup.rc || exit /b 1
cl /nologo /O2 /EHsc /std:c++17 /utf-8 /W3 /MT /DUNICODE /D_UNICODE src\setup_gui.cpp out\setup.res /Fo:out\ /Fe:out\KeyLinkSetup.exe /link /SUBSYSTEM:WINDOWS /MANIFEST:EMBED /MANIFESTUAC:"level='requireAdministrator' uiAccess='false'" || exit /b 1
del out\*.obj out\*.exp out\*.lib out\*.res 2>nul
echo.
echo Build OK: out\KeyLinkSetup.exe (single-file installer, DLL inside)
