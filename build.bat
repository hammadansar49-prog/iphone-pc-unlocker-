@echo off
rem Builds KeyLinkCP.dll + KeyLinkSetup.exe with Visual Studio 2022 Build Tools (x64).
setlocal
where cl >nul 2>nul
if not errorlevel 1 goto build
for /f "usebackq tokens=*" %%i in (`"%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "VSDIR=%%i"
call "%VSDIR%\VC\Auxiliary\Build\vcvars64.bat" >nul
:build
cd /d "%~dp0"
if not exist out mkdir out
cl /nologo /O2 /EHsc /std:c++17 /W3 /MT /DUNICODE /D_UNICODE /LD src\provider.cpp /Fo:out\ /Fe:out\KeyLinkCP.dll /link /DEF:src\provider.def || exit /b 1
cl /nologo /O2 /EHsc /std:c++17 /W3 /MT /DUNICODE /D_UNICODE src\setup.cpp /Fo:out\ /Fe:out\KeyLinkSetup.exe /link /MANIFESTUAC:"level='requireAdministrator' uiAccess='false'" || exit /b 1
del out\*.obj out\*.exp out\*.lib 2>nul
echo.
echo Build OK: out\KeyLinkCP.dll + out\KeyLinkSetup.exe
