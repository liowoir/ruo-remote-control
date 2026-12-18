@echo off
setlocal
rem Windows build: CMake + Ninja from the MSVC Build Tools. Output in bin\.
set VSDIR=C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools
if not exist "%VSDIR%\VC\Auxiliary\Build\vcvars64.bat" (
  for /f "usebackq delims=" %%i in (`"%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set VSDIR=%%i
)
call "%VSDIR%\VC\Auxiliary\Build\vcvars64.bat" >nul || exit /b 1
cd /d "%~dp0"
set CONFIG=Release
if /i "%1"=="debug" set CONFIG=Debug
if not exist build\%CONFIG%\build.ninja (
  cmake -S . -B build\%CONFIG% -G Ninja -DCMAKE_BUILD_TYPE=%CONFIG% || exit /b 1
)
cmake --build build\%CONFIG% || exit /b 1
echo build ok
