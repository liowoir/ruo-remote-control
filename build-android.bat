@echo off
setlocal
rem Builds the Android client APK offline (Gradle + AGP from the local cache). Output: bin\flux-android.apk
set JAVA_HOME=F:\Dev\android-studio\jbr
set GRADLE_USER_HOME=F:\Dev\gradle-home
set ANDROID_HOME=F:\Dev\android-sdk
for /d %%d in (F:\Dev\gradle-home\wrapper\dists\gradle-9.1.0-all\*) do set GRADLE=%%d\gradle-9.1.0\bin\gradle.bat
cd /d "%~dp0android"
set TASK=assembleRelease
if /i "%1"=="debug" set TASK=assembleDebug
rem --no-daemon: a leftover Gradle daemon keeps the caller's output pipe open, so release.ps1 never sees the build end
call "%GRADLE%" --no-daemon --offline --console=plain -q %TASK% || exit /b 1
if not exist "%~dp0bin" mkdir "%~dp0bin"
if /i "%1"=="debug" (copy /y app\build\outputs\apk\debug\app-debug.apk "%~dp0bin\flux-android.apk" >nul) else (copy /y app\build\outputs\apk\release\app-release.apk "%~dp0bin\flux-android.apk" >nul)
echo apk ok
