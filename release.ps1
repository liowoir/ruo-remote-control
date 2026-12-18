# RRC 一鍵發布：編譯電腦版 + 手機版，提交並推送到 GitHub，建立（或更新）該版本的發布，附上兩個安裝檔。
# 版本號一律取自 app\main.cpp 的 kFluxVersion（手機版 build.gradle 也讀同一個）。
#
#   .\release.ps1 -Notes "這版改了什麼"          全部做完
#   .\release.ps1 -Notes "..." -NoBuild           不重新編譯，直接用 bin\ 裡現有的檔案
#
# 電腦版更新器找的檔名是 RRC.exe，手機版找 RRC-Android.apk；兩個都必須在同一個發布裡。
param(
    [string]$Notes = "",
    [switch]$NoBuild
)
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

function Fail($msg) { Write-Host "失敗：$msg" -ForegroundColor Red; exit 1 }

$main = Get-Content "app\main.cpp" -Raw -Encoding UTF8
if ($main -notmatch 'kFluxVersion\s*=\s*"(\d+\.\d+\.\d+)"') { Fail "app\main.cpp 裡找不到 kFluxVersion" }
$ver = $Matches[1]
$tag = "v$ver"
Write-Host "== RRC $tag ==" -ForegroundColor Cyan

$t0 = Get-Date
if (-not $NoBuild) {
    Write-Host "編譯電腦版..."
    # stderr merged inside cmd: PowerShell 5 would stop on any native stderr line (e.g. vswhere's)
    & cmd.exe /c "`"$PSScriptRoot\build.bat`" 2>&1" | Select-Object -Last 3
    if ($LASTEXITCODE -ne 0) { Fail "電腦版編譯失敗" }
    Write-Host "編譯手機版..."
    & cmd.exe /c "`"$PSScriptRoot\build-android.bat`" 2>&1" | Select-Object -Last 3
    if ($LASTEXITCODE -ne 0) { Fail "手機版編譯失敗" }
}

$exe = Join-Path $PSScriptRoot "bin\RRC.exe"
$apk = Join-Path $PSScriptRoot "bin\flux-android.apk"
$ows = Join-Path $PSScriptRoot "bin\RRC_ows.exe"   # the one-way build (may only be controlled)
foreach ($f in @($exe, $apk, $ows)) { if (-not (Test-Path $f)) { Fail "找不到 $f" } }
if (-not $NoBuild) {
    foreach ($f in @($exe, $apk, $ows)) { if ((Get-Item $f).LastWriteTime -lt $t0) { Fail "$f 不是這次編出來的" } }
}
# The exe carries its version string; make sure it is the one being released.
$exeText = [System.Text.Encoding]::ASCII.GetString([System.IO.File]::ReadAllBytes($exe))
if (-not $exeText.Contains($ver)) { Fail "bin\RRC.exe 裡沒有版本 $ver（先編譯？）" }

# Release assets under the names the updaters look for.
$stage = Join-Path $PSScriptRoot "build\release"
New-Item -ItemType Directory -Force $stage | Out-Null
Copy-Item $exe (Join-Path $stage "RRC.exe") -Force
Copy-Item $apk (Join-Path $stage "RRC-Android.apk") -Force
Copy-Item $ows (Join-Path $stage "RRC_ows.exe") -Force
Copy-Item $apk (Join-Path $PSScriptRoot "dist\RRC-Android.apk") -Force

if (-not $Notes) { $Notes = "RRC $ver" }

Write-Host "提交並推送..."
git add -A
if ($LASTEXITCODE -ne 0) { Fail "git add" }
git diff --cached --quiet
if ($LASTEXITCODE -ne 0) {
    $msg = "${tag}: $Notes`n`nCo-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
    git commit -q -m $msg
    if ($LASTEXITCODE -ne 0) { Fail "git commit" }
}
$branch = git branch --show-current
git push -q origin $branch
if ($LASTEXITCODE -ne 0) { Fail "git push" }

Write-Host "建立 GitHub 發布 $tag..."
$assets = @((Join-Path $stage "RRC.exe"), (Join-Path $stage "RRC-Android.apk"), (Join-Path $stage "RRC_ows.exe"))
# (cmd.exe: Windows PowerShell 5 turns a native command's stderr into a terminating error under "Stop")
& cmd.exe /c "gh release view $tag >nul 2>&1"
if ($LASTEXITCODE -eq 0) {
    gh release upload $tag @assets --clobber
    if ($LASTEXITCODE -ne 0) { Fail "上傳檔案到既有發布" }
} else {
    gh release create $tag @assets --title "RRC $tag" --notes $Notes --target $branch
    if ($LASTEXITCODE -ne 0) { Fail "建立發布" }
}
gh release view $tag --json assets --jq ".assets[].name"
Write-Host "完成：$tag 已發布（電腦版和手機版都能從 GitHub 更新）" -ForegroundColor Green
