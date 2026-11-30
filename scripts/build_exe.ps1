<#
.SYNOPSIS
    Build EC - Echo Kiddo standalone Windows installer & agent executable (EchoKiddoSetup.exe).
#>
$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$ProjectRoot = Split-Path -Parent $ScriptDir
Set-Location $ProjectRoot

$PyInstallerExe = Join-Path $ProjectRoot ".venv\Scripts\pyinstaller.exe"
if (-not (Test-Path $PyInstallerExe)) {
    $ParentPyInstaller = Join-Path (Split-Path -Parent $ProjectRoot) ".venv\Scripts\pyinstaller.exe"
    if (Test-Path $ParentPyInstaller) {
        $PyInstallerExe = $ParentPyInstaller
    }
}
if (-not (Test-Path $PyInstallerExe)) {
    Write-Host "[!] PyInstaller not found in .venv. Run: .\.venv\Scripts\python.exe -m pip install pyinstaller" -ForegroundColor Red
    exit 1
}

New-Item -ItemType Directory -Force -Path "$ProjectRoot\release" | Out-Null

& $PyInstallerExe `
    --noconfirm `
    --clean `
    --onefile `
    --windowed `
    --name "EchoKiddoSetup" `
    --distpath "$ProjectRoot\release" `
    --workpath "$ProjectRoot\build_tmp" `
    --specpath "$ProjectRoot\build_tmp" `
    --add-data "$ProjectRoot\agent\ui\echo-kiddo-tray.png;agent\ui" `
    --collect-data customtkinter `
    --collect-data tldextract `
    --hidden-import win32timezone `
    --hidden-import win32ts `
    --hidden-import win32security `
    --hidden-import win32process `
    --hidden-import win32profile `
    --hidden-import win32pipe `
    --hidden-import win32file `
    --hidden-import win32api `
    --hidden-import win32con `
    --hidden-import win32crypt `
    --hidden-import win32serviceutil `
    --hidden-import win32service `
    --hidden-import win32event `
    --hidden-import servicemanager `
    --hidden-import pystray._win32 `
    --hidden-import PIL._tkinter_finder `
    --hidden-import argon2 `
    "$ProjectRoot\agent\app_launcher.py"

if ($LASTEXITCODE -ne 0) {
    throw "PyInstaller failed (exit $LASTEXITCODE)."
}
if (Test-Path "$ProjectRoot\build_tmp") {
    $workDir = Get-Item -LiteralPath "$ProjectRoot\build_tmp"
    if ($workDir.Parent.FullName -ne (Resolve-Path -LiteralPath $ProjectRoot).Path -or
        ($workDir.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw "Unexpected build directory: $workDir"
    }
    Remove-Item -LiteralPath $workDir.FullName -Recurse -Force
}

Write-Host "Build completed: $ProjectRoot\release\EchoKiddoSetup.exe" -ForegroundColor Green
