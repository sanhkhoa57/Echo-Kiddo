<#
.SYNOPSIS
    Build EC - Echo Kiddo: the installed app (onedir) and the one-file installer.

.DESCRIPTION
    Stage 1  release\EchoKiddo\EchoKiddo.exe  (onedir, asInvoker)
             What gets installed. agent / tray / cleanup start in about a second because
             nothing is unpacked to %TEMP% on every launch (one-file did that for the agent
             AND again for every tray it started).
    Stage 2  release\EchoKiddoSetup.exe       (onefile, --uac-admin)
             Carries stage 1 as payload\EchoKiddo. Windows asks for UAC before it starts,
             so it unpacks once (the old build unpacked, relaunched itself elevated, and
             unpacked a second time).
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

$Release = Join-Path $ProjectRoot "release"
$WorkDir = Join-Path $ProjectRoot "build_tmp"
$AppDist = Join-Path $WorkDir "app_dist"
New-Item -ItemType Directory -Force -Path $Release | Out-Null

$Common = @(
    "--noconfirm", "--clean", "--windowed",
    "--workpath", $WorkDir,
    "--specpath", $WorkDir,
    "--icon", "$ProjectRoot\agent\ui\echo-kiddo.ico",
    "--add-data", "$ProjectRoot\agent\ui\echo-kiddo-tray.png;agent\ui",
    "--collect-data", "customtkinter",
    "--collect-data", "tldextract",
    "--hidden-import", "win32timezone",
    "--hidden-import", "win32ts",
    "--hidden-import", "win32security",
    "--hidden-import", "win32process",
    "--hidden-import", "win32profile",
    "--hidden-import", "win32pipe",
    "--hidden-import", "win32file",
    "--hidden-import", "win32api",
    "--hidden-import", "win32con",
    "--hidden-import", "win32crypt",
    "--hidden-import", "win32serviceutil",
    "--hidden-import", "win32service",
    "--hidden-import", "win32event",
    "--hidden-import", "win32com.client",
    "--hidden-import", "pythoncom",
    "--hidden-import", "servicemanager",
    "--hidden-import", "pystray._win32",
    "--hidden-import", "PIL._tkinter_finder",
    "--hidden-import", "argon2"
)

# PyInstaller logs to stderr; under "Stop" Windows PowerShell 5.1 turns that into a
# terminating error once output is redirected. Judge the run by its exit code instead.
function Invoke-PyInstaller {
    $previous = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try { & $PyInstallerExe @args 2>&1 | ForEach-Object { "$_" } }
    finally { $ErrorActionPreference = $previous }
}

function Remove-BuildDir([string]$Path) {
    if (Test-Path -LiteralPath $Path) {
        $item = Get-Item -LiteralPath $Path
        if (-not $item.FullName.StartsWith((Resolve-Path -LiteralPath $ProjectRoot).Path) -or
            ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw "Unexpected build directory: $Path"
        }
        Remove-Item -LiteralPath $item.FullName -Recurse -Force
    }
}

# ---- Stage 1: installed application (onedir)
Write-Host "[1/2] Building EchoKiddo (onedir)..." -ForegroundColor Cyan
Remove-BuildDir $AppDist
Invoke-PyInstaller @Common --onedir --name "EchoKiddo" --distpath $AppDist "$ProjectRoot\agent\app_launcher.py"
if ($LASTEXITCODE -ne 0) { throw "PyInstaller (EchoKiddo onedir) failed (exit $LASTEXITCODE)." }
$AppDir = Join-Path $AppDist "EchoKiddo"
if (-not (Test-Path (Join-Path $AppDir "EchoKiddo.exe"))) { throw "Stage 1 produced no EchoKiddo.exe" }

# ---- Stage 2: one-file installer carrying the onedir app
Write-Host "[2/2] Building EchoKiddoSetup.exe (onefile, UAC)..." -ForegroundColor Cyan
Invoke-PyInstaller @Common --onefile --uac-admin --name "EchoKiddoSetup" --distpath $Release `
    --add-data "$AppDir;payload\EchoKiddo" `
    "$ProjectRoot\agent\app_launcher.py"
if ($LASTEXITCODE -ne 0) { throw "PyInstaller (EchoKiddoSetup) failed (exit $LASTEXITCODE)." }

Remove-BuildDir $WorkDir

$setup = Get-Item (Join-Path $Release "EchoKiddoSetup.exe")
Write-Host ("Build completed: {0} ({1:N1} MB)" -f $setup.FullName, ($setup.Length / 1MB)) -ForegroundColor Green
