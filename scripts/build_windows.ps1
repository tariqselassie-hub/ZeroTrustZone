# Builds the current ZTZ standalone executables from source.
#
# Usage:
#   .\scripts\build_windows.ps1
#   .\scripts\build_windows.ps1 -Output C:\builds\ztz.exe
#   .\scripts\build_windows.ps1 -SkipStandalone
#
# Requires Nuitka in the active Python environment (e.g. pip install nuitka).
# The onefile output replaces the repository's ztz.exe; the standalone output
# (ztz.exe plus DLLs/pyd files) is written to cli.dist.

param(
    [string]$Output,
    [switch]$SkipStandalone
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$Python = if ($env:PYTHON_BIN) { $env:PYTHON_BIN } else { "python" }
$Main = Join-Path $Root "ztz\__main__.py"

if (-not (Test-Path $Main)) {
    throw "Main entry point not found: $Main"
}

& $Python -m nuitka --version
if ($LASTEXITCODE -ne 0) {
    throw "Nuitka is not available for $Python. Install it with: python -m pip install nuitka"
}

$tmp = Join-Path $env:TEMP ("ztz-build-{0}" -f $PID)
New-Item -ItemType Directory -Force $tmp | Out-Null

try {
    Write-Host "[1/2] Building onefile ztz.exe ..." -ForegroundColor Cyan
    & $Python -m nuitka --onefile `
        --output-dir=$tmp `
        --output-filename=ztz.exe `
        --no-deployment-flag=self-execution `
        --assume-yes-for-downloads `
        $Main
    if ($LASTEXITCODE -ne 0) { throw "Onefile build failed (exit $LASTEXITCODE)." }

    if (-not $Output) { $Output = Join-Path $Root "ztz.exe" }
    Copy-Item (Join-Path $tmp "ztz.exe") $Output -Force
    Write-Host "[+] Onefile: $Output" -ForegroundColor Green

    if (-not $SkipStandalone) {
        Write-Host "[2/2] Building standalone cli.dist ..." -ForegroundColor Cyan
        $dist = Join-Path $Root "cli.dist"
        if (Test-Path $dist) { Remove-Item $dist -Recurse -Force }
        & $Python -m nuitka --standalone `
            --output-dir=$dist `
            --output-filename=ztz.exe `
            --no-deployment-flag=self-execution `
            --assume-yes-for-downloads `
            $Main
        if ($LASTEXITCODE -ne 0) { throw "Standalone build failed (exit $LASTEXITCODE)." }
        # Nuitka nests the standalone payload under <name>.dist; flatten it so
        # cli.dist/ztz.exe and its DLLs sit together for distribution.
        $built = Get-ChildItem $dist -Recurse -Filter ztz.exe | Select-Object -First 1
        if (-not $built) { throw "Standalone build did not produce ztz.exe under $dist." }
        $builtDir = Split-Path $built.FullName
        Copy-Item (Join-Path $builtDir "*") $dist -Recurse -Force
        Remove-Item $builtDir -Recurse -Force
        # Nuitka drops its object/build folder inside cli.dist; it is not shipped.
        Remove-Item (Join-Path $dist "__main__.build") -Recurse -Force -ErrorAction SilentlyContinue
        Write-Host "[+] Standalone: $dist\ztz.exe" -ForegroundColor Green
    }
}
finally {
    Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
}
