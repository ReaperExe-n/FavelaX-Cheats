param(
    [string]$Target = "\\windows-test-box\C$\Temp"
)
$ErrorActionPreference = 'Stop'

$src    = Join-Path $PSScriptRoot "..\build\controller.exe"
$dstDir = $Target
$dst    = Join-Path $dstDir "controller.exe"

if (-not (Test-Path $src)) {
    Write-Error "build first: $src missing"
}

Copy-Item $src $dst -Force
Write-Host "[*] deployed to $dst"
