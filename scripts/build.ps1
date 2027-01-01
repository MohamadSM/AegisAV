[CmdletBinding()]
param(
    [ValidateSet('Debug', 'Release')]
    [string]$Configuration = 'Debug'
)

$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
$toolchainBin = Join-Path $env:USERPROFILE '.rustup\toolchains\stable-x86_64-pc-windows-gnu\bin'
if (Test-Path (Join-Path $toolchainBin 'cargo.exe')) {
    # Development machine uses the GNU toolchain with rust-lld (see .cargo/config.toml).
    $env:Path = "$toolchainBin;$env:Path"
}
elseif (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
    throw "cargo was not found: install Rust (rustup) or the GNU toolchain at $toolchainBin"
}

$env:CARGO_INCREMENTAL = '0'

Push-Location $repoRoot
try {
    $cargoArgs = @('build', '--manifest-path', (Join-Path $repoRoot 'src\aegis-core\Cargo.toml'))
    if ($Configuration -eq 'Release') {
        $cargoArgs += '--release'
    }
    & cargo @cargoArgs
    if ($LASTEXITCODE -ne 0) {
        throw "cargo build failed with exit code $LASTEXITCODE"
    }

    & dotnet build (Join-Path $repoRoot 'src\AegisAV.App\AegisAV.App.csproj') -c $Configuration -p:Platform=x64 --nologo
    if ($LASTEXITCODE -ne 0) {
        throw "dotnet build failed with exit code $LASTEXITCODE"
    }

    $profile = if ($Configuration -eq 'Release') { 'release' } else { 'debug' }
    $coreExe = Join-Path $repoRoot "src\aegis-core\target\$profile\aegis-core.exe"
    if (-not (Test-Path $coreExe)) {
        throw "Core executable not found at $coreExe"
    }

    $appExe = Get-ChildItem -Path (Join-Path $repoRoot "src\AegisAV.App\bin\x64\$Configuration") -Filter 'AegisAV.App.exe' -Recurse |
        Sort-Object LastWriteTime -Descending |
        Select-Object -First 1
    if (-not $appExe) {
        throw 'AegisAV.App.exe was not produced by the build.'
    }

    $coreOutDir = Join-Path $appExe.DirectoryName 'core'
    New-Item -ItemType Directory -Force -Path $coreOutDir | Out-Null
    Copy-Item $coreExe (Join-Path $coreOutDir 'aegis-core.exe') -Force
    Write-Host "Built: $($appExe.FullName)"
}
finally {
    Pop-Location
}
