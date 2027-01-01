[CmdletBinding()]
param(
    [string]$Version = ''
)

$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot

if (-not $Version) {
    $cargoToml = Get-Content -Raw (Join-Path $repoRoot 'src\aegis-core\Cargo.toml')
    if ($cargoToml -notmatch '(?m)^version\s*=\s*"([^"]+)"') {
        throw 'Could not read the version from src\aegis-core\Cargo.toml'
    }
    $Version = $Matches[1]
}

$csproj = Get-Content -Raw (Join-Path $repoRoot 'src\AegisAV.App\AegisAV.App.csproj')
if ($csproj -notmatch '<Version>([^<]+)</Version>') {
    throw 'Could not read <Version> from src\AegisAV.App\AegisAV.App.csproj'
}
if ($Matches[1] -ne $Version) {
    throw "Version mismatch: Cargo.toml has $Version but AegisAV.App.csproj has $($Matches[1])"
}

& (Join-Path $PSScriptRoot 'build.ps1') -Configuration Release
if ($LASTEXITCODE -ne 0) {
    throw "Release build failed with exit code $LASTEXITCODE"
}

$appExe = Get-ChildItem -Path (Join-Path $repoRoot 'src\AegisAV.App\bin\x64\Release') -Filter 'AegisAV.App.exe' -Recurse |
    Sort-Object LastWriteTime -Descending |
    Select-Object -First 1
if (-not $appExe) {
    throw 'AegisAV.App.exe was not produced by the Release build.'
}
$appDir = $appExe.DirectoryName
if (-not (Test-Path (Join-Path $appDir 'core\aegis-core.exe'))) {
    throw 'core\aegis-core.exe is missing from the Release output.'
}

$artifactsDir = Join-Path $repoRoot 'artifacts'
New-Item -ItemType Directory -Force -Path $artifactsDir | Out-Null
$packageName = "AegisAV-$Version-win-x64"
$stageDir = Join-Path $artifactsDir $packageName
if (Test-Path $stageDir) {
    Remove-Item -Recurse -Force $stageDir
}
New-Item -ItemType Directory -Force -Path $stageDir | Out-Null

Get-ChildItem -Path $appDir -Recurse -File | Where-Object {
    $_.Extension -notin @('.pdb') -and $_.Name -notlike '*.log' -and $_.Name -notlike '*.db*'
} | ForEach-Object {
    $relative = $_.FullName.Substring($appDir.Length).TrimStart('\')
    $destination = Join-Path $stageDir $relative
    $parent = Split-Path -Parent $destination
    if (-not (Test-Path $parent)) {
        New-Item -ItemType Directory -Force -Path $parent | Out-Null
    }
    Copy-Item $_.FullName $destination -Force
}

foreach ($doc in @('README.md', 'LICENSE', 'CHANGELOG.md', 'THIRD-PARTY-NOTICES.md')) {
    $source = Join-Path $repoRoot $doc
    if (Test-Path $source) {
        Copy-Item $source (Join-Path $stageDir $doc) -Force
    }
}

$reportsDir = Join-Path $stageDir 'docs'
New-Item -ItemType Directory -Force -Path $reportsDir | Out-Null
Copy-Item (Join-Path $repoRoot 'docs\SECURITY.md') (Join-Path $reportsDir 'SECURITY.md') -Force

$zipPath = Join-Path $artifactsDir "$packageName.zip"
if (Test-Path $zipPath) {
    Remove-Item -Force $zipPath
}
Add-Type -AssemblyName System.IO.Compression.FileSystem
[System.IO.Compression.ZipFile]::CreateFromDirectory(
    $stageDir,
    $zipPath,
    [System.IO.Compression.CompressionLevel]::Optimal,
    $true)

$sha = [System.Security.Cryptography.SHA256]::Create()
$stream = [System.IO.File]::OpenRead($zipPath)
try {
    $hashBytes = $sha.ComputeHash($stream)
}
finally {
    $stream.Dispose()
    $sha.Dispose()
}
$hash = ([System.BitConverter]::ToString($hashBytes) -replace '-', '').ToLowerInvariant()
$hashFile = "$zipPath.sha256"
"$hash  $(Split-Path -Leaf $zipPath)" | Set-Content -Path $hashFile -Encoding ASCII

$zipInfo = Get-Item $zipPath
$fileCount = (Get-ChildItem -Path $stageDir -Recurse -File).Count
Write-Host ("Release package: {0} ({1:N1} MB, {2} files)" -f $zipPath, ($zipInfo.Length / 1MB), $fileCount)
Write-Host ("SHA256: {0}" -f $hash)
