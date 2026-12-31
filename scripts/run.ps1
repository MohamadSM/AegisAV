$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
$appExe = Get-ChildItem -Path (Join-Path $repoRoot 'src\AegisAV.App\bin\x64') -Filter 'AegisAV.App.exe' -Recurse -ErrorAction SilentlyContinue |
    Sort-Object LastWriteTime -Descending |
    Select-Object -First 1
if (-not $appExe) {
    throw 'AegisAV.App.exe not found. Run scripts\build.ps1 first.'
}

Start-Process -FilePath $appExe.FullName -WorkingDirectory $appExe.DirectoryName
