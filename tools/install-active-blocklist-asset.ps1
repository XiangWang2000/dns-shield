#Requires -Version 7.0

param(
    [string]$Artifact = "build/active.bin"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
$artifactPath = [System.IO.Path]::GetFullPath((Join-Path $repoRoot $Artifact))
$assetPath = Join-Path $repoRoot "app/src/main/assets/active.bin"
$manifestPath = Join-Path $repoRoot "tools/active_blocklist_production.json"
$sourceManifestPath = Join-Path $repoRoot "tools/active_blocklist_source.json"
$verifyScript = Join-Path $repoRoot "tools/verify_active_blocklist_asset.py"

$assetDirectory = Split-Path -Parent $assetPath
$tempPath = Join-Path $assetDirectory (".active.bin.$([System.Guid]::NewGuid().ToString('N')).tmp")
$tempOwned = $false

try {
    $tempStream = [System.IO.File]::Open(
        $tempPath,
        [System.IO.FileMode]::CreateNew,
        [System.IO.FileAccess]::Write,
        [System.IO.FileShare]::None
    )
    $tempOwned = $true
    try {
        $artifactStream = [System.IO.File]::OpenRead($artifactPath)
        try {
            $artifactStream.CopyTo($tempStream)
        }
        finally {
            $artifactStream.Dispose()
        }
    }
    finally {
        $tempStream.Dispose()
    }

    & python $verifyScript --manifest $manifestPath --source-manifest $sourceManifestPath --asset $tempPath
    if ($LASTEXITCODE -ne 0) {
        throw "Staged active.bin verification failed with exit code $LASTEXITCODE"
    }

    if ([System.IO.File]::Exists($assetPath)) {
        [System.IO.File]::Replace($tempPath, $assetPath, [System.Management.Automation.Language.NullString]::Value)
    }
    else {
        [System.IO.File]::Move($tempPath, $assetPath)
    }
    $tempOwned = $false
}
finally {
    if ($tempOwned -and [System.IO.File]::Exists($tempPath)) {
        [System.IO.File]::Delete($tempPath)
    }
}

Write-Host "Installed verified production blocklist asset: $assetPath"
