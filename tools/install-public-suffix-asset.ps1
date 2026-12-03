param(
    [string]$Python = "python",
    [string]$Source = "",
    [string]$Normalized = "build/public-suffix.normalized.dat",
    [string]$Artifact = "build/public-suffix.bin",
    [string]$Destination = "app/src/main/assets/public_suffix.bin"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot

function Resolve-RepoPath([string]$Path) {
    if ([System.IO.Path]::IsPathRooted($Path)) {
        return [System.IO.Path]::GetFullPath($Path)
    }
    return [System.IO.Path]::GetFullPath((Join-Path $repoRoot $Path))
}

$manifest = Join-Path $repoRoot "tools/public_suffix_production.json"
$sourceManifest = Join-Path $repoRoot "tools/public_suffix_source.json"
$fullVerifier = Join-Path $repoRoot "tools/verify_public_suffix_production.py"
$assetVerifier = Join-Path $repoRoot "tools/verify_public_suffix_asset.py"
$prepareProduction = Join-Path $PSScriptRoot "prepare-public-suffix-production.ps1"
$normalizedPath = Resolve-RepoPath $Normalized
$artifactPath = Resolve-RepoPath $Artifact
$destinationPath = Resolve-RepoPath $Destination

foreach ($requiredPath in @(
    $manifest,
    $sourceManifest,
    $fullVerifier,
    $assetVerifier,
    $prepareProduction
)) {
    if (-not (Test-Path -LiteralPath $requiredPath -PathType Leaf)) {
        throw "Required Public Suffix tooling file not found: $requiredPath"
    }
}

if (
    -not (Test-Path -LiteralPath $normalizedPath -PathType Leaf) -or
    -not (Test-Path -LiteralPath $artifactPath -PathType Leaf)
) {
    Write-Host "Production Public Suffix build outputs are missing; rebuilding the pinned artifact..."
    $prepareArguments = @(
        "-NoProfile",
        "-ExecutionPolicy", "Bypass",
        "-File", $prepareProduction,
        "-Python", $Python,
        "-Normalized", $Normalized,
        "-Artifact", $Artifact
    )
    if (-not [string]::IsNullOrWhiteSpace($Source)) {
        $prepareArguments += @("-Source", $Source)
    }
    & powershell @prepareArguments
    if ($LASTEXITCODE -ne 0) {
        throw "Pinned Public Suffix rebuild failed with exit code $LASTEXITCODE"
    }
}

foreach ($requiredOutput in @($normalizedPath, $artifactPath)) {
    if (-not (Test-Path -LiteralPath $requiredOutput -PathType Leaf)) {
        throw "Required Public Suffix build output not found after rebuild: $requiredOutput"
    }
}

Write-Host "Verifying deterministic production Public Suffix outputs..."
& $Python $fullVerifier `
    --manifest $manifest `
    --source-manifest $sourceManifest `
    --normalized $normalizedPath `
    --artifact $artifactPath
if ($LASTEXITCODE -ne 0) {
    throw "Production Public Suffix verification failed with exit code $LASTEXITCODE"
}

$destinationDirectory = Split-Path -Parent $destinationPath
$null = [System.IO.Directory]::CreateDirectory($destinationDirectory)
$temporaryPath = Join-Path $destinationDirectory (
    ".public_suffix.bin.$([System.Guid]::NewGuid().ToString('N')).tmp"
)
$temporaryOwned = $false
$alreadyInstalled = $false

try {
    $temporaryStream = [System.IO.File]::Open(
        $temporaryPath,
        [System.IO.FileMode]::CreateNew,
        [System.IO.FileAccess]::Write,
        [System.IO.FileShare]::None
    )
    $temporaryOwned = $true
    try {
        $artifactStream = [System.IO.File]::OpenRead($artifactPath)
        try {
            $artifactStream.CopyTo($temporaryStream)
        }
        finally {
            $artifactStream.Dispose()
        }
    }
    finally {
        $temporaryStream.Dispose()
    }

    Write-Host "Verifying staged APK asset..."
    & $Python $assetVerifier --manifest $manifest --asset $temporaryPath
    if ($LASTEXITCODE -ne 0) {
        throw "Staged Public Suffix asset verification failed with exit code $LASTEXITCODE"
    }

    if ([System.IO.File]::Exists($destinationPath)) {
        $candidateHash = (Get-FileHash -LiteralPath $temporaryPath -Algorithm SHA256).Hash
        $installedHash = (Get-FileHash -LiteralPath $destinationPath -Algorithm SHA256).Hash
        if ($candidateHash -eq $installedHash) {
            $alreadyInstalled = $true
        }
        else {
            [System.IO.File]::Replace(
                $temporaryPath,
                $destinationPath,
                [System.Management.Automation.Language.NullString]::Value
            )
            $temporaryOwned = $false
        }
    }
    else {
        [System.IO.File]::Move($temporaryPath, $destinationPath)
        $temporaryOwned = $false
    }
}
finally {
    if ($temporaryOwned -and [System.IO.File]::Exists($temporaryPath)) {
        [System.IO.File]::Delete($temporaryPath)
    }
}

if ($alreadyInstalled) {
    Write-Host "Verified identical Public Suffix asset already installed: $destinationPath"
}
else {
    Write-Host "Installed verified Public Suffix asset: $destinationPath"
}
