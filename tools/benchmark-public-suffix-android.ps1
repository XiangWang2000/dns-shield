#Requires -Version 7.0

[CmdletBinding()]
param(
    [string]$Normalized = "build/public-suffix.normalized.dat",
    [string]$Artifact = "build/public-suffix.bin",
    [string]$ValidationReport = "build/public-suffix.android-validation.json",
    [string]$BenchmarkReport = "build/public-suffix.android-benchmark.json",
    [string]$Serial
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
. (Join-Path $PSScriptRoot "benchmark-android-common.ps1")
$SelectedSerial = Initialize-BenchmarkAndroid -Serial $Serial
$AssetName = "public_suffix.bin"
$GeneratedAssetDirectory = Join-Path $Root "app/build/generated/publicSuffixAndroidTestAssets"
$DeviceReport = "/sdcard/Android/data/io.github.xiangwang2000.dnsshield/files/public-suffix.android-benchmark.json"
$BenchmarkClass = "io.github.xiangwang2000.dnsshield.blocking.ProductionPublicSuffixInstrumentedBenchmarkTest"
$TestRunner = "io.github.xiangwang2000.dnsshield.test/androidx.test.runner.AndroidJUnitRunner"

Set-Location $Root
$NormalizedPath = Resolve-BenchmarkPath -Root $Root -Value $Normalized
$ArtifactPath = Resolve-BenchmarkPath -Root $Root -Value $Artifact
$ValidationReportPath = Resolve-BenchmarkPath -Root $Root -Value $ValidationReport
$BenchmarkReportPath = Resolve-BenchmarkPath -Root $Root -Value $BenchmarkReport

if (-not (Test-Path -LiteralPath $NormalizedPath -PathType Leaf)) {
    throw "Normalized Public Suffix source not found: $NormalizedPath"
}
if (-not (Test-Path -LiteralPath $ArtifactPath -PathType Leaf)) {
    throw "Public Suffix artifact not found: $ArtifactPath"
}

Write-Host "==> Verify production Public Suffix outputs"
$verifyArguments = @("--manifest", "tools/public_suffix_production.json",
    "--source-manifest", "tools/public_suffix_source.json", "--normalized", $NormalizedPath,
    "--artifact", $ArtifactPath, "--report-output", $ValidationReportPath)
& python tools/verify_public_suffix_production.py @verifyArguments
if ($LASTEXITCODE -ne 0) {
    throw "Public Suffix production verification failed with exit code $LASTEXITCODE."
}

Write-Host "==> Prepare generated androidTest asset"
New-Item -ItemType Directory -Force -Path $GeneratedAssetDirectory | Out-Null
Copy-Item -LiteralPath $ArtifactPath -Destination (Join-Path $GeneratedAssetDirectory $AssetName) -Force

Invoke-BenchmarkAndroidRun -Serial $SelectedSerial -BenchmarkClass $BenchmarkClass `
    -TestRunner $TestRunner -DeviceReport $DeviceReport `
    -BenchmarkReportPath $BenchmarkReportPath -Label "Public Suffix"

Write-Host "Validation report: $ValidationReportPath"
Write-Host "Android benchmark report: $BenchmarkReportPath"