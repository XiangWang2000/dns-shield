#Requires -Version 7.0

[CmdletBinding()]
param(
    [string]$BenchmarkReport = "build/runtime-domain-policy.android-benchmark.json",
    [string]$Serial
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
. (Join-Path $PSScriptRoot "benchmark-android-common.ps1")
$SelectedSerial = Initialize-BenchmarkAndroid -Serial $Serial
$ProductionAsset = Join-Path $Root "app\src\main\assets\public_suffix.bin"
$DeviceReport = "/sdcard/Android/data/io.github.xiangwang2000.dnsshield/files/runtime-domain-policy.android-benchmark.json"
$BenchmarkClass = "io.github.xiangwang2000.dnsshield.blocking.RuntimeDomainPolicyInstrumentedBenchmarkTest"
$TestRunner = "io.github.xiangwang2000.dnsshield.test/androidx.test.runner.AndroidJUnitRunner"

Set-Location $Root
$BenchmarkReportPath = Resolve-BenchmarkPath -Root $Root -Value $BenchmarkReport

if (-not (Test-Path -LiteralPath $ProductionAsset -PathType Leaf)) {
    throw "Packaged production Public Suffix asset is missing: $ProductionAsset"
}

Write-Host "==> Verify packaged production Public Suffix asset"
$verifyArguments = @("--manifest", ".\tools\public_suffix_production.json",
    "--asset", $ProductionAsset)
& python .\tools\verify_public_suffix_asset.py @verifyArguments
if ($LASTEXITCODE -ne 0) {
    throw "Packaged Public Suffix verification failed with exit code $LASTEXITCODE."
}

Invoke-BenchmarkAndroidRun -Serial $SelectedSerial -BenchmarkClass $BenchmarkClass `
    -TestRunner $TestRunner -DeviceReport $DeviceReport `
    -BenchmarkReportPath $BenchmarkReportPath -Label "Runtime domain-policy"

Write-Host "Runtime domain-policy benchmark report: $BenchmarkReportPath"