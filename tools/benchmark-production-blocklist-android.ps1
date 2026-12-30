#Requires -Version 7.0

[CmdletBinding()]
param(
    [string]$BenchmarkReport = "build/production-blocklist.android-benchmark.json",
    [string]$Serial
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
. (Join-Path $PSScriptRoot "benchmark-android-common.ps1")
$SelectedSerial = Initialize-BenchmarkAndroid -Serial $Serial
$ProductionAsset = Join-Path $Root "app\src\main\assets\active.bin"
$DeviceReport = "/sdcard/Android/data/io.github.xiangwang2000.dnsshield/files/production-blocklist.android-benchmark.json"
$BenchmarkClass = "io.github.xiangwang2000.dnsshield.blocking.ProductionBlocklistInstrumentedBenchmarkTest"
$TestRunner = "io.github.xiangwang2000.dnsshield.test/androidx.test.runner.AndroidJUnitRunner"

Set-Location $Root
$BenchmarkReportPath = Resolve-BenchmarkPath -Root $Root -Value $BenchmarkReport

$verifyArguments = @("--manifest", ".\tools\active_blocklist_production.json",
    "--source-manifest", ".\tools\active_blocklist_source.json",
    "--asset", $ProductionAsset)
& python .\tools\verify_active_blocklist_asset.py @verifyArguments
if ($LASTEXITCODE -ne 0) {
    throw "Packaged production blocklist verification failed with exit code $LASTEXITCODE."
}

Invoke-BenchmarkAndroidRun -Serial $SelectedSerial -BenchmarkClass $BenchmarkClass `
    -TestRunner $TestRunner -DeviceReport $DeviceReport `
    -BenchmarkReportPath $BenchmarkReportPath -Label "Production blocklist"

Write-Host "Production blocklist benchmark report: $BenchmarkReportPath"