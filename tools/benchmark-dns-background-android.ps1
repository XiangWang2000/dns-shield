#Requires -Version 7.0

[CmdletBinding()]
param(
    [string]$BenchmarkReport = "build/dns-background-cost.android-benchmark.json",
    [string]$Serial
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
. (Join-Path $PSScriptRoot "benchmark-android-common.ps1")
$SelectedSerial = Initialize-BenchmarkAndroid -Serial $Serial
$BenchmarkReportPath = Resolve-BenchmarkPath -Root $Root -Value $BenchmarkReport
$Package = "io.github.xiangwang2000.dnsshield"

Push-Location $Root
try {
    Invoke-BenchmarkAndroidRun -Serial $SelectedSerial `
        -BenchmarkClass "$Package.service.DnsBackgroundCostInstrumentedBenchmarkTest" `
        -TestRunner "$Package.test/androidx.test.runner.AndroidJUnitRunner" `
        -DeviceReport "/sdcard/Android/data/$Package/files/dns-background-cost.android-benchmark.json" `
        -BenchmarkReportPath $BenchmarkReportPath -Label "DNS background cost"
} finally {
    Pop-Location
}
Write-Host "DNS background cost benchmark report: $BenchmarkReportPath"
