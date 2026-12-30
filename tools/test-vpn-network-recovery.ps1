#Requires -Version 7.0

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet("Build", "Install", "Run", "Uninstall")]
    [string]$Action,
    [string]$Serial
)

$ErrorActionPreference = "Stop"

. (Join-Path $PSScriptRoot "vpn-device.ps1") -Suite vpn-network-recovery
if ($Action -ne "Run") {
    Invoke-VpnPackageAction -Action $Action -Serial $Serial
    return
}

$Adb = (Get-Command adb -ErrorAction Stop).Source
$device = Get-VpnTestDevice -Serial $Serial
$TestClass = "io.github.xiangwang2000.dnsshield.service.VpnLifecycleInstrumentedTest"
Write-Host "The ordered test first verifies an unapproved .vpnnetworkrecoverytest VPN start, then may show Android VPN consent."
Write-Host "Approve the .vpnnetworkrecoverytest request. In the final test, start VPN in a different package to revoke .vpnnetworkrecoverytest."
Write-Host "The installed production DNS Shield app can be used as that second package; stop its VPN after the suite."
$output = & $Adb -s $device shell am instrument -w -r -e class $TestClass $component 2>&1
$testExitCode = $LASTEXITCODE
$output | ForEach-Object { Write-Host $_ }
if ($testExitCode -ne 0 -or -not (Test-InstrumentationPassed -Lines $output -ExpectedCount 4)) {
    throw "VPN network recovery expected four passing tests. adb exit code: $testExitCode."
}
