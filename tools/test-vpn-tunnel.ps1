#Requires -Version 7.0

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet("Build", "Install", "Run", "Uninstall")]
    [string]$Action,
    [string]$Serial,
    [switch]$RegressionTests,
    [switch]$ManualNetworkHandoff,
    [switch]$CheckDelayedResponseFence,
    [string]$BenchmarkLabel = "unlabeled"
)

$ErrorActionPreference = "Stop"
if ($RegressionTests -and ($Action -ne "Run" -or $ManualNetworkHandoff -or $CheckDelayedResponseFence)) {
    throw "-RegressionTests is for -Action Run without network handoff options."
}
if ($CheckDelayedResponseFence -and -not $ManualNetworkHandoff) {
    throw "-CheckDelayedResponseFence requires -ManualNetworkHandoff."
}

. (Join-Path $PSScriptRoot "vpn-device.ps1") -Suite vpn-tunnel
if ($Action -ne "Run") {
    Invoke-VpnPackageAction -Action $Action -Serial $Serial
    return
}

$Adb = (Get-Command adb -ErrorAction Stop).Source
$device = Get-VpnTestDevice -Serial $Serial
$TestClass = "io.github.xiangwang2000.dnsshield.service.VpnTunnelEndToEndInstrumentedBenchmarkTest"

function Get-VpnTunnelReports {
    param([string]$Device, [string]$Package)
    $output = & $Adb -s $Device shell "run-as $Package sh -c 'ls -1t files/vpn-tunnel-e2e-*.json 2>/dev/null'" 2>$null
    if ($LASTEXITCODE -ne 0) {
        return @()
    }
    return @($output | ForEach-Object { $_.Trim() } | Where-Object { $_ })
}

if ($RegressionTests) {
    Write-Host "VPN tunnel regressions: approve .vpntunneltest VPN consent if shown."
    $regressionClasses = "io.github.xiangwang2000.dnsshield.service.VpnTunnelRegressionInstrumentedTest"
    $testOutput = Invoke-Adb $device @("shell", "am", "instrument", "-w", "-r", "-e", "class", $regressionClasses, $component)
    $testOutput | ForEach-Object { Write-Host $_ }
    if (-not (Test-InstrumentationPassed -Lines $testOutput -ExpectedCount 7)) {
        throw "VPN tunnel regressions did not report seven passing tests."
    }
    return
}

$reportDirectory = Join-Path $Root "captures\vpn-tunnel"
New-Item -ItemType Directory -Path $reportDirectory -Force | Out-Null
$before = @(Get-VpnTunnelReports $device $TestPackage)
$previousReports = @($before | ForEach-Object { [IO.Path]::GetFileName($_) })
$method = if ($CheckDelayedResponseFence) { "networkHandoffRejectsDelayedOldResponseThroughTun" } elseif ($ManualNetworkHandoff) { "networkHandoffInvalidatesCachedAnswerThroughTun" } else { "clientDnsTraversesTunPolicyCacheCoalescingAndFakeUpstream" }
if ($ManualNetworkHandoff) {
    Write-Host "Manual handoff case: approve .vpntunneltest VPN consent if shown, keep USB connected, and observe VPN_TUNNEL_NETWORK_SWITCH_REQUIRED in logcat before switching Wi-Fi. Runner stdout may be buffered."
} else {
    Write-Host "Automatic benchmark: approve .vpntunneltest VPN consent if shown; no network switch is requested."
}
$sourceRevision = (& git -C $Root rev-parse HEAD).Trim()
if ($LASTEXITCODE -ne 0) { throw "Could not record source revision." }
$sourceChanges = & git -C $Root status --porcelain --untracked-files=normal
if ($LASTEXITCODE -ne 0) { throw "Could not determine source changes." }
if ($sourceChanges) { $sourceRevision += "+dirty" }
$testOutput = & $Adb -s $device shell am instrument -w -r -e class "$TestClass#$method" -e vpn_tunnel_label $BenchmarkLabel -e vpn_tunnel_source_revision $sourceRevision $component 2>&1
$testExitCode = $LASTEXITCODE
$testOutput | ForEach-Object { Write-Host $_ }
$instrumentationFailed = ($testExitCode -ne 0) -or -not (Test-InstrumentationPassed -Lines $testOutput -ExpectedCount 1)
if ($instrumentationFailed) {
    Write-Host "VPN tunnel instrumentation failed; keeping both packages installed to retrieve its report."
}

$after = @(Get-VpnTunnelReports $device $TestPackage)
$newReport = $after | Where-Object {
    $previousReports -notcontains [IO.Path]::GetFileName($_)
} | Select-Object -First 1
if (-not $newReport) {
    if ($testExitCode -ne 0) {
        throw "VPN tunnel instrumentation failed with exit code $testExitCode and produced no report."
    }
    throw "VPN tunnel instrumentation completed without producing a fresh report."
}
$reportFileName = [IO.Path]::GetFileName($newReport)
$encodedReport = & $Adb -s $device shell "run-as $TestPackage base64 $newReport" 2>$null
if ($LASTEXITCODE -ne 0) {
    throw "Could not read the private VPN tunnel report from $TestPackage."
}
try {
    $reportBytes = [Convert]::FromBase64String(($encodedReport -join "").Trim())
}
catch {
    throw "The VPN tunnel report could not be decoded from the app's private files."
}
$localReport = Join-Path $reportDirectory $reportFileName
[IO.File]::WriteAllBytes($localReport, $reportBytes)
if (-not (Test-Path -LiteralPath $localReport -PathType Leaf) -or (Get-Item -LiteralPath $localReport).Length -eq 0) {
    throw "The VPN tunnel report was not saved locally: $localReport"
}
Write-Host "Saved VPN tunnel report: $localReport"
if ($instrumentationFailed) {
    throw "VPN tunnel instrumentation failed; report saved at $localReport."
}
