#Requires -Version 7.0

# Run the prebuilt isolated APKs on a dedicated emulator. Never grant VPN access to the production app.
[CmdletBinding(DefaultParameterSetName = "Regression")]
param(
    [Parameter(Mandatory = $true)][ValidatePattern('^emulator-[0-9]+$')][string]$Serial,
    [Parameter(ParameterSetName = "Regression")][switch]$IncludeTunnel,
    [Parameter(ParameterSetName = "Lifecycle")][switch]$LifecycleOnly
)

$ErrorActionPreference = "Stop"
$Adb = (Get-Command adb -ErrorAction Stop).Source
function Invoke-RegressionSuite {
    param([string]$SuiteName, [string[]]$Tests, [int]$ExpectedCount)
    . (Join-Path $PSScriptRoot "vpn-device.ps1") -Suite $SuiteName
    $device = Resolve-AndroidDevice -Adb $Adb -Serial $Serial
    $sdk = Invoke-Adb $device @("shell", "getprop", "ro.build.version.sdk")
    if ($SuiteName -eq "vpn-lifecycle") {
        if ([int]$sdk -lt 33) { throw "Lifecycle tests require a dedicated API 33+ emulator." }
    } elseif ([int]$sdk -ne 35) { throw "Background diagnostics require a dedicated API 35 emulator." }
    $apk = Get-VpnTestApk
    $testApk = Get-VpnTestApk -Instrumentation
    Invoke-Adb $device @("install", "-r", "-t", $apk)
    Invoke-Adb $device @("install", "-r", "-t", $testApk)

    function Invoke-RegressionGroup {
        param([string[]]$Classes, [int]$Count, [string]$Report)
        $lines = & $Adb -s $device shell am instrument -w -r -e class ($Classes -join ",") $component
        $rc = $LASTEXITCODE
        $dir = Join-Path $Root "app/build/outputs/androidTest-results/connected/$BuildType"
        New-Item -Path $dir -ItemType Directory -Force | Out-Null
        $lines | Set-Content (Join-Path $dir $Report) -Encoding UTF8
        if ($rc -ne 0 -or !(Test-InstrumentationPassed -Lines $lines -ExpectedCount $Count)) {
            $lines | Select-Object -Last 30 | Write-Host
            throw "Expected $Count passing tests in $SuiteName."
        }
        Write-Host "$SuiteName passed ($Count tests)"
    }

    if ($SuiteName -eq "vpn-lifecycle") {
        # A previous run on this emulator may already have granted consent.
        Invoke-Adb $device @("shell", "cmd", "appops", "set", "--user", "current", $TestPackage, "ACTIVATE_VPN", "ignore")
        Invoke-RegressionGroup @(
            "$ProductionPackage.service.VpnFailedStartRecoveryInstrumentedTest",
            "$ProductionPackage.service.VpnUserIntentInstrumentedTest",
            "$ProductionPackage.viewmodel.ResolverCommandViewModelFailureInstrumentedTest"
        ) 7 "unapproved.txt"
    }
    Invoke-Adb $device @("shell", "cmd", "appops", "set", "--user", "current", $TestPackage, "ACTIVATE_VPN", "allow")
    Invoke-Adb $device @("shell", "pm", "grant", $TestPackage, "android.permission.POST_NOTIFICATIONS")
    if ($SuiteName -eq 'vpn-network-recovery' -and $env:GITHUB_ACTIONS -eq 'true') {
        Restore-CiLauncher $device
    }
    $classes = $Tests | ForEach-Object { "$ProductionPackage.service.$_" }
    Invoke-RegressionGroup $classes $ExpectedCount "regressions.txt"
}

. (Join-Path $PSScriptRoot "android-device.ps1")
Invoke-WithEmulatorAwake {
    if ($LifecycleOnly) {
        Invoke-RegressionSuite "vpn-lifecycle" @("VpnServiceIntentRecoveryInstrumentedTest") 6
        return
    }

    if ($IncludeTunnel) {
        Invoke-RegressionSuite "vpn-tunnel" @("VpnTunnelRegressionInstrumentedTest") 7
    }
    Invoke-RegressionSuite "upstream-dns" @(
        "BackgroundDiagnosticsInstrumentedTest",
        "DohFailureBackoffTunInstrumentedTest",
        "DohLoopbackInstrumentedBenchmarkTest",
        "DnsUpstreamTcpTunInstrumentedTest",
        "ResolverSelectionTunInstrumentedTest",
        "UdpPrimaryFailoverInstrumentedTest"
    ) 16
    Invoke-RegressionSuite "vpn-network-recovery" @(
        "DnsResponseCacheEvictionInstrumentedTest",
        "DnsTcpTunInstrumentedTest",
        "VpnTunnelIoInstrumentedTest",
        "DnsDiagnosticsInstrumentedTest",
        "VpnLifecycleInstrumentedTest#test03RepeatedRestartsAndStopsReturnToStableStates"
    ) 10
}
