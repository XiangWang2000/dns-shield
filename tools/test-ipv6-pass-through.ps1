#Requires -Version 7.0

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Serial,
    [Parameter(Mandatory = $true)]
    [ValidateSet("PublicIPv4", "PublicDualStack", "LabIPv6Only", "LabIPv6OnlyNoClat", "LabDualStack")]
    [string]$Profile,
    [string]$DnsV6,
    [string]$UnavailableV6,
    [string]$DohBootstrapV6,
    [string]$SynthesizedV6,
    [string]$ReportDirectory,
    [switch]$GrantVpn
)

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "vpn-device.ps1") -Suite ipv6-pass-through

if ($GrantVpn -and $Serial -notmatch '^emulator-[0-9]+$') {
    throw "Automatic VPN consent is only supported on a dedicated emulator."
}
$addresses = [ordered]@{
    lab_dns_v6 = $DnsV6
    lab_unavailable_v6 = $UnavailableV6
    lab_doh_bootstrap_v6 = $DohBootstrapV6
    lab_synthesized_v6 = $SynthesizedV6
}
$labProfiles = @{
    LabIPv6Only = "ipv6-only"
    LabIPv6OnlyNoClat = "ipv6-only-no-clat"
    LabDualStack = "dual-stack"
}
$extra = @()
if ($labProfiles.ContainsKey($Profile)) {
    $test = "$ProductionPackage.service.Ipv6ControlledNetworkInstrumentedTest"
    $count = 2
    $extra += @("-e", "lab_profile", $labProfiles[$Profile])
    foreach ($key in $addresses.Keys) {
        $value = $addresses[$key]
        $ip = $null
        if ($value -notmatch '\A[0-9a-fA-F:.]+\z' -or ![ipaddress]::TryParse($value, [ref]$ip) -or
                $ip.AddressFamily -ne "InterNetworkV6" -or $ip.IsIPv4MappedToIPv6) {
            throw "Provide an IPv6 literal for $key before running the controlled network tests."
        }
        $extra += @("-e", $key, $ip.ToString())
    }
    if ([ipaddress]$UnavailableV6 -in @([ipaddress]$DnsV6, [ipaddress]$DohBootstrapV6)) {
        throw "The unavailable primary must differ from both backup addresses."
    }
} else {
    if ($DnsV6 -or $UnavailableV6 -or $DohBootstrapV6 -or $SynthesizedV6) {
        throw "Lab addresses require a Lab profile."
    }
    $method = if ($Profile -eq "PublicIPv4") { "ipv4OnlyVpnOffOnOff" } else { "dualStackVpnOffOnOff" }
    $test = "$ProductionPackage.service.Ipv6VpnPassThroughInstrumentedTest#$method"
    $count = 1
}

$apk = Get-VpnTestApk
$testApk = Get-VpnTestApk -Instrumentation
$Adb = (Get-Command adb -ErrorAction Stop).Source
$device = Resolve-AndroidDevice -Adb $Adb -Serial $Serial
Invoke-Adb $device @("install", "-r", "-t", $apk)
Invoke-Adb $device @("install", "-r", "-t", $testApk)
if ($GrantVpn) {
    Invoke-Adb $device @("shell", "cmd", "appops", "set", "--user", "current", $TestPackage, "ACTIVATE_VPN", "allow")
}

$dir = if ($ReportDirectory) { $ReportDirectory } else {
    Join-Path $Root "app/build/outputs/androidTest-results/connected/$BuildType"
}
New-Item -Path $dir -ItemType Directory -Force | Out-Null
$report = Join-Path $dir "$Profile.txt"
$lines = & $Adb -s $device shell am instrument -w -r -e class $test @extra $component
$rc = $LASTEXITCODE
$lines | Set-Content -LiteralPath $report -Encoding UTF8
if ($rc -ne 0 -or !(Test-InstrumentationPassed -Lines $lines -ExpectedCount $count)) {
    $lines | Select-Object -Last 24 | Write-Host
    throw "$Profile expected $count passing tests with no skips. See $report"
}
Write-Host "$Profile passed ($count). See $report"
