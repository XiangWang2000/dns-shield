#Requires -Version 7.0

[CmdletBinding()]
param(
    [switch]$ReuseGradleDaemon,
    [ValidateSet("Full", "Core", "Selected", "Isolated", "Tools", "IPv6Lab", "DohHandoff", "DnsAB")]
    [string]$Scope = "Full",
    [string[]]$Variants = @(),
    [string]$BaselineApk,
    [string]$CandidateApk
)

$ErrorActionPreference = "Stop"
$Root = $PSScriptRoot
$buildTypes = [ordered]@{
    "vpn-tunnel" = "vpnTunnelTest"
    "vpn-network-recovery" = "vpnNetworkRecoveryTest"
    "ipv6-pass-through" = "ipv6PassThroughTest"
    "upstream-dns" = "upstreamDnsTest"
    "vpn-lifecycle" = "vpnLifecycleTest"
}
$labels = @{
    "vpn-tunnel" = "VPN tunnel"
    "vpn-network-recovery" = "VPN network recovery"
    "ipv6-pass-through" = "IPv6 pass-through"
    "upstream-dns" = "Upstream DNS"
    "vpn-lifecycle" = "VPN lifecycle"
}
# pwsh -File passes comma-separated values as one string.
$Variants = @($Variants | ForEach-Object { $_ -split ',' })
if (($Scope -in @("Selected", "Isolated")) -ne ($Variants.Count -gt 0)) {
    throw "Only Selected and Isolated require and accept -Variants."
}
if ($Scope -eq "DnsAB") {
    if (-not $BaselineApk -or -not $CandidateApk) {
        throw "DnsAB requires -BaselineApk and -CandidateApk."
    }
    $BaselineApk = (Resolve-Path -LiteralPath $BaselineApk).Path
    $CandidateApk = (Resolve-Path -LiteralPath $CandidateApk).Path
} elseif ($BaselineApk -or $CandidateApk) {
    throw "Only DnsAB accepts APK paths."
}
if ($Scope -eq "IPv6Lab") { $Variants = @("ipv6-pass-through") }
if ($Scope -eq "DohHandoff") { $Variants = @("upstream-dns") }
foreach ($variant in $Variants) {
    if (-not $buildTypes.Contains($variant)) {
        throw "Unknown variant '$variant'. Expected one of: $($buildTypes.Keys -join ', ')."
    }
}
Write-Host "Verification scope: $Scope; variants: $($Variants -join ',')"
Set-Location $Root

Write-Host "==> PowerShell script syntax"
foreach ($scriptFile in Get-ChildItem -LiteralPath (Join-Path $Root "tools") -File -Filter "*.ps1" -Recurse) {
    $tokens = $null
    $parseErrors = $null
    [System.Management.Automation.Language.Parser]::ParseFile(
        $scriptFile.FullName, [ref]$tokens, [ref]$parseErrors
    ) | Out-Null
    if ($parseErrors.Count -ne 0) {
        $messages = ($parseErrors | ForEach-Object { $_.Message }) -join "; "
        throw "PowerShell syntax verification failed for $($scriptFile.Name): $messages"
    }
}

Write-Host "==> Python tooling tests"
& python -m unittest discover tools/tests
if ($LASTEXITCODE -ne 0) {
    throw "Python verification failed with exit code $LASTEXITCODE."
}

Write-Host "==> Packaged production Public Suffix asset"
$ProductionPublicSuffixAsset = Join-Path $Root "app/src/main/assets/public_suffix.bin"
if (-not (Test-Path -LiteralPath $ProductionPublicSuffixAsset -PathType Leaf)) {
    throw "Packaged production Public Suffix asset is missing: $ProductionPublicSuffixAsset"
}
& python ./tools/verify_public_suffix_asset.py `
    --manifest ./tools/public_suffix_production.json `
    --asset $ProductionPublicSuffixAsset
if ($LASTEXITCODE -ne 0) {
    throw "Packaged production Public Suffix asset verification failed with exit code $LASTEXITCODE."
}

Write-Host "==> Packaged production active blocklist"
$ProductionActiveBlocklistAsset = Join-Path $Root "app/src/main/assets/active.bin"
if (-not (Test-Path -LiteralPath $ProductionActiveBlocklistAsset -PathType Leaf)) {
    throw "Packaged production active blocklist is missing: $ProductionActiveBlocklistAsset"
}
& python ./tools/verify_active_blocklist_asset.py `
    --manifest ./tools/active_blocklist_production.json `
    --source-manifest ./tools/active_blocklist_source.json `
    --asset $ProductionActiveBlocklistAsset
if ($LASTEXITCODE -ne 0) {
    throw "Packaged production active blocklist verification failed with exit code $LASTEXITCODE."
}

# The Gradle verifyTools task stops here. Never start another Gradle build from it.
if ($Scope -eq "Tools") { return }

if ($Scope -eq "DnsAB") {
    . (Join-Path $Root "tools/android-device.ps1")
    Invoke-WithEmulatorAwake {
        & python -m tools.dns_ab.run $BaselineApk $CandidateApk
        if ($LASTEXITCODE -ne 0) { throw "DNS A/B comparison failed: $LASTEXITCODE" }
    }
    return
}

# CI reuses one JVM across the isolated builds; local verification stays one-shot.
$GradleDaemonOption = if ($ReuseGradleDaemon) { "--daemon" } else { "--no-daemon" }
$OnWindows = $env:OS -eq "Windows_NT"
$JavaExecutable = if ($OnWindows) { "bin/java.exe" } else { "bin/java" }
$GradleWrapper = if ($OnWindows) { "./gradlew.bat" } else { "./gradlew" }
$AndroidStudioJbr = "C:\Program Files\Android\Android Studio\jbr"

if ($OnWindows -and (-not $env:JAVA_HOME -or -not (Test-Path -LiteralPath (Join-Path $env:JAVA_HOME $JavaExecutable))) -and
    (Test-Path -LiteralPath (Join-Path $AndroidStudioJbr $JavaExecutable))) {
    $env:JAVA_HOME = $AndroidStudioJbr
}

if (-not $env:JAVA_HOME -or -not (Test-Path -LiteralPath (Join-Path $env:JAVA_HOME $JavaExecutable))) {
    throw "JAVA_HOME is invalid and Android Studio JBR was not found."
}

if ($Scope -notin @("Isolated", "IPv6Lab", "DohHandoff")) {
    Write-Host "==> Gradle build and tests"
    & $GradleWrapper $GradleDaemonOption --console=plain `
        :app:assembleDebug `
        :app:assembleDebugAndroidTest `
        :app:lintDebug `
        :app:testDebugUnitTest
    if ($LASTEXITCODE -ne 0) {
        throw "Gradle verification failed with exit code $LASTEXITCODE."
    }
}

# Android selects one instrumentation build type per Gradle invocation.
foreach ($id in $buildTypes.Keys) {
    if ($Scope -ne "Full" -and $id -notin $Variants) { continue }
    $buildType = $buildTypes[$id]
    $task = ":app:assemble" + [char]::ToUpperInvariant($buildType[0]) + $buildType.Substring(1)
    $label = $labels[$id]
    Write-Host "==> Isolated $label device-test APKs (build only)"
    & $GradleWrapper $GradleDaemonOption --console=plain "-PandroidTestBuildType=$buildType" $task "${task}AndroidTest"
    if ($LASTEXITCODE -ne 0) { throw "$label APK build failed: $LASTEXITCODE" }
}

if ($Scope -eq "IPv6Lab") {
    Write-Host "==> Controlled IPv6 emulator tests"
    & python -m tools.ipv6lab.run
    if ($LASTEXITCODE -ne 0) { throw "Controlled IPv6 verification failed: $LASTEXITCODE" }
}

if ($Scope -eq "DohHandoff") {
    . (Join-Path $Root "tools/android-device.ps1")
    Invoke-WithEmulatorAwake {
        & python -m tools.doh_handoff
        if ($LASTEXITCODE -ne 0) { throw "Strict DoH handoff verification failed: $LASTEXITCODE" }
    }
}

Write-Host "Verification passed."
