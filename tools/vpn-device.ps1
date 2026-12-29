# Only isolated package IDs are allowed.
param([Parameter(Mandatory = $true)][ValidateSet("ipv6-pass-through", "vpn-lifecycle", "vpn-network-recovery", "vpn-tunnel", "upstream-dns")][string]$Suite)

. (Join-Path $PSScriptRoot "android-device.ps1")
$Root = Split-Path -Parent $PSScriptRoot
$ProductionPackage = "io.github.xiangwang2000.dnsshield"
$SuiteConfig = @{
    "ipv6-pass-through" = @{
        BuildType = "ipv6PassThroughTest"
        PackageSuffix = "ipv6passthroughtest"
    }
    "vpn-lifecycle" = @{
        BuildType = "vpnLifecycleTest"
        PackageSuffix = "vpnlifecycletest"
    }
    "upstream-dns" = @{
        BuildType = "upstreamDnsTest"
        PackageSuffix = "upstreamdnstest"
    }
    "vpn-network-recovery" = @{
        BuildType = "vpnNetworkRecoveryTest"
        PackageSuffix = "vpnnetworkrecoverytest"
    }
    "vpn-tunnel" = @{
        BuildType = "vpnTunnelTest"
        PackageSuffix = "vpntunneltest"
    }
}[$Suite]
$TestPackage = "$ProductionPackage.$($SuiteConfig.PackageSuffix)"
$TestInstrumentationPackage = "$TestPackage.test"
$component = "$TestInstrumentationPackage/androidx.test.runner.AndroidJUnitRunner"
$BuildType = $SuiteConfig.BuildType

function Get-VpnTestApk {
    param([switch]$Instrumentation)
    $directory = Join-Path $Root "app/build/outputs/apk"
    $variant = $BuildType
    $package = $TestPackage
    if ($Instrumentation) {
        $directory = Join-Path $directory "androidTest"
        $variant += "AndroidTest"
        $package = $TestInstrumentationPackage
    }
    $directory = Join-Path $directory $BuildType
    $metadata = Get-Content -LiteralPath (Join-Path $directory "output-metadata.json") -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($metadata.applicationId -cne $package -or $metadata.variantName -cne $variant) {
        throw "Refusing APK with identity '$($metadata.applicationId)' for variant '$($metadata.variantName)'."
    }
    if ($metadata.elements.Count -ne 1) { throw "Expected one APK for $variant." }
    $apk = Join-Path $directory $metadata.elements[0].outputFile
    if (-not (Test-Path -LiteralPath $apk -PathType Leaf)) { throw "Missing APK: $apk" }
    return $apk
}

function Invoke-Adb {
    param([string]$Device, [string[]]$Arguments)
    & $Adb -s $Device @Arguments
    if ($LASTEXITCODE -ne 0) { throw "adb $($Arguments -join ' ') failed with exit code $LASTEXITCODE." }
}

function Test-AndroidPackage {
    param([string]$Device, [string]$Package)
    $output = & $Adb -s $Device shell pm path $Package 2>$null
    return ($LASTEXITCODE -eq 0) -and ($output -match '^package:')
}

function Invoke-VpnPackageAction {
    param([ValidateSet("Build", "Install", "Uninstall")][string]$Action, [string]$Serial)
    if ($Action -ne "Build") {
        $Adb = (Get-Command adb -ErrorAction Stop).Source
        $device = Resolve-AndroidDevice -Adb $Adb -Serial $Serial
        $productionWasInstalled = Test-AndroidPackage $device $ProductionPackage
    }
    if ($Action -ne "Uninstall") {
        $task = ":app:assemble" + [char]::ToUpperInvariant($BuildType[0]) + $BuildType.Substring(1)
        Push-Location $Root
        try {
            & .\gradlew.bat --no-daemon --console=plain "-PandroidTestBuildType=$BuildType" $task "${task}AndroidTest"
            if ($LASTEXITCODE -ne 0) { throw "Gradle failed with exit code $LASTEXITCODE." }
        } finally {
            Pop-Location
        }
        # Validate both outputs before the first change to the device.
        $apk = Get-VpnTestApk
        $testApk = Get-VpnTestApk -Instrumentation
        if ($Action -eq "Build") { return }
    }
    $packages = @($TestInstrumentationPackage, $TestPackage)
    if ($ProductionPackage -in $packages) { throw "Refusing to modify the production package." }
    # Network recovery starts without VPN consent. Tunnel tests retain existing consent.
    if ($Action -eq "Uninstall" -or $Suite -eq "vpn-network-recovery") {
        foreach ($package in $packages) {
            if (Test-AndroidPackage $device $package) { Invoke-Adb $device @("uninstall", $package) }
        }
    }
    if ($Action -eq "Install") {
        Invoke-Adb $device @("install", "-r", $apk)
        Invoke-Adb $device @("install", "-r", $testApk)
    }
    foreach ($package in $packages) {
        if ((Test-AndroidPackage $device $package) -ne ($Action -eq "Install")) {
            throw "Unexpected package state after $Action for $package."
        }
    }
    if ($productionWasInstalled -and -not (Test-AndroidPackage $device $ProductionPackage)) {
        throw "Production package disappeared after $Action."
    }
    Write-Host "$Action succeeded for $TestPackage and $TestInstrumentationPackage on $device."
}

function Get-VpnTestDevice {
    param([string]$Serial)
    $device = Resolve-AndroidDevice -Adb $Adb -Serial $Serial
    foreach ($package in @($TestPackage, $TestInstrumentationPackage)) {
        if (-not (Test-AndroidPackage $device $package)) { throw "Install $package first with -Action Install." }
    }
    return $device
}
