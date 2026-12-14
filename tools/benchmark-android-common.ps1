. (Join-Path $PSScriptRoot "android-device.ps1")

function Initialize-BenchmarkAndroid {
    param([string]$Serial)

    $androidStudioJbr = "C:\Program Files\Android\Android Studio\jbr"
    if ((-not $env:JAVA_HOME -or -not (Test-Path -LiteralPath (Join-Path $env:JAVA_HOME "bin\java.exe"))) -and
        (Test-Path -LiteralPath (Join-Path $androidStudioJbr "bin\java.exe"))) {
        $env:JAVA_HOME = $androidStudioJbr
    }
    if (-not $env:JAVA_HOME -or -not (Test-Path -LiteralPath (Join-Path $env:JAVA_HOME "bin\java.exe"))) {
        throw "JAVA_HOME is invalid and Android Studio JBR was not found."
    }

    $script:BenchmarkAdb = (Get-Command adb -CommandType Application -ErrorAction Stop).Source
    return Resolve-AndroidDevice -Adb $script:BenchmarkAdb -Serial $Serial
}

function Resolve-BenchmarkPath {
    param(
        [Parameter(Mandatory)][string]$Root,
        [Parameter(Mandatory)][string]$Value
    )

    if ([System.IO.Path]::IsPathRooted($Value)) {
        return [System.IO.Path]::GetFullPath($Value)
    }
    return [System.IO.Path]::GetFullPath((Join-Path $Root $Value))
}

function Invoke-BenchmarkAdb {
    param(
        [Parameter(Mandatory)][string]$Serial,
        [Parameter(Mandatory)][string[]]$Arguments
    )

    & $script:BenchmarkAdb -s $Serial @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw ("adb failed with exit code " + $LASTEXITCODE + ": " + ($Arguments -join " "))
    }
}

function Get-BenchmarkAdbProperty {
    param(
        [Parameter(Mandatory)][string]$Serial,
        [Parameter(Mandatory)][string]$Property
    )

    return (Invoke-BenchmarkAdb -Serial $Serial -Arguments @("shell", "getprop", $Property)).Trim()
}

function Invoke-BenchmarkAndroidRun {
    param(
        [Parameter(Mandatory)][string]$Serial,
        [Parameter(Mandatory)][string]$BenchmarkClass,
        [Parameter(Mandatory)][string]$TestRunner,
        [Parameter(Mandatory)][string]$DeviceReport,
        [Parameter(Mandatory)][string]$BenchmarkReportPath,
        [Parameter(Mandatory)][string]$Label
    )

    Invoke-BenchmarkAdb -Serial $Serial -Arguments @("shell", "rm", "-f", $DeviceReport)

    $model = Get-BenchmarkAdbProperty -Serial $Serial -Property "ro.product.model"
    $androidRelease = Get-BenchmarkAdbProperty -Serial $Serial -Property "ro.build.version.release"
    $apiLevel = Get-BenchmarkAdbProperty -Serial $Serial -Property "ro.build.version.sdk"
    $abi = Get-BenchmarkAdbProperty -Serial $Serial -Property "ro.product.cpu.abi"
    Write-Host "Device: $model; Android: $androidRelease / API $apiLevel; ABI: $abi; Serial: $Serial"

    $previousAndroidSerial = [Environment]::GetEnvironmentVariable("ANDROID_SERIAL", "Process")
    try {
        [Environment]::SetEnvironmentVariable("ANDROID_SERIAL", $Serial, "Process")
        Write-Host "==> Build and install $Label benchmark APKs"
        # Instrumentation is launched separately every time. Gradle can reuse unchanged inputs.
        & .\gradlew.bat --no-daemon --no-configuration-cache --console=plain :app:installDebug :app:installDebugAndroidTest
        if ($LASTEXITCODE -ne 0) {
            throw "$Label benchmark APK installation failed with exit code $LASTEXITCODE."
        }

        Write-Host "==> Run $Label benchmark via adb"
        $testOutput = Invoke-BenchmarkAdb -Serial $Serial -Arguments @(
            "shell", "am", "instrument", "-w", "-r", "-e", "class", $BenchmarkClass, $TestRunner
        )
        $testOutput | ForEach-Object { Write-Host $_ }
        if (-not (Test-InstrumentationPassed -Lines $testOutput -ExpectedCount 1)) {
            throw "$Label instrumentation did not report one passed test."
        }
    } finally {
        [Environment]::SetEnvironmentVariable("ANDROID_SERIAL", $previousAndroidSerial, "Process")
    }

    Write-Host "==> Pull $Label benchmark report"
    $reportDirectory = Split-Path -Parent $BenchmarkReportPath
    New-Item -ItemType Directory -Force -Path $reportDirectory | Out-Null
    $reportName = [System.IO.Path]::GetFileName($BenchmarkReportPath)
    $candidateReportPath = Join-Path $reportDirectory ".$reportName.$([Guid]::NewGuid().ToString('N')).tmp"
    try {
        Invoke-BenchmarkAdb -Serial $Serial -Arguments @("pull", $DeviceReport, $candidateReportPath)
        $report = Get-Content -LiteralPath $candidateReportPath -Raw -Encoding UTF8 | ConvertFrom-Json
        if (-not $report.model -or $report.api_level -ne $apiLevel) {
            throw "Missing or inconsistent device information in $Label benchmark report."
        }
        Move-Item -LiteralPath $candidateReportPath -Destination $BenchmarkReportPath -Force
    } finally {
        if (Test-Path -LiteralPath $candidateReportPath -PathType Leaf) {
            Remove-Item -LiteralPath $candidateReportPath -Force
        }
    }
}