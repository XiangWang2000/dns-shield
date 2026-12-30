function Resolve-AndroidDevice {
    param([string]$Adb, [string]$Serial)
    $lines = & $Adb devices
    if ($LASTEXITCODE -ne 0) { throw "adb devices failed." }
    $connected = @(
        foreach ($line in $lines) {
            if ($line -match '^\s*(\S+)\s+device(\s|$)') { $Matches[1] }
        }
    )
    if ($Serial) {
        if ($connected -cnotcontains $Serial) { throw "Requested device '$Serial' is not connected." }
        return $Serial
    }
    if ($connected.Count -ne 1) {
        throw "Connect exactly one adb device or pass -Serial. Found $($connected.Count)."
    }
    return $connected[0]
}

# adb can exit successfully for failed or skipped tests. Require the raw (-w -r)
# AndroidJUnitRunner completion records as well as its final summary.
function Test-InstrumentationPassed {
    param([string[]]$Lines, [int]$ExpectedCount)
    return ($ExpectedCount -gt 0) -and
        -not ($Lines -match 'INSTRUMENTATION_FAILED|FAILURES!!!|^INSTRUMENTATION_STATUS_CODE:\s*-') -and
        (@($Lines -match '^INSTRUMENTATION_STATUS_CODE:\s*0\s*$').Count -eq $ExpectedCount) -and
        ($Lines -match "^OK \($ExpectedCount tests?\)\s*$") -and
        ($Lines[-1] -match '^INSTRUMENTATION_CODE:\s*-1\s*$')
}

function Invoke-WithEmulatorAwake {
    param([scriptblock]$Run)
    if ($env:OS -ne "Windows_NT") {
        & $Run
        return
    }

    if (-not ("DnsShield.Power" -as [type])) {
        Add-Type -Namespace DnsShield -Name Power -MemberDefinition @"
[System.Runtime.InteropServices.DllImport("kernel32.dll")]
public static extern uint SetThreadExecutionState(uint flags);
"@
    }
    # Prevent host idle sleep during emulator tests without requesting the display.
    $continuous = 2147483648
    $systemRequired = 1
    $previous = [DnsShield.Power]::SetThreadExecutionState($continuous -bor $systemRequired)
    if (-not $previous) { throw "Could not request Windows system availability for emulator tests." }
    try {
        & $Run
    } finally {
        if (-not [DnsShield.Power]::SetThreadExecutionState($previous)) {
            Write-Warning "Could not restore the previous Windows execution state."
        }
    }
}
