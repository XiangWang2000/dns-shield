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
