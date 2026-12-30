# Windows PowerShell can inherit a PowerShell 7 module path without Get-FileHash.
function Get-FileSha256 {
    param([Parameter(Mandatory = $true)][string]$LiteralPath)

    $ErrorActionPreference = "Stop"
    $stream = [System.IO.File]::OpenRead($LiteralPath)
    try {
        $sha256 = [System.Security.Cryptography.SHA256]::Create()
        try {
            return [BitConverter]::ToString($sha256.ComputeHash($stream)).Replace("-", "").ToLowerInvariant()
        }
        finally {
            $sha256.Dispose()
        }
    }
    finally {
        $stream.Dispose()
    }
}
