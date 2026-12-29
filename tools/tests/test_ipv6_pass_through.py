"""Exercise IPv6 profile selection and result handling without contacting a device."""
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
POWERSHELL = shutil.which("powershell.exe" if os.name == "nt" else "pwsh")


@unittest.skipUnless(POWERSHELL, "PowerShell executable is not installed")
class Ipv6RunnerTest(unittest.TestCase):
    def test_profiles_and_incomplete_results(self):
        with tempfile.TemporaryDirectory() as directory:
            tools = Path(directory) / "tools"
            tools.mkdir()
            shutil.copy(ROOT / "tools/test-ipv6-pass-through.ps1", tools)
            shutil.copy(ROOT / "tools/android-device.ps1", tools)
            (tools / "vpn-device.ps1").write_text(r"""
                param([string]$Suite)
                if ($Suite -ne "ipv6-pass-through") { throw "Wrong suite" }
                . (Join-Path $PSScriptRoot "android-device.ps1")
                $Root = Split-Path -Parent $PSScriptRoot
                $BuildType = "ipv6PassThroughTest"
                $TestPackage = "isolated"
                function Get-VpnTestApk([switch]$Instrumentation) { "fixture.apk" }
                function Get-Command { @{ Source = "Invoke-TestAdb" } }
                function Invoke-Adb {}
                function Invoke-TestAdb {
                    $global:LASTEXITCODE = 0
                    if ($args[0] -eq "devices") { "emulator-5554 device"; return }
                    $global:command = $args -join " "
                    if ($skip) { "INSTRUMENTATION_STATUS_CODE: -3" }
                    "INSTRUMENTATION_STATUS_CODE: 0"
                    if ($countExpected -eq 2) { "INSTRUMENTATION_STATUS_CODE: 0"; "OK (2 tests)" }
                    else { "OK (1 test)" }
                    "INSTRUMENTATION_CODE: -1"
                }
            """, encoding="utf-8")
            result = subprocess.run(
                [POWERSHELL, "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", r"""
                $ErrorActionPreference = "Stop"
                $runner = "./tools/test-ipv6-pass-through.ps1"
                $lab = @{ DnsV6="fd00::1"; UnavailableV6="fd00::2"; DohBootstrapV6="fd00::3"; SynthesizedV6="fd00::4" }
                $countExpected = 1
                foreach ($profileName in @("PublicIPv4", "PublicDualStack")) {
                    & $runner -Serial emulator-5554 -Profile $profileName
                    $method = if ($profileName -eq "PublicIPv4") { "ipv4Only" } else { "dualStack" }
                    if ($command -notlike "*#$($method)VpnOffOnOff*") { throw $command }
                }
                $countExpected = 2
                & $runner -Serial emulator-5554 -Profile LabIPv6OnlyNoClat @lab
                if ($command -notlike "*Ipv6ControlledNetworkInstrumentedTest*lab_profile ipv6-only-no-clat*lab_dns_v6 fd00::1*lab_synthesized_v6 fd00::4*") { throw $command }
                $skip = $true
                try { & $runner -Serial emulator-5554 -Profile LabIPv6Only @lab }
                catch { if ($_.Exception.Message -notlike "*no skips*") { throw }; $rejected = $true }
                if (!$rejected) { throw "Skip accepted" }
                $skip = $false
                foreach ($same in @("fd00::1", "fd00:0:0:0:0:0:0:3")) {
                    $lab.UnavailableV6 = $same
                    try { & $runner -Serial emulator-5554 -Profile LabDualStack @lab }
                    catch { if ($_.Exception.Message -like "*primary must differ*") { continue }; throw }
                    throw "Primary equals backup"
                }
                $lab.UnavailableV6 = "fd00::2"
                foreach ($bad in @("", "127.0.0.1", "fd00::1;invalid")) {
                    $lab.DnsV6 = $bad
                    try { & $runner -Serial emulator-5554 -Profile LabDualStack @lab }
                    catch { if ($_.Exception.Message -like "*IPv6 literal*") { continue }; throw }
                    throw "Invalid address accepted"
                }
                exit 0
                """], cwd=directory, capture_output=True, text=True, errors="replace", timeout=20)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
