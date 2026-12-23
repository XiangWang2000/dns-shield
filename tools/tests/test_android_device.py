"""Host-only coverage for the ADB and VPN test runners. No device is contacted."""
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
POWERSHELL = shutil.which("powershell.exe" if os.name == "nt" else "pwsh")


@unittest.skipUnless(POWERSHELL, "PowerShell executable is not installed")
class AndroidDeviceTest(unittest.TestCase):
    def run_script(self, script, **env):
        result = subprocess.run(
            [POWERSHELL, "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command",
             "$ErrorActionPreference = 'Stop'\n. ./tools/android-device.ps1\n" + script + "\nexit 0"],
            cwd=ROOT, env={**os.environ, **env}, capture_output=True, text=True,
            errors="replace", timeout=20)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_raw_instrumentation_requires_complete_unskipped_results(self):
        self.run_script(r"""
            $passed = "INSTRUMENTATION_STATUS_CODE: 0"
            $end = "INSTRUMENTATION_CODE: -1"
            $one = @($passed, "OK (1 test)", $end)
            if (-not (Test-InstrumentationPassed $one 1)) { throw "Single test rejected" }
            if (-not (Test-InstrumentationPassed @($passed, $passed, "OK (2 tests)", $end) 2)) {
                throw "Suite rejected"
            }
            if (Test-InstrumentationPassed $one 2) { throw "Wrong count accepted" }
            foreach ($bad in @(@(), @($passed, "OK (1 test)"), @("OK (1 test)", $end),
                               @($passed, "OK (1 test)", "INSTRUMENTATION_CODE: 0"),
                               (@("INSTRUMENTATION_STATUS_CODE: -3") + $one),
                               (@("INSTRUMENTATION_STATUS_CODE: -2") + $one),
                               (@("INSTRUMENTATION_FAILED") + $one))) {
                if (Test-InstrumentationPassed $bad 1) { throw "False success: $bad" }
            }
        """)

    def test_adb_selection_never_guesses_between_devices(self):
        self.run_script(r"""
            function Get-FakeDevices {
                $global:LASTEXITCODE = 0
                "List of devices attached"
                "one device"
                "two offline"
                if ($extra) { "three device" }
            }
            if ((Resolve-AndroidDevice Get-FakeDevices) -ne "one") { throw "Single device rejected" }
            $extra = $true
            if ((Resolve-AndroidDevice Get-FakeDevices three) -ne "three") { throw "Wrong device" }
            foreach ($name in @("", "two", "missing")) {
                try { Resolve-AndroidDevice Get-FakeDevices $name } catch { continue }
                throw "Ambiguous or unavailable device selected: $name"
            }
        """)

    def test_both_apks_must_belong_to_the_isolated_variant(self):
        with tempfile.TemporaryDirectory() as directory:
            for instrumentation in (False, True):
                folder = Path(directory, "app/build/outputs/apk",
                              "androidTest" if instrumentation else "", "vpnNetworkRecoveryTest")
                folder.mkdir(parents=True)
                package = "io.github.xiangwang2000.dnsshield.vpnnetworkrecoverytest"
                (folder / "output-metadata.json").write_text(json.dumps({
                    "applicationId": package + (".test" if instrumentation else ""),
                    "variantName": "vpnNetworkRecoveryTest" + ("AndroidTest" if instrumentation else ""),
                    "elements": [{"outputFile": "fixture.apk"}],
                }), encoding="utf-8")
                (folder / "fixture.apk").touch()
            self.run_script(r"""
                . ./tools/vpn-device.ps1 -Suite vpn-network-recovery
                $Root = $env:APK_FIXTURE
                foreach ($instrumentation in @($false, $true)) {
                    $apk = Get-VpnTestApk -Instrumentation:$instrumentation
                    $file = Join-Path (Split-Path $apk) "output-metadata.json"
                    $data = Get-Content $file -Raw | ConvertFrom-Json
                    $data.applicationId = $ProductionPackage
                    $data | ConvertTo-Json -Depth 4 | Set-Content $file -Encoding UTF8
                    try { Get-VpnTestApk -Instrumentation:$instrumentation }
                    catch { if ($_.Exception.Message -like "Refusing APK*") { continue }; throw }
                    throw "Production identity accepted"
                }
            """, APK_FIXTURE=directory)
