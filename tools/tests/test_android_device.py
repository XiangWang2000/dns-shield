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

    def test_emulator_run_skips_windows_api_on_other_hosts(self):
        self.run_script(r"""
            function Add-Type { throw "Unexpected Windows API" }
            if ((Invoke-WithEmulatorAwake { 'ran' }) -ne 'ran') { throw 'Skipped body' }
            $caught = $false
            try { Invoke-WithEmulatorAwake { throw 'failed test' } }
            catch { if ($_.Exception.Message -ne 'failed test') { throw }; $caught = $true }
            if (-not $caught) { throw 'Failure swallowed' }
        """, OS="Linux")

    @unittest.skipUnless(os.name == "nt", "Requires the Windows execution state API")
    def test_emulator_run_restores_windows_power_request_on_success_and_failure(self):
        self.run_script(r"""
            $continuous = 2147483648
            $required = $continuous -bor 1
            foreach ($fail in @($false, $true)) {
                $caught = $false
                try {
                    Invoke-WithEmulatorAwake {
                        if ([DnsShield.Power]::SetThreadExecutionState($required) -ne $required) {
                            throw 'System request missing or display request added'
                        }
                        if ($fail) { throw 'failed test' }
                    }
                } catch {
                    if ($_.Exception.Message -ne 'failed test') { throw }
                    $caught = $true
                }
                if ($caught -ne $fail) { throw 'Incorrect failure result' }
                if ([DnsShield.Power]::SetThreadExecutionState($continuous) -ne $continuous) {
                    throw 'Power request leaked'
                }
            }
            Invoke-WithEmulatorAwake {
                Invoke-WithEmulatorAwake {}
                if ([DnsShield.Power]::SetThreadExecutionState($required) -ne $required) {
                    throw 'Nested call cleared the original request'
                }
            }
        """)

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

    def test_ci_launcher_recovery_is_specific_and_bounded(self):
        self.run_script(r"""
            . ./tools/vpn-device.ps1 -Suite vpn-network-recovery
            $anr = '  mCurrentFocus=Window{c1fe79c u0 Application Not Responding: com.android.launcher3}'
            $homeFocus = '  mCurrentFocus=Window{31c u0 com.android.launcher3/.uioverrides.QuickstepLauncher}'
            $calls = [Collections.Generic.List[string]]::new()
            function Start-Sleep {}
            function Invoke-Adb($device, $arguments) {
                if ($device -ne 'emulator-5588') { throw "Wrong device" }
                if ($arguments[1] -eq 'dumpsys') {
                    if ($calls.Count -eq 0) { return $focus }
                    return $next
                }
                $calls.Add($arguments -join ' ')
            }
            $focus = $homeFocus
            Restore-CiLauncher emulator-5588
            if ($calls.Count) { throw "Healthy launcher restarted" }
            $appAnr = $anr.Replace('com.android.launcher3', 'io.github.xiangwang2000.dnsshield')
            foreach ($focus in $anr.Replace('launcher3', 'launcher3.extra'), $appAnr, @($anr, $appAnr)) {
                try { Restore-CiLauncher emulator-5588 } catch {
                    if ($calls.Count -or $_ -notlike '*Unexpected ANR*') { throw }
                    continue
                }
                throw "Unexpected ANR ignored"
            }
            $focus = $anr
            $next = $homeFocus
            Restore-CiLauncher emulator-5588
            if ($calls.Count -ne 2 -or $calls[0] -ne 'shell am force-stop --user current com.android.launcher3' -or
                $calls[1] -notlike 'shell am start *android.intent.category.HOME*com.android.launcher3') {
                throw "Unexpected recovery commands: $calls"
            }
            $calls.Clear()
            $next = $anr
            $failed = $false
            try { Restore-CiLauncher emulator-5588 } catch {
                $failed = $_.Exception.Message -like '*did not regain focus*'
            }
            if (-not $failed -or $calls.Count -ne 2) { throw "Persistent ANR ignored or retried" }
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
