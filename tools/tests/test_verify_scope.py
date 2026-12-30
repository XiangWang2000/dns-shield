"""Exercise the actual PowerShell dispatcher with stub external build commands."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import textwrap
import time
import unittest
from contextlib import contextmanager
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
POWERSHELL = shutil.which("powershell.exe" if os.name == "nt" else "pwsh")


@contextmanager
def temporary_directory_with_cleanup_retry():
    directory = tempfile.TemporaryDirectory()
    try:
        yield directory.name
    finally:
        # Windows can briefly refuse cleanup while a file handle is still open.
        for delay in (0.05, 0.1, 0.2, 0.4, None):
            try:
                directory.cleanup()
            except OSError as error:
                if getattr(error, "winerror", None) != 32 or delay is None:
                    raise
                time.sleep(delay)
            else:
                break


@unittest.skipUnless(POWERSHELL, "PowerShell executable is not installed")
class VerifyScopeTest(unittest.TestCase):
    def run_verifier(self, options="", failure="", *, invalid_script=False, partition=None):
        with temporary_directory_with_cleanup_retry() as directory:
            root = Path(directory)
            shutil.copyfile(ROOT / "verify.ps1", root / "verify.ps1")
            # No real Gradle or Python invocation (the latter would recursively run this test).
            tools = root / "tools"
            tools.mkdir()
            (tools / "sample.ps1").write_text("if (" if invalid_script else "", encoding="utf-8")
            (tools / "android-device.ps1").write_text(
                'function Invoke-WithEmulatorAwake([scriptblock]$Run) { & $Run }', encoding="utf-8")
            for apk in ("base.apk", "test build.apk"):
                (root / apk).touch()
            assets = root / "app/src/main/assets"
            assets.mkdir(parents=True)
            for name in ("active.bin", "public_suffix.bin"):
                (assets / name).touch()
            java = root / "jdk/bin" / ("java.exe" if os.name == "nt" else "java")
            java.parent.mkdir(parents=True)
            java.touch()
            if os.name == "nt":
                (root / "gradlew.bat").write_bytes(
                    b'@echo off\r\necho %*>>"%~dp0calls.txt"\r\n'
                    b'if defined DNS_SHIELD_GATE_FAILURE echo %* | findstr /L /C:"%DNS_SHIELD_GATE_FAILURE%" >nul\r\n'
                    b'if not errorlevel 1 if defined DNS_SHIELD_GATE_FAILURE exit /b 7\r\nexit /b 0\r\n')
            else:
                wrapper = root / "gradlew"
                wrapper.write_text(
                    '#!/bin/sh\nprintf \'%s\\n\' "$*" >> "$(dirname "$0")/calls.txt"\n'
                    'if [ -n "${DNS_SHIELD_GATE_FAILURE:-}" ]; then\n'
                    '  case "$*" in *"$DNS_SHIELD_GATE_FAILURE"*) exit 7 ;; esac\n'
                    'fi\nexit 0\n', encoding="utf-8")
                wrapper.chmod(0o755)
            environment = dict(os.environ, JAVA_HOME=str(root / "jdk"),
                               DNS_SHIELD_GATE_FAILURE=failure)
            invocation = f"& .\\verify.ps1 {options}"
            if partition:
                name, scope, variants = partition
                environment.update(VERIFY_PARTITION=name, VERIFY_SCOPE=scope, VERIFY_VARIANTS=variants)
                workflow = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
                step = workflow.split("      - name: Verify repository\n", 1)[1].split("        shell: pwsh", 1)[0]
                invocation = textwrap.dedent(step.split("        run: |\n", 1)[1])
            command = (
                "function global:python { Write-Output ('python ' + ($args -join ' ')); "
                "$global:LASTEXITCODE = if ($env:DNS_SHIELD_GATE_FAILURE -eq $args[0] -or "
                "$env:DNS_SHIELD_GATE_FAILURE -eq ($args -join ' ')) { 9 } else { 0 } }; "
                + invocation
            )
            result = subprocess.run([POWERSHELL, "-NoProfile", "-ExecutionPolicy", "Bypass",
                                     "-Command", command], cwd=root, env=environment,
                                    capture_output=True, text=True, errors="replace", timeout=30)
            calls = root / "calls.txt"
            return result, calls.read_text().splitlines() if calls.exists() else []

    def test_temp_directory_cleanup_retries_once_and_preserves_body_errors(self):
        original_rmtree = shutil.rmtree
        calls = 0

        def fail_once(path, *args, **kwargs):
            nonlocal calls
            calls += 1
            if calls == 1:
                error = PermissionError(13, "sharing violation", os.fspath(path))
                error.winerror = 32
                raise error
            return original_rmtree(path, *args, **kwargs)

        with patch("shutil.rmtree", side_effect=fail_once), patch("time.sleep"):
            with self.assertRaisesRegex(RuntimeError, "preserve body error"):
                with temporary_directory_with_cleanup_retry() as directory:
                    Path(directory, "held-until-cleanup").touch()
                    raise RuntimeError("preserve body error")

        self.assertEqual(calls, 2)
        self.assertFalse(Path(directory).exists())

    @unittest.skipUnless(os.name == "nt", "Windows file sharing semantics are required")
    def test_temp_directory_cleanup_retries_after_a_file_handle_is_released(self):
        held_file = None

        def release_handle(_delay):
            held_file.close()

        try:
            with patch("time.sleep", side_effect=release_handle) as retry_delay:
                with temporary_directory_with_cleanup_retry() as directory:
                    marker = Path(directory, "held-open")
                    marker.touch()
                    held_file = marker.open("rb")
            retry_delay.assert_called_once_with(0.05)
            self.assertFalse(Path(directory).exists())
        finally:
            if held_file is not None:
                held_file.close()

    def test_temp_directory_cleanup_preserves_errors_and_caps_retries(self):
        for winerror, expected_attempts in ((32, 5), (5, 1)):
            with self.subTest(winerror=winerror):
                directory = None
                error = PermissionError(13, "cleanup failed")
                error.winerror = winerror
                try:
                    with patch("shutil.rmtree", side_effect=error) as remove, patch("time.sleep"):
                        with self.assertRaises(PermissionError) as raised:
                            with temporary_directory_with_cleanup_retry() as directory:
                                Path(directory, "held-until-cleanup").touch()
                    self.assertIs(raised.exception, error)
                    self.assertEqual(remove.call_count, expected_attempts)
                    self.assertTrue(Path(directory).exists())
                finally:
                    if directory is not None:
                        shutil.rmtree(directory)

    def test_tools_only_runs_preflight_without_gradle(self):
        result, calls = self.run_verifier("-Scope Tools")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(calls, [])
        for check in ("-m unittest discover tools/tests", "verify_public_suffix_asset.py",
                      "verify_active_blocklist_asset.py"):
            self.assertIn(check, result.stdout)

    def test_network_labs_require_explicit_opt_in_and_successful_builds(self):
        for scope, variant, task, runner in (
            ("IPv6Lab", "ipv6-pass-through", "assembleIpv6PassThroughTest", "-m tools.ipv6lab.run"),
            ("DohHandoff", "upstream-dns", "assembleUpstreamDnsTest", "-m tools.doh_handoff"),
        ):
            for options, failure, success, launched in (
                (f"-Scope {scope}", "", True, True),
                (f"-Scope {scope}", runner, False, True),
                (f"-Scope {scope}", task, False, False),
                (f"-Scope Isolated -Variants {variant}", "", True, False),
            ):
                with self.subTest(options=options, failure=failure):
                    result, calls = self.run_verifier(options, failure)
                    self.assertEqual(result.returncode == 0, success, result.stderr)
                    self.assertEqual(len(calls), 1)
                    self.assertIn(f":app:{task}AndroidTest", calls[0])
                    self.assertEqual(runner in result.stdout, launched)

    def test_dns_comparison_is_opt_in_and_never_rebuilds_its_inputs(self):
        options = "-BaselineApk base.apk -CandidateApk 'test build.apk'"
        for args, ok in (("-Scope DnsAB " + options, True), ("-Scope DnsAB", False),
                         ("-Scope DnsAB -BaselineApk base.apk", False), (options, False)):
            with self.subTest(args=args):
                result, calls = self.run_verifier(args)
                self.assertEqual(result.returncode == 0, ok, result.stderr)
                self.assertFalse(calls)
                self.assertEqual("-m tools.dns_ab.run" in result.stdout, ok)
                if ok:
                    self.assertIn("test build.apk", result.stdout)

    def test_preflight_failures_stop_before_gradle(self):
        for args, diagnostic in (({"invalid_script": True}, "sample.ps1"),
                                 ({"failure": "-m"}, "Python verification failed"),
                                 ({"failure": "./tools/verify_public_suffix_asset.py"}, "Public Suffix"),
                                 ({"failure": "./tools/verify_active_blocklist_asset.py"}, "active blocklist")):
            with self.subTest(args=args):
                result, calls = self.run_verifier(**args)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(diagnostic, result.stderr)
                self.assertEqual(calls, [])

    def test_core_keeps_main_build_tests_and_lint(self):
        result, calls = self.run_verifier("-Scope Core -ReuseGradleDaemon")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(calls), 1)
        self.assertIn("--daemon", calls[0])
        self.assertIn(":app:assembleDebug", calls[0].split())
        self.assertIn(":app:testDebugUnitTest", calls[0])
        self.assertIn(":app:lintDebug", calls[0])
        self.assertIn(":app:assembleDebugAndroidTest", calls[0])

    def test_selected_runs_core_and_only_selected_builds(self):
        result, calls = self.run_verifier("-Scope Selected -Variants 'upstream-dns,vpn-lifecycle'")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(calls), 3)
        self.assertIn("-PandroidTestBuildType=upstreamDnsTest", calls[1])
        self.assertIn(":app:assembleUpstreamDnsTestAndroidTest", calls[1])
        self.assertIn("-PandroidTestBuildType=vpnLifecycleTest", calls[2])
        self.assertIn(":app:assembleVpnLifecycleTestAndroidTest", calls[2])

    def test_core_and_isolated_partition_preserve_exact_full_builds(self):
        full, full_calls = self.run_verifier()
        variants = "ipv6-pass-through,vpn-network-recovery,upstream-dns,vpn-tunnel,vpn-lifecycle"
        core, core_calls = self.run_verifier(partition=("core", "Full", variants))
        isolated, isolated_calls = self.run_verifier(partition=("isolated", "Full", variants))
        for result in (full, core, isolated):
            self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("tools.ipv6lab.run", full.stdout)
        self.assertNotIn("tools.dns_ab.run", full.stdout)
        self.assertEqual(len(full_calls), 6)
        self.assertTrue(all("--no-daemon" in call for call in full_calls))
        full_calls = [call.replace("--no-daemon", "--daemon") for call in full_calls]
        self.assertEqual(len(core_calls), 3)
        self.assertEqual(len(isolated_calls), 3)
        self.assertCountEqual(full_calls, core_calls + isolated_calls)
        self.assertIn(":app:assembleVpnNetworkRecoveryTestAndroidTest", core_calls[1])
        self.assertIn(":app:assembleIpv6PassThroughTestAndroidTest", core_calls[2])

        for variant in ("Ipv6PassThroughTest", "VpnNetworkRecoveryTest", "VpnTunnelTest", "UpstreamDnsTest", "VpnLifecycleTest"):
            matching = [line.split() for line in full_calls if f":app:assemble{variant}AndroidTest" in line]
            self.assertEqual(len(matching), 1, full_calls)
            self.assertIn(f"-PandroidTestBuildType={variant[0].lower() + variant[1:]}", matching[0])
            self.assertIn(f":app:assemble{variant}", matching[0])

    def test_selected_partitions_keep_only_requested_variants(self):
        selected, expected = self.run_verifier("-Scope Selected -Variants ipv6-pass-through,vpn-tunnel -ReuseGradleDaemon")
        core, core_calls = self.run_verifier(partition=("core", "Selected", "ipv6-pass-through,vpn-tunnel"))
        isolated, isolated_calls = self.run_verifier(partition=("isolated", "Selected", "ipv6-pass-through,vpn-tunnel"))
        for result in (selected, core, isolated):
            self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(core_calls), 1)
        self.assertEqual(len(isolated_calls), 2)
        self.assertEqual(expected, core_calls + isolated_calls)

    def test_failure_stops_before_remaining_builds(self):
        for task, count, diagnostic in (("assembleDebug", 1, "Gradle verification failed"),
                                        ("assembleUpstreamDnsTest", 5, "Upstream DNS APK build failed: 7"),
                                        ("assembleVpnLifecycleTest", 6, "VPN lifecycle APK build failed: 7")):
            with self.subTest(task=task):
                result, calls = self.run_verifier(failure=task)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(diagnostic, result.stderr)
                self.assertEqual(len(calls), count)
                if task != "assembleVpnLifecycleTest":
                    self.assertNotIn("assembleVpnLifecycleTest", " ".join(calls))

    def test_invalid_scope_selection_does_not_run_builds(self):
        for options in ("-Scope Isolated", "-Scope Selected", "-Scope Core -Variants upstream-dns", "-Scope Unknown",
                        "-Scope IPv6Lab -Variants vpn-tunnel", "-Scope Tools -Variants upstream-dns", "-Scope Selected -Variants unknown",
                        "-Scope Selected -Variants 'upstream-dns,bad'", "-Scope Selected -Variants 'upstream-dns,'"):
            with self.subTest(options=options):
                result, calls = self.run_verifier(options)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(calls, [])


if __name__ == "__main__":
    unittest.main()
