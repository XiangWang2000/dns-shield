from collections import Counter
import importlib.util
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location("ci", Path(__file__).resolve().parents[1] / "ci.py")
ci = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ci)

# Keep the ordinary Debug sources; isolated consent-required suites use custom roots.
DEBUG_ANDROID_TEST_SOURCE_DIRS = (
    "app/src/androidTest/java",
    "app/src/androidTest/kotlin",
    "app/src/androidTestDebug/java",
    "app/src/androidTestDebug/kotlin",
    "app/src/debugAndroidTest/java",
    "app/src/debugAndroidTest/kotlin",
)


NON_CODE_TOKEN = re.compile(
    r'"""[\s\S]*?(?:"""|\Z)'
    r'|"(?:\\.|[^"\\\r\n])*(?:"|(?=\r?$))'
    r"|'(?:\\.|[^'\\\r\n])*(?:'|(?=\r?$))"
    r'|//[^\r\n]*|/\*',
    re.MULTILINE,
)


def _block_comment_end(source, start, *, kotlin):
    block_depth = 1
    index = start + 2
    while index < len(source):
        if kotlin and source.startswith("/*", index):
            block_depth += 1
            index += 2
        elif source.startswith("*/", index):
            block_depth -= 1
            index += 2
            if block_depth == 0:
                break
        else:
            index += 1
    return index


def _mask_comments_and_literals(source, *, kotlin):
    masked = list(source)
    index = 0
    while match := NON_CODE_TOKEN.search(source, index):
        if match.group() == "/*":
            end = _block_comment_end(source, match.start(), kotlin=kotlin)
        else:
            end = match.end()
        for position in range(match.start(), end):
            if source[position] not in "\r\n":
                masked[position] = " "
        index = end
    return "".join(masked)


def _configured_device_test_classes(workflow, key_name="DEVICE_TEST_CLASSES"):
    lines = workflow.splitlines()
    key_pattern = re.compile(rf"^( *){re.escape(key_name)}:[ \t]*(.*)$")
    keys = [(index, match) for index, line in enumerate(lines) if (match := key_pattern.match(line))]
    if len(keys) != 1:
        raise ValueError(f"expected one {key_name} key, found {len(keys)}")

    key_index, key = keys[0]
    value = key[2].strip()
    if value in {">", ">-", ">+", "|", "|-", "|+"}:
        indent = len(key[1])
        values = []
        for line in lines[key_index + 1:]:
            if line.strip():
                if len(line) - len(line.lstrip(" ")) <= indent:
                    break
                values.append(line.strip())
        value = " ".join(values)
    elif value[:1] in {"'", '"'} and value[-1:] == value[:1]:
        value = value[1:-1]
    entries = [entry.strip() for entry in value.split(",")]
    if any(not entry for entry in entries):
        raise ValueError(f"{key_name} is empty or contains an empty entry")
    return entries


def _debug_android_test_class_declarations(root):
    package_pattern = re.compile(r"(?m)^[ \t]*package[ \t]+([A-Za-z_][\w.]*)")
    declaration_pattern = re.compile(
        r"(?m)^(?:(?:public|private|protected|internal|abstract|open|final|sealed|"
        r"data|enum|annotation|inner|static|fun|expect|actual)\s+)*(?:class|object|interface)"
        r"\s+([A-Za-z_][\w]*)\b"
    )
    declarations = {}
    for source_root in DEBUG_ANDROID_TEST_SOURCE_DIRS:
        directory = root / source_root
        if not directory.is_dir():
            continue
        for source in sorted((*directory.rglob("*.kt"), *directory.rglob("*.java"))):
            text = source.read_text(encoding="utf-8")
            code = _mask_comments_and_literals(text, kotlin=source.suffix == ".kt")
            package = package_pattern.search(code)
            if not package:
                continue
            package_name = package.group(1)
            relative_source = source.relative_to(root).as_posix()
            for declaration in declaration_pattern.finditer(code):
                class_name = f"{package_name}.{declaration.group(1)}"
                declarations.setdefault(class_name, []).append(relative_source)
    return declarations


def _device_test_inventory_errors(configured, declarations, key_name="DEVICE_TEST_CLASSES"):
    errors = []
    duplicates = sorted(name for name, count in Counter(configured).items() if count > 1)
    if duplicates:
        errors.append(f"duplicate {key_name} entries: {', '.join(duplicates)}")
    for name in configured:
        sources = declarations.get(name, [])
        if not sources:
            errors.append(
                f"{key_name} entry {name} has no Kotlin/Java class declaration "
                "in the Debug androidTest source roots."
            )
        elif len(sources) > 1:
            errors.append(
                f"{key_name} entry {name} is ambiguous; declarations found in "
                f"{', '.join(sources)}."
            )
    return errors


class AndroidNdkTest(unittest.TestCase):
    def setUp(self):
        from tools import android_ndk
        self.ndk = android_ndk
        output = patch.object(android_ndk, "print", create=True)
        output.start()
        self.addCleanup(output.stop)
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.sdk = Path(root.name)
        self.version = self.ndk.ndk_version()
        self.home = self.sdk / "ndk" / self.version
        self.home.mkdir(parents=True)
        self.properties = self.home / "source.properties"
        self.manager = self.sdk / "cmdline-tools/latest/bin" / ("sdkmanager.bat" if os.name == "nt" else "sdkmanager")
        self.manager.parent.mkdir(parents=True)
        self.manager.touch()

    def install(self):
        self.properties.write_text(f"Pkg.Revision = {self.version}\n", encoding="utf8")
        self.build_tool = "ndk-build.cmd" if os.name == "nt" else "ndk-build"
        clang = "windows-x86_64/bin/clang.exe" if os.name == "nt" else "linux-x86_64/bin/clang"
        for name in (self.build_tool, "toolchains/llvm/prebuilt/" + clang):
            tool = self.home / name
            tool.parent.mkdir(parents=True, exist_ok=True)
            tool.write_bytes(b"tool")
            tool.chmod(0o755)

    def test_complete_installation_skips_sdkmanager(self):
        self.install()
        with patch.object(subprocess, "run") as run:
            self.ndk.ensure_ndk(self.sdk)
            run.assert_not_called()

    def test_failed_download_then_valid_installation(self):
        def install_on_retry(command, **kwargs):
            self.assertEqual(command[0], str(self.manager))
            self.assertEqual(command[-1], f"ndk;{self.version}")
            self.assertTrue(kwargs["check"])
            self.assertGreater(kwargs["timeout"], 0)
            if run.call_count == 1:
                raise subprocess.CalledProcessError(1, command, stderr="Archive is not a ZIP archive")
            self.install()

        with patch.object(subprocess, "run", side_effect=install_on_retry) as run, patch("time.sleep") as delay:
            self.ndk.ensure_ndk(self.sdk)
            self.assertEqual(run.call_count, 2)
            delay.assert_called_once()

    def test_sdkmanager_on_path_still_targets_requested_sdk(self):
        self.manager.unlink()
        with patch("shutil.which", return_value="alternate/sdkmanager"), \
                patch.object(subprocess, "run", side_effect=lambda *a, **kw: self.install()) as run:
            self.ndk.ensure_ndk(self.sdk)
            self.assertEqual(run.call_args.args[0][:2], ["alternate/sdkmanager", f"--sdk_root={self.sdk}"])

    def test_timeout_or_incomplete_installation_cannot_pass(self):
        for case in ("timeout", "wrong revision", "empty tool"):
            self.install()
            failure = None
            if case == "empty tool":
                (self.home / self.build_tool).write_bytes(b"")
            elif case == "wrong revision":
                self.properties.write_text("Pkg.Revision = 1.0.0\n", encoding="utf8")
            else:
                self.properties.unlink()
                failure = subprocess.TimeoutExpired("sdkmanager", 1)
            with self.subTest(case=case), patch.object(subprocess, "run", side_effect=failure) as run, \
                    patch("time.sleep") as delay:
                with self.assertRaisesRegex(RuntimeError, self.version):
                    self.ndk.ensure_ndk(self.sdk)
                self.assertEqual(run.call_count, 3)
                self.assertEqual(delay.call_count, 2)


class CiRoutingTest(unittest.TestCase):
    def test_allowlist_does_not_skip_packaged_data_or_build_logic(self):
        for path in ("README.md", "docs/deep/test.md", "AGENTS.md", "CONTRIBUTING.md"):
            self.assertTrue(ci.is_documentation(path), path)
        for path in ("app/src/main/assets/help.md", ".github/workflows/ci.yml",
                     "verify.ps1", "tools/ci.py", "docs/sample.bin", "README.md.kt"):
            self.assertFalse(ci.is_documentation(path), path)

    def test_scope_keeps_core_checks_and_selects_affected_variants(self):
        self.assertEqual(ci.select_scope(["app/src/test/java/FooTest.kt", "README.md"]), ("Core", []))
        for path in ("app/src/main/java/com/example/Foo.kt", "app/src/main/kotlin/Foo.kt",
                     "app/src/main/res/values/strings.xml", "app/src/main/assets/active.bin"):
            self.assertEqual(ci.select_scope([path, "README.md"]), ("Full", []), path)
        suites = {
            "ipv6-pass-through/test/java/Ipv6VpnPassThroughInstrumentedTest.kt": "ipv6-pass-through",
            "vpn-network-recovery/test/java/WifiAndAirplaneRecoveryInstrumentedTest.kt": "vpn-network-recovery",
            "upstream-dns/test/assets/upstream-test-server.p12": "upstream-dns",
            "vpn-tunnel/test/java/VpnTunnelRegressionInstrumentedTest.kt": "vpn-tunnel",
            "vpn-lifecycle/app/AndroidManifest.xml": "vpn-lifecycle",
        }
        device_root = "app/src/androidTest/device"
        for source, variant in suites.items():
            self.assertEqual(ci.select_scope([f"{device_root}/{source}"]),
                             ("Selected", [variant]), source)
        self.assertEqual(ci.select_scope([f"{device_root}/{source}" for source in suites]),
                         ("Selected", ["ipv6-pass-through", "upstream-dns", "vpn-lifecycle",
                                       "vpn-network-recovery", "vpn-tunnel"]))

    def test_shared_hooks_cannot_be_narrowed_by_device_changes(self):
        hooks = "app/src/androidTest/device/shared/app/kotlin/io/github/xiangwang2000/dnsshield/service/DnsVpnServiceTestHooks.kt"
        lifecycle_test = "app/src/androidTest/device/vpn-lifecycle/app/AndroidManifest.xml"
        self.assertEqual(ci.select_scope([hooks]), ("Full", []))
        self.assertEqual(ci.select_scope([lifecycle_test, hooks]),
                         ("Full", []))

    def test_shared_configuration_and_unknown_paths_fail_closed(self):
        for path in ("app/build.gradle.kts", "gradle/libs.versions.toml", "gradle.properties",
                     "app/src/main/AndroidManifest.xml", "app/src/main/cpp/Android.mk",
                     "app/src/androidTest/java/Shared.kt", ".github/workflows/ci.yml",
                     "app/src/androidTest/device/unknown/test/java/Foo.kt",
                     "app/src/androidTest/device/vpn-tunnel/Foo.kt",
                     "verify.ps1", "tools/ci.py", "unexpected/file"):
            self.assertEqual(ci.select_scope([path, "app/src/androidTest/device/vpn-lifecycle/app/AndroidManifest.xml"]),
                             ("Full", []), path)
        self.assertEqual(ci.select_scope(None), ("Full", []))
        self.assertEqual(ci.select_scope([]), ("Full", []))
        self.assertEqual(ci.select_scope(["docs/test.md"]), ("Docs", []))

    def test_device_test_classes_exist_once_in_debug_android_test_sources(self):
        workflow = (ci.ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        try:
            configured = _configured_device_test_classes(workflow)
        except ValueError as error:
            self.fail(str(error))
        declarations = _debug_android_test_class_declarations(ci.ROOT)
        errors = _device_test_inventory_errors(configured, declarations)
        self.assertEqual(errors, [], "\n".join(errors))

    def test_api24_room_smoke_classes_exist_once_in_debug_android_test_sources(self):
        workflow = (ci.ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        configured = _configured_device_test_classes(workflow, "API24_TEST_CLASSES")
        self.assertEqual(configured, [
            "io.github.xiangwang2000.dnsshield.data.DnsDaoInstrumentedTest",
            "io.github.xiangwang2000.dnsshield.data.DnsServerMigrationInstrumentedTest",
            "io.github.xiangwang2000.dnsshield.blocking.DomainNameNormalizerInstrumentedTest",
        ])
        declarations = _debug_android_test_class_declarations(ci.ROOT)
        errors = _device_test_inventory_errors(configured, declarations, "API24_TEST_CLASSES")
        self.assertEqual(errors, [], "\n".join(errors))
        for name in configured:
            self.assertEqual(1, len(declarations.get(name, [])), name)

    def test_api24_api34_and_vpn_tunnel_jobs_remain_in_the_required_gate(self):
        workflow = (ci.ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        for required in (
            "name: API 24 Room and migration smoke",
            "api-level: 24",
            "target: google_apis",
            "arch: x86_64",
            "name: Instrumented device tests",
            "api-level: 34",
            "needs: [android, api24, windows, device]",
            "name: Windows verification",
            "API24_RESULT: ${{ needs.api24.result }}",
            "DEVICE_RESULT: ${{ needs.device.result }}",
            'test "$DEVICE_RESULT" = success',
            'test "$API24_RESULT" = success',
            ":app:installVpnTunnelTest",
            ":app:connectedVpnTunnelTestAndroidTest",
            "VpnTunnelRegressionInstrumentedTest",
            "ACTIVATE_VPN allow",
            "android.permission.POST_NOTIFICATIONS",
            "name: Verify VPN tunnel reload report",
            "connected/vpnTunnelTest",
            'report_dir.glob("TEST-*.xml")',
            'case.attrib.get("classname") == class_name',
            'case.attrib.get("name") == method',
            'case.find(name) is not None for name in ("failure", "error", "skipped")',
        ):
            self.assertIn(required, workflow)

    def test_windows_tool_checks_use_pwsh(self):
        workflow = (ci.ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        windows = workflow.split("\n  windows:\n", 1)[1].split("\n  verify:\n", 1)[0]
        self.assertIn("shell: pwsh", windows)
        self.assertNotIn("shell: powershell", windows)

    def test_lifecycle_regressions_cover_both_consent_states(self):
        runner = (ci.ROOT / "tools/test-vpn-regressions.ps1").read_text(encoding="utf-8")
        before, after = runner.split('"ACTIVATE_VPN", "allow"')
        before = before.split('"ACTIVATE_VPN", "ignore"')[1]
        lifecycle = ci.ROOT / "app/src/androidTest/device/vpn-lifecycle/test"
        counts = {p.stem: len(re.findall(r"^\s*@Test\b", p.read_text(encoding="utf-8"), re.M))
                  for p in lifecycle.rglob("*InstrumentedTest.kt")}
        approved = "VpnServiceIntentRecoveryInstrumentedTest"
        self.assertEqual(counts.pop(approved), 6)
        self.assertIn(f'Invoke-RegressionSuite "vpn-lifecycle" @("{approved}") 6', after)
        self.assertEqual(sum(counts.values()), 7)
        self.assertCountEqual(re.findall(r"\.(\w+InstrumentedTest)\"", before), counts.keys())
        self.assertIn(') 7 "unapproved.txt"', before)

    def test_ksp_repository_policy(self):
        settings = (ci.ROOT / "settings.gradle.kts").read_text(encoding="utf-8")
        plugins, _, dependencies = settings.partition("dependencyResolutionManagement")
        self.assertIn('val ksp = "com.google.devtools.ksp"', plugins)
        self.assertIn('requested.id.id == ksp', plugins)
        self.assertIn('useModule("$ksp:symbol-processing-gradle-plugin:${requested.version}")', plugins)
        self.assertIn("gradlePluginPortal()", plugins)
        for section, group in ((plugins, 'ksp'), (dependencies, '"com.google.devtools.ksp"')):
            self.assertIn("mavenCentral()", section)
            self.assertRegex(section, r'google\s*\{\s*content\s*\{[^{}]*' + re.escape(f'excludeGroup({group})'))

    def test_ndk_is_ready_before_gradle_or_emulator_in_all_android_jobs(self):
        workflow = (ci.ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        for job, first_build in (("android", "Verify repository"), ("api24", "Run Room and migration smoke"),
                                 ("device", "Build upstream test APKs")):
            section = re.split(
                r"^  \w+:$", workflow.split(f"\n  {job}:\n", 1)[1], maxsplit=1, flags=re.M)[0]
            with self.subTest(job=job):
                self.assertIn("name: Set up JDK\n        id: java", section)
                setup = "if: steps.java.outcome == 'success'\n        run: python -m tools.android_ndk"
                self.assertLess(section.index("id: java"), section.index(setup))
                self.assertLess(section.index(setup), section.index("name: " + first_build))

    def test_device_partitions_preserve_coverage_and_isolate_reports(self):
        workflow = (ci.ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        device = workflow.split("\n  device:\n", 1)[1].split("\n  windows:\n", 1)[0]
        self.assertIn("fail-fast: false", device)
        self.assertIn("script: ${{ matrix.commands }}", device)
        self.assertIn("device-reports-${{ github.run_id }}-${{ matrix.suite }}", device)
        suites = re.findall(r"^          - suite: (\w+)\n((?: {12,}[^\n]*\n)+)", device, re.M)
        self.assertCountEqual([name for name, _ in suites], ["debug", "vpn", "upstream", "release"])
        commands = dict(suites)
        self.assertIn("api-level: ${{ matrix.api-level }}", device)
        for suite, command in commands.items():
            api = 35 if suite == "upstream" else 34
            self.assertIn(f"api-level: {api}\n", command)
        self.assertIn("target: ${{ (matrix.suite == 'debug' || matrix.suite == 'upstream') && 'default' || 'google_apis' }}", device)
        self.assertIn(":app:connectedDebugAndroidTest", commands["debug"])
        self.assertIn('class="$DEVICE_TEST_CLASSES"', commands["debug"])
        for suite, cache in (("debug", "core"), ("vpn", "isolated"), ("upstream", "isolated"), ("release", "device")):
            self.assertIn(f"cache: {cache}\n", commands[suite])
        self.assertIn("if: matrix.suite == 'release' && steps.device-cache.outcome == 'success'", device)
        vpn = commands["vpn"]
        self.assertEqual(vpn.count("./gradlew --daemon "), 3)
        sequence = [":app:assembleVpnLifecycleTest :app:assembleVpnLifecycleTestAndroidTest",
                    'tools/test-vpn-regressions.ps1 -Serial "$ANDROID_SERIAL" -LifecycleOnly',
                    ":app:installVpnTunnelTest",
                    "ACTIVATE_VPN allow", "android.permission.POST_NOTIFICATIONS",
                    ":app:connectedVpnTunnelTestAndroidTest"]
        offsets = [vpn.index(step) for step in sequence]
        self.assertEqual(offsets, sorted(offsets))
        self.assertIn("VpnTunnelRegressionInstrumentedTest", vpn)
        self.assertNotIn("VpnTunnelRegressionInstrumentedTest#", vpn)
        setup = device.split("      - name: Run instrumented tests", 1)[0]
        build = setup.split("      - name: Build upstream test APKs", 1)[1].split("      - name:", 1)[0]
        self.assertIn("matrix.suite == 'upstream' && steps.scope.outputs.docs_only != 'true'", build)
        self.assertLess(build.index("upstream-dns,vpn-network-recovery"), build.index("./gradlew --stop"))
        self.assertNotIn("verify.ps1", commands["upstream"])
        self.assertIn("screen_off_timeout", commands["upstream"])
        self.assertIn("tools/test-vpn-regressions.ps1", commands["upstream"])
        self.assertIn("ui.DashboardUsabilityInstrumentedTest", workflow)
        script = (ci.ROOT / "tools/test-vpn-regressions.ps1").read_text(encoding="utf-8")
        self.assertIn("[int]$sdk -ne 35", script)
        self.assertIn("$env:GITHUB_ACTIONS -eq 'true'", script)
        self.assertLess(script.index("Restore-CiLauncher $device"), script.index("Invoke-RegressionGroup $classes"))
        for name in ("DohFailureBackoffTunInstrumentedTest", "DohLoopbackInstrumentedBenchmarkTest",
                     "UdpPrimaryFailoverInstrumentedTest",
                     "DnsResponseCacheEvictionInstrumentedTest", "DnsTcpTunInstrumentedTest",
                     "Test-InstrumentationPassed"):
            self.assertIn(name, script)
        self.assertIn("test-vpn-regressions.ps1", (ci.ROOT / "tools/release.ps1").read_text(encoding="utf-8"))
        self.assertIn("bash tools/verify-release-logcat.sh", commands["release"])
        self.assertIn("Verify VPN tunnel reload report\n        if: matrix.suite == 'vpn'", device)
        self.assertIn("Verify Release APK signature\n        if: matrix.suite == 'release'", device)
        self.assertIn("Get-ApkSignerDigests", device)
        release = (ci.ROOT / "tools/verify-release-logcat.sh").read_text(encoding="utf-8")
        self.assertEqual((workflow + release).split().count(":app:assembleRelease"), 1)
        self.assertIn(":app:assembleReleaseAndroidTest", release)
        self.assertIn('verify_release_apk_assets.py --apk "$release_apk"', release)
        self.assertIn('adb install "$release_apk"', release)
        self.assertIn("ReleaseLogcatPrivacyInstrumentation", release)

    def test_signing_tools_do_not_use_password_arguments_or_install_times(self):
        setup = (ci.ROOT / "tools/setup-release-signing.ps1").read_text(encoding="utf-8")
        for option in ("-storepass", "-keypass"):
            self.assertIn(option + ":env DNS_SHIELD_SETUP_PASSWORD", setup)
            self.assertNotIn(option + " $password", setup)
        for path in ("tools/release.ps1", ".github/workflows/ci.yml"):
            source = (ci.ROOT / path).read_text(encoding="utf-8")
            self.assertIn("Get-ReleaseBuildTools", source)
            self.assertNotIn("Sort-Object LastWriteTime", source)

    def test_api24_parser_diagnostics_name_the_setting(self):
        cases = (
            ("", "expected one API24_TEST_CLASSES key, found 0"),
            (
                "      API24_TEST_CLASSES: 'io.example.FirstTest'\n"
                "      API24_TEST_CLASSES: 'io.example.SecondTest'",
                "expected one API24_TEST_CLASSES key, found 2",
            ),
            ("      API24_TEST_CLASSES: ''", "API24_TEST_CLASSES is empty"),
        )
        for workflow, message in cases:
            with self.subTest(workflow=workflow):
                with self.assertRaisesRegex(ValueError, "API24_TEST_CLASSES") as raised:
                    _configured_device_test_classes(workflow, "API24_TEST_CLASSES")
                self.assertIn(message, str(raised.exception))

    def test_api24_inventory_diagnostics_name_the_setting(self):
        configured = ["io.example.ExistingTest", "io.example.ExistingTest", "io.example.MissingTest"]
        errors = _device_test_inventory_errors(
            configured,
            {"io.example.ExistingTest": ["app/src/androidTest/java/ExistingTest.kt"]},
            "API24_TEST_CLASSES",
        )
        self.assertEqual(errors, [
            "duplicate API24_TEST_CLASSES entries: io.example.ExistingTest",
            "API24_TEST_CLASSES entry io.example.MissingTest has no Kotlin/Java class declaration "
            "in the Debug androidTest source roots.",
        ])

    def test_device_test_inventory_reports_duplicate_and_missing_entries(self):
        existing = "io.example.ExistingTest"
        missing = "io.example.MissingTest"
        configured = _configured_device_test_classes(
            f"      DEVICE_TEST_CLASSES: '{existing},{existing},{missing}'"
        )
        errors = _device_test_inventory_errors(
            configured, {existing: ["app/src/androidTest/java/ExistingTest.kt"]}
        )
        self.assertEqual(errors, [
            f"duplicate DEVICE_TEST_CLASSES entries: {existing}",
            f"DEVICE_TEST_CLASSES entry {missing} has no Kotlin/Java class declaration "
            "in the Debug androidTest source roots.",
        ])

    def test_device_test_inventory_ignores_commented_and_literal_declarations(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            kotlin_source = root / "app/src/androidTest/java/io/example/RenamedTest.kt"
            java_source = root / "app/src/androidTest/java/io/example/RenamedJavaTest.java"
            kotlin_source.parent.mkdir(parents=True)
            kotlin_source.write_text(
                "package io.example\n"
                "/* outer comment\n"
                "    /* nested comment */\n"
                "class OldTest\n"
                "*/\n"
                'val commentMarkers = "/* //"\n'
                "val slash = '/'\n"
                "class RenamedTest\n"
                "val raw = \"\"\"\n"
                "class RawStringFake\n"
                "\"\"\"\n",
                encoding="utf-8",
            )
            java_source.write_text(
                "package io.example;\n"
                "/*\n"
                "class OldJavaTest\n"
                "*/\n"
                "// class LineCommentFake\n"
                "public class RenamedJavaTest {\n"
                '  String value = "class StringLiteralFake";\n'
                "}\n",
                encoding="utf-8",
            )

            declarations = _debug_android_test_class_declarations(root)

        self.assertIn("io.example.RenamedTest", declarations)
        self.assertIn("io.example.RenamedJavaTest", declarations)
        for ignored in (
            "io.example.OldTest",
            "io.example.RawStringFake",
            "io.example.OldJavaTest",
            "io.example.LineCommentFake",
        ):
            self.assertNotIn(ignored, declarations)
        errors = _device_test_inventory_errors(["io.example.OldTest"], declarations)
        self.assertIn("no Kotlin/Java class declaration", errors[0])

    def test_git_history_merge_base_rename_and_unknown_history(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            def git(*args):
                return subprocess.check_output(["git", *args], cwd=root, stderr=subprocess.PIPE).decode().strip()
            git("init", "-q")
            git("config", "user.name", "CI test")
            git("config", "user.email", "ci@example.invalid")
            (root / "README.md").write_text("base\n")
            git("add", ".")
            git("commit", "-qm", "base")
            base = git("rev-parse", "HEAD")
            (root / "README.md").write_text("docs\n")
            git("commit", "-qam", "docs")
            head = git("rev-parse", "HEAD")
            event = {"pull_request": {"base": {"sha": base}, "head": {"sha": head}}}
            docs = ("Docs", [])
            full = ("Full", ["ipv6-pass-through", "upstream-dns", "vpn-lifecycle",
                             "vpn-network-recovery", "vpn-tunnel"])
            self.assertEqual(ci.classify(event, root), docs)
            self.assertEqual(ci.classify({"before": base, "after": head}, root), docs)
            for before in (head, "0" * 40, "f" * 40):
                self.assertEqual(ci.classify({"before": before, "after": head}, root), full)
            self.assertEqual(ci.classify({}), full)
            (root / "source.kt").write_text("source\n")
            git("add", ".")
            git("commit", "-qm", "source")
            source = git("rev-parse", "HEAD")
            (root / "docs").mkdir()
            git("mv", "source.kt", "docs/source.md")
            git("commit", "-qm", "rename")
            self.assertEqual(ci.classify({"before": source, "after": git("rev-parse", "HEAD")}, root), full)
            # Net documentation-only changes are safe even if an intermediate commit had source.
            event["pull_request"]["head"]["sha"] = git("rev-parse", "HEAD")
            self.assertEqual(ci.classify(event, root), docs)
            (root / "retained.kt").write_text("source\n")
            git("add", ".")
            git("commit", "-qm", "retained source")
            (root / "README.md").write_text("last commit is docs\n")
            git("commit", "-qam", "last docs")
            # The PR includes source even when its most recent commit is documentation.
            event["pull_request"]["head"]["sha"] = git("rev-parse", "HEAD")
            self.assertEqual(ci.classify(event, root), full)


    def test_docs_validation_rejects_missing_and_empty_links(self):
        errors, count, _ = ci.documentation_errors(
            "[ok](../README.md)\n[bad](missing.md)\n[empty]()\n",
            Path("docs/example.md"), {"README.md"})
        self.assertEqual(count, 2)
        self.assertEqual(len(errors), 2)

    def test_fences_external_urls_and_local_evidence(self):
        fence = chr(96) * 3
        text = f"{fence}text\n[example](missing)\n{fence}\n[web](https://example.invalid)\n"
        text += "[raw](../captures/local.txt)\n[anchor](#section)\n"
        errors, count, evidence = ci.documentation_errors(text, Path("docs/example.md"), set())
        self.assertEqual((errors, count, evidence), ([], 0, 1))
        errors, _, _ = ci.documentation_errors(fence + "\nunclosed", Path("README.md"), set())
        self.assertTrue(errors)

    def test_html_image_and_deleted_target(self):
        errors, count, _ = ci.documentation_errors(
            '<img src="icon.png">\n[old](docs/deleted.md)\n',
            Path("README.md"), {"icon.png"})
        self.assertEqual(count, 2)
        self.assertEqual(len(errors), 1)


    def test_docs_validation_handles_uncommitted_moves_and_ignores_private_files(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)

            def git(*args):
                return subprocess.check_output(["git", *args], cwd=root, stderr=subprocess.PIPE)

            git("init", "-q")
            (root / "docs").mkdir()
            (root / "README.md").write_text("[old](docs/old.md)\n", encoding="utf-8")
            (root / "docs/old.md").write_text("Historical result\n", encoding="utf-8")
            git("add", "README.md", "docs/old.md")
            (root / "docs/old.md").unlink()
            (root / "docs/archive").mkdir()
            (root / "docs/archive/old.md").write_text("Historical result\n", encoding="utf-8")
            (root / "README.md").write_text("[docs](docs/README.md)\n", encoding="utf-8")
            (root / "docs/README.md").write_text("[history](archive/old.md)\n", encoding="utf-8")
            (root / ".gitignore").write_text("docs/private.md\n", encoding="utf-8")
            (root / "docs/private.md").write_text("[ignored](missing.md)\n", encoding="utf-8")
            with patch.object(ci, "ROOT", root), patch.object(ci, "git", side_effect=git):
                ci.verify_docs()
                (root / "docs/README.md").write_text("[private](private.md)\n", encoding="utf-8")
                with self.assertRaisesRegex(SystemExit, "missing .*target"):
                    ci.verify_docs()


if __name__ == "__main__":
    unittest.main()
