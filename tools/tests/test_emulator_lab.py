"""Exercise device selection and cleanup without starting adb or an emulator."""
import os
import subprocess
import tempfile
import unittest
from contextlib import nullcontext
from pathlib import Path
from unittest.mock import Mock, patch, call

from tools import emulator_lab as lab


class LabLauncherTest(unittest.TestCase):
    def test_shared_adb_or_occupied_ports_stop_before_launch(self):
        with patch.object(lab.subprocess, "Popen") as launch:
            for port in (5037, lab.PORT, lab.PORT + 1):
                with self.subTest(port=port), patch.dict(os.environ, {}, clear=True), \
                        patch.object(lab, "listening", side_effect=lambda p: p == port), \
                        self.assertRaisesRegex(RuntimeError, "free ports"), lab.adb_server(None):
                    self.fail("unexpected launch")
            with patch.dict(os.environ, ADB_SERVER_SOCKET="tcp:example.invalid:5037"), \
                    self.assertRaisesRegex(RuntimeError, "local adb"), lab.adb_server(None):
                self.fail("unexpected launch")
            launch.assert_not_called()

    def test_different_or_exited_emulator_never_receives_root(self):
        process = Mock()
        process.poll.return_value = None
        with patch.object(lab, "adb", side_effect=["1", "unrelated\nOK"]) as adb:
            with self.assertRaisesRegex(RuntimeError, "Refusing"):
                lab.wait_ready(process, "lab")
            self.assertNotIn(call("root"), adb.call_args_list)
            process.poll.return_value = 1
            with self.assertRaisesRegex(RuntimeError, "exited"):
                lab.wait_ready(process, "lab")
            self.assertEqual(adb.call_count, 2)

    def test_shutdown_rechecks_identity_after_a_timeout(self):
        process = Mock()
        process.poll.side_effect = [None, None, 0]
        with patch.object(lab, "listening", side_effect=[True, True, False, False]), \
                patch.object(lab.time, "sleep"), patch.object(lab, "adb", side_effect=[
                    "lab", subprocess.TimeoutExpired("adb", 5), "lab", "OK"]) as adb:
            lab.stop_emulator(process, "lab")
            self.assertEqual([c.args for c in adb.call_args_list],
                             [("emu", "avd", "name"), ("emu", "kill")] * 2)
            process.terminate.assert_not_called()

    def test_shutdown_reports_leftover_ports_without_killing_another_avd(self):
        process = Mock()
        process.poll.return_value = None
        with patch.object(lab, "listening", return_value=True), patch.object(lab.time, "sleep"), \
                patch.object(lab, "adb", side_effect=[subprocess.TimeoutExpired("adb", 5), "other"]) as adb:
            with self.assertRaisesRegex(RuntimeError, "remaining emulator ports"):
                lab.stop_emulator(process, "lab")
            self.assertEqual([c.args for c in adb.call_args_list], [("emu", "avd", "name")] * 2)
            process.terminate.assert_called_once()

    def test_test_failure_closes_only_the_temporary_emulator(self):
        with tempfile.TemporaryDirectory() as folder, \
                patch.object(lab, "adb_server", return_value=nullcontext()), \
                patch.object(lab, "wait_ready"), patch.object(lab.time, "sleep"), \
                patch.object(lab, "listening", side_effect=[True, False, False]), \
                patch.object(lab.subprocess, "Popen") as launch, patch.object(lab, "adb") as adb:
            process = launch.return_value
            process.poll.side_effect = [None, 0]
            with self.assertRaisesRegex(ValueError, "bad evidence"):
                with lab.emulator("emulator", Path(folder)) as (_, name):
                    args = launch.call_args.args[0]
                    self.assertIn("-read-only", args)
                    self.assertIn("-no-snapshot", args)
                    self.assertEqual(args[args.index("-avd") + 1], name)
                    home = Path(launch.call_args.kwargs["env"]["ANDROID_AVD_HOME"])
                    self.assertTrue((home / (name + ".avd") / "config.ini").is_file())
                    adb.return_value = name + "\nOK"
                    raise ValueError("bad evidence")
            self.assertFalse(home.exists())
            self.assertIn(("emu", "kill"), [c.args for c in adb.call_args_list])
            process.terminate.assert_not_called()
