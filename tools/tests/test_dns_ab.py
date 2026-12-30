import csv
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from tools.dns_ab import run as lab


class DnsComparisonTest(unittest.TestCase):
    def test_reject_missing_queries_wrong_distribution_or_upstream_counts(self):
        samples = ["S,100000000,20,1,0"]
        for i, kind in enumerate([0] * 3 + [1] * 6 + [2]):
            samples.append(f"Q,{i},{kind},0,1234000,0")

        def parse(lines):
            return lab.measure("\n".join(lines), "udp", (10, 10, 0, 0))

        groups, cpu, elapsed, _ = parse(samples)
        self.assertEqual([len(groups[name]) for name in ("udp-block", "udp-hit", "udp-miss")], [3, 6, 1])
        self.assertEqual((cpu, elapsed), (20, 100))
        for row in ("Q,0,1,0,1234000,0", "Q,0,0,1,1234000,0", samples[2]):
            with self.subTest(row=row), self.assertRaises(ValueError):
                parse([samples[0], row, *samples[2:]])
        for lines in (samples[:-1], ["S,100000000,20,2,0", *samples[1:]],
                      ["S,99000000,20,1,0", *samples[1:]]):
            with self.assertRaises(ValueError):
                parse(lines)

    def test_one_percent_large_answers_are_visible_even_when_p99_is_fast(self):
        rows = ["S,3200000000,150,100,1", "Q,0,4,3,401000000,0"]
        rows.extend(f"Q,{i},3,3,27000000,0" for i in range(1, 100))
        groups, *_ = lab.measure("\n".join(rows), "android1", (100, 0, 100, 0))
        self.assertEqual(lab.p99(groups["android1"]), 27)
        self.assertEqual(groups["android-large"], [401])
        rows[0] = "S,3200000000,150,100,0"
        with self.assertRaisesRegex(ValueError, "upstream"):
            lab.measure("\n".join(rows), "android1", (100, 0, 100, 0))

    def test_android_sizes_pool_samples_once_per_round_even_in_reverse_order(self):
        runs = {("B", "new"): [(2, [5], 10, 100, [])]}
        for label, groups in (("android-large", [[400] * 2, [100] * 10]),
                              ("android-small", [[10] * 200, [20] * 198, [40] * 190])):
            runs["A", label] = [(i, times, None, None, []) for i, order in
                                ((1, groups), (4, reversed(groups))) for times in order]
        with tempfile.TemporaryDirectory() as tmp, patch("builtins.print"):
            lab.summarize(Path(tmp), runs)
            with (Path(tmp) / "summary.csv").open(encoding="utf8") as stream:
                rows = [row for row in csv.DictReader(stream) if row["apk"] == "A"]
        self.assertEqual(len(rows), 6)
        by_key = {(row["case"], row["round"]): row for row in rows}
        for i, factor in (("1", 1), ("4", 1), ("all", 2)):
            for case, count, median in (("android-large", 12, 100), ("android-small", 588, 20)):
                row = by_key[case, i]
                self.assertEqual(int(row["count"]), count * factor)
                self.assertEqual(float(row["median_ms"]), median)
                self.assertEqual(row["app_cpu_ms"], "")

    def test_serial_handshake_fails_only_for_candidate_and_keeps_evidence(self):
        with tempfile.TemporaryDirectory() as tmp, patch("builtins.print"):
            directory = Path(tmp)
            old = [(1, [419, 426, 427], 100, 1500, [])]
            new = [(2, [5, 7, 402], 50, 1500, [])]
            lab.summarize(directory, {("A", "new"): old, ("B", "new"): new})
            with self.assertRaisesRegex(RuntimeError, "Candidate TCP"):
                lab.summarize(directory, {("A", "new"): new, ("B", "new"): old})
            with (directory / "summary.csv").open(encoding="utf8") as stream:
                last = list(csv.DictReader(stream))[-1]
            self.assertEqual((last["apk"], last["median_ms"]), ("B", "426"))

    def test_unexpected_emulator_or_existing_install_stops_before_uninstall(self):
        for owned in (False, True):
            with self.subTest(owned=owned), patch.object(lab, "owned", return_value=owned), \
                    patch.object(lab, "shell", return_value="package:" + lab.PACKAGE), \
                    patch.object(lab, "adb") as adb, self.assertRaises(RuntimeError):
                lab.setup(Path("test.apk"), (None, "token"), True)
            adb.assert_not_called()
