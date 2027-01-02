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

        groups, cpu, elapsed, _, controls = parse(samples)
        self.assertIsNone(controls["tun_rx"])
        self.assertEqual([len(groups[name]) for name in ("udp-block", "udp-hit", "udp-miss")], [3, 6, 1])
        self.assertEqual((cpu, elapsed), (20, 100))
        for row in ("Q,0,1,0,1234000,0", "Q,0,0,1,1234000,0", samples[2]):
            with self.subTest(row=row), self.assertRaises(ValueError):
                parse([samples[0], row, *samples[2:]])
        for lines in (samples[:-1], ["S,100000000,20,2,0", *samples[1:]],
                      ["S,99000000,20,1,0", *samples[1:]]):
            with self.assertRaises(ValueError):
                parse(lines)

    def test_control_timings_cannot_replace_app_cpu_or_hide_a_short_wait(self):
        rows = ["S,45000000,10,1,1,500000,40200000", "Q,0,4,3,45000000,0"]
        params = (1, 0, 1, 0)
        _, cpu, _, _, controls = lab.measure("\n".join(rows), "android5", params)
        self.assertEqual(cpu, 10)
        self.assertEqual((controls["probe_cpu_ms"], controls["mean_wait_ms"]), (0.5, 20.1))
        for fields in ("0,40200000", "500000,39999999", "500000"):
            with self.assertRaises(ValueError):
                lab.measure("S,45000000,10,1,1," + fields + "\n" + rows[1], "android5", params)

    def test_serial_miss_split_and_tun_counts_for_udp_and_reused_tcp(self):
        for case, mode, every in (("udp", 0, 0), ("reuse", 2, -1)):
            params = (10, 10, every, 0)
            segments = "20,10" if mode == 2 else "0,0"
            rows = [f"S,100000000,20,1,0,5000000,0,10,20,{segments}"]
            rows.extend(f"Q,{i},{kind},{mode},1500000,300000,{900000 if kind == 2 else 0}"
                        for i, kind in enumerate([0] * 3 + [1] * 6 + [2]))
            groups, _, _, _, controls = lab.measure("\n".join(rows), case, params)
            self.assertEqual(groups[case + "-miss"], [1.5])
            self.assertEqual((controls["miss_to_reply_ms"], controls["miss_from_reply_ms"]), (0.9, 0.6))
            self.assertEqual((controls["tun_tx"], controls["tun_rx"]), (10, 20))
            self.assertEqual(controls["tcp_in_no_payload"], 10 if mode == 2 else None)
            with self.assertRaisesRegex(ValueError, "TCP segment counts"):
                lab.measure("\n".join([rows[0].rsplit(",", 2)[0] + ",0,10", *rows[1:]]), case, params)
            for old, new in (("900000", "0"), ("900000", "1500000"), ("0,10,20", "0,-1,20"),
                             ("300000,0", "300000,1"), ("300000,0", "300000")):
                with self.subTest(case=case, new=new), self.assertRaises(ValueError):
                    lab.measure("\n".join(rows).replace(old, new), case, params)

    def test_split_prefix_uses_one_reused_tcp_connection_outside_the_original_cases(self):
        name, params = lab.SPLIT_TCP
        count, step, every, _ = params
        self.assertNotIn(name, lab.CASES)
        self.assertEqual(every, -2)
        rows = [f"S,{count * step * 1000000},20,{count // 10},0,5000000,0,40,60,60,20"]
        rows.extend(f"Q,{i},{k},2,1500000,0,{900000 if k == 2 else 0}"
                    for i, k in enumerate(([0] * 3 + [1] * 6 + [2]) * (count // 10)))
        groups, *_, controls = lab.measure("\n".join(rows), name, params)
        self.assertEqual(len(groups[name]), count)
        self.assertEqual(controls["tcp_in_no_payload"], 40)
        with self.assertRaisesRegex(ValueError, "invalid sample"):
            lab.measure("\n".join(rows).replace("Q,0,0,2,", "Q,0,0,1,"), name, params)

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
        runs["A", "new"] = [(1, [5], 10, 100, [])]
        for label in ("android-large", "android-small"):
            runs["B", label] = [(i, *part[1:]) for part in runs["A", label]
                                for i in [2 if part[0] == 1 else 3]]
        with tempfile.TemporaryDirectory() as tmp:
            lab.summarize(Path(tmp), runs)
            with (Path(tmp) / "summary.csv").open(encoding="utf8") as stream:
                rows = [row for row in csv.DictReader(stream) if row["apk"] == "A" and row["case"] != "new"]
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

    def test_relative_regression_requires_consistent_pairs_and_absolute_delta(self):
        def runs(b1, b2, cpu=500, tail=1):
            return {("A", "new"): [(i, [11] * 30, 500, 15000, []) for i in (1, 4)],
                    ("B", "new"): [(i, [b] * 30, cpu, 15000, []) for i, b in ((2, b1), (3, b2))],
                    ("A", "udp-miss"): [(i, [1] * 100, None, None, []) for i in (1, 4)],
                    ("B", "udp-miss"): [(i, [1] * 98 + [tail] * 2, None, None, []) for i in (2, 3)]}
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            lab.summarize(directory, runs(110, 11, 749, 2.99))
            for samples, reason in [(runs(110, 110), "new/median_ms"),
                                    (runs(11, 11, 750), "new/app_cpu_ms"),
                                    (runs(11, 11, tail=3), "udp-miss/p99_ms")]:
                with self.assertRaisesRegex(RuntimeError, reason):
                    lab.summarize(directory, samples)
            samples = runs(11, 11)
            samples["B", "udp-miss"].pop()
            with self.assertRaisesRegex(ValueError, "unpaired"):
                lab.summarize(directory, samples)

    def test_idle_gate_compares_quiet_cpu_rates_and_skips_missing_quiet_windows(self):
        runs = {}
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            for apk, indexes in (("A", (1, 4)), ("B", (2, 3))):
                runs[apk, "new"] = [(i, [5], 10, 500, []) for i in indexes]
                runs[apk, "idle-quiet"] = [(i, [], 10, 50000, []) for i in indexes]
            runs["B", "idle-quiet"] = [(i, [], 100, 10000, []) for i in (2, 3)]
            with self.assertRaisesRegex(RuntimeError, "idle-quiet/cpu_ms_per_min"):
                lab.summarize(directory, runs)
            runs["B", "idle-traffic"] = [runs["B", "idle-quiet"].pop()]
            lab.summarize(directory, runs)
            self.assertIn("insufficient quiet windows", (directory / "comparison.csv").read_text())

    def test_idle_process_clock_preserves_sub_tick_cpu_and_rejects_mixed_units(self):
        raw = "I_NS,0,10000000001,250001,0,0\nI_NS,1,9999999999,0,1,0"
        runs = {}
        with tempfile.TemporaryDirectory() as tmp:
            lab.record_idle(Path(tmp), runs, "B", "clean-idle", 2, raw, 20000)
        self.assertEqual(runs["B", "clean-idle-quiet"][0][2], 0.250001)
        self.assertEqual(runs["B", "clean-idle-traffic"][0][2], 0)
        for bad in (raw.replace("I_NS,1", "I,1"), raw.replace("I_NS", "I_US"),
                    raw.replace("250001", "-1"), raw.replace("9999999999", "9999999998")):
            with self.subTest(raw=bad), self.assertRaises(ValueError):
                lab.idle_windows(bad, 20000)

    def test_idle_splits_quiet_traffic_and_post_load_tail(self):
        raw = "I,0,10000000000,40,0,0\nI,1,10000000000,20,0,1\nI,2,10000000000,0,0,0"
        runs = {}
        with tempfile.TemporaryDirectory() as tmp:
            lab.record_idle(Path(tmp), runs, "A", "idle", 1, raw, 30000)
        self.assertEqual({k[1]: v[0][2] for k, v in runs.items()},
                         {"tail-quiet": 40, "idle-traffic": 20, "idle-quiet": 0})
        for bad in (raw.splitlines()[0], raw.replace("I,1", "I,2"), raw.replace("20,0,1", "20,0,-1")):
            with self.assertRaises(ValueError):
                lab.idle_windows(bad, 30000)

    def test_unexpected_emulator_or_existing_install_stops_before_uninstall(self):
        for owned in (False, True):
            with self.subTest(owned=owned), patch.object(lab, "owned", return_value=owned), \
                    patch.object(lab, "shell", return_value="package:" + lab.PACKAGE), \
                    patch.object(lab, "adb") as adb, self.assertRaises(RuntimeError):
                lab.setup(Path("test.apk"), (None, "token"), True)
            adb.assert_not_called()
