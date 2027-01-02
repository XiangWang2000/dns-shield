"""Compare two trusted local DNS Shield APKs in a disposable API 35 AVD."""
import argparse
from collections import Counter
import csv
import hashlib
from pathlib import Path
import re
import secrets
import statistics
import subprocess
import sys
import time

from tools.emulator_lab import ROOT, adb, build_probes, emulator, owned

PACKAGE = "io.github.xiangwang2000.dnsshield"
PROBE = "/data/local/tmp/dns-ab"
# count, interval (ms), new TCP or large reply every N (-1 reuses TCP, -2 splits the length prefix), idle (ms)
CASES = {
    "udp": (1000, 10, 0, 0),
    "mix1": (1000, 10, 100, 0),
    "mix5": (1000, 10, 20, 0),
    "reuse": (1000, 10, -1, 0),
    "new": (30, 500, 1, 0),
    "android0": (200, 0, 0, 0),
    "android1": (200, 0, 100, 0),
    "android5": (200, 0, 20, 0),
}
# Keep the additional Nagle/delayed ACK test outside the original load and idle measurements.
SPLIT_TCP = ("split-tcp", (20, 300, -2, 0))
WARM = {"warm": (500, 10, 50, 0), "android-warm": (20, 0, 10, 0)}


def measure(raw, case, params):
    count, step, every, idle = params
    system = case.startswith("android")
    rows = list(csv.reader(raw.splitlines()))
    if len(rows) != count + 1 or not rows[0] or rows[0][0] != "S":
        raise ValueError(f"{case}: incomplete probe output")
    header = rows[0]
    if len(header) not in (5, 7, 11):
        raise ValueError(f"{case}: invalid counters")
    elapsed, cpu, udp, tcp = map(int, header[1:5])
    # Older captures do not contain all controls. Leave missing values blank on replay.
    probe_ms = wait_ms = tx = rx = no_data = data = None
    if len(header) >= 7:
        probe_ns, wait_ns = map(int, header[5:7])
        if probe_ns <= 0 or (wait_ns < (udp + tcp) * 20_000_000 if system else wait_ns != 0):
            raise ValueError(f"{case}: invalid probe or upstream timing")
        probe_ms = probe_ns / 1_000_000
        if system and udp + tcp > 0:
            wait_ms = wait_ns / (udp + tcp) / 1_000_000
    segmented = len(header) == 11
    if segmented:
        tx, rx, segments, payload = map(int, header[7:])
        if every < 0:
            if not 0 < payload <= segments:
                raise ValueError(f"{case}: invalid TCP segment counts")
            no_data, data = segments - payload, payload
        elif segments or payload:
            raise ValueError(f"{case}: unexpected TCP segment counts")
        if min(tx, rx) < 0:
            raise ValueError(f"{case}: invalid TUN counters")
    outbound, inbound = [], []
    if elapsed < (step * count + idle) * 1_000_000 or cpu < 0:
        raise ValueError(f"{case}: invalid measurement interval")
    groups = {case: []}
    kinds = Counter()
    lag = []
    for i, row in enumerate(rows[1:]):
        if row[:2] != ["Q", str(i)]:
            raise ValueError(f"{case}: missing or reordered sample {i}")
        if len(row) != (7 if segmented else 6):
            raise ValueError(f"{case}: inconsistent sample format")
        kind, mode, ns, late = map(int, row[2:6])
        if segmented:
            to_reply = int(row[6])
            if not system and every <= 0 and kind == 2:
                if not 0 < to_reply < ns:
                    raise ValueError(f"{case}: invalid upstream split")
                outbound.append(to_reply / 1_000_000)
                inbound.append((ns - to_reply) / 1_000_000)
            elif to_reply:
                raise ValueError(f"{case}: unexpected upstream split")
        fresh = every > 0 and i % every == 0
        if system:
            valid = mode == 3 and kind == (4 if fresh else 3)
        else:
            valid = mode == (2 if every < 0 else int(fresh)) and kind in (0, 1, 2)
        if not valid or ns <= 0 or late < 0:
            raise ValueError(f"{case}: invalid sample {i}")
        kinds[kind] += 1
        ms = ns / 1_000_000
        groups[case].append(ms)
        if system:
            groups.setdefault("android-large" if fresh else "android-small", []).append(ms)
        elif case in ("udp", "reuse"):
            groups.setdefault(case + ("-block", "-hit", "-miss")[kind], []).append(ms)
        elif case.startswith("mix") and fresh:
            groups.setdefault(case + "-tcp", []).append(ms)
        if not system:
            lag.append(late / 1_000_000)
    if not system and [kinds[i] for i in range(3)] != [count * n // 10 for n in (3, 6, 1)]:
        raise ValueError(f"{case}: unexpected traffic mix")
    if (udp, tcp) != (count if system else kinds[2], kinds[4]):
        raise ValueError(f"{case}: unexpected upstream counts UDP={udp}, TCP={tcp}")
    controls = dict(probe_cpu_ms=probe_ms, mean_wait_ms=wait_ms, tun_tx=tx, tun_rx=rx,
                    tcp_in_no_payload=no_data, tcp_in_payload=data,
                    send_lag_median_ms=statistics.median(lag) if lag else None,
                    miss_to_reply_ms=statistics.median(outbound) if outbound else None,
                    miss_from_reply_ms=statistics.median(inbound) if inbound else None)
    return groups, cpu, elapsed / 1_000_000, lag, controls


def p99(values):
    return sorted(values)[-(len(values)//100 + 1)] if values else ""


def summarize(directory, runs):
    candidate_tcp = None
    rounds = {}
    with (directory / "summary.csv").open("w", newline="", encoding="utf8") as stream:
        out = csv.writer(stream)
        out.writerow(("apk", "case", "round", "count", "mean_ms", "median_ms", "p99_ms",
                      "over_100ms", "app_cpu_ms", "elapsed_ms", "send_lag_p99_ms"))
        for (apk, case), samples in sorted(runs.items()):
            # Android response sizes share labels across the 0%, 1% and 5% cases.
            by_round = {}
            for sample in samples:
                by_round.setdefault(sample[0], []).append(sample)
            for i, parts in [*by_round.items(), ("all", samples)]:
                delays = [t for _, times, *_ in parts for t in times]
                cpu = sum(r[2] for r in parts) if parts[0][2] is not None else None
                elapsed = sum(r[3] for r in parts) if parts[0][3] is not None else None
                lag = [t for r in parts for t in r[4]]
                mean = statistics.mean(delays) if delays else ""
                median = statistics.median(delays) if delays else ""
                if i != "all" and delays:
                    metrics = {"median_ms": median}
                    if len(delays) >= 100:
                        metrics["p99_ms"] = p99(delays)
                    if cpu is not None:
                        metrics["app_cpu_ms"] = cpu
                    rounds.setdefault((apk, case), []).append((i, len(delays), metrics))
                elif i != "all" and case.endswith("-quiet"):
                    # Only compare TUN-silent time, normalized for unequal window counts.
                    rate = cpu * 60_000 / elapsed
                    rounds.setdefault((apk, case), []).append((i, 0, {"cpu_ms_per_min": rate}))
                if case == "new" and i == "all" and apk == "B":
                    candidate_tcp = median
                out.writerow((apk, case, i, len(delays), mean, median, p99(delays),
                              sum(t > 100 for t in delays), cpu, elapsed, p99(lag)))
    if candidate_tcp is None:
        raise ValueError("Missing candidate TCP samples")
    regressions = compare_rounds(directory, rounds)
    if candidate_tcp >= 200:
        raise RuntimeError("Candidate TCP median reached 200 ms; inspect summary.csv and raw samples")
    if regressions:
        raise RuntimeError("Repeated A/B regression: " + ", ".join(regressions))


# Require both a relative change and a minimum absolute difference in each AB/BA pair.
LIMITS = {"median_ms": (1.5, 0.25), "p99_ms": (2.0, 2.0), "app_cpu_ms": (1.5, 100.0),
          "cpu_ms_per_min": (1.5, 100.0)}


def compare_rounds(directory, rounds):
    regressions = []
    with (directory / "comparison.csv").open("w", newline="", encoding="utf8") as stream:
        out = csv.writer(stream)
        out.writerow(("case", "metric", "round_a", "round_b", "a", "b", "threshold", "over"))
        for case in sorted({case for _, case in rounds}):
            a = sorted(rounds.get(("A", case), []))
            b = sorted(rounds.get(("B", case), []))
            if case.endswith("-quiet"):
                expected = {apk: {i for i, _, _ in rounds[apk, "new"]} for apk in ("A", "B")}
                if any({i for i, _, _ in entries} != expected[apk] for apk, entries in (("A", a), ("B", b))):
                    out.writerow((case, "cpu_ms_per_min", "", "", "", "", "", "insufficient quiet windows"))
                    continue
            if not a or len(a) != len(b):
                raise ValueError(f"{case}: unpaired rounds")
            exceeded = Counter()
            for (ia, na, ma), (ib, nb, mb) in zip(a, b):
                if na != nb or ma.keys() != mb.keys():
                    raise ValueError(f"{case}: different workload or missing metrics")
                for metric, baseline in ma.items():
                    factor, delta = LIMITS[metric]
                    threshold = max(baseline * factor, baseline + delta)
                    over = mb[metric] >= threshold
                    exceeded[metric] += over
                    out.writerow((case, metric, ia, ib, baseline, mb[metric], threshold, over))
            regressions.extend(f"{case}/{m}" for m, n in exceeded.items() if n == len(a))
    return regressions


def idle_windows(raw, duration_ms):
    if duration_ms <= 0 or duration_ms % 10000:
        raise ValueError("Invalid idle duration")
    windows = []
    total_ns = 0
    # Older I captures stored CPU in milliseconds. Never mix units within a run.
    tag = raw.partition(",")[0]
    for index, row in enumerate(csv.reader(raw.splitlines())):
        if tag not in ("I", "I_NS") or row[:2] != [tag, str(index)]:
            raise ValueError("Invalid idle window sequence")
        elapsed, cpu, tx, rx = map(int, row[2:])
        if elapsed <= 0 or min(cpu, tx, rx) < 0:
            raise ValueError("Invalid idle counters")
        total_ns += elapsed
        cpu_ms = cpu / 1_000_000 if tag == "I_NS" else cpu
        windows.append((elapsed / 1_000_000, cpu_ms, tx, rx))
    if len(windows) != duration_ms // 10000 or total_ns < duration_ms * 1_000_000:
        raise ValueError("Incomplete idle interval")
    return windows


def record_idle(directory, runs, key, case, i, raw, duration_ms):
    path = directory / "idle.csv"
    new = not path.exists()
    with path.open("a", newline="", encoding="utf8") as stream:
        out = csv.writer(stream)
        if new:
            out.writerow(("apk", "round", "case", "window", "tx", "rx", "app_cpu_ms", "elapsed_ms"))
        for index, (elapsed, cpu, tx, rx) in enumerate(idle_windows(raw, duration_ms)):
            phase = "tail" if case == "idle" and index == 0 else case
            label = phase + ("-traffic" if tx or rx else "-quiet")
            out.writerow((key, i, label, index, tx, rx, cpu, elapsed))
            runs.setdefault((key, label), []).append((i, [], cpu, elapsed, []))


def shell(cmd, timeout=15):
    return adb("shell", cmd, timeout=timeout)


def setup(apk, lab, first):
    if not owned(*lab):
        raise RuntimeError("Lab emulator changed")
    installed = "package:" + PACKAGE in shell("pm list packages " + PACKAGE).splitlines()
    if installed == first:
        raise RuntimeError("Unexpected installed package state in disposable AVD")
    if not first and "Success" not in adb("uninstall", PACKAGE, timeout=45):
        raise RuntimeError("Could not clear the preceding test installation")
    if "Success" not in adb("install", apk, timeout=90):
        raise RuntimeError("APK installation failed")
    shell(f"cmd appops set --user current {PACKAGE} ACTIVATE_VPN allow && "
          f"pm grant {PACKAGE} android.permission.POST_NOTIFICATIONS")
    launch = f"am start -W -n {PACKAGE}/.MainActivity"
    shell(launch, 30)
    db = f"/data/user/0/{PACKAGE}/databases/dns_shield_database"
    until = time.monotonic() + 15
    while shell(f"test -s {db} && echo ready || echo waiting") != "ready":
        if time.monotonic() > until:
            raise RuntimeError("DNS Shield database was not created")
        time.sleep(.25)
    time.sleep(2)
    shell(f"am force-stop {PACKAGE}")
    # Only this newly installed lab copy gets a loopback resolver.
    config = ("UPDATE dns_servers SET primaryIp='127.0.0.1', secondaryIp=NULL, primaryDohUrl=NULL, "
              "secondaryDohUrl=NULL, allowPlaintextFallback=1, isCustom=1 WHERE isActive=1; "
              "SELECT primaryIp,resolverMode FROM dns_servers WHERE isActive=1;")
    if shell(f'sqlite3 {db} "{config}"') != "127.0.0.1|CONFIGURED":
        raise RuntimeError("Cannot isolate the upstream")
    shell(f"am start-foreground-service -n {PACKAGE}/.service.DnsVpnService -a {PACKAGE}.service.START")
    deadline = time.monotonic() + 35
    pattern = r"NetworkAgentInfo\{network\{\d+\}\s+handle\{(\d+)\}\s+ni\{VPN CONNECTED extra: VPN:" + re.escape(PACKAGE) + r"\}"
    while time.monotonic() < deadline:
        vpn = re.search(pattern, shell("dumpsys connectivity"))
        if vpn and "src 198.19.0.2" in shell("ip route get 198.19.0.1"):
            time.sleep(3)
            return int(shell("pidof " + PACKAGE)), int(vpn[1])
        time.sleep(.5)
    raise RuntimeError("VPN route was not established")


def compare(directory, paths):
    hashes = {key: hashlib.sha256(path.read_bytes()).hexdigest() for key, path in paths.items()}
    (directory / "apk.sha256").write_text("".join(f"{sha}  {k}\n" for k, sha in hashes.items()), encoding="ascii")
    binary = build_probes(directory, Path(__file__).with_name("probe.c"))
    runs = {}
    with emulator(binary, directory) as lab, (directory / "controls.csv").open(
            "w", newline="", encoding="utf8") as stream:
        out = csv.writer(stream)
        adb("push", directory / "probe", PROBE)
        shell("chmod 700 " + PROBE)
        for i, key in enumerate("ABBA", 1):
            print(f"Round {i} APK {key}", flush=True)
            if hashlib.sha256(paths[key].read_bytes()).hexdigest() != hashes[key]:
                raise RuntimeError("APK changed during comparison")
            pid, handle = setup(paths[key], lab, i == 1)
            cases = list(CASES.items())
            if i > 2:
                cases.reverse()
            idle = (0, 0, 0, 60000)
            plan = [("clean-idle", idle), *WARM.items(), *cases, ("idle", idle), SPLIT_TCP]
            for j, (case, params) in enumerate(plan):
                if not owned(*lab):
                    raise RuntimeError("Lab emulator changed")
                net = handle if case.startswith("android") else 0
                args = " ".join(map(str, [pid, i*100 + j, *params, net]))
                raw = shell(f"{PROBE} {args}", timeout=85)
                (directory / f"{i}-{key}-{case}.csv").write_text(raw + "\n", encoding="ascii")
                if int(shell("pidof " + PACKAGE)) != pid:
                    raise RuntimeError("VPN process changed during measurement")
                if not params[0]:
                    record_idle(directory, runs, key, case, i, raw, params[3])
                    print(f"  {case}: {params[3] // 10000} windows", flush=True)
                    continue
                groups, cpu, elapsed, lag, controls = measure(raw, case, params)
                if controls["tun_tx"] is None:
                    raise ValueError("Live measurements require current probe counters")
                if stream.tell() == 0:
                    out.writerow(("apk", "round", "case", "app_cpu_ms", *controls))
                out.writerow((key, i, case, cpu, *controls.values()))
                stream.flush()
                if case not in WARM:
                    for label, delays in groups.items():
                        costs = (cpu, elapsed, lag) if label == case else (None, None, [])
                        runs.setdefault((key, label), []).append((i, delays, *costs))
                print(f"  {case}: n={len(groups[case])} CPU={cpu}ms "
                      f"probe={controls['probe_cpu_ms']:.2f}ms TUN={controls['tun_tx']}/{controls['tun_rx']}",
                      flush=True)
            shell("am force-stop " + PACKAGE)
    summarize(directory, runs)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("candidate", type=Path)
    args = parser.parse_args()
    paths = {"A": args.baseline.resolve(), "B": args.candidate.resolve()}
    for path in paths.values():
        if not path.is_file() or path.suffix.lower() != ".apk":
            parser.error("Both inputs must be local APK files")
    directory = ROOT / "build/dns-ab" / (time.strftime("%Y%m%d-%H%M%S-") + secrets.token_hex(3))
    directory.mkdir(parents=True)
    print(f"DNS A/B results: {directory}", flush=True)
    compare(directory, paths)


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
        sys.exit(str(error))
