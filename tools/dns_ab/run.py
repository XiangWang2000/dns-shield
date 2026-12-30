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
# count, interval (ms), new TCP or large reply every N (-1 reuses TCP), idle (ms)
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
WARM = {"warm": (500, 10, 50, 0), "android-warm": (20, 0, 10, 0)}


def measure(raw, case, params):
    count, step, every, idle = params
    system = case.startswith("android")
    rows = list(csv.reader(raw.splitlines()))
    if len(rows) != count + 1 or not rows[0] or rows[0][0] != "S":
        raise ValueError(f"{case}: incomplete probe output")
    elapsed, cpu, udp, tcp = map(int, rows[0][1:])
    if elapsed < (step * count + idle) * 1_000_000 or cpu < 0:
        raise ValueError(f"{case}: invalid measurement interval")
    groups = {case: []}
    kinds = Counter()
    lag = []
    for i, row in enumerate(rows[1:]):
        if row[:2] != ["Q", str(i)]:
            raise ValueError(f"{case}: missing or reordered sample {i}")
        kind, mode, ns, late = map(int, row[2:])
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
        elif case == "udp":
            groups.setdefault(("udp-block", "udp-hit", "udp-miss")[kind], []).append(ms)
        elif case.startswith("mix") and fresh:
            groups.setdefault(case + "-tcp", []).append(ms)
        if not system:
            lag.append(late / 1_000_000)
    if not system and [kinds[i] for i in range(3)] != [count * n // 10 for n in (3, 6, 1)]:
        raise ValueError(f"{case}: unexpected traffic mix")
    if (udp, tcp) != (count if system else kinds[2], kinds[4]):
        raise ValueError(f"{case}: unexpected upstream counts UDP={udp}, TCP={tcp}")
    return groups, cpu, elapsed / 1_000_000, lag


def p99(values):
    return sorted(values)[-(len(values)//100 + 1)] if values else ""


def summarize(directory, runs):
    medians = {}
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
                if case == "new" and i == "all":
                    medians[apk] = median
                out.writerow((apk, case, i, len(delays), mean, median, p99(delays),
                              sum(t > 100 for t in delays), cpu, elapsed, p99(lag)))
    print("New TCP median (ms):", medians, flush=True)
    if medians["B"] >= 200:
        raise RuntimeError("Candidate TCP median reached 200 ms; inspect summary.csv and raw samples")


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


def packets():
    tx, rx = map(int, shell("cat /sys/class/net/tun0/statistics/tx_packets "
                            "/sys/class/net/tun0/statistics/rx_packets").split())
    return tx, rx


def compare(directory, paths):
    hashes = {key: hashlib.sha256(path.read_bytes()).hexdigest() for key, path in paths.items()}
    (directory / "apk.sha256").write_text("".join(f"{sha}  {k}\n" for k, sha in hashes.items()), encoding="ascii")
    binary = build_probes(directory, Path(__file__).with_name("probe.c"))
    runs = {}
    with emulator(binary, directory) as lab:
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
            plan = [("clean-idle", (0, 0, 0, 30000)), *WARM.items(), *cases, ("idle", (0, 0, 0, 45000))]
            for j, (case, params) in enumerate(plan):
                if not owned(*lab):
                    raise RuntimeError("Lab emulator changed")
                if not params[0]:
                    time.sleep(4)
                    before = packets()
                net = handle if case.startswith("android") else 0
                args = " ".join(map(str, [pid, i*100 + j, *params, net]))
                raw = shell(f"{PROBE} {args}", timeout=85)
                (directory / f"{i}-{key}-{case}.csv").write_text(raw + "\n", encoding="ascii")
                if not params[0]:
                    delta = [a - b for a, b in zip(packets(), before)]
                    (directory / f"{i}-{key}-{case}-packets.txt").write_text(str(delta), encoding="ascii")
                if int(shell("pidof " + PACKAGE)) != pid:
                    raise RuntimeError("VPN process changed during measurement")
                groups, cpu, elapsed, lag = measure(raw, case, params)
                if case not in WARM:
                    for label, delays in groups.items():
                        costs = (cpu, elapsed, lag) if label == case else (None, None, [])
                        runs.setdefault((key, label), []).append((i, delays, *costs))
                print(f"  {case}: n={len(groups[case])} CPU={cpu}ms", flush=True)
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
