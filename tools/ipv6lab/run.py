"""Run the controlled IPv6 profiles on a disposable Android device."""

import os
from pathlib import Path
import secrets
import subprocess
import sys
import time

from tools.emulator_lab import ROOT, SERIAL, adb, build_probes, emulator, owned, run
from tools.ipv6lab.check_evidence import PROFILES, check_profile

HERE = Path(__file__).resolve().parent
GUEST = "/data/local/tmp/net196"
LOGS = ("flows", "flags", "dns", "nat")


def exercise(directory, profile, powershell):
    print(f"Preparing {profile}", flush=True)
    network = adb("shell", "sh", f"{GUEST}/network.sh", profile, timeout=90)
    (directory / f"{profile}-net.txt").write_text(network, encoding="utf8")
    if profile == "LabIPv6Only":
        (directory / "CLAT-probe.txt").write_text(network, encoding="utf8")
    offsets = {log: int(adb("shell", f"wc -l <{GUEST}/{log}.log")) for log in LOGS}
    try:
        print(run(powershell, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File",
                  ROOT / "tools/test-ipv6-pass-through.ps1", "-Serial", SERIAL, "-GrantVpn",
                  "-Profile", profile, "-ReportDirectory", directory,
                  "-DnsV6", "2001:db8:73:1::53", "-UnavailableV6", "2001:db8:73:1::99",
                  "-DohBootstrapV6", "64:ff9b::808:808", "-SynthesizedV6", "64:ff9b::c000:250",
                  timeout=180).strip())
    finally:
        for log, offset in offsets.items():
            data = adb("shell", f"tail -n +{offset+1} {GUEST}/{log}.log")
            (directory / f"{profile}-{log}.txt").write_text(data, encoding="utf8")
    check_profile(directory, profile)
    print(f"{profile}: route and gateway evidence confirmed", flush=True)


def main():
    powershell = "powershell.exe" if os.name == "nt" else "pwsh"
    directory = ROOT / "build/ipv6lab" / (time.strftime("%Y%m%d-%H%M%S-") + secrets.token_hex(3))
    directory.mkdir(parents=True)
    print(f"IPv6 lab results: {directory}", flush=True)
    binary = build_probes(directory, HERE / "fixture.c", HERE / "ra.c")
    with emulator(binary, directory, require_ipv6=True) as (process, token):
        adb("shell", "mkdir", GUEST)
        adb("push", directory / "fixture", directory / "ra", HERE / "network.sh", GUEST + "/")
        adb("shell", "chmod", "700", f"{GUEST}/fixture", f"{GUEST}/ra")
        for profile in PROFILES:
            if not owned(process, token):
                raise RuntimeError("Lab emulator changed")
            exercise(directory, profile, powershell)


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
        sys.exit(str(error))
