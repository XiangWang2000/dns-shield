"""Exercise both strict DoH handoffs in a fresh API 35 AOSP emulator."""

from concurrent.futures import ThreadPoolExecutor
import re
import secrets
import time

from tools.emulator_lab import ROOT, adb, build_probes, emulator, owned

PACKAGE = "io.github.xiangwang2000.dnsshield.upstreamdnstest"
METHOD = "strictModeSurvivesExternalNetworkHandoff"
TEST = f"io.github.xiangwang2000.dnsshield.service.DohTlsFallbackInstrumentedTest#{METHOD}"


def validated_networks(dump):
    default = re.search(r"^Active default network: (\d+)", dump, re.M)
    active = None
    transports = set()
    for line in dump.splitlines():
        agent = re.search(r"NetworkAgentInfo\{network\{(\d+)\}.*?ni\{(WIFI|MOBILE)(?:\[\w+\])? CONNECTED ", line)
        if agent and re.search(r"\bIS_VALIDATED\b", line):
            transports.add(agent[2])
            if default and agent[1] == default[1]:
                active = agent[2]
    return active, transports


def wait_for_phone():
    # sys.boot_completed does not guarantee that svc data can reach telephony.
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        if adb("shell", "service", "check", "phone") == "Service phone: found":
            return
        time.sleep(0.5)
    raise RuntimeError("Before VPN: phone service unavailable, cannot enable cellular data")


def wait_for_source(source):
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        active, transports = validated_networks(adb("shell", "dumpsys", "connectivity"))
        if active == source and "MOBILE" in transports and (source == "WIFI" or "WIFI" not in transports):
            return
        time.sleep(0.5)
    raise RuntimeError(f"Before VPN: expected {source} default and validated cellular, "
                       f"got default={active} validated={sorted(transports)}")


def handoff(lab, directory, direction):
    to_mobile = direction == "wifi-to-cellular"
    wait_for_source("WIFI" if to_mobile else "MOBILE")
    if not owned(*lab):
        raise RuntimeError("Lab emulator changed")

    def markers():
        return adb("logcat", "-d", "-b", "main", "-v", "raw", "-s", "UPSTREAM_DNS_HANDOFF:I")

    signal = f"UPSTREAM_DNS_HANDOFF_SWITCH_REQUIRED direction={direction} "
    if f"direction={direction} " in markers():
        raise RuntimeError(f"Stale {direction} marker in a fresh emulator")
    switched = False
    with ThreadPoolExecutor(max_workers=1) as pool:
        test = pool.submit(adb, "shell", "am", "instrument", "-w", "-r", "-e", "class", TEST,
                           "-e", "handoff_direction", direction,
                           f"{PACKAGE}.test/androidx.test.runner.AndroidJUnitRunner", timeout=120)
        while not test.done():
            if signal in markers():
                if not owned(*lab):
                    raise RuntimeError("Lab emulator changed before switch")
                adb("shell", "svc", "wifi", "disable" if to_mobile else "enable")
                switched = True
                break
            time.sleep(0.2)
        result = test.result()
    evidence = "\n".join(line for line in markers().splitlines() if f"direction={direction} " in line)
    (directory / f"{direction}.log").write_text(result + "\n" + evidence, encoding="utf8")
    if (not switched or f"UPSTREAM_DNS_HANDOFF_OBSERVED direction={direction} " not in evidence
            or f"INSTRUMENTATION_STATUS: test={METHOD}" not in result.splitlines()
            or re.findall(r"^INSTRUMENTATION_STATUS_CODE: (\S+)", result, re.M) != ["1", "0"]
            or "OK (1 test)" not in result.splitlines() or not result.endswith("INSTRUMENTATION_CODE: -1")):
        raise RuntimeError(f"{direction} failed (switch issued={switched}): {result[-1800:]}")
    print(f"Strict DoH {direction} passed", flush=True)


def main():
    directory = ROOT / "build/doh-handoff" / (time.strftime("%Y%m%d-%H%M%S-") + secrets.token_hex(3))
    directory.mkdir(parents=True)
    print(f"Handoff logs: {directory}", flush=True)
    with emulator(build_probes(directory), directory) as lab:
        for folder in ("", "androidTest"):
            apk, = (ROOT / "app/build/outputs/apk" / folder / "upstreamDnsTest").glob("*.apk")
            if "Success" not in adb("install", "-t", apk, timeout=60):
                raise RuntimeError(f"Failed to install {apk.name}")
        wait_for_phone()
        if not owned(*lab):
            raise RuntimeError("Lab emulator changed before network setup")
        adb("shell", "cmd", "appops", "set", "--user", "current", PACKAGE, "ACTIVATE_VPN", "allow")
        adb("shell", "pm", "grant", PACKAGE, "android.permission.POST_NOTIFICATIONS")
        adb("shell", "settings", "put", "global", "mobile_data_always_on", "1")
        adb("shell", "svc", "data", "enable")
        adb("shell", "svc", "wifi", "enable")
        handoff(lab, directory, "wifi-to-cellular")
        handoff(lab, directory, "cellular-to-wifi")


if __name__ == "__main__":
    main()
