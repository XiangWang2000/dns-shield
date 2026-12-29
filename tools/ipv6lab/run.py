"""Run the controlled DNS Shield tests in a disposable AOSP emulator."""

import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager

from tools.ipv6lab.check_evidence import PROFILES, check_profile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
GUEST = "/data/local/tmp/net196"
PORT = 5588
SERIAL = f"emulator-{PORT}"
LOGS = ("flows", "flags", "dns", "nat")


def run(*args, timeout=30):
    result = subprocess.run(args, capture_output=True, timeout=timeout, cwd=ROOT,
                            encoding="utf-8", errors="replace")
    if result.returncode:
        raise RuntimeError(f"{args[0]} failed ({result.returncode}): {result.stdout}{result.stderr}")
    return result.stdout


def adb(*args, timeout=15):
    return run("adb", "-s", SERIAL, *args, timeout=timeout).strip()


def build_fixture(directory):
    adb_path = shutil.which("adb")
    if not adb_path:
        raise RuntimeError("Add the SDK platform-tools directory to PATH")
    sdk = Path(adb_path).resolve().parents[1]
    version = re.search(r'ndkVersion\s*=\s*"([\d.]+)"', (ROOT / "app/build.gradle.kts").read_text("utf8"))
    if not version:
        raise RuntimeError("Cannot determine the project's Android NDK version")
    base = sdk / "ndk" / version[1] / "toolchains/llvm/prebuilt"
    host = {"win32": "windows", "linux": "linux"}.get(sys.platform)
    if not host:
        raise RuntimeError("The lab needs a Windows or Linux x86_64 SDK")
    suffix = ".exe" if os.name == "nt" else ""
    clang = base / f"{host}-x86_64/bin/clang{suffix}"
    for name in ("fixture", "ra"):
        run(clang, "--target=x86_64-linux-android35", "-O2", "-Wall", "-Werror",
            HERE / f"{name}.c", "-o", directory / name, timeout=60)
    if not (sdk / "system-images/android-35/default/x86_64/system.img").is_file():
        raise RuntimeError("Install system-images;android-35;default;x86_64 in the same SDK as adb")
    return sdk / "emulator" / f"emulator{suffix}"


def listening(port):
    with socket.socket() as sock:
        sock.settimeout(1)
        return sock.connect_ex(("127.0.0.1", port)) == 0


def owned(process, token):
    # The console responds even while Android is booting or adbd is restarting.
    return process.poll() is None and adb("emu", "avd", "name", timeout=5).splitlines()[:1] == [token]


def wait_ready(process, token, rooted=False):
    deadline = time.monotonic() + (45 if rooted else 180)
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError("Emulator exited during startup. See emulator.log")
        try:
            booted = adb("shell", "getprop", "sys.boot_completed", timeout=5) == "1"
        except (RuntimeError, subprocess.TimeoutExpired):
            booted = False  # adbd is absent during boot and briefly restarts after adb root.
        if booted:
            if not owned(process, token):
                raise RuntimeError("Refusing an emulator other than this run's temporary AVD")
            if adb("shell", "getprop", "ro.build.version.sdk") != "35" or \
                    adb("shell", "getprop", "ro.product.cpu.abi") != "x86_64":
                raise RuntimeError("Expected the API 35 AOSP x86_64 system image")
            if not rooted:
                return
            if adb("shell", "id", "-u") == "0" and re.search(
                    r"NetworkAgentInfo.*WIFI.*IS_VALIDATED.*10\.0\.2\.16",
                    adb("shell", "dumpsys connectivity")) and "fec0:" in adb("shell", "ip -6 addr show wlan0"):
                return
        time.sleep(2)
    raise RuntimeError("Timed out waiting for AOSP boot, root or validated emulator Wi-Fi")


def configure_avd(home, name):
    data = home / f"{name}.avd"
    data.mkdir()
    (home / f"{name}.ini").write_text(f"path={data}\ntarget=android-35\n", encoding="utf8")
    (data / "config.ini").write_text(
        f"AvdId={name}\navd.ini.displayname={name}\n"
        "abi.type=x86_64\nhw.cpu.arch=x86_64\nhw.cpu.ncore=4\nhw.ramSize=2048\n"
        "hw.lcd.width=320\nhw.lcd.height=640\nhw.lcd.density=160\n"
        "image.sysdir.1=system-images/android-35/default/x86_64/\ntag.id=default\n"
        "disk.dataPartition.size=2G\n", encoding="utf8")


@contextmanager
def adb_server(directory):
    # Own the foreground process. Never restart or shut down a shared server.
    if any(os.environ.get(key) for key in ("ADB_SERVER_SOCKET", "ANDROID_ADB_SERVER_PORT", "ANDROID_ADB_SERVER_ADDRESS")):
        raise RuntimeError("The lab requires local adb with no server overrides")
    if any(listening(port) for port in (5037, PORT, PORT + 1)):
        raise RuntimeError("The lab needs free ports 5037, 5588 and 5589. No existing device was changed.")
    with (directory / "adb.log").open("wb") as log:
        server = subprocess.Popen(["adb", "nodaemon", "server"], stdout=log, stderr=subprocess.STDOUT,
                                  creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        try:
            for _ in range(50):
                if server.poll() is not None:
                    raise RuntimeError("Cannot start lab adb. See adb.log")
                if listening(5037):
                    yield
                    return
                time.sleep(.2)
            raise RuntimeError("Timed out starting lab adb")
        finally:
            if server.poll() is None:
                server.terminate()
                server.wait(timeout=10)


@contextmanager
def emulator(binary, directory):
    name = "dns_shield_lab_" + secrets.token_hex(8)
    command = [binary, "-avd", name, "-port", str(PORT), "-read-only",
               "-no-snapshot", "-no-window", "-no-boot-anim", "-no-audio",
               "-gpu", "swiftshader_indirect", "-camera-back", "none"]
    with adb_server(directory), tempfile.TemporaryDirectory(prefix="dns-shield-") as home:
        configure_avd(Path(home), name)
        with (directory / "emulator.log").open("wb") as log:
            process = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT,
                                       env=dict(os.environ, ANDROID_AVD_HOME=home),
                                       creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            try:
                wait_ready(process, name)
                adb("root")
                time.sleep(2)
                wait_ready(process, name, rooted=True)
                yield process, name
            finally:
                stop_emulator(process, name)


def stop_emulator(process, name):
    try:
        for attempt in range(3):
            try:
                if not listening(PORT) or not owned(process, name):
                    break
                adb("emu", "kill", timeout=5)
                process.wait(timeout=25)
                break
            except (RuntimeError, OSError, subprocess.TimeoutExpired):
                if attempt == 2:
                    raise
                time.sleep(1)
    finally:
        try:
            if process.poll() is None:
                process.terminate()
                process.wait(timeout=15)
        finally:
            # The Windows launcher can exit while QEMU still owns the ports.
            if listening(PORT) or listening(PORT + 1):
                raise RuntimeError(f"Check the remaining emulator ports for {name}")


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
    binary = build_fixture(directory)
    with emulator(binary, directory) as (process, token):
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
