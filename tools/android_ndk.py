"""Prepare the project's pinned Android NDK before CI starts Gradle or an emulator."""

import os
import re
import shutil
import subprocess
import time
from pathlib import Path

BUILD_FILE = Path(__file__).resolve().parents[1] / "app/build.gradle.kts"


def ndk_version():
    versions = re.findall(r'^\s*ndkVersion\s*=\s*"(\d+\.\d+\.\d+)"', BUILD_FILE.read_text("utf8"), re.M)
    if len(versions) != 1:
        raise ValueError("Expected one pinned ndkVersion in app/build.gradle.kts")
    return versions[0]


def installed(home, version):
    properties = home / "source.properties"
    if not properties.is_file():
        return False
    revision = re.search(r"^Pkg\.Revision\s*=\s*(\S+)", properties.read_text("utf8"), re.M)
    if not revision or revision[1] != version:
        return False
    prebuilt = home / "toolchains/llvm/prebuilt"
    if os.name == "nt":
        tools = (home / "ndk-build.cmd", prebuilt / "windows-x86_64/bin/clang.exe")
    else:
        tools = (home / "ndk-build", prebuilt / "linux-x86_64/bin/clang")
    return all(tool.is_file() and tool.stat().st_size and os.access(tool, os.X_OK) for tool in tools)


def ensure_ndk(sdk):
    version = ndk_version()
    home = sdk / "ndk" / version
    if installed(home, version):
        print(f"Using installed NDK {version}")
        return

    name = "sdkmanager.bat" if os.name == "nt" else "sdkmanager"
    manager = sdk / "cmdline-tools/latest/bin" / name
    if not manager.is_file():
        manager = shutil.which(name)
        if not manager:
            raise FileNotFoundError(f"Cannot install NDK {version}: {name} not found under {sdk} or on PATH")
    for attempt in range(1, 4):
        print(f"Installing NDK {version} (attempt {attempt}/3)", flush=True)
        try:
            subprocess.run([str(manager), f"--sdk_root={sdk}", "--install", f"ndk;{version}"],
                           check=True, timeout=240, stdin=subprocess.DEVNULL)
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
            print(f"sdkmanager failed: {error}", flush=True)
        else:
            if installed(home, version):
                return
            print(f"NDK {version} is incomplete or has the wrong revision", flush=True)
        if attempt < 3:
            time.sleep(5 * attempt)
    raise RuntimeError(f"Could not install NDK {version} after 3 attempts")


if __name__ == "__main__":
    ensure_ndk(Path(os.environ["ANDROID_HOME"]))
