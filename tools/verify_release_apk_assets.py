#!/usr/bin/env python3
"""Verify both production DNS assets inside a built Release APK."""

from __future__ import annotations

import argparse
import json
from dataclasses import asdict
from pathlib import Path
from shutil import copyfileobj
from tempfile import TemporaryDirectory
from zipfile import BadZipFile, ZipFile

from verify_active_blocklist_asset import verify_asset as verify_blocklist
from verify_public_suffix_asset import verify_asset as verify_public_suffix

TOOLS = Path(__file__).resolve().parent
BLOCKLIST_MANIFEST = TOOLS / "active_blocklist_production.json"
PUBLIC_SUFFIX_MANIFEST = TOOLS / "public_suffix_production.json"


def verify_apk_assets(apk_path: Path) -> dict:
    with ZipFile(apk_path) as archive, TemporaryDirectory() as temp_directory:
        directory = Path(temp_directory)
        for name, manifest in (
            ("active.bin", BLOCKLIST_MANIFEST),
            ("public_suffix.bin", PUBLIC_SUFFIX_MANIFEST),
        ):
            member_name = f"assets/{name}"
            members = [member for member in archive.infolist() if member.filename == member_name]
            if len(members) != 1:
                raise ValueError(f"Expected one APK entry for {member_name}, found {len(members)}")

            member = members[0]
            expected_size = json.loads(manifest.read_text(encoding="utf-8"))["artifact_size"]
            if member.file_size != expected_size:
                raise ValueError(
                    f"APK entry size mismatch for {member_name}. "
                    f"Expected {expected_size} bytes, found {member.file_size}"
                )
            with archive.open(member) as source, (directory / name).open("wb") as destination:
                copyfileobj(source, destination)

        return {
            "active.bin": asdict(verify_blocklist(
                BLOCKLIST_MANIFEST,
                directory / "active.bin",
                TOOLS / "active_blocklist_source.json",
            )),
            "public_suffix.bin": asdict(verify_public_suffix(
                PUBLIC_SUFFIX_MANIFEST,
                directory / "public_suffix.bin",
            )),
        }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apk", required=True, type=Path)
    args = parser.parse_args()
    try:
        report = verify_apk_assets(args.apk)
    except (BadZipFile, OSError, ValueError) as error:
        parser.exit(1, f"Release APK asset verification failed. {error}\n")
    print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
