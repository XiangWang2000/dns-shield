import sys
import tempfile
import unittest
from pathlib import Path
from zipfile import ZipFile

TOOLS = Path(__file__).resolve().parents[1]
ASSETS = TOOLS.parent / "app/src/main/assets"
sys.path.insert(0, str(TOOLS))

from verify_release_apk_assets import verify_apk_assets  # noqa: E402


class VerifyReleaseApkAssetsTest(unittest.TestCase):
    def setUp(self):
        temp_directory = tempfile.TemporaryDirectory()
        self.addCleanup(temp_directory.cleanup)
        self.apk = Path(temp_directory.name) / "release.apk"
        self.assets = {
            name: (ASSETS / name).read_bytes()
            for name in ("active.bin", "public_suffix.bin")
        }

    def write_apk(self):
        with ZipFile(self.apk, "w") as archive:
            for name, data in self.assets.items():
                archive.writestr(f"assets/{name}", data)

    def test_accepts_both_production_assets(self):
        self.write_apk()
        report = verify_apk_assets(self.apk)
        self.assertEqual(set(report), set(self.assets))

    def test_rejects_each_missing_asset(self):
        for name in tuple(self.assets):
            with self.subTest(asset=name):
                data = self.assets.pop(name)
                self.write_apk()
                self.assets[name] = data
                with self.assertRaisesRegex(ValueError, f"Expected one APK entry for assets/{name}"):
                    verify_apk_assets(self.apk)

    def test_rejects_each_same_size_asset_mismatch(self):
        for name, data in self.assets.items():
            with self.subTest(asset=name):
                self.assets[name] = data[:-1] + bytes([data[-1] ^ 1])
                self.write_apk()
                self.assets[name] = data
                with self.assertRaisesRegex(ValueError, "Artifact SHA-256 mismatch"):
                    verify_apk_assets(self.apk)
