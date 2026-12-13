"""Exercise real release archives, CPU checks and executable metadata."""
import hashlib
import importlib.util
import plistlib
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class PackagingTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "project with spaces"
        (self.root / "scripts").mkdir(parents=True)
        shutil.copy2(ROOT / "scripts/package.py", self.root / "scripts/package.py")
        (self.root / "server.go").write_text('package main\nconst Version = "0.1.0"\n')
        for name in ("README.md", "START-HERE.html", "LICENSE"):
            (self.root / name).write_text("FastikDrop release material\n", encoding="utf-8")
        license_path = self.root / "vendor/github.com/skip2/go-qrcode/LICENSE"
        license_path.parent.mkdir(parents=True)
        license_path.write_text("QR dependency license\n")

    def binary(self, target, arch):
        binary = self.root / "build" / f"{target}-{arch}" / ("FastikDrop.exe" if target == "windows" else "FastikDrop")
        binary.parent.mkdir(parents=True, exist_ok=True)
        if target == "windows":
            data = bytearray(256)
            data[:2] = b"MZ"
            struct.pack_into("<I", data, 0x3C, 128)
            data[128:132] = b"PE\0\0"
            struct.pack_into("<H", data, 132, 0x8664 if arch == "x64" else 0xAA64)
        else:
            data = struct.pack("<II", 0xFEEDFACF, 0x01000007 if arch == "x64" else 0x0100000C) + bytes(248)
        binary.write_bytes(data)
        if target == 'macos':
            binary.with_name('FastikDrop-launcher').write_bytes(data)
        return binary

    def package(self, target, arch, *extra):
        return subprocess.run([sys.executable, str(self.root / "scripts/package.py"),
                               "--os", target, "--arch", arch, "--no-sign", *extra],
                              capture_output=True, text=True, cwd=self.root)

    def test_macos_bundle_keeps_launcher_and_engine_executable(self):
        binary = self.binary("macos", "arm64")
        result = self.package("macos", "arm64")
        self.assertEqual(result.returncode, 0, result.stderr)
        archive = self.root / "dist/FastikDrop-0.1.0-macOS-arm64.zip"
        with zipfile.ZipFile(archive) as z:
            prefix = "FastikDrop/FastikDrop.app/Contents/"
            info = plistlib.loads(z.read(prefix + "Info.plist"))
            self.assertEqual(info["CFBundleExecutable"], "FastikDrop")
            self.assertEqual(info["CFBundleShortVersionString"], "0.1.0")
            self.assertEqual(info["LSMinimumSystemVersion"], "13.0")
            for name in ("FastikDrop", "FastikDrop-engine"):
                self.assertEqual((z.getinfo(prefix + "MacOS/" + name).external_attr >> 16) & 0o777, 0o755)
            self.assertEqual(z.read(prefix + "MacOS/FastikDrop-engine"), binary.read_bytes())
            self.assertEqual(z.read(prefix + 'MacOS/FastikDrop'), binary.with_name('FastikDrop-launcher').read_bytes())
            self.assertIn("FastikDrop/LICENSE", z.namelist())
            self.assertFalse(any(name.endswith((".pem", ".key")) for name in z.namelist()))

    def test_windows_archive_has_exact_executable_and_matching_hash(self):
        binary = self.binary("windows", "x64")
        result = self.package("windows", "x64")
        self.assertEqual(result.returncode, 0, result.stderr)
        with zipfile.ZipFile(self.root / "dist/FastikDrop-0.1.0-Windows-x64.zip") as z:
            self.assertEqual(z.read("FastikDrop/FastikDrop.exe"), binary.read_bytes())
            self.assertIn(hashlib.sha256(binary.read_bytes()).hexdigest(), z.read("FastikDrop/SHA256.txt").decode())
            self.assertIn("FastikDrop/THIRD-PARTY-LICENSE.txt", z.namelist())

    def test_bundle_execute_bits_do_not_depend_on_host_chmod(self):
        spec = importlib.util.spec_from_file_location("fastikdrop_package", self.root / "scripts/package.py")
        package = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(package)
        stage = self.root / "FastikDrop"
        macos = stage / "FastikDrop.app/Contents/MacOS"
        macos.mkdir(parents=True)
        for name in ("FastikDrop", "FastikDrop-engine"):
            path = macos / name
            path.write_bytes(b"fixture")
            path.chmod(0o644)
        archive = self.root / "no-posix-permissions.zip"
        package.zip_tree(stage, archive)
        with zipfile.ZipFile(archive) as z:
            for name in ("FastikDrop", "FastikDrop-engine"):
                item = z.getinfo("FastikDrop/FastikDrop.app/Contents/MacOS/" + name)
                self.assertEqual((item.external_attr >> 16) & 0o777, 0o755)

    def test_rejects_mislabeled_cpu(self):
        wrong = self.binary("macos", "x64")
        expected = self.root / "build/macos-arm64/FastikDrop"
        expected.parent.mkdir(parents=True)
        shutil.copy2(wrong, expected)
        result = self.package("macos", "arm64")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("architecture", result.stderr.lower())
        self.assertFalse(list((self.root / "dist").glob("*.zip")))

    def test_rejects_version_different_from_binary_source(self):
        self.binary("windows", "x64")
        result = self.package("windows", "x64", "--version", "9.9.9")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("version", result.stderr.lower())
        self.assertFalse(list((self.root / "dist").glob("*.zip")))


if __name__ == "__main__":
    unittest.main()
