"""Synthetic header fixtures. No fixture is executed."""
from pathlib import Path
import struct
import tempfile
import unittest

from bundle import check_windows_bundle


def fixture(cpu, subsystem):
    data = bytearray(64 + 24 + 240 + 40)
    data[:2] = b"MZ"
    struct.pack_into("<I4sHH12xHHH", data, 60, 64, b"PE\0\0", cpu, 1, 240, 0x22, 0x20B)
    struct.pack_into("<H", data, 64 + 24 + 68, subsystem)
    return data


class WindowsBundle(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.gui = self.root / "desktop.exe"
        self.cli = self.root / "cli.exe"
        self.gui.write_bytes(fixture(0x8664, 2))
        self.cli.write_bytes(fixture(0x8664, 3))

    def check(self, host="x86_64-pc-windows-msvc"):
        check_windows_bundle(self.root, self.gui.name, self.cli.name, host)

    def test_native_architecture(self):
        self.check()
        for wrong in ("x86_64-apple-darwin", "aarch64-pc-windows-msvc", "i686-pc-windows-msvc"):
            with self.assertRaises(ValueError):
                self.check(wrong)
        self.gui.write_bytes(fixture(0xAA64, 2))
        with self.assertRaises(ValueError):
            self.check()
        self.cli.write_bytes(fixture(0xAA64, 3))
        self.check("aarch64-pc-windows-msvc")

    def test_swapped_roles_and_damaged_headers(self):
        with self.assertRaises(ValueError):
            check_windows_bundle(self.root, self.cli.name, self.gui.name, "x86_64-pc-windows-msvc")
        data = self.cli.read_bytes()
        for offset, value in [(0, b"XX"), (60, b"\xff"*4), (64, b"XX"),
                              (68, b"\x4c\x01"), (86, b"\x02\x20"), (88, b"\x0b\x01")]:
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                self.cli.write_bytes(data[:offset] + value + data[offset+len(value):])
                self.check()
        for size in (0, 64, 85, 144, len(data)-1):
            with self.subTest(size=size), self.assertRaises(ValueError):
                self.cli.write_bytes(data[:size])
                self.check()
