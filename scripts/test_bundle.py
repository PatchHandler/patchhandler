"""Synthetic header fixtures. No fixture is executed."""
from pathlib import Path
import struct
import sys
import plistlib
import subprocess
from unittest.mock import Mock
from check_mac_release import verify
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

    @unittest.skipUnless(sys.platform == "win32", "Windows release check")
    def test_release_rejects_wrong_executable_before_trust_check(self):
        script = Path(__file__).with_name("check_windows.ps1").resolve()
        cli = self.root / "patchhandler.exe"
        for data, message in [
            (fixture(0x8664, 2), "Wrong executable role"),
            (fixture(0xAA64, 3), "Invalid PE signature or architecture"),
            (fixture(0x8664, 3)[:-1], "Invalid PE32+ executable"),
            (b"MZ", "Invalid DOS header"),
        ]:
            with self.subTest(message=message):
                cli.write_bytes(data)
                result = subprocess.run(
                    ["pwsh", "-NoProfile", "-File", script, "-Folder", self.root,
                     "-Architecture", "X64", "-ExpectUnsigned"],
                    capture_output=True, text=True, encoding="utf-8", errors="replace")
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(message, result.stderr)


class MacRelease(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.app = Path(folder.name) / "Patch Handler.app"
        binaries = self.app / "Contents/MacOS"
        binaries.mkdir(parents=True)
        self.cli = binaries / "patchhandler"
        self.cli.write_bytes(b"fixture")
        self.gui = binaries / "patchhandler-desktop"
        self.gui.write_bytes(b"fixture")
        for binary in (self.gui, self.cli):
            binary.chmod(0o755)
        (binaries.parent / "Info.plist").write_bytes(plistlib.dumps(dict(
            CFBundleIdentifier="com.patchhandler.desktop", CFBundlePackageType="APPL",
            CFBundleExecutable="patchhandler-desktop", CFBundleVersion="1.2.3",
            CFBundleShortVersionString="1.2.3")))
        self.run_tool = Mock(return_value=Mock(stdout="arm64\n"))

    def check(self, team="AB12345678", version="1.2.3"):
        verify(self.app, team, version, self.run_tool, architecture="arm64")

    def test_release_commands(self):
        self.check()
        commands = [call.args[0] for call in self.run_tool.call_args_list]
        self.assertEqual(commands[:2], [["/usr/bin/lipo", "-archs", path]
                                       for path in (self.gui, self.cli)])
        commands = commands[2:]
        self.assertEqual(len(commands), 5)
        self.assertIn("--deep", commands[0])
        for c in commands[1:3]:
            self.assertIn('subject.OU] = "AB12345678"', c[-2])
            self.assertIn("100.6.1.13", c[-2])
            self.assertIn("--all-architectures", c)
        self.assertIn('identifier "com.patchhandler.desktop"', commands[1][-2])
        self.assertIn('identifier "com.patchhandler.cli"', commands[2][-2])
        self.assertEqual(commands[2][-1], self.cli)
        self.assertEqual(commands[3][1:], ["stapler", "validate", self.app])
        self.assertEqual(commands[4], ["/usr/bin/syspolicy_check", "distribution", self.app])
        self.assertTrue(all(c.kwargs["check"] for c in self.run_tool.call_args_list))

    def test_mac_targets(self):
        self.run_tool.return_value = Mock(stdout="x86_64")
        verify(self.app, "AB12345678", "1.2.3", self.run_tool, architecture="x86_64")
        for first, second in [("arm64", "x86_64"), ("x86_64", "arm64"),
                              ("arm64", "arm64 x86_64"), ("", "arm64")]:
            self.run_tool.reset_mock()
            self.run_tool.side_effect = [Mock(stdout=first), Mock(stdout=second)]
            with self.assertRaisesRegex(ValueError, "Unexpected Mac architecture"):
                self.check()
            self.assertTrue(all(call.args[0][0] == "/usr/bin/lipo"
                                for call in self.run_tool.call_args_list))

    def test_duplicate_binary_never_reaches_tools(self):
        self.cli.unlink()
        self.cli.hardlink_to(self.gui)
        with self.assertRaisesRegex(ValueError, "separate executables"):
            self.check()
        self.run_tool.assert_not_called()

    @unittest.skipIf(sys.platform == "win32", "POSIX executable permissions")
    def test_missing_execute_permission(self):
        self.cli.chmod(0o644)
        with self.assertRaisesRegex(ValueError, "regular executable"):
            self.check()
        self.run_tool.assert_not_called()

    def test_invalid_inputs_never_reach_tools(self):
        with self.assertRaises(ValueError):
            self.check(team='AB12345678" or true')
        with self.assertRaises(ValueError):
            self.check(version="1.2.4")
        self.cli.unlink()
        with self.assertRaises(ValueError):
            self.check()
        self.run_tool.assert_not_called()

    def test_each_native_failure_blocks_release(self):
        for index in range(7):
            self.run_tool.reset_mock()
            self.run_tool.side_effect = [Mock(stdout="arm64")] * index + [subprocess.CalledProcessError(1, "tool")]
            with self.assertRaises(subprocess.CalledProcessError):
                self.check()
            self.assertEqual(self.run_tool.call_count, index + 1)
