"""Synthetic header fixtures. No fixture is executed."""
from pathlib import Path
import json
import struct
import shutil
import tarfile
import zipfile
import warnings
import sys
import plistlib
import subprocess
from unittest.mock import Mock
from check_mac_release import verify
import sign_mac
from check_native_target import check as check_native
import tempfile
import unittest

from bundle import build_settings, check_archive_members, check_download_guards, check_windows_bundle, verify_features


def fixture(cpu, subsystem):
    data = bytearray(64 + 24 + 240 + 40)
    data[:2] = b"MZ"
    struct.pack_into("<I4sHH12xHHH", data, 60, 64, b"PE\0\0", cpu, 1, 240, 0x22, 0x20B)
    struct.pack_into("<H", data, 64 + 24 + 68, subsystem)
    return data


class ArchiveMembers(unittest.TestCase):
    def test_exact_members_before_extraction(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            stage = root / "stage"
            app = stage / "App"
            app.mkdir(parents=True)
            (app / "cli").write_bytes(b"test")
            for mac, fmt in [(False, "zip"), (True, "gztar")]:
                archive = shutil.make_archive(str(root / "bundle"), fmt, stage, "App")
                check_archive_members(archive, stage, mac)
                for name in ["App/extra", "App/cli", "../cli", "App/link"]:
                    with self.subTest(mac=mac, name=name), warnings.catch_warnings():
                        warnings.filterwarnings("ignore", message="Duplicate name")
                        if mac:
                            with tarfile.open(archive, "w:gz") as out:
                                out.add(app, "App")
                                if name == "App/link":
                                    item = tarfile.TarInfo(name)
                                    item.type = tarfile.SYMTYPE
                                    item.linkname = "cli"
                                    out.addfile(item)
                                else:
                                    out.add(app / "cli", name)
                        else:
                            with zipfile.ZipFile(archive, "w") as out:
                                out.write(app, "App")
                                out.write(app / "cli", "App/cli")
                                item = zipfile.ZipInfo(name)
                                if name == "App/link":
                                    item.external_attr = 0o120777 << 16
                                out.writestr(item, b"test")
                        with self.assertRaises(ValueError):
                            check_archive_members(archive, stage, mac)
                # A link with the expected filename must fail on type.
                if mac:
                    with tarfile.open(archive, "w:gz") as out:
                        out.add(app, "App", recursive=False)
                        item = tarfile.TarInfo("App/cli")
                        item.type = tarfile.SYMTYPE
                        item.linkname = "test"
                        out.addfile(item)
                else:
                    with zipfile.ZipFile(archive, "w") as out:
                        out.write(app, "App")
                        item = zipfile.ZipInfo("App/cli")
                        item.external_attr = 0o120777 << 16
                        out.writestr(item, b"test")
                with self.assertRaisesRegex(ValueError, "member type"):
                    check_archive_members(archive, stage, mac)
                archive = shutil.make_archive(str(root / "bundle"), fmt, stage, "App")
                for change in ["size", "missing"]:
                    with self.subTest(change=change):
                        path = app / ("cli" if change == "size" else "new")
                        path.write_bytes(b"changed")
                        with self.assertRaises(ValueError):
                            check_archive_members(archive, stage, mac)
                        if change == "size":
                            path.write_bytes(b"test")
                        else:
                            path.unlink()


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
        self.root = self.root / "candidate"
        self.root.mkdir()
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

    @unittest.skipUnless(sys.platform == "win32", "Windows release check")
    def test_unexpected_windows_package_members(self):
        script = Path(__file__).with_name("check_windows.ps1").resolve()
        for bad in ("extra.dll", "catalog/indexes/extra.exe", "plugins/extra.json"):
            with self.subTest(bad=bad), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / bad
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b"inert")
                result = subprocess.run(["pwsh", "-NoProfile", "-File", script,
                                         "-Folder", tmp, "-ExpectUnsigned"],
                                        capture_output=True, text=True, errors="replace")
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("Unexpected package", result.stderr)


class MacRelease(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.app = Path(folder.name) / "Patch Handler.app"
        binaries = self.app / "Contents/MacOS"
        binaries.mkdir(parents=True)
        (self.app / "Contents/Resources/catalog").mkdir(parents=True)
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

    def test_unexpected_mac_package_members(self):
        for bad in ("MacOS/extra.dylib", "MacOS/LICENSE", "MacOS/catalog/index.json",
                    "Resources/extra.dylib", "Resources/catalog/extra.sh",
                    "Resources/plugins/extra.json"):
            with self.subTest(bad=bad):
                path = self.app / "Contents" / bad
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b"inert")
                with self.assertRaisesRegex(ValueError, "Unexpected package"):
                    self.check()
                self.run_tool.assert_not_called()
                path.unlink()
                if path.parent.name == "plugins" or path.parent.parent.name == "MacOS":
                    path.parent.rmdir()
                self.check()
                self.run_tool.reset_mock()

    @unittest.skipIf(sys.platform == "win32", "POSIX links")
    def test_linked_catalog_never_reaches_tools(self):
        catalog = self.app / "Contents/Resources/catalog"
        catalog.rmdir()
        catalog.symlink_to(self.app, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, "Linked package"):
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


class MacSigning(unittest.TestCase):
    def test_plan_reads_bundle_names(self):
        self.assertEqual(sign_mac.plan("PatchHandler-0.1.0-x86_64-apple-darwin-release-unsigned.tar.gz"),
                         ("0.1.0", "x86_64", "PatchHandler-0.1.0-x86_64-apple-darwin-release-signed.tar.gz"))
        self.assertEqual(sign_mac.plan("/x/PatchHandler-1.2.3-aarch64-apple-darwin-release-unsigned.tar.gz")[1],
                         "arm64")
        for bad in ("PatchHandler-0.1.0-x86_64-pc-windows-msvc-release-unsigned.zip",
                    "PatchHandler-0.1.0-aarch64-apple-darwin-debug-unsigned.tar.gz",
                    "PatchHandler-0.1.0-aarch64-apple-darwin-release-signed.tar.gz"):
            with self.assertRaises(ValueError):
                sign_mac.plan(bad)

    def test_extract_rejects_unexpected_members(self):
        with tempfile.TemporaryDirectory() as tmp:
            for name, link in (("PatchHandler.app/../escape", False), ("Other.app/x", False),
                               ("PatchHandler.app/link", True)):
                archive = Path(tmp) / "a.tar.gz"
                with tarfile.open(archive, "w:gz") as package:
                    item = tarfile.TarInfo(name)
                    if link:
                        item.type, item.linkname = tarfile.SYMTYPE, "/etc"
                    package.addfile(item, None if link else __import__("io").BytesIO(b""))
                with self.assertRaisesRegex(ValueError, "Unexpected archive member"):
                    sign_mac.extract(archive, Path(tmp) / "out")

    def test_signs_cli_before_app(self):
        run = Mock()
        app = Path("/tmp/PatchHandler.app")
        sign_mac.sign(app, "Developer ID Application: Test (AB12345678)", run)
        calls = [c.args[0] for c in run.call_args_list]
        self.assertEqual([c[c.index("--identifier") + 1] for c in calls[:2]],
                         ["com.patchhandler.cli", "com.patchhandler.desktop"])
        self.assertEqual(calls[0][-1], app / "Contents/MacOS/patchhandler")
        for c in calls[:2]:
            self.assertIn("--timestamp", c)
            self.assertEqual(c[c.index("--options") + 1], "runtime")
        self.assertIn("--verify", calls[2])

    def test_notarization_requires_acceptance(self):
        with tempfile.TemporaryDirectory() as tmp:
            for stdout in ('{"id": "x", "status": "Invalid"}', "not json"):
                run = Mock(return_value=Mock(stdout=stdout))
                with self.assertRaises(RuntimeError):
                    sign_mac.notarize(Path("/tmp/PatchHandler.app"), "profile", tmp, run)
                self.assertFalse(any("stapler" in c.args[0] for c in run.call_args_list))
            run = Mock(return_value=Mock(stdout='{"id": "abc", "status": "Accepted"}'))
            self.assertEqual(sign_mac.notarize(Path("/tmp/PatchHandler.app"), "profile", tmp, run), "abc")
            submit = run.call_args_list[1].args[0]
            self.assertEqual(submit[submit.index("--keychain-profile") + 1], "profile")
            self.assertEqual(run.call_args_list[2].args[0][1:3], ["stapler", "staple"])


class InstallerBuilds(unittest.TestCase):
    def test_download_checks_require_interactive_approval(self):
        refusal = 'Error: "interactive terminal required"'
        for mac in (True, False):
            with tempfile.TemporaryDirectory() as tmp:
                run = Mock(return_value=subprocess.CompletedProcess([], 1, "", refusal))
                check_download_guards("cli", Path(tmp), {}, mac, run)
                self.assertEqual(run.call_count, 4)
                pairs = set()
                for call in run.call_args_list:
                    args = call.args[0]
                    self.assertEqual(args[2], "macos" if mac else "windows")
                    self.assertEqual(call.kwargs["stdin"], subprocess.DEVNULL)
                    pairs.add((args[1], "--json" in args))
                self.assertEqual(pairs, {(action, flag) for action in ("verify-download", "verify-publisher")
                                         for flag in (False, True)})
        for code, out, err, wrote in [(0, "", refusal, False), (1, "result", refusal, False),
                                      (1, "", "catalog missing", False), (1, "", refusal, True)]:
            with tempfile.TemporaryDirectory() as tmp:
                def probe(args, **kw):
                    if wrote:
                        (Path(kw["env"]["LOCALAPPDATA"]) / ".patchhandler").mkdir()
                    return subprocess.CompletedProcess(args, code, out, err)
                with self.assertRaises(RuntimeError):
                    check_download_guards("cli", Path(tmp), {}, False, probe)

    def test_native_pilot_is_explicit_and_separate(self):
        for host in ("x86_64-pc-windows-msvc", "aarch64-apple-darwin", "x86_64-apple-darwin"):
            for profile in ("release", "debug"):
                regular, normal, baseline = build_settings(host, profile, False)
                target, args, suffix = build_settings(host, profile, True)
                self.assertNotEqual(target, regular)
                self.assertEqual(baseline, "")
                self.assertEqual(suffix, "-installer-pilot")
                self.assertNotIn("--features", normal)
                self.assertEqual(args[-2:], ["--features", "firefox-pilot,code-pilot"])
                self.assertEqual("--release" in args, profile == "release")
        with self.assertRaises(ValueError):
            build_settings("aarch64-pc-windows-msvc", "release", True)

    def test_each_binary_must_match_the_build(self):
        for name in ("patchhandler", "patchhandler-desktop"):
            path = Path("target") / "release" / name

            def artifact(features):
                return json.dumps({"reason": "compiler-artifact", "target": {"name": name, "kind": ["bin"]},
                                   "features": features, "executable": str(path)}).encode()

            pilot = artifact(["code-pilot", "firefox-pilot"])
            regular = artifact([])
            verify_features(pilot, name, True, path)
            verify_features(regular, name, False, path)
            for report in (b"", regular, artifact(["code-pilot"]), pilot + b"\n" + pilot):
                with self.assertRaises(ValueError):
                    verify_features(report, name, True, path)
            with self.assertRaises(ValueError):
                verify_features(pilot, name, False, path)
            with self.assertRaises(ValueError):
                verify_features(pilot, name, True, Path("other") / name)


class NativeRunner(unittest.TestCase):
    def test_distinct_runners_and_toolchains(self):
        for lane, system, machine, runner, host in [
            ("windows-latest", "Windows", "AMD64", "X64", "x86_64-pc-windows-msvc"),
            ("macos-latest", "Darwin", "arm64", "ARM64", "aarch64-apple-darwin"),
            ("macos-15-intel", "Darwin", "x86_64", "X64", "x86_64-apple-darwin"),
        ]:
            check_native(lane, system, machine, runner, host, None)
            for index, value in enumerate(("unknown", "Linux", "other", "other", "wrong", host)):
                args = [lane, system, machine, runner, host, None]
                args[index] = value
                with self.assertRaises(ValueError):
                    check_native(*args)
        with self.assertRaises(ValueError):
            check_native("macos-latest", "Darwin", "x86_64", "X64", "x86_64-apple-darwin", None)
