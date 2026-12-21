"""Read-only checks on an extracted Mac release. Never launch the supplied app."""
import argparse
from pathlib import Path
import os
import platform
import plistlib
import re
import subprocess
import sys


def check_layout(contents):
    """Keep code alone in MacOS and constrain Resources without following links.

    Mac code signing treats every file in Contents/MacOS as code, so data lives in Resources.
    """
    binaries, resources = contents / "MacOS", contents / "Resources"
    for entry in binaries.iterdir():
        if entry.is_symlink():
            raise ValueError("Linked package member")
        if entry.name not in ("patchhandler", "patchhandler-desktop") or not entry.is_file():
            raise ValueError("Unexpected package file")
    if resources.is_symlink() or not resources.is_dir():
        raise ValueError("Expected a regular Mac resources directory")
    names = {"PatchHandler.icns", "LICENSE", "ICON-CREDITS.md", "Alacritty-LICENSE.txt"}
    roots = {"catalog", "winget", "cask"}
    pending = [resources]
    while pending:
        folder = pending.pop()
        for entry in folder.iterdir():
            path = entry.relative_to(resources)
            if entry.is_symlink():
                raise ValueError("Linked package member")
            if entry.is_dir():
                if (path.parts[0] not in roots or len(path.parts) > 4
                        or not re.fullmatch(r"[a-z0-9-]+", entry.name)):
                    raise ValueError("Unexpected package directory")
                pending.append(entry)
            elif (not entry.is_file() or
                  (entry.name not in names if folder == resources else
                   not re.fullmatch(r"(?:[a-z0-9.-]+[.](?:json|sig)|LICENSE[.]txt)", entry.name))):
                raise ValueError("Unexpected package file")


def check_executables(gui, cli, architecture, run=subprocess.run):
    if architecture not in ("arm64", "x86_64"):
        raise ValueError("Expected an arm64 or x86_64 Mac target")
    for binary in (gui, cli):
        if binary.is_symlink() or not binary.is_file() or not os.access(binary, os.X_OK):
            raise ValueError("Expected a regular executable Mac binary")
    if gui.samefile(cli):
        raise ValueError("Desktop and CLI must be separate executables")
    for binary in (gui, cli):
        result = run(["/usr/bin/lipo", "-archs", binary], check=True, timeout=30,
                     stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, text=True)
        if result.stdout.split() != [architecture]:
            raise ValueError(f"Unexpected Mac architecture for {binary.name}")


def verify(app, team, version, run=subprocess.run, *, architecture=None):
    if not re.fullmatch(r"[A-Z0-9]{10}", team):
        raise ValueError("Supply the reviewed ten-character Developer ID team")
    if not re.fullmatch(r"(?:0|[1-9][0-9]*)(?:[.](?:0|[1-9][0-9]*)){2}", version):
        raise ValueError("Expected a stable three-part release version")
    app = Path(app).absolute()
    contents = app / "Contents"
    binaries = contents / "MacOS"
    info = contents / "Info.plist"
    gui = binaries / "patchhandler-desktop"
    cli = binaries / "patchhandler"
    for folder in (app, contents, binaries):
        if folder.is_symlink() or not folder.is_dir():
            raise ValueError("Expected a regular Mac app directory")
    for member in (info, gui, cli):
        if member.is_symlink() or not member.is_file():
            raise ValueError("Expected regular app metadata and executables")
    if info.stat().st_size > 65536:
        raise ValueError("Unexpected app metadata size")
    metadata = plistlib.loads(info.read_bytes())
    expected = dict(CFBundleIdentifier="com.patchhandler.desktop",
                    CFBundleExecutable=gui.name, CFBundlePackageType="APPL",
                    CFBundleVersion=version, CFBundleShortVersionString=version)
    if any(metadata.get(k) != v for k, v in expected.items()):
        raise ValueError("App identity or version mismatch")

    check_layout(contents)
    check_executables(gui, cli, platform.machine() if architecture is None else architecture, run)
    requirement = ("-R=anchor apple generic and "
                   "certificate 1[field.1.2.840.113635.100.6.2.6] exists and "
                   "certificate leaf[field.1.2.840.113635.100.6.1.13] exists and "
                   f'certificate leaf[subject.OU] = "{team}"')
    codesign = ["/usr/bin/codesign", "--verify", "--strict", "--all-architectures"]
    commands = [
        [*codesign, "--deep", app],
        [*codesign, requirement + ' and identifier "com.patchhandler.desktop"', app],
        [*codesign, requirement + ' and identifier "com.patchhandler.cli"', cli],
        ["/usr/bin/xcrun", "stapler", "validate", app],
        ["/usr/bin/syspolicy_check", "distribution", app],
    ]
    for command in commands:
        run(command, check=True, timeout=120, stdin=subprocess.DEVNULL)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("app", type=Path)
    parser.add_argument("--team", required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--architecture", choices=("arm64", "x86_64"), default=platform.machine())
    args = parser.parse_args()
    if sys.platform != "darwin":
        parser.error("Release verification requires macOS")
    verify(args.app, args.team, args.version, architecture=args.architecture)
    print(f"Verified PatchHandler {args.version} for {args.architecture}, team {args.team} and Mac distribution")


if __name__ == "__main__":
    main()
