"""Developer ID sign, notarize and staple an unsigned Mac archive from bundle.py.

Signs the CLI as com.patchhandler.cli, then the app as com.patchhandler.desktop, with the
hardened runtime and a secure timestamp. Submits to Apple with a notarytool Keychain profile,
staples the ticket, runs check_mac_release.py, writes a signed tar.gz and .sha256 sidecar, and
verifies a fresh extraction of that archive. Never launches PatchHandler. Credentials stay in
the Keychain: only the profile name is passed, and notarytool output is not echoed.

    python3 scripts/sign_mac.py target/bundles/PatchHandler-X.Y.Z-ARCH-apple-darwin-release-unsigned.tar.gz \\
        --team TEAM_ID --notary-profile PROFILE
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import subprocess
import sys
import tarfile
import tempfile

from check_mac_release import verify

ARCHITECTURES = {"aarch64-apple-darwin": "arm64", "x86_64-apple-darwin": "x86_64"}
NAME = re.compile(r"PatchHandler-(?P<version>[0-9.]+)-(?P<host>[a-z0-9_]+-apple-darwin)"
                  r"-release-unsigned[.]tar[.]gz")


def plan(archive):
    """Return the version, architecture and signed archive name for an unsigned archive."""
    match = NAME.fullmatch(Path(archive).name)
    if not match or match["host"] not in ARCHITECTURES:
        raise ValueError("Expected an unsigned release archive from scripts/bundle.py")
    signed = Path(archive).name.replace("-release-unsigned.", "-release-signed.")
    return match["version"], ARCHITECTURES[match["host"]], signed


def extract(archive, folder):
    """Extract only regular files and folders below PatchHandler.app."""
    with tarfile.open(archive, "r:gz") as package:
        for item in package:
            parts = Path(item.name).parts
            if (not parts or parts[0] != "PatchHandler.app" or ".." in parts
                    or Path(item.name).is_absolute() or not (item.isfile() or item.isdir())):
                raise ValueError("Unexpected archive member")
        package.extractall(folder, filter="data")
    return Path(folder) / "PatchHandler.app"


def sign(app, identity, run=subprocess.run):
    base = ["/usr/bin/codesign", "--force", "--timestamp", "--options", "runtime", "--sign", identity]
    for identifier, target in (("com.patchhandler.cli", app / "Contents/MacOS/patchhandler"),
                               ("com.patchhandler.desktop", app)):
        run([*base, "--identifier", identifier, target], check=True, stdin=subprocess.DEVNULL)
    run(["/usr/bin/codesign", "--verify", "--strict", "--deep", "--all-architectures", app],
        check=True, stdin=subprocess.DEVNULL)


def notarize(app, profile, work, run=subprocess.run):
    upload = Path(work) / "notarize.zip"
    run(["/usr/bin/ditto", "-c", "-k", "--keepParent", app, upload], check=True)
    result = run(["/usr/bin/xcrun", "notarytool", "submit", upload, "--keychain-profile", profile,
                  "--wait", "--timeout", "30m", "--output-format", "json"],
                 check=False, stdin=subprocess.DEVNULL, capture_output=True, text=True)
    try:
        status = json.loads(result.stdout)
    except ValueError:
        raise RuntimeError("Notarization failed without a readable status") from None
    if status.get("status") != "Accepted":
        raise RuntimeError(f"Notarization {status.get('status')}: submission {status.get('id')}. "
                           "Inspect it with xcrun notarytool log.")
    run(["/usr/bin/xcrun", "stapler", "staple", app], check=True, stdin=subprocess.DEVNULL)
    return status["id"]


def package(app, output):
    env = dict(os.environ, COPYFILE_DISABLE="1")
    subprocess.run(["/usr/bin/tar", "--no-xattrs", "-czf", output, "-C", app.parent, app.name],
                   check=True, env=env)
    digest = hashlib.sha256(Path(output).read_bytes()).hexdigest()
    Path(f"{output}.sha256").write_text(f"{digest}  {Path(output).name}\n", encoding="ascii")
    return digest


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--team", required=True, help="Reviewed ten-character Developer ID team")
    parser.add_argument("--notary-profile", required=True, help="notarytool store-credentials profile name")
    parser.add_argument("--identity", help='Signing identity; default "Developer ID Application: … (TEAM)"')
    args = parser.parse_args()
    if sys.platform != "darwin":
        parser.error("Mac signing requires macOS")
    version, architecture, signed = plan(args.archive)
    identity = args.identity or find_identity(args.team)
    output = args.archive.with_name(signed)
    with tempfile.TemporaryDirectory() as temp:
        app = extract(args.archive, Path(temp) / "unpacked")
        info = plistlib.loads((app / "Contents/Info.plist").read_bytes())
        if info.get("CFBundleShortVersionString") != version:
            raise ValueError("Archive name and app version differ")
        sign(app, identity)
        submission = notarize(app, args.notary_profile, temp)
        verify(app, args.team, version, architecture=architecture)
        digest = package(app, output)
        verify(extract(output, Path(temp) / "check"), args.team, version, architecture=architecture)
    print(f"Notarization submission {submission} accepted")
    print(f"{output} {digest}")


def find_identity(team):
    if not re.fullmatch(r"[A-Z0-9]{10}", team):
        raise ValueError("Supply the reviewed ten-character Developer ID team")
    listing = subprocess.run(["/usr/bin/security", "find-identity", "-v", "-p", "codesigning"],
                             check=True, capture_output=True, text=True).stdout
    names = set(re.findall(rf'"(Developer ID Application: [^"]+ \({team}\))"', listing))
    if len(names) != 1:
        raise ValueError(f"Expected one Developer ID Application identity for team {team}")
    return names.pop()


if __name__ == "__main__":
    main()
