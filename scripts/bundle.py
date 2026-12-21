"""Stage and test an unsigned native build. No upload or signing."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import plistlib
import shutil
import stat
import struct
import tarfile
import zipfile
import subprocess
import sys
import tempfile
import tomllib
import time

ROOT = Path(__file__).resolve().parents[1]


def data_dir(exe):
    """Bundled data folder: Contents/Resources in a Mac app, else beside the executable."""
    exe = Path(exe)
    return exe.parent.parent / "Resources" if exe.parent.name == "MacOS" else exe.parent


def version(folder):
    return tomllib.loads((folder / "Cargo.toml").read_text())["package"]["version"]


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def check_archive_members(archive, stage, mac):
    """Compare the locally generated member table with staging before extraction."""
    remaining = {}
    for path in stage.rglob("*"):
        info = path.lstat()
        if stat.S_ISDIR(info.st_mode):
            size = None
        elif stat.S_ISREG(info.st_mode):
            size = info.st_size
        else:
            raise ValueError("Unexpected staging member type")
        remaining[path.relative_to(stage).as_posix()] = size

    def accept(name, size):
        if name not in remaining or remaining.pop(name) != size:
            raise ValueError("Unexpected, duplicate or changed archive member")

    if mac:
        with tarfile.open(archive, "r:gz") as package:
            for item in package:
                if item.isdir() and item.size == 0:
                    accept(item.name, None)
                elif item.type in (tarfile.REGTYPE, tarfile.AREGTYPE) and item.sparse is None:
                    accept(item.name, item.size)
                else:
                    raise ValueError("Unexpected tar member type")
    else:
        with zipfile.ZipFile(archive) as package:
            for item in package.infolist():
                kind = stat.S_IFMT(item.external_attr >> 16)
                directory = item.is_dir()
                expected = stat.S_IFDIR if directory else stat.S_IFREG
                if (item.orig_filename != item.filename or item.flag_bits & 1
                        or kind not in (0, expected) or (directory and item.file_size)):
                    raise ValueError("Unexpected ZIP member type")
                accept(item.filename.removesuffix("/"), None if directory else item.file_size)
    if remaining:
        raise ValueError("Archive missing staged members")


def check_windows_bundle(binaries, gui, cli, host):
    """Check PE headers in both extracted files before executing the packaged CLI."""
    machine = {
        "x86_64-pc-windows-msvc": 0x8664,
        "x86_64-pc-windows-gnu": 0x8664,
        "x86_64-pc-windows-gnullvm": 0x8664,
        "aarch64-pc-windows-msvc": 0xAA64,
        "aarch64-pc-windows-gnullvm": 0xAA64,
    }.get(host)
    if machine is None:
        raise ValueError("Unsupported Windows package host")
    for name, subsystem in ((gui, 2), (cli, 3)):
        path = binaries / name
        with path.open("rb") as stream:
            dos = stream.read(64)
            if len(dos) != 64 or dos[:2] != b"MZ":
                raise ValueError(f"Invalid Windows executable: {name}")
            offset, = struct.unpack_from("<I", dos, 60)
            if not 64 <= offset <= 1024 * 1024:
                raise ValueError(f"Invalid PE offset: {name}")
            stream.seek(offset)
            header = stream.read(24)
            if len(header) != 24 or header[:4] != b"PE\0\0":
                raise ValueError(f"Missing PE header: {name}")
            cpu, sections, size, flags = struct.unpack_from("<HH12xHH", header, 4)
            if cpu != machine or flags & 0x2002 != 2 or not 1 <= sections <= 96:
                raise ValueError(f"Wrong Windows executable type or architecture: {name}")
            optional = stream.read(size)
            if (len(optional) != size or size < 112 or optional[:2] != b"\x0b\x02"
                    or len(stream.read(40 * sections)) != 40 * sections):
                raise ValueError(f"Invalid PE32+ headers: {name}")
            if struct.unpack_from("<H", optional, 68)[0] != subsystem:
                raise ValueError(f"Unexpected Windows subsystem: {name}")


def check_portable_mcp(exe, work, env, entries, text, reviews, *, reject=False):
    """Compare the extracted CLI and default MCP server without inventory access."""
    requests = []

    def request(method, params, number=None):
        row = dict(jsonrpc="2.0", method=method, params=params)
        if number is not None:
            row["id"] = number
        requests.append(json.dumps(row))

    request("initialize", dict(protocolVersion="2025-11-25", capabilities={},
                               clientInfo=dict(name="portable-check", version="1")), 1)
    request("notifications/initialized", {})
    request("tools/call", dict(name="export_installed_with_python_and_sdks", arguments={}), 2)
    request("tools/call", dict(name="export_software_list", arguments=dict(ids=sorted(set(entries)))), 3)
    for number, (platform, arch, _) in enumerate(reviews, 4):
        request("tools/call", dict(name="import_software_list",
                arguments=dict(text=text, platform=platform, architecture=arch)), number)
    result = subprocess.run([exe, "mcp"], cwd=work, env=env, timeout=90, capture_output=True,
                            input=("\n".join(requests) + "\n").encode())
    if result.returncode or result.stderr:
        raise RuntimeError("Packaged MCP portable session failed")
    replies = [json.loads(line) for line in result.stdout.splitlines()]
    if ([row.get("id") for row in replies] != list(range(1, 4 + len(reviews)))
            or replies[0]["result"]["protocolVersion"] != "2025-11-25"
            or replies[1].get("error", {}).get("code") != -32602):
        raise RuntimeError("Packaged MCP session or inventory boundary mismatch")
    if reject:
        for reply in replies[2:]:
            if reply["result"].get("isError") is not True or "structuredContent" in reply["result"]:
                raise RuntimeError("Packaged MCP accepted a damaged directory")
        return
    if replies[2]["result"]["structuredContent"] != {"text": text}:
        raise RuntimeError("Packaged MCP inventory boundary or selected export mismatch")
    for reply, (_, _, expected) in zip(replies[3:], reviews):
        actual = reply["result"]["structuredContent"]
        # Independent reviews have different creation times and deadlines.
        def stable(review):
            plan = review["plan"]
            if not 0 < plan["created"] < plan["expires"]:
                raise RuntimeError("Invalid packaged plan lifetime")
            return {**review, "plan": {k: v for k, v in plan.items() if k not in ("created", "expires")}}
        if stable(actual) != stable(expected):
            raise RuntimeError("Packaged MCP and CLI portable plans differ")
    print("Verified packaged MCP inventory denial, selected export and portable plan parity")


def check_portable(exe, work, env):
    """Exercise both target platforms from an extracted package without installing."""
    path = work / "Portable & QA.txt"
    entries = ["windows:Mozilla.Firefox", "macos:visual-studio-code",
               "windows:Git.Git", "macos:godot@3", "python.series.3.11",
               "python.series.3.14", "dotnet.sdk.8.0.1xx", "dotnet.sdk.8.0.2xx", "windows:Git.Git"]

    def probe(*args, reject=False):
        result = subprocess.run([exe, *args, "--json"], cwd=work, env=env,
                                stdin=subprocess.DEVNULL, capture_output=True, timeout=60)
        if reject:
            if not result.returncode or result.stdout:
                raise RuntimeError("Unexpected portable list acceptance")
            return
        if result.returncode or result.stderr:
            raise RuntimeError("Packaged portable list command failed")
        return json.loads(result.stdout)

    if probe("export", path, *entries) != {"exported": len(set(entries))}:
        raise RuntimeError("Unexpected portable export count")
    expected = ["# PatchHandler package list v1", *sorted(set(entries))]
    probe("export", path, "mozilla.firefox", reject=True)
    if path.read_text(encoding="utf-8").splitlines() != expected:
        raise RuntimeError("Export differs from selected IDs or allowed overwrite")
    reviews = []
    for target, arch, mapped, source, native, other in [
        ("windows", "x64", "microsoft.visualstudiocode", entries[1], [entries[0], entries[2]], entries[3]),
        ("windows", "arm64", "microsoft.visualstudiocode", entries[1], [entries[0], entries[2]], entries[3]),
        ("macos", "x64", "mozilla.firefox", entries[0], [entries[1], entries[3]], entries[2]),
        ("macos", "arm64", "mozilla.firefox", entries[0], [entries[1], entries[3]], entries[2]),
    ]:
        review = probe("import", path, target, arch)
        plan = review["plan"]
        if (review["unsupported"] or review["other_platform"] != [other]
                or review["listings"] != sorted(native)
                or review["manual_sdk_bands"] != ["8.0.1xx", "8.0.2xx"]
                or review["manual_python_series"] != ["3.11", "3.14"]
                or review["mappings"] != [{"source": source, "target": mapped}]
                or plan["platform"] != target or plan["architecture"] != arch
                or [row["id"] for row in plan["items"]] != [mapped]):
            raise RuntimeError("Unexpected cross-platform portable review")
        reviews.append((target, arch, review))
    text = path.read_text(encoding="utf-8")
    check_portable_mcp(exe, work, env, entries, text, reviews)
    # Only the receiving machine's preferences affect a local import.
    profile = work / "portable-profile"
    profile.mkdir()
    env = {**env, "HOME": str(profile), "LOCALAPPDATA": str(profile)}
    windows = sys.platform == "win32"
    key = entries[2] if windows else entries[3]
    platform, arch = ("windows", "x64") if windows else ("macos", "arm64")
    original = probe("import", path)
    if key not in original["listings"] or original.get("excluded_listings"):
        raise RuntimeError("Unexpected local import baseline")
    probe("exclude", key, "all")
    local = probe("import", path)
    target = probe("import", path, platform, arch)
    if (local.get("excluded_listings") != [key]
            or local["listings"] != [k for k in original["listings"] if k != key]
            or target["listings"] != original["listings"] or target.get("excluded_listings")):
        raise RuntimeError("Local exclusions leaked or did not filter native review")
    shared = work / "Shared list.txt"
    probe("export", shared, *entries)
    if shared.read_bytes() != path.read_bytes():
        raise RuntimeError("Export changed with private preferences")
    probe("unexclude", key, "all")
    restored = probe("import", path)
    if restored.get("excluded_listings") or restored["listings"] != original["listings"]:
        raise RuntimeError("Removing an exclusion did not restore native review")
    print("Verified local import exclusions, removal and unchanged shared lists")
    for relative in ("winget/index.sig", "cask/directory.sig"):
        signature = data_dir(exe) / relative
        original = signature.read_bytes()
        try:
            signature.write_bytes(bytes(len(original)))
            probe("import", path, "windows", "x64", reject=True)
            check_portable_mcp(exe, work, env, entries, text, reviews, reject=True)
        finally:
            signature.write_bytes(original)
    print("Verified portable imports, duplicate handling, Python reminders and directory signature rejection")


def check_pyenv(exe, work, mac):
    """Exercise the packaged scanner against inert side-by-side launchers."""
    home = (work / "Python QA").resolve()
    base = home / (".pyenv/versions" if mac else ".pyenv/pyenv-win/versions")
    versions = ("3.11.9", "3.12.2", "3.12.3", "4.0.0")
    expected = {}
    for version in (*versions, "3.13.1"):
        folder = base / version
        series = version.rsplit(".", 1)[0]
        header = folder / "include"
        if mac:
            header /= "python" + series
        header.mkdir(parents=True)
        marker = version if version in versions else "3.13.2"
        (header / "patchlevel.h").write_text(f'#define PY_VERSION "{marker}"\n', encoding="ascii")
        launcher = folder / (f"bin/python{series}" if mac else "python.exe")
        launcher.parent.mkdir(exist_ok=True)
        launcher.write_bytes(b"inert")
        if version in versions:
            expected[launcher] = version
    env = dict(os.environ, USERPROFILE=str(home), HOME=str(home),
               LOCALAPPDATA=str(home), RUSTUP_HOME=str(home / ".rustup"))
    result = subprocess.run([exe, "runtimes", "--json"], cwd=work, env=env,
                            stdin=subprocess.DEVNULL, capture_output=True, timeout=90, check=True)
    data = json.loads(result.stdout)
    rows = [r for r in data["instances"] if r["source"] == "pyenv-header"]
    if (len(rows) != len(expected) or data["unreadable"] < 1
            or {Path(r["location"]): r["version"] for r in rows} != expected
            or any((r["family"], r["scope"], r["policy"]) != ("python", "user", "preserve")
                   for r in rows)):
        raise RuntimeError("Packaged scanner did not preserve separate pyenv versions")
    print("Verified four protected pyenv copies and rejected a conflicting header")


def check_portable_python(exe, work, mac):
    """Selected folders affect only a disposable profile and never the interpreters."""
    home = (work / "Portable Python QA").resolve()
    home.mkdir()
    env = dict(os.environ, USERPROFILE=str(home), HOME=str(home),
               LOCALAPPDATA=str(home), RUSTUP_HOME=str(home / ".rustup"))

    def invoke(*args):
        result = subprocess.run([exe, *args, "--json"], cwd=work, env=env, timeout=90,
                                stdin=subprocess.DEVNULL, capture_output=True, check=True)
        return json.loads(result.stdout) if result.stdout else None

    def observed(command):
        report = invoke(command)
        inventory = report.get("inventory", report)
        rows = [row for row in inventory["instances"] if row["source"] == "portable-python"]
        if command == "runtimes":
            if any(row["policy"] != "preserve" or row["family"] != "python" for row in rows):
                raise RuntimeError("Missing portable Python protection")
        elif any(row.get("id") is not None for row in rows):
            raise RuntimeError("Portable interpreter received an app mapping")
        return sorted((Path(row["location"]), row["version"]) for row in rows)

    if invoke("folders") or observed("runtimes"):
        raise RuntimeError("Portable test profile was not empty")
    expected, roots, contents = [], [], {}
    for label in ("first", "second", "conflict"):
        root = home / label
        if mac:
            version = "3.11.9" if label == "first" else "3.14.1"
            series = version.rsplit(".", 1)[0]
            root /= version
            launcher = root / "bin" / ("python" + series)
            launcher.parent.mkdir(parents=True)
            launcher.write_bytes(b"inert")
            header = root / "include" / ("python" + series) / "patchlevel.h"
            header.parent.mkdir(parents=True)
            declared = "3.14.2" if label == "conflict" else version
            header.write_text(f'#define PY_VERSION "{declared}"\n', encoding="ascii")
            contents[header] = digest(header)
        else:
            root.mkdir()
            version = ".".join(map(str, sys.version_info[:3]))
            launcher = root / "python.exe"
            shutil.copyfile(exe if label == "conflict" else sys.executable, launcher)
        contents[launcher] = digest(launcher)
        if label != "conflict":
            expected.append((launcher, version))
        roots.append(root)
        invoke("folders", "add", root)
    invoke("folders", "add", roots[0])
    if len(invoke("folders")) != 3 or any(observed(cmd) != sorted(expected) for cmd in ("runtimes", "scan")):
        raise RuntimeError("Portable Python discovery or identity check failed")
    invoke("folders", "remove", roots[0])
    if observed("runtimes") != expected[1:] or any(digest(p) != sha for p, sha in contents.items()):
        raise RuntimeError("Removing a scan root changed an interpreter or lost a separate copy")
    print("Verified portable Python discovery, conflict rejection and non-destructive folder removal")


def check_windows_scheduled(exe, work):
    """Exercise the shipped CLI in a disposable profile, without registering a task."""
    import msvcrt

    home = work / "offline-check"
    cache = home / ".patchhandler" / "pilot-v1"
    cache.mkdir(parents=True)
    history = cache / "history.json"
    activation = cache / "desktop-activation"

    def run():
        return subprocess.run([exe, "scheduled-check", "--json"], cwd=work,
                              env={**os.environ, "LOCALAPPDATA": str(home), "HOME": str(home)},
                              capture_output=True, encoding="utf-8", timeout=90)

    import xml.etree.ElementTree as ET
    preview = subprocess.run([exe, "schedule", "preview", "09:00", "24", "--refresh"],
                             cwd=work, env={**os.environ, "LOCALAPPDATA": str(home), "HOME": str(home)},
                             stdin=subprocess.DEVNULL, capture_output=True, encoding="utf-8",
                             timeout=30, check=True)
    description, marker, xml = preview.stderr.partition("<Task ")
    if not description.strip() or not marker:
        raise RuntimeError("Missing Windows daily task preview")
    task = ET.fromstring(marker + xml)
    ns = {"": "http://schemas.microsoft.com/windows/2004/02/mit/task"}
    def field(path):
        return task.findtext(path, "", ns)
    if (len(task.find("Actions", ns)) != 1 or len(task.find("Triggers", ns)) != 1
            or field("Triggers/CalendarTrigger/StartBoundary") != "2020-01-01T09:00:00"
            or field("Triggers/CalendarTrigger/ScheduleByDay/DaysInterval") != "1"
            or field("Principals/Principal/RunLevel") != "LeastPrivilege"
            or field("Principals/Principal/LogonType") != "InteractiveToken"
            or field("Settings/WakeToRun") not in ("", "false")
            or field("Settings/MultipleInstancesPolicy") != "IgnoreNew"
            or field("Settings/StartWhenAvailable") != "true"
            or field("Actions/Exec/Arguments") != "scheduled-check --refresh"
            or Path(field("Actions/Exec/Command")) != exe
            or Path(field("Actions/Exec/WorkingDirectory")) != exe.parent):
        raise RuntimeError("Windows daily task preview differs from bundle settings")

    with (cache / "activity.lock").open("w+b") as lock:
        msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        busy = run()
        if (not busy.returncode or "profile busy" not in busy.stderr
                or history.exists() or activation.exists()):
            raise RuntimeError("Scheduled check failed to respect the desktop activity lock")

    # Even with daily package checks enabled, an offline task must leave
    # package suggestions alone. Its newer history event supersedes the cache.
    (cache / "preferences.json").write_text(
        json.dumps({"schema": 1, "workers": 2, "rate_mib": 0, "daily_more_apps": True}),
        encoding="utf-8",
    )
    suggestions = cache / "daily-suggestions.json"
    saved = b'[100,{"windows:Git.Git":"2.0"}]'
    previous = []
    for resident in (False, True):
        if resident:
            suggestions.write_bytes(saved)
        if resident:
            activation.mkdir()
        probe = run()
        if probe.returncode or probe.stderr:
            raise RuntimeError("Offline scheduled check failed after activity lock release")
        result = json.loads(probe.stdout)
        events = json.loads(history.read_bytes())
        if (result["operation"] != "scheduled-check" or result["unavailable"] != 0
                or result["notification"] != "disabled"
                or len(events) != len(previous) + 1 or events[:-1] != previous
                or any(events[-1][key] != result[key] for key in
                       ("operation", "updates", "affected", "unavailable", "unreadable", "notification", "advisory_summary"))):
            raise RuntimeError("Scheduled check did not append exactly one matching event")
        if (activation.exists() != resident or (resident and any(activation.iterdir()))
                or (cache / "last-alert.json").exists()):
            raise RuntimeError("Scheduled check left unexpected activation or alert state")
        if resident and suggestions.read_bytes() != saved:
            raise RuntimeError("Offline check changed existing daily suggestions")
        if not resident and suggestions.exists():
            raise RuntimeError("Offline check created daily suggestions")
        previous = events
    print("Verified Windows daily preview, activity lock, offline history, suggestions isolation and desktop signal cleanup")


def check_macos_bundle(binaries, gui, cli, v, work, host):
    contents = binaries.parent
    info = plistlib.loads((contents / "Info.plist").read_bytes())
    expected = dict(CFBundleExecutable=gui, CFBundleIdentifier="com.patchhandler.desktop",
                    CFBundleIconFile="PatchHandler.icns", CFBundleName="PatchHandler",
                    CFBundlePackageType="APPL", CFBundleShortVersionString=v,
                    CFBundleVersion=v, NSHighResolutionCapable=True)
    if any(info.get(key) != value for key, value in expected.items()):
        raise RuntimeError("Unexpected macOS application metadata")
    architecture = {"aarch64-apple-darwin": "arm64", "x86_64-apple-darwin": "x86_64"}.get(host)
    if architecture is None:
        raise RuntimeError("Unsupported native Mac architecture")
    from check_mac_release import check_executables
    check_executables(binaries / gui, binaries / cli, architecture)
    decoded = work / "decoded.iconset"
    subprocess.run(["/usr/bin/iconutil", "-c", "iconset",
                    contents / "Resources/PatchHandler.icns", "-o", decoded], check=True)
    expected_files = set()
    for side in (16, 32, 128, 256, 512):
        for scale in (1, 2):
            suffix = "" if scale == 1 else "@2x"
            name = f"icon_{side}x{side}{suffix}.png"
            expected_files.add(name)
            with (decoded / name).open("rb") as stream:
                header = stream.read(24)
            if (len(header) != 24 or header[:8] != b"\x89PNG\r\n\x1a\n"
                    or header[12:16] != b"IHDR"
                    or struct.unpack(">II", header[16:24]) != (side * scale, side * scale)):
                raise RuntimeError(f"Unexpected packaged icon dimensions: {name}")
    if {p.name for p in decoded.iterdir()} != expected_files:
        raise RuntimeError("Unexpected packaged Mac icon members")
    print(f"Verified extracted {architecture} Mac app metadata, executable permissions and ten icon sizes")


def check_release_review(archive, checksum, work, host, version, mac, exe, env):
    # The isolated Rust test owns its temporary signing key and never exports it.
    fixture = work / "review-fixture"
    fixture.mkdir()
    target = fixture / ("PatchHandler.tar.gz" if mac else "PatchHandler.zip")
    shutil.copyfile(archive, target)
    issued = int(time.time())
    manifest = dict(schema=1, product="PatchHandler", channel="stable", version=version,
                    platform="macos" if mac else "windows", architecture=host.split("-")[0],
                    issued=issued, expires=issued + 3600, update=1,
                    size=archive.stat().st_size, sha256=checksum)
    raw = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()
    (fixture / "release.json").write_bytes(raw)
    subprocess.run(["cargo", "test", "--locked", "--lib",
                    "publication::release::tests::native_bundle_review", "--",
                    "--exact", "--ignored"], cwd=ROOT, check=True,
                   env={**os.environ, "PATCHHANDLER_TEST_RELEASE": str(fixture)})
    if (fixture / "reviewed").read_text(encoding="ascii") != checksum:
        raise RuntimeError("Archive did not pass release review")
    rejected = subprocess.run([exe, "review-release", fixture, "--json"], cwd=work,
                              env=env, capture_output=True, encoding="utf-8")
    if rejected.returncode == 0 or rejected.stdout or not any(reason in rejected.stderr for reason in
            ("Application release trust is not configured", "invalid application release signature")):
        raise RuntimeError("Packaged CLI failed the untrusted release check")
    print("Verified archive review and rejection of disposable test credentials")


def build_settings(host, profile, pilot):
    if pilot and host not in {"x86_64-pc-windows-msvc", "aarch64-apple-darwin", "x86_64-apple-darwin"}:
        raise ValueError("Installer pilots require Windows x64 MSVC or native Mac builds")
    target = Path("target") / "installer-pilot" if pilot else Path("target")
    args = ["cargo", "build", "--locked", "--message-format=json-render-diagnostics"]
    if profile == "release":
        args.append("--release")
    if pilot:
        args.extend(["--features", "firefox-pilot,code-pilot"])
    return target, args, "-installer-pilot" if pilot else ""


def verify_features(output, binary, pilot, expected):
    features = []
    for line in output.splitlines():
        doc = json.loads(line)
        if (doc.get("reason") == "compiler-artifact" and doc.get("executable")
                and doc["target"]["name"] == binary and "bin" in doc["target"]["kind"]):
            if Path(doc["executable"]) != expected:
                raise ValueError(f"Unexpected executable path for {binary}")
            features.append(set(doc["features"]) & {"firefox-pilot", "code-pilot"})
    if features != [{"firefox-pilot", "code-pilot"} if pilot else set()]:
        raise ValueError(f"Unexpected installer features for {binary}")


def check_interactive_guards(cli, work, env, mac, pilot):
    # Both the input and error streams must be non-terminal. Never supply confirmation.
    commands = ["install-firefox", "update-firefox", "install-vscode", "update-vscode", "rollback-vscode"]
    enabled = set(commands) if mac else {"install-firefox", "update-vscode"}
    for command in commands:
        result = subprocess.run([cli, command], cwd=work, env=env, stdin=subprocess.DEVNULL,
                                capture_output=True, timeout=15, encoding="utf-8")
        expected = "interactive terminal required" if pilot and command in enabled else "usage: patchhandler"
        if not result.returncode or result.stdout or expected not in result.stderr.lower():
            raise RuntimeError(f"Unexpected installer command gate for {command}")
    check_download_guards(cli, work, env, mac)
    print("Verified interactive installer and download command gates with closed input")


def check_download_guards(cli, work, env, mac, run=subprocess.run):
    """A non-interactive caller must not even create a verification checkpoint."""
    profile = work / "closed-input-profile"
    profile.mkdir()
    isolated = dict(env, HOME=str(profile), LOCALAPPDATA=str(profile))
    platform = "macos" if mac else "windows"
    for action in ("verify-download", "verify-publisher"):
        for flags in ([], ["--json"]):
            args = [cli, action, platform, "x64", "2", "8388608",
                    "mozilla.firefox", "microsoft.visualstudiocode", *flags]
            result = run(args, cwd=work, env=isolated, stdin=subprocess.DEVNULL,
                         capture_output=True, timeout=15, encoding="utf-8")
            if (result.returncode != 1 or result.stdout
                    or result.stderr.strip() != 'Error: "interactive terminal required"'
                    or (profile / ".patchhandler").exists()):
                raise RuntimeError(f"Unexpected download command gate for {action} {flags}")


def check_receipt_recovery(cli, work, env, mac):
    """Simulate a transferred receipt and an interrupted handoff, without setup."""
    home = work / "receipt-recovery"
    cache = home / ".patchhandler" / "pilot-v1"
    cache.mkdir(parents=True)
    test_env = dict(env, HOME=str(home), LOCALAPPDATA=str(home))
    other = "windows" if mac else "macos"
    folder = data_dir(cli) / "catalog" / "installers" / other / "x64"
    artifact = json.loads((folder / "microsoft.visualstudiocode.json").read_bytes())
    interrupted = json.loads((folder / "mozilla.firefox.json").read_bytes())
    receipts = [
        dict(artifact=artifact, finished=10, exit_code=0, checked=None, state="pending"),
        dict(artifact=interrupted, finished=0, exit_code=None, checked=None,
             started_ns=11000000000, state="unknown"),
    ]
    journal = cache / "install-results.json"
    original = json.dumps(receipts).encode()
    journal.write_bytes(original)

    def query(*args):
        result = subprocess.run([cli, *args, "--json"], cwd=work, env=test_env,
                                stdin=subprocess.DEVNULL, capture_output=True, timeout=90)
        if result.returncode:
            raise RuntimeError(f"Packaged {args[0]} failed during receipt recovery")
        return json.loads(result.stdout)

    check = query("recheck-install", artifact["id"])
    if (check["matches_receipt"] is not False or check["issue"] != "different_platform"
            or check["original_state"] != "pending" or journal.read_bytes() != original):
        raise RuntimeError("Recheck changed or promoted a foreign receipt")
    incomplete = query("scan")["inventory"]["unreadable"] != 0
    pending, unknown = query("install-history")
    if unknown != receipts[1]:
        raise RuntimeError("Interrupted handoff changed during scan")
    if incomplete:
        if pending != receipts[0]:
            raise RuntimeError("Incomplete scan consumed a pending receipt")
    elif (pending["state"] != "unknown" or pending["verification_issue"] != "different_platform"
          or pending["checked"] <= pending["finished"]):
        raise RuntimeError("Complete scan mishandled a foreign receipt")
    print("Verified interrupted handoff and foreign receipt recovery",
          "(incomplete scan)" if incomplete else "(complete scan)")


def build(profile, pilot=False):
    mac = sys.platform == "darwin"
    if not mac and sys.platform != "win32":
        raise SystemExit("Build on Windows or macOS")
    desktop = ROOT / "desktop"
    v = version(ROOT)
    if v != version(desktop):
        raise ValueError("CLI and desktop versions differ")
    host = next(line.split()[1] for line in subprocess.check_output(
        ["rustc", "-vV"], text=True).splitlines() if line.startswith("host:"))
    target, args, suffix = build_settings(host, profile, pilot)
    label = f"PatchHandler-{v}-{host}-{profile}{suffix}-unsigned"
    if os.environ.get("CARGO_BUILD_TARGET"):
        raise ValueError("Native builds only")
    build_env = os.environ.copy()
    if mac:
        icons = desktop / target / "PatchHandler.iconset"
        icons.mkdir(parents=True, exist_ok=True)
        build_env["PATCHHANDLER_ICONSET"] = str(icons)
    for folder, binary in ((ROOT, "patchhandler"), (desktop, "patchhandler-desktop")):
        output = subprocess.check_output(args, cwd=folder, env={**build_env,
                                         "CARGO_TARGET_DIR": str(folder / target)})
        executable = binary if mac else binary + ".exe"
        verify_features(output, binary, pilot, folder / target / profile / executable)
    out = ROOT / "target" / "bundles"
    out.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=out) as temp:
        work = Path(temp)
        name = "PatchHandler.app" if mac else "PatchHandler"
        relative = Path(name) / "Contents/MacOS" if mac else Path(name)
        stage = work / "stage"
        binaries = stage / relative
        binaries.mkdir(parents=True)
        cli = "patchhandler" if mac else "patchhandler.exe"
        gui = "patchhandler-desktop" if mac else "patchhandler-desktop.exe"
        for folder, exe in ((ROOT, cli), (desktop, gui)):
            shutil.copy2(folder / target / profile / exe, binaries / exe)
        if mac:
            resources = binaries.parent / "Resources"
            resources.mkdir()
            subprocess.run(["/usr/bin/iconutil", "-c", "icns", icons, "-o",
                            resources / "PatchHandler.icns"], check=True)
            (binaries.parent / "Info.plist").write_bytes(plistlib.dumps(dict(
                CFBundleExecutable=gui, CFBundleIdentifier="com.patchhandler.desktop",
                CFBundleIconFile="PatchHandler.icns", CFBundleName="PatchHandler", CFBundlePackageType="APPL",
                CFBundleShortVersionString=v, CFBundleVersion=v,
                NSHighResolutionCapable=True)))
        # Mac code signing seals only code in Contents/MacOS, so data lives in Resources.
        data = binaries.parent / "Resources" if mac else binaries
        shutil.copyfile(ROOT / "LICENSE", data / "LICENSE")
        shutil.copyfile(ROOT / "icons/README.md", data / "ICON-CREDITS.md")
        shutil.copyfile(ROOT / "icons/Alacritty-LICENSE.txt", data / "Alacritty-LICENSE.txt")
        catalog = ROOT / "catalog"
        manifest = (catalog / "publication.json").read_bytes()
        for key in ["publication.json", "publication.sig", *json.loads(manifest)["files"]]:
            src = catalog / key
            if (not src.resolve().is_relative_to(catalog.resolve())
                    or key != src.relative_to(catalog).as_posix() or ".." in src.parts
                    or ":" in key or src.is_symlink()):
                raise ValueError("Invalid catalog path")
            dest = data / "catalog" / key
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, dest)
        cask = ROOT / "cask"
        if cask.is_dir():
            (data / "cask").mkdir()
            for key in ("directory.json", "directory.sig", "LICENSE.txt"):
                if (cask / key).is_symlink():
                    raise ValueError("Invalid cask path")
                shutil.copyfile(cask / key, data / "cask" / key)
        winget = ROOT / "winget"
        if winget.is_dir():
            directory = data / "winget"
            directory.mkdir()
            for key in ["index.json", "index.sig", "packages.json", "LICENSE.txt", *(f"versions-{i:02}.json" for i in range(64))]:
                source = winget / key
                if source.is_symlink() or not source.is_file():
                    raise ValueError("Invalid directory member")
                shutil.copyfile(source, directory / key)
        archive = Path(shutil.make_archive(str(work / label), "gztar" if mac else "zip",
                                           stage, name))
        unpack = work / "unpacked"
        check_archive_members(archive, stage, mac)
        shutil.unpack_archive(archive, unpack)
        extracted = unpack / relative
        extracted_data = extracted.parent / "Resources" if mac else extracted
        for item in stage.rglob("*"):
            if item.is_file() and digest(item) != digest(unpack / item.relative_to(stage)):
                raise ValueError("Archive content mismatch")
        if mac:
            subprocess.run(["plutil", "-lint", extracted.parent / "Info.plist"], check=True)
            check_macos_bundle(extracted, gui, cli, v, work, host)
            from check_mac_release import verify as verify_mac_release
            try:
                verify_mac_release(extracted.parent.parent, "0000000000", v)
            except subprocess.CalledProcessError as error:
                if error.cmd[0] != "/usr/bin/codesign":
                    raise
                print("Mac development build rejected by release signature checks")
            else:
                raise RuntimeError("Unsigned Mac app passed release checks")
            from check_macos import check
            check(extracted / cli)
        else:
            check_windows_bundle(extracted, gui, cli, host)
            check_windows_scheduled(extracted / cli, work)
            print(f"Verified extracted Windows architecture and executable roles for {host}")
        env = {**os.environ, "LOCALAPPDATA": temp, "HOME": temp}
        check_pyenv(extracted / cli, work, mac)
        check_portable_python(extracted / cli, work, mac)
        check_interactive_guards(extracted / cli, work, env, mac, pilot)
        def verify():
            return subprocess.run([extracted / cli, "verify-catalog"], cwd=work,
                                  env=env, capture_output=True, encoding="utf-8")
        result = verify()
        if result.returncode or hashlib.sha256(manifest).hexdigest() not in result.stdout:
            raise RuntimeError(result.stderr or "Unexpected catalog")
        print(result.stdout.strip())
        check_receipt_recovery(extracted / cli, work, env, mac)
        def query(*args):
            probe = subprocess.run([extracted / cli, *args, "--json"], cwd=work,
                                   env=env, capture_output=True, encoding="utf-8", check=True)
            if probe.stderr:
                raise RuntimeError(probe.stderr)
            return json.loads(probe.stdout)
        check_portable(extracted / cli, work, env)
        totals = query("catalog-counts")
        if cask.is_dir() and query("verify-cask") != totals["homebrew"]:
            raise RuntimeError("Mac directory verification failed")
        if winget.is_dir() and query("verify-winget") != totals["winget"]:
            raise RuntimeError("WinGet verification failed")
        if totals["scope"] != "all" or totals["reviewed"]["apps"] != sum(not r.get("listing_only") for r in query("search", ".")):
            raise RuntimeError("Extracted directory and catalog totals differ")
        if totals["apps"] != len(query("search", "")):
            raise RuntimeError("Combined catalog does not match searchable listings")
        cve = json.loads((extracted_data / "catalog/vulnerabilities/google.chrome.json").read_bytes())["entries"][0]["cve"]
        fresh = query("advisory", cve)
        if fresh["cached"] or fresh["advisory"]["cve"] != cve:
            raise RuntimeError("Expected bundled advisory")
        (extracted_data / "catalog/publication.sig").write_bytes(bytes(64))
        rejection = verify()
        if not rejection.returncode or "untrusted catalog signature" not in rejection.stderr:
            raise RuntimeError("Expected signature rejection")
        fallback = query("advisory", cve)
        if not fallback["cached"] or fallback["advisory"] != fresh["advisory"]:
            raise RuntimeError("Expected verified cached advisory")
        print("Verified directory, tamper rejection and signed advisory fallback")
        checksum = digest(archive)
        check_release_review(archive, checksum, work, host, v, mac, extracted / cli, env)
        receipt = work / (archive.name + ".sha256")
        receipt.write_text(f"{checksum}  {archive.name}\n", encoding="ascii")
        archive.replace(out / archive.name)
        receipt.replace(out / receipt.name)
        print(out / archive.name, checksum)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--debug", action="store_true")
    parser.add_argument("--installer-pilot", action="store_true",
                        help="Build a separate local package with interactive Firefox and VS Code installer reviews")
    options = parser.parse_args()
    build("debug" if options.debug else "release", options.installer_pilot)
