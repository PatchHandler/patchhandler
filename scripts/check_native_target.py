"""Check that each release CI lane actually exercises the intended native toolchain."""
import os
import platform
import subprocess
import sys

TARGETS = {
    "windows-latest": ("Windows", "X64", "x86_64-pc-windows-msvc"),
    "macos-latest": ("Darwin", "ARM64", "aarch64-apple-darwin"),
    "macos-15-intel": ("Darwin", "X64", "x86_64-apple-darwin"),
}


def check(lane, system, machine, runner_arch, rust_host, override):
    arch = {"AMD64": "X64", "X86_64": "X64", "ARM64": "ARM64", "AARCH64": "ARM64"}.get(machine.upper())
    if lane not in TARGETS or (system, arch, rust_host) != TARGETS[lane]:
        raise ValueError(f"Unexpected native target for {lane}: {system} {machine} {rust_host}")
    if runner_arch != arch or override:
        raise ValueError("Runner architecture mismatch or Cargo build target overridden")


if __name__ == "__main__":
    lane, runner_arch = sys.argv[1:]
    output = subprocess.check_output(["rustc", "-vV"], text=True)
    host, = [line.split()[1] for line in output.splitlines() if line.startswith("host:")]
    check(lane, platform.system(), platform.machine(), runner_arch, host, os.environ.get("CARGO_BUILD_TARGET"))
    print(f"Verified {lane} native Rust host {host} and runner architecture {runner_arch}")
