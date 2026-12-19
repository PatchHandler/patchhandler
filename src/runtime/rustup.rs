use super::{Runtime, Runtimes, directories, numeric};
use std::{io::Read, path::Path};

pub(super) fn version(value: &str) -> bool {
    let core = value
        .strip_suffix("-nightly")
        .or_else(|| value.strip_suffix("-beta"))
        .unwrap_or(value);
    core.split('.').count() == 3 && numeric(core).is_some()
}

fn compiler(text: &str) -> Option<String> {
    let mut section = false;
    let mut seen = false;
    let mut result = None;
    for line in text.lines().map(str::trim) {
        if line.starts_with('[') {
            section = line == "[pkg.rustc]";
            if section && seen {
                return None;
            }
            seen |= section;
        } else if section
            && let Some((key, value)) = line.split_once('=')
            && key.trim() == "version"
        {
            let value = value.trim().strip_prefix('"')?.strip_suffix('"')?;
            let token = value.split_ascii_whitespace().next()?;
            if result.is_some() || !version(token) {
                return None;
            }
            result = Some(token.to_owned());
        }
    }
    result
}
fn metadata(file: &Path, limit: u64) -> Option<String> {
    if !file.symlink_metadata().ok()?.is_file() {
        return None;
    }
    let mut data = String::new();
    std::fs::File::open(file)
        .ok()?
        .take(limit + 1)
        .read_to_string(&mut data)
        .ok()?;
    (data.len() as u64 <= limit).then_some(data)
}
pub(super) fn scan(root: &Path, windows: bool, out: &mut Runtimes) {
    if !root.symlink_metadata().is_ok_and(|m| m.is_dir()) {
        return;
    }
    for location in directories(root, out) {
        let Some(tag) = location.file_name().and_then(|v| v.to_str()) else {
            continue;
        };
        if tag.len() > 128
            || !tag
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
        {
            continue;
        }
        let bin = location.join(if windows {
            "bin/rustc.exe"
        } else {
            "bin/rustc"
        });
        let lib = location.join("lib/rustlib");
        if !["bin", "lib", "lib/rustlib"].iter().all(|dir| {
            location
                .join(dir)
                .symlink_metadata()
                .is_ok_and(|m| m.is_dir())
        }) || !bin.symlink_metadata().is_ok_and(|m| m.is_file())
        {
            continue;
        }
        let Some(components) = metadata(&lib.join("components"), 65536) else {
            out.unreadable += 1;
            continue;
        };
        let mut hosts = components
            .lines()
            .filter_map(|line| line.trim().strip_prefix("rustc-"));
        let Some(host) = hosts.next() else {
            continue;
        };
        if hosts.next().is_some()
            || !tag
                .strip_suffix(host)
                .is_some_and(|prefix| prefix.ends_with('-'))
        {
            out.unreadable += 1;
            continue;
        }
        let arch = match (windows, host) {
            (
                true,
                "x86_64-pc-windows-msvc" | "x86_64-pc-windows-gnu" | "x86_64-pc-windows-gnullvm",
            )
            | (false, "x86_64-apple-darwin") => "x64",
            (true, "i686-pc-windows-msvc" | "i686-pc-windows-gnu") => "x86",
            (true, "aarch64-pc-windows-msvc" | "aarch64-pc-windows-gnullvm")
            | (false, "aarch64-apple-darwin") => "arm64",
            _ => continue,
        };
        let version = metadata(
            &lib.join("multirust-channel-manifest.toml"),
            4 * 1024 * 1024,
        )
        .and_then(|s| compiler(&s));
        if version.is_none() {
            out.unreadable += 1;
        }
        out.instances.push(Runtime {
            family: "rust",
            version,
            architecture: Some(arch.into()),
            scope: "user",
            source: "rustup-toolchain",
            tag: tag.to_owned(),
            location,
            policy: "preserve",
        });
    }
}

#[test]
fn same_versions_and_cross_targets() {
    use std::fs;
    for (windows, host) in [
        (true, "x86_64-pc-windows-msvc"),
        (false, "aarch64-apple-darwin"),
    ] {
        let root = tempfile::tempdir().unwrap();
        for (tag, v) in [
            ("stable", "1.88.0"),
            ("1.88.0", "1.88.0"),
            ("nightly", "1.89.0-nightly"),
        ] {
            let dir = root.path().join(format!("{tag}-{host}"));
            fs::create_dir_all(dir.join("bin")).unwrap();
            fs::write(
                dir.join(if windows {
                    "bin/rustc.exe"
                } else {
                    "bin/rustc"
                }),
                b"fixture",
            )
            .unwrap();
            let lib = dir.join("lib/rustlib");
            fs::create_dir_all(&lib).unwrap();
            fs::write(
                lib.join("components"),
                format!("rust-std-thumbv7em-none-eabi\nrustc-{host}\n"),
            )
            .unwrap();
            fs::write(lib.join("multirust-channel-manifest.toml"),format!("[pkg.cargo]\nversion = \"0.89.0\"\n[pkg.rustc]\nversion = \"{v} (abcdef 2025-01-01)\"\n[pkg.rustc.target.other]\nversion = \"0.0.0\"")).unwrap();
        }
        let mut out = Runtimes::default();
        scan(root.path(), windows, &mut out);
        assert_eq!(out.unreadable, 0);
        assert_eq!(out.instances.len(), 3);
        assert_eq!(
            out.instances
                .iter()
                .filter(|r| r.version.as_deref() == Some("1.88.0"))
                .count(),
            2
        );
        assert!(out.instances.iter().all(|r| r.policy == "preserve"));
        assert!(
            out.instances
                .iter()
                .any(|r| r.version.as_deref() == Some("1.89.0-nightly"))
        );
    }
    assert!(compiler("[pkg.rustc]\nversion=\"1.2.3\"\nversion=\"2.3.4\"").is_none());
    assert!(compiler("[pkg.cargo]\nversion=\"1.2.3\"").is_none());
    assert!(!version("1.2.3-nightly-other"));
}
