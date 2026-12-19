//! Bounded lookup of known command names. Do not execute probes or walk PATH directories.
use super::{Instance, Inventory, folders};
use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
};
const NAMES: &[&str] = &[
    "git",
    "gh",
    "curl",
    "wget",
    "jq",
    "rg",
    "fd",
    "fzf",
    "bat",
    "cmake",
    "ninja",
    "make",
    "gcc",
    "clang",
    "go",
    "docker",
    "kubectl",
    "terraform",
    "aws",
    "az",
    "gcloud",
    "helm",
    "ffmpeg",
    "magick",
    "7z",
    "zstd",
    "sqlite3",
    "openssl",
    "pwsh",
    "uv",
    "ruff",
    "deno",
    "bun",
];
const ROOTS: usize = 96;

#[cfg(windows)]
fn local(dir: &Path) -> bool {
    use ::windows::{Win32::Storage::FileSystem::GetDriveTypeW, core::HSTRING};
    let Some(std::path::Component::Prefix(prefix)) = dir.components().next() else {
        return false;
    };
    let std::path::Prefix::Disk(letter) = prefix.kind() else {
        return false;
    };
    let drive = HSTRING::from(format!("{}:\\", letter as char));
    // SAFETY: drive is a live, null-terminated drive root. DRIVE_FIXED is 3.
    unsafe { GetDriveTypeW(&drive) == 3 }
}
#[cfg(not(windows))]
fn local(dir: &Path) -> bool {
    !dir.starts_with("/Volumes") && !dir.starts_with("/Network") && !dir.starts_with("/net")
}
fn filename(name: &str) -> String {
    format!("{name}{}", std::env::consts::EXE_SUFFIX)
}
fn metadata(path: &Path) -> Option<(&'static str, Option<String>)> {
    let m = path.symlink_metadata().ok()?;
    if !m.is_file() || !folders::ordinary(&m) {
        return None;
    }
    #[cfg(windows)]
    {
        let arch = crate::updates::pe_arch(fs::File::open(path).ok()?)?;
        Some((arch, crate::runtime::windows_version::file_version(path)))
    }
    #[cfg(unix)]
    {
        use std::io::Read;
        use std::os::unix::fs::PermissionsExt;
        if m.permissions().mode() & 0o111 == 0 {
            return None;
        }
        let mut bytes = [0u8; 8];
        fs::File::open(path).ok()?.read_exact(&mut bytes).ok()?;
        let arch = match bytes {
            [0xcf, 0xfa, 0xed, 0xfe, 7, 0, 0, 1] => "x64",
            [0xcf, 0xfa, 0xed, 0xfe, 12, 0, 0, 1] => "arm64",
            [0xca, 0xfe, 0xba, 0xbe | 0xbf, 0, 0, 0, 2..=8] => "multi-architecture",
            [b'#', b'!', ..] => "script",
            _ => return None,
        };
        Some((arch, None))
    }
}
#[cfg(any(target_os = "macos", test))]
fn cellar_target(prefix: &Path, target: &Path, name: &str) -> Option<(PathBuf, String)> {
    let parts = target.to_str()?.split('/').collect::<Vec<_>>();
    let ["..", "Cellar", formula, release, "bin", tool] = parts.as_slice() else {
        return None;
    };
    if *tool != name
        || !NAMES.contains(tool)
        || ![formula, release].iter().all(|s| {
            s.len() <= 128
                && s.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b".@_+-".contains(&b))
        })
    {
        return None;
    }
    let path = prefix
        .join("Cellar")
        .join(formula)
        .join(release)
        .join("bin")
        .join(tool);
    Some((path, release.to_string()))
}
#[cfg(target_os = "macos")]
fn brew(dir: &Path, path: &Path, name: &str) -> Option<(&'static str, Option<String>)> {
    if !matches!(dir.to_str()?, "/opt/homebrew/bin" | "/usr/local/bin") {
        return None;
    }
    let (file, release) = cellar_target(dir.parent()?, &fs::read_link(path).ok()?, name)?;
    if !folders::accessible(file.parent()?) {
        return None;
    }
    let (kind, _) = metadata(&file)?;
    Some((kind, Some(release)))
}
fn scan(paths: impl Iterator<Item = PathBuf>, out: &mut Inventory) {
    let mut seen = BTreeSet::new();
    for dir in paths.take(ROOTS) {
        if !dir.is_absolute() || !local(&dir) || !folders::accessible(&dir) {
            continue;
        }
        let Ok(key) = dir.canonicalize() else {
            continue;
        };
        if !seen.insert(key) {
            continue;
        }
        for &name in NAMES {
            let path = dir.join(filename(name));
            let Some(location) = path.to_str() else {
                continue;
            };
            let info = metadata(&path);
            #[cfg(target_os = "macos")]
            let info = info.or_else(|| brew(&dir, &path, name));
            let Some((kind, version)) = info else {
                continue;
            };
            if out
                .instances
                .iter()
                .any(|i| i.location.as_deref() == Some(location))
            {
                continue;
            }
            out.instances.push(Instance {
                name: name.into(),
                scope: "process",
                source: "path-command",
                version,
                staged_version: None,
                location: Some(location.into()),
                identity: format!("{name} ({kind})"),
                publisher: None,
                id: None,
            });
        }
    }
}
pub(super) fn append(out: &mut Inventory) {
    if let Some(paths) = std::env::var_os("PATH") {
        scan(std::env::split_paths(&paths), out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn named_tools_only_and_keep_parallel_paths() -> std::io::Result<()> {
        let temp = tempfile::tempdir()?;
        #[cfg(windows)]
        let base = temp.path().to_path_buf();
        #[cfg(unix)]
        let base = temp.path().canonicalize()?;
        let roots = [base.join("a"), base.join("b")];
        for dir in &roots {
            fs::create_dir(dir)?;
            let path = dir.join(filename("git"));
            #[cfg(windows)]
            fs::copy(std::env::current_exe()?, &path)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::write(&path, b"#!/bin/sh\nexit 1")?;
                fs::set_permissions(&path, fs::Permissions::from_mode(0o755))?;
                std::os::unix::fs::symlink(&path, dir.join("gh"))?;
            }
            fs::write(dir.join(filename("curl")), b"not a binary")?;
            fs::copy(&path, dir.join(filename("other")))?;
        }
        let mut out = Inventory::default();
        scan(
            [
                PathBuf::from("."),
                roots[0].clone(),
                roots[0].clone(),
                roots[1].clone(),
            ]
            .into_iter(),
            &mut out,
        );
        assert_eq!(out.instances.len(), 2);
        assert!(
            out.instances
                .iter()
                .all(|i| i.name == "git" && i.id.is_none())
        );
        assert_ne!(out.instances[0].location, out.instances[1].location);
        Ok(())
    }
}

#[test]
fn cellar_link_is_scoped_to_the_expected_binary() {
    let resolve = |s: &str| cellar_target(Path::new("/opt/homebrew"), Path::new(s), "git");
    assert_eq!(resolve("../Cellar/git/2.5_1/bin/git").unwrap().1, "2.5_1");
    for t in [
        "../Cellar/git/../bin/git",
        "../Cellar/../1/bin/git",
        "../Cellar/git/1/bin/gh",
        "../../tmp/bin/git",
        "/tmp/bin/git",
    ] {
        assert!(resolve(t).is_none())
    }
}
