use super::{Path, Runtime, Runtimes, numeric};

fn record(
    root: &Path,
    scope: &'static str,
    source: &'static str,
    version: String,
    out: &mut Runtimes,
) {
    if version.split('.').count() != 3 || numeric(&version).is_none() {
        return;
    }
    if out
        .instances
        .iter()
        .any(|r| r.family == "nodejs" && r.location == root)
    {
        return;
    }
    out.instances.push(Runtime {
        family: "nodejs",
        tag: root
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned(),
        version: Some(version),
        architecture: None,
        scope,
        source,
        location: root.to_owned(),
        policy: "preserve",
    });
}

#[cfg(any(target_os = "macos", test))]
pub(super) fn unix(root: &Path, scope: &'static str, out: &mut Runtimes) {
    use std::io::Read;
    for dir in ["", "bin", "include", "include/node"] {
        if !root.join(dir).symlink_metadata().is_ok_and(|m| m.is_dir()) {
            return;
        }
    }
    let header = root.join("include/node/node_version.h");
    if !root
        .join("bin/node")
        .symlink_metadata()
        .is_ok_and(|m| m.is_file())
        || !header.symlink_metadata().is_ok_and(|m| m.is_file())
    {
        return;
    }
    let mut text = String::new();
    if !std::fs::File::open(header)
        .and_then(|f| f.take(65537).read_to_string(&mut text))
        .is_ok_and(|n| n <= 65536)
    {
        out.unreadable += 1;
        return;
    }
    let field = |key: &str| {
        let mut values = text.lines().map(|s| s.split_whitespace()).filter(|parts| {
            let mut fields = parts.clone();
            fields.next() == Some("#define") && fields.next() == Some(key)
        });
        let mut line = values.next()?;
        let value = line.nth(2)?;
        (line.next().is_none()
            && values.next().is_none()
            && value.bytes().all(|b| b.is_ascii_digit()))
        .then_some(value)
    };
    if let (Some(a), Some(b), Some(c), Some("1")) = (
        field("NODE_MAJOR_VERSION"),
        field("NODE_MINOR_VERSION"),
        field("NODE_PATCH_VERSION"),
        field("NODE_VERSION_IS_RELEASE"),
    ) {
        record(root, scope, "node-header", format!("{a}.{b}.{c}"), out)
    } else {
        out.unreadable += 1;
    }
}

#[cfg(any(target_os = "macos", test))]
pub(super) fn brew(root: &Path, out: &mut Runtimes) {
    for formula in super::directories(root, out) {
        let Some(name) = formula.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if name != "node"
            && !name
                .strip_prefix("node@")
                .is_some_and(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
        {
            continue;
        }
        for dir in super::directories(&formula, out) {
            unix(&dir, "machine", out);
        }
    }
}

#[cfg(windows)]
pub(super) fn windows(root: &Path, scope: &'static str, out: &mut Runtimes) {
    use std::os::windows::fs::MetadataExt;
    let exe = root.join("node.exe");
    if !root
        .symlink_metadata()
        .is_ok_and(|m| m.is_dir() && m.file_attributes() & 0x400 == 0)
        || !exe
            .symlink_metadata()
            .is_ok_and(|m| m.is_file() && m.file_attributes() & 0x400 == 0)
    {
        return;
    }
    if let Some(version) = super::windows_version::resource(&exe, "Node.js", "node.exe") {
        record(root, scope, "node-resource", version, out)
    } else {
        out.unreadable += 1;
    }
}

/// fnm stores each version below node-versions/vX.Y.Z/installation.
/// Only inspect fixed profile paths. Ignore shell configuration and aliases.
pub(super) fn fnm(
    home: &Path,
    windows: bool,
    inspect: fn(&Path, &'static str, &mut Runtimes),
    out: &mut Runtimes,
) {
    use crate::inventory::folders::ordinary;
    let directory = |p: &Path| p.symlink_metadata().map(|m| m.is_dir() && ordinary(&m));
    if !home.is_absolute() || !directory(home).unwrap_or(false) {
        out.unreadable += 1;
        return;
    }
    let roots = if windows {
        ["AppData/Roaming/fnm", "AppData/Local/fnm", ".fnm"]
    } else {
        [
            ".local/share/fnm",
            "Library/Application Support/fnm",
            ".fnm",
        ]
    };
    'root: for base in roots {
        let mut root = home.to_owned();
        for segment in base.split('/').chain(["node-versions"]) {
            root.push(segment);
            match directory(&root) {
                Ok(true) => (),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue 'root,
                _ => {
                    out.unreadable += 1;
                    continue 'root;
                }
            }
        }
        let Ok(entries) = root.read_dir() else {
            out.unreadable += 1;
            continue;
        };
        for (index, entry) in entries.enumerate() {
            if index >= 512 {
                out.unreadable += 1;
                break;
            }
            let Ok(entry) = entry else {
                out.unreadable += 1;
                continue;
            };
            let name = entry.file_name();
            let Some(version) = name.to_str().and_then(|s| s.strip_prefix('v')) else {
                continue;
            };
            let path = entry.path();
            let installation = path.join("installation");
            if version.split('.').count() != 3
                || numeric(version).is_none()
                || !directory(&path).unwrap_or(false)
                || !directory(&installation).unwrap_or(false)
            {
                out.unreadable += 1;
                continue;
            }
            let mut found = Runtimes::default();
            inspect(&installation, "user", &mut found);
            let Some(mut item) = found
                .instances
                .pop()
                .filter(|r| r.version.as_deref() == Some(version))
            else {
                out.unreadable += 1;
                continue;
            };
            item.tag = format!("fnm v{version}");
            out.instances.push(item);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn fnm_preserves_distinct_installations_and_rejects_mislabelled_versions() -> std::io::Result<()>
    {
        for (windows, base) in [(false, ".local/share/fnm"), (true, "AppData/Roaming/fnm")] {
            let home = tempfile::tempdir()?;
            for (relative, major) in [(base, 20), (".fnm", 22), (base, 24)] {
                let root = home
                    .path()
                    .join(relative)
                    .join(format!("node-versions/v{major}.1.2/installation"));
                fs::create_dir_all(root.join("bin"))?;
                fs::create_dir_all(root.join("include/node"))?;
                fs::write(root.join("bin/node"), b"inert")?;
                let reported = if major == 24 { 20 } else { major };
                fs::write(
                    root.join("include/node/node_version.h"),
                    format!(
                        "#define NODE_MAJOR_VERSION {reported}\n#define NODE_MINOR_VERSION 1\n#define NODE_PATCH_VERSION 2\n#define NODE_VERSION_IS_RELEASE 1\n"
                    ),
                )?;
            }
            let mut out = Runtimes::default();
            fnm(home.path(), windows, unix, &mut out);
            assert_eq!(out.unreadable, 1);
            let mut tags: Vec<_> = out.instances.iter().map(|r| r.tag.as_str()).collect();
            tags.sort();
            assert_eq!(tags, ["fnm v20.1.2", "fnm v22.1.2"]);
            assert!(
                out.instances
                    .iter()
                    .all(|r| r.policy == "preserve" && r.scope == "user")
            );
        }
        Ok(())
    }

    #[test]
    fn separate_releases_require_matching_files() -> std::io::Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        for (folder, major, release) in [
            ("node@20/20.1.0", 20, 1),
            ("node/24.1.0", 24, 1),
            ("node@24/24.1.0", 24, 1),
            ("node@26/26.1.0", 26, 0),
            ("node-other/18.1.0", 18, 1),
        ] {
            let dir = root.join(folder);
            fs::create_dir_all(dir.join("include/node"))?;
            fs::create_dir_all(dir.join("bin"))?;
            fs::write(dir.join("bin/node"), "fixture")?;
            fs::write(
                dir.join("include/node/node_version.h"),
                format!(
                    "#define NODE_MAJOR_VERSION {major}\n#define NODE_MINOR_VERSION 1\n#define NODE_PATCH_VERSION 0\n#define NODE_VERSION_IS_RELEASE {release}\n"
                ),
            )?;
        }
        let mut out = Runtimes::default();
        brew(root, &mut out);
        assert_eq!(out.instances.len(), 3);
        assert_eq!(out.unreadable, 1);
        assert_eq!(
            out.instances
                .iter()
                .filter(|r| r.version.as_deref() == Some("24.1.0"))
                .count(),
            2
        );
        for r in &out.instances {
            assert_eq!(r.policy, "preserve");
            assert_eq!(
                r.proposal("24.1.2"),
                crate::runtime::Decision::SeparateInstall
            );
        }
        let header = root.join("node/24.1.0/include/node/node_version.h");
        fs::write(
            &header,
            format!(
                "{}#define NODE_PATCH_VERSION 9\n",
                fs::read_to_string(&header)?
            ),
        )?;
        fs::remove_file(root.join("node@20/20.1.0/bin/node"))?;
        let mut out = Runtimes::default();
        brew(root, &mut out);
        assert_eq!(out.instances.len(), 1);
        assert_eq!(out.unreadable, 2);
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "Supply a local Node executable for a temporary metadata-only test"]
    fn fnm_native_resource() -> std::io::Result<()> {
        let source = std::env::var_os("PH_TEST_NODE").unwrap();
        let version =
            super::super::windows_version::resource(Path::new(&source), "Node.js", "node.exe")
                .unwrap();
        assert!(numeric(&version).is_some());
        let home = tempfile::tempdir()?;
        let root = home
            .path()
            .join("AppData/Roaming/fnm/node-versions")
            .join(format!("v{version}"))
            .join("installation");
        fs::create_dir_all(&root)?;
        fs::copy(source, root.join("node.exe"))?;
        let mut out = Runtimes::default();
        fnm(home.path(), true, windows, &mut out);
        assert_eq!(out.unreadable, 0);
        assert_eq!(out.instances.len(), 1);
        assert_eq!(out.instances[0].version.as_ref(), Some(&version));
        assert_eq!(out.instances[0].location, root);
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn unrelated_binary_is_not_node() -> std::io::Result<()> {
        let temp = tempfile::tempdir()?;
        let exe = temp.path().join("node.exe");
        let system = std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap());
        fs::copy(system.join("System32/cmd.exe"), &exe)?;
        assert!(crate::runtime::windows_version::resource(&exe, "Node.js", "node.exe").is_none());
        fs::write(&exe, b"not an executable")?;
        assert!(crate::runtime::windows_version::resource(&exe, "Node.js", "node.exe").is_none());
        Ok(())
    }
}
