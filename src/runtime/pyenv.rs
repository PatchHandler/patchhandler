//! Observe conventional pyenv CPython builds without resolving shims or launching code.
use super::{
    Runtime, Runtimes,
    conda::{directory, regular},
    python_series,
};
use std::{
    fs,
    io::{self, Read},
    path::Path,
};

pub(super) fn header_version(header: &Path) -> io::Result<String> {
    let invalid = || io::Error::other("Invalid CPython release header");
    regular(header)?;
    let mut text = String::new();
    fs::File::open(header)?
        .take(65537)
        .read_to_string(&mut text)?;
    if text.len() > 65536 {
        return Err(invalid());
    }
    let mut versions = text.lines().filter_map(|line| {
        let mut parts = line.split_ascii_whitespace();
        (parts.next() == Some("#define") && parts.next() == Some("PY_VERSION")).then_some(parts)
    });
    let mut fields = versions.next().ok_or_else(invalid)?;
    let version = fields
        .next()
        .and_then(|v| v.strip_prefix('"'))
        .and_then(|v| v.strip_suffix('"'))
        .ok_or_else(invalid)?;
    if versions.next().is_some() || fields.next().is_some() || python_series(version).is_none() {
        return Err(invalid());
    }
    Ok(version.to_owned())
}

fn inspect(root: &Path, windows: bool, version: &str, series: &str) -> io::Result<Runtime> {
    let invalid = || io::Error::other("Incomplete or inconsistent pyenv installation");
    if !directory(root)? {
        return Err(invalid());
    }
    let include = root.join("include");
    if !directory(&include)? {
        return Err(invalid());
    }
    let (headers, location) = if windows {
        (include, root.join("python.exe"))
    } else {
        let headers = include.join(format!("python{series}"));
        let bin = root.join("bin");
        if !directory(&headers)? || !directory(&bin)? {
            return Err(invalid());
        }
        (headers, bin.join(format!("python{series}")))
    };
    let header = headers.join("patchlevel.h");
    regular(&location)?;
    if header_version(&header)? != version {
        return Err(invalid());
    }
    Ok(Runtime {
        family: "python",
        source: "pyenv-header",
        version: Some(version.into()),
        scope: "user",
        architecture: None,
        tag: format!("pyenv {series}"),
        location,
        policy: "preserve",
    })
}

#[cfg(any(target_os = "macos", test))]
pub(super) fn portable(root: &Path, out: &mut Runtimes) {
    let Some(version) = root.file_name().and_then(|n| n.to_str()) else {
        return;
    };
    let Some(series) = python_series(version) else {
        return;
    };
    if !root
        .join("bin")
        .symlink_metadata()
        .is_ok_and(|m| m.is_dir())
    {
        return;
    }
    let location = root.join("bin").join(format!("python{series}"));
    if matches!(location.symlink_metadata(), Err(e) if e.kind()==io::ErrorKind::NotFound) {
        return;
    }
    match inspect(root, false, version, &series) {
        Ok(mut item) => {
            if let Some(existing) = out.instances.iter().find(|r| r.location == location) {
                if existing.family != "python" || existing.version != item.version {
                    out.unreadable += 1;
                }
                return;
            }
            item.source = "portable-python";
            item.tag = format!("portable {series}");
            out.instances.push(item);
        }
        Err(_) => out.unreadable += 1,
    }
}

fn collect(home: &Path, windows: bool, out: &mut Runtimes) -> io::Result<()> {
    if !home.is_absolute() {
        return Ok(());
    }
    let mut base = home.join(".pyenv");
    if !directory(&base)? {
        return Ok(());
    }
    if windows {
        base.push("pyenv-win");
        if !directory(&base)? {
            return Ok(());
        }
    }
    base.push("versions");
    if !directory(&base)? {
        return Ok(());
    }
    for (index, entry) in fs::read_dir(base)?.enumerate() {
        if index >= 256 {
            return Err(io::Error::other("pyenv scan limit"));
        }
        let entry = entry?;
        let name = entry.file_name();
        let Some(version) = name.to_str() else {
            continue;
        };
        let Some(series) = python_series(version) else {
            continue;
        };
        match inspect(&entry.path(), windows, version, &series) {
            Ok(runtime) => out.instances.push(runtime),
            Err(_) => out.unreadable += 1,
        }
    }
    Ok(())
}
pub(super) fn scan(home: &Path, windows: bool, out: &mut Runtimes) {
    if collect(home, windows, out).is_err() {
        out.unreadable += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn pyenv_preserves_parallel_versions_and_rejects_conflicts() -> io::Result<()> {
        for windows in [false, true] {
            let tmp = tempfile::tempdir()?;
            let base = tmp.path().join(if windows {
                ".pyenv/pyenv-win/versions"
            } else {
                ".pyenv/versions"
            });
            for v in [
                "3.11.9", "3.12.2", "3.12.3", "4.0.0", "3.13.1", "3.14.0", "3.15.1",
            ] {
                let root = base.join(v);
                let series = python_series(v).unwrap();
                let headers = if windows {
                    root.join("include")
                } else {
                    root.join(format!("include/python{series}"))
                };
                fs::create_dir_all(&headers)?;
                fs::create_dir_all(root.join("bin"))?;
                let exe = if windows {
                    root.join("python.exe")
                } else {
                    root.join(format!("bin/python{series}"))
                };
                if v != "3.13.1" {
                    fs::write(exe, b"never run")?;
                }
                let line = format!("#define PY_VERSION      \"{v}\"\r\n");
                let text = match v {
                    "3.14.0" => line.repeat(2),
                    "3.15.1" => line.replace(v, "3.12.1"),
                    _ => line,
                };
                fs::write(headers.join("patchlevel.h"), text)?;
            }
            let mut out = Runtimes::default();
            scan(tmp.path(), windows, &mut out);
            assert_eq!(out.unreadable, 3);
            assert_eq!(out.instances.len(), 4);
            for item in out.instances {
                assert_eq!(item.proposal("3.12.4"), super::super::Decision::Keep);
                assert_eq!(super::super::family(item.source), Some("python"));
                assert!(item.location.starts_with(base.join(item.version.unwrap())));
            }
        }
        Ok(())
    }
}

#[test]
fn portable_mac_prefix_requires_matching_python_header() -> io::Result<()> {
    let tmp = tempfile::tempdir()?;
    let mut out = Runtimes::default();
    for version in ["3.11.9", "3.14.1", "3.13.0"] {
        let root = tmp.path().join(version);
        let series = python_series(version).unwrap();
        let headers = root.join(format!("include/python{series}"));
        fs::create_dir_all(&headers)?;
        fs::create_dir(root.join("bin"))?;
        fs::write(root.join(format!("bin/python{series}")), b"inert")?;
        let declared = if version == "3.13.0" {
            "3.13.1"
        } else {
            version
        };
        fs::write(
            headers.join("patchlevel.h"),
            format!("#define PY_VERSION \"{declared}\""),
        )?;
        portable(&root, &mut out);
    }
    portable(&tmp.path().join("3.14.1"), &mut out);
    assert_eq!(out.instances.len(), 2);
    assert_eq!(out.unreadable, 1);
    assert!(out.instances.iter().all(|r|r.source=="portable-python" && r.proposal("3.14.2")==super::Decision::Keep));
    Ok(())
}
