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
    regular(&header)?;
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
    if versions.next().is_some()
        || fields.next() != Some(format!("\"{version}\"").as_str())
        || fields.next().is_some()
    {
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
