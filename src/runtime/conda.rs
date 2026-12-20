//! Inventory only. Never load a Conda environment or execute its programs.
use super::{Runtime, Runtimes, python_series};
use crate::inventory::folders::ordinary;
use std::{
    fs,
    io::{self, Read},
    path::Path,
};

pub(super) fn directory(path: &Path) -> io::Result<bool> {
    match path.symlink_metadata() {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Ok(m) if m.is_dir() && ordinary(&m) => Ok(true),
        Ok(_) => Err(io::Error::other("Unexpected environment directory")),
        Err(e) => Err(e),
    }
}

pub(super) fn regular(path: &Path) -> io::Result<()> {
    let meta = path.symlink_metadata()?;
    if !meta.is_file() || !ordinary(&meta) {
        return Err(io::Error::other("Unexpected environment file"));
    }
    Ok(())
}

#[derive(serde::Deserialize)]
struct Package {
    name: String,
    version: String,
    build: String,
}

fn inspect(
    root: &Path,
    windows: bool,
    scope: &'static str,
    budget: &mut usize,
) -> io::Result<Option<Runtime>> {
    let meta = root.join("conda-meta");
    if !directory(&meta)? {
        return Ok(None);
    }
    let mut found = None;
    for entry in fs::read_dir(meta)? {
        *budget = budget
            .checked_sub(1)
            .ok_or_else(|| io::Error::other("Conda scan limit"))?;
        let entry = entry?;
        let name = entry.file_name();
        let name = name
            .to_str()
            .ok_or_else(|| io::Error::other("Invalid receipt name"))?;
        if !name.ends_with(".json")
            || !name
                .strip_prefix("python-")
                .is_some_and(|s| s.starts_with(|c: char| c.is_ascii_digit()))
        {
            continue;
        }
        if found.is_some() {
            return Err(io::Error::other("Conflicting Python receipts"));
        }
        regular(&entry.path())?;
        let mut raw = Vec::new();
        fs::File::open(entry.path())?
            .take(1048577)
            .read_to_end(&mut raw)?;
        if raw.len() > 1048576 {
            return Err(io::Error::other("Oversize Python receipt"));
        }
        let p: Package = serde_json::from_slice(&raw)?;
        if p.name != "python"
            || p.build.is_empty()
            || name != format!("python-{}-{}.json", p.version, p.build)
        {
            return Err(io::Error::other("Inconsistent Python receipt"));
        }
        let series =
            python_series(&p.version).ok_or_else(|| io::Error::other("Unknown Python series"))?;
        let location = if windows {
            root.join("python.exe")
        } else {
            let bin = root.join("bin");
            if !directory(&bin)? {
                return Err(io::Error::other("Missing Python bin"));
            }
            bin.join(format!("python{series}"))
        };
        regular(&location)?;
        found = Some(Runtime {
            family: "python",
            version: Some(p.version),
            architecture: None,
            source: "conda-meta",
            scope,
            tag: format!("Conda {series}"),
            location,
            policy: "preserve",
        });
    }
    Ok(found)
}

fn collect(base: &Path, windows: bool, scope: &'static str, out: &mut Runtimes) -> io::Result<()> {
    if !base.is_absolute() || !directory(base)? {
        return Ok(());
    }
    let mut budget = 32768;
    let mut add = |root: &Path, out: &mut Runtimes| -> io::Result<()> {
        if budget == 0 {
            return Err(io::Error::other("Conda scan limit"));
        }
        match inspect(root, windows, scope, &mut budget) {
            Ok(Some(item)) => out.instances.push(item),
            Ok(None) => (),
            Err(_) => out.unreadable += 1,
        }
        Ok(())
    };
    add(base, out)?;
    let envs = base.join("envs");
    if directory(&envs)? {
        for (i, entry) in fs::read_dir(envs)?.enumerate() {
            if i >= 128 {
                return Err(io::Error::other("Too many environments"));
            }
            let path = entry?.path();
            let meta = path.symlink_metadata()?;
            if !ordinary(&meta) {
                out.unreadable += 1;
                continue;
            }
            if meta.is_dir() {
                add(&path, out)?;
            }
        }
    }
    Ok(())
}

pub(super) fn scan(parent: &Path, windows: bool, scope: &'static str, out: &mut Runtimes) {
    for name in [
        "anaconda3",
        "miniconda3",
        "miniforge3",
        "mambaforge",
        ".conda",
    ] {
        if collect(&parent.join(name), windows, scope, out).is_err() {
            out.unreadable += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(base: &Path, windows: bool, v: &str) -> io::Result<()> {
        fs::create_dir_all(base.join("conda-meta"))?;
        fs::create_dir_all(base.join("bin"))?;
        let exe = if windows {
            base.join("python.exe")
        } else {
            base.join(format!("bin/python{}", python_series(v).unwrap()))
        };
        fs::write(exe, b"fixture only")?;
        let body = serde_json::json!({"name":"python","version":v,"build":"h1_0","files":[]});
        fs::write(
            base.join(format!("conda-meta/python-{v}-h1_0.json")),
            body.to_string(),
        )
    }

    #[test]
    fn conda_distinct_prefixes_and_conflicts() -> io::Result<()> {
        for windows in [true, false] {
            let tmp = tempfile::tempdir()?;
            let base = tmp.path().join("miniconda3");
            let env = base.join("envs/work");
            fixture(&base, windows, "3.13.2")?;
            fixture(&env, windows, "3.11.8")?;
            fixture(&tmp.path().join(".conda/envs/other"), windows, "3.11.8")?;
            fs::write(
                env.join("conda-meta/python-dateutil-2.9-0.json"),
                b"ignored",
            )?;
            let check = || {
                let mut out = Runtimes::default();
                scan(tmp.path(), windows, "user", &mut out);
                out
            };
            let report = check();
            assert_eq!(report.instances.len(), 3);
            assert!(
                report
                    .instances
                    .iter()
                    .all(|r| r.proposal("3.11.9") == super::super::Decision::Keep)
            );
            assert_eq!(report.unreadable, 0);
            assert_eq!(
                report
                    .instances
                    .iter()
                    .filter(|r| r.version.as_deref() == Some("3.11.8"))
                    .count(),
                2
            );
            assert!(
                report
                    .instances
                    .iter()
                    .all(|r| super::super::family(r.source) == Some("python")
                        && r.policy == "preserve")
            );
            fixture(&env, windows, "3.12.1")?;
            let report = check();
            assert_eq!(report.instances.len(), 2);
            assert_eq!(report.unreadable, 1);
        }
        Ok(())
    }

    #[test]
    fn conda_rejects_invalid_evidence() -> io::Result<()> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path();
        fixture(root, true, "3.13.2")?;
        assert!(inspect(root, true, "user", &mut 0).is_err());
        assert!(inspect(root, false, "user", &mut 100).is_err());
        let file = root.join("conda-meta/python-3.13.2-h1_0.json");
        for data in [
            vec![b' '; 1048577],
            br#"{"name":"python","version":"3.11.1","build":"h1_0"}"#.to_vec(),
            br#"{"name":"other","version":"3.13.2","build":"h1_0"}"#.to_vec(),
        ] {
            fs::write(&file, data)?;
            assert!(inspect(root, true, "user", &mut 100).is_err());
        }
        Ok(())
    }
}
