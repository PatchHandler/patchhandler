//! Local receipt hints only. Never execute Homebrew, cask definitions or applications.
use super::{Directory, Path, Result, Value, read};
use serde::Serialize;
use std::{collections::BTreeMap, fs};

#[derive(Serialize)]
pub struct Candidate {
    pub token: String,
    pub name: String,
    pub recorded: String,
    pub available: String,
}
#[derive(Default, Serialize)]
pub struct Report {
    pub items: Vec<Candidate>,
    pub checked: usize,
    pub unreadable: usize,
    pub ambiguous: usize,
    pub unsupported: usize,
    pub excluded: usize,
}
impl Report {
    pub fn skipped(&self) -> usize {
        self.unreadable + self.ambiguous + self.unsupported + self.excluded
    }
    pub fn summary(&self) -> String {
        format!(
            "{} receipts checked, {} possible updates, {} skipped",
            self.checked,
            self.items.len(),
            self.skipped()
        )
    }
    pub fn reasons(&self) -> String {
        format!(
            "{} unavailable entries, {} duplicate tokens, {} unsupported listings or versions, {} excluded. Receipt versions may differ from self-updated apps.",
            self.unreadable, self.ambiguous, self.unsupported, self.excluded
        )
    }
}

fn system(major: &str) -> Result<&'static str> {
    Ok(match major {
        "11" => "big_sur",
        "12" => "monterey",
        "13" => "ventura",
        "14" => "sonoma",
        "15" => "sequoia",
        "26" => "tahoe",
        "27" => "golden_gate",
        _ => return Err("This macOS release has no verified catalog tag.".into()),
    })
}
fn receipt(folder: &Path) -> Result<String> {
    let meta = folder.join(".metadata");
    let file = meta.join("INSTALL_RECEIPT.json");
    if !folder.symlink_metadata()?.is_dir()
        || !meta.symlink_metadata()?.is_dir()
        || !file.symlink_metadata()?.is_file()
    {
        return Err("Unexpected receipt path".into());
    }
    let doc: Value = serde_json::from_slice(&read(&file, 128 * 1024)?)?;
    if doc["source"]["tap"] != "homebrew/cask" {
        return Err("Unknown tap".into());
    }
    Ok(doc["source"]["version"]
        .as_str()
        .ok_or("No receipt version")?
        .to_owned())
}

fn compare(
    directory: &Directory,
    roots: &[(&Path, bool)],
    os: &str,
    excluded: impl Fn(&str, &str) -> bool,
) -> Result<Report> {
    let mut report = Report::default();
    let mut found = BTreeMap::new();
    for &(root, arm) in roots {
        match root.symlink_metadata() {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Ok(meta) if meta.is_dir() => (),
            _ => return Err("Cannot verify the local Caskroom folder.".into()),
        }
        let tag = if arm {
            format!("arm64_{os}")
        } else {
            os.to_owned()
        };
        for (index, entry) in fs::read_dir(root)?.enumerate() {
            if index >= 8192 {
                return Err("Too many Caskroom entries.".into());
            }
            let entry = entry?;
            let Ok(token) = entry.file_name().into_string() else {
                report.unreadable += 1;
                continue;
            };
            if token.starts_with('.') {
                continue;
            }
            let Some((name, tags)) = directory.casks.get(&token) else {
                report.unsupported += 1;
                continue;
            };
            found
                .entry(token)
                .and_modify(|v| *v = None)
                .or_insert(Some((
                    entry.path(),
                    name,
                    tags.get(&tag).and_then(Option::as_ref),
                )));
        }
    }
    for (token, entry) in found {
        let Some((path, name, target)) = entry else {
            report.ambiguous += 1;
            continue;
        };
        let Some(available) = target else {
            report.unsupported += 1;
            continue;
        };
        let Ok(recorded) = receipt(&path) else {
            report.unreadable += 1;
            continue;
        };
        let (Some(old), Some(new)) = (crate::numeric(&recorded), crate::numeric(available)) else {
            report.unsupported += 1;
            continue;
        };
        if crate::known_products().any(|p| p.2 == token && excluded(p.0, available)) {
            report.excluded += 1;
            continue;
        }
        report.checked += 1;
        if old < new {
            report.items.push(Candidate {
                token,
                name: name.clone(),
                recorded,
                available: available.clone(),
            });
        }
    }
    Ok(report)
}

#[cfg(target_os = "macos")]
pub fn available_updates(folder: &Path, cache: &Path) -> Result<Report> {
    let _guard = crate::schedule::guard(cache)?;
    let directory = Directory::current(folder, cache)?;
    let policy = crate::exclusions::Policy::load(cache)?;
    let output = std::process::Command::new("/usr/bin/sw_vers")
        .arg("-productVersion")
        .output()?;
    if !output.status.success() {
        return Err("Cannot determine macOS version.".into());
    }
    let version = std::str::from_utf8(&output.stdout)?.trim();
    let os = system(version.split('.').next().unwrap_or_default())?;
    compare(
        &directory,
        &[
            (Path::new("/opt/homebrew/Caskroom"), true),
            (Path::new("/usr/local/Caskroom"), false),
        ],
        os,
        |id, v| policy.excluded(id, v),
    )
}

#[test]
fn local_cask_receipts_are_read_only_hints() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    let mut d = Directory::open(Path::new("catalog"))?;
    let os = system("15")?;
    assert!(system("99").is_err());
    let tags = &mut d.casks.get_mut("firefox").unwrap().1;
    tags.insert(os.into(), Some("2.0".into()));
    tags.insert("arm64_sequoia".into(), Some("3.0".into()));
    let meta = root.join("firefox/.metadata");
    fs::create_dir_all(&meta)?;
    let path = meta.join("INSTALL_RECEIPT.json");
    let write = |tap: &str, v: &str| {
        fs::write(
            &path,
            serde_json::to_vec(
                &serde_json::json!({"source":{"tap":tap,"version":v,"path":"private-fixture"}}),
            )
            .unwrap(),
        )
    };
    let check = |arm| compare(&d, &[(root, arm)], os, |_, _| false);
    write("homebrew/cask", "2.0")?;
    assert!(check(false)?.items.is_empty());
    let report = check(true)?;
    assert_eq!(report.items[0].available, "3.0");
    assert!(!serde_json::to_string(&report)?.contains("private-fixture"));
    assert_eq!(
        compare(&d, &[(root, true), (root, false)], os, |_, _| false)?.ambiguous,
        1
    );
    assert_eq!(
        compare(&d, &[(root, true)], os, |id, v| id == "mozilla.firefox"
            && v == "3.0")?
        .excluded,
        1
    );
    write("other/cask", "1.0")?;
    assert_eq!(check(true)?.unreadable, 1);
    write("homebrew/cask", "1.0,123")?;
    assert_eq!(check(true)?.unsupported, 1);
    fs::write(&path, b"bad")?;
    assert_eq!(check(true)?.unreadable, 1);
    Ok(())
}
