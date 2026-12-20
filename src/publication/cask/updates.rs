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
    pub protected_branch: usize,
}
impl Report {
    pub fn skipped(&self) -> usize {
        self.unreadable + self.ambiguous + self.unsupported + self.excluded + self.protected_branch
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
            "{} unavailable entries, {} duplicate tokens, {} unsupported listings or versions, {} excluded, {} protected runtime branches. Receipt versions may differ from self-updated apps.",
            self.unreadable, self.ambiguous, self.unsupported, self.excluded, self.protected_branch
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

// A cask's second field can be a build, not an ordered release number.
// Keep the original labels for display and never infer a build-only update.
fn release_pair<'a>(recorded: &'a str, available: &'a str) -> Option<(&'a str, &'a str)> {
    fn parts(label: &str) -> Option<(&str, bool)> {
        match label.split_once(',') {
            None => Some((label, false)),
            Some((core, build))
                if !build.is_empty()
                    && build.len() <= 48
                    && build
                        .split('.')
                        .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit())) =>
            {
                Some((core, true))
            }
            _ => None,
        }
    }
    let (old, a) = parts(recorded)?;
    let (new, b) = parts(available)?;
    (a == b).then_some((old, new))
}

fn runtime_family(token: &str) -> Option<&str> {
    let base = token.split('@').next()?;
    matches!(
        base,
        "dotnet-sdk"
            | "dotnet-runtime"
            | "oracle-jdk"
            | "corretto"
            | "temurin"
            | "microsoft-openjdk"
            | "semeru-jdk-open"
            | "zulu"
            | "zulufx"
    )
    .then_some(base)
}
impl Candidate {
    pub fn protected_runtime(&self) -> bool {
        runtime_family(&self.token).is_some()
    }
}

fn compatible(token: &str, old: &str, new: &str) -> bool {
    let Some(family) = runtime_family(token) else {
        return true;
    };
    let (Some(a), Some(b)) = (crate::numeric(old), crate::numeric(new)) else {
        return false;
    };
    if a[0] != b[0]
        || token
            .split_once('@')
            .is_some_and(|(_, series)| series != a[0].to_string())
    {
        return false;
    }
    match family {
        "dotnet-sdk" => crate::runtime::sdk_band(old)
            .is_some_and(|band| Some(band) == crate::runtime::sdk_band(new)),
        "dotnet-runtime" => a[1] == b[1],
        _ => a[0] >= 8,
    }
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
        let Some((prior, target)) = release_pair(&recorded, available) else {
            report.unsupported += 1;
            continue;
        };
        let (Some(old), Some(new)) = (crate::numeric(prior), crate::numeric(target)) else {
            report.unsupported += 1;
            continue;
        };
        if !compatible(&token, prior, target) {
            report.protected_branch += 1;
            continue;
        }
        if crate::known_products().any(|p| p.2 == token && excluded(p.0, target)) {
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

#[test]
fn cask_versions_preserve_branches_and_build_labels() -> Result<()> {
    for (token, old, new, ok) in [
        ("dotnet-sdk", "10.0.404", "10.0.405", true),
        ("dotnet-sdk", "10.0.404", "11.0.101", false),
        ("dotnet-sdk@10", "10.0.304", "10.0.405", false),
        ("dotnet-sdk@10", "9.0.101", "9.0.102", false),
        ("dotnet-runtime", "9.0.1", "10.0.1", false),
        ("dotnet-runtime@preview", "10.0.1", "10.0.2", false),
        ("oracle-jdk", "25.0.4", "27.0.1", false),
        ("temurin@21", "21.0.12", "21.0.13", true),
        ("zulu@17", "21.0.12", "21.0.13", false),
        ("firefox", "130.0", "131.0", true),
    ] {
        assert_eq!(compatible(token, old, new), ok, "{token}");
    }
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let mut d = Directory::open(Path::new("catalog"))?;
    let count = d
        .casks
        .values()
        .filter_map(|(_, tags)| tags.get("arm64_sequoia")?.as_deref())
        .filter(|value| {
            value.contains(',')
                && release_pair(value, value)
                    .is_some_and(|(core, _)| crate::numeric(core).is_some())
        })
        .count();
    eprintln!(
        "{count} Apple Silicon Sequoia casks have comparable numeric versions with a second field"
    );
    assert!(count > 0);
    d.casks
        .get_mut("brave-browser")
        .unwrap()
        .1
        .insert("arm64_sequoia".into(), Some("1.101.67.0,201.67".into()));
    let meta = root.join("brave-browser/.metadata");
    fs::create_dir_all(&meta)?;
    let write = |v: &str| {
        fs::write(
            meta.join("INSTALL_RECEIPT.json"),
            serde_json::to_vec(&serde_json::json!({"source":{"tap":"homebrew/cask","version":v}}))
                .unwrap(),
        )
    };
    let check = |hide| {
        compare(&d, &[(root, true)], "sequoia", |id, v| {
            hide && id == "brave.brave" && v == "1.101.67.0"
        })
    };
    write("1.101.66.0,201.66")?;
    assert_eq!(check(false)?.items[0].available, "1.101.67.0,201.67");
    assert_eq!(check(true)?.excluded, 1);
    write("1.101.67.0,201.66")?;
    assert!(check(false)?.items.is_empty());
    for label in ["1.0", "1.0,", "1.0,1,2", "1.0,abc", "1.0,01..2"] {
        write(label)?;
        assert_eq!(check(false)?.unsupported, 1);
    }
    Ok(())
}
