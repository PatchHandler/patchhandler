//! Local receipt hints only. Never execute Homebrew, cask definitions or applications.
use super::{Directory, Path, Result, Value, read};
use serde::Serialize;
use std::{collections::BTreeMap, fs};

#[derive(Serialize)]
pub struct Candidate {
    pub token: String,
    bundle_matched: bool,
    pub name: String,
    pub recorded: String,
    pub available: String,
}
#[derive(Serialize, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SkipReason {
    DuplicateToken,
    MissingTarget,
    UnreadableReceipt,
    UnsupportedVersion,
    ProtectedBranch,
    IncompleteInventory,
    MissingBundle,
    MultipleCopies,
    UnverifiedBundle,
    VersionMismatch,
    AffectedRelease,
    SecurityUnavailable,
}
impl SkipReason {
    fn label(&self) -> &'static str {
        match self {
            Self::DuplicateToken => "Multiple receipts for the same listing.",
            Self::MissingTarget => "No version listed for this Mac.",
            Self::UnreadableReceipt => "Receipt unavailable or from a different source.",
            Self::UnsupportedVersion => "Version labels cannot be compared safely.",
            Self::ProtectedBranch => "Keep the existing runtime series.",
            Self::IncompleteInventory => "The installed app scan was incomplete.",
            Self::MissingBundle => "No matching installed app was found.",
            Self::MultipleCopies => "Several installed copies matched.",
            Self::UnverifiedBundle => "The installed app version could not be verified.",
            Self::VersionMismatch => "The installed version differs from the receipt.",
            Self::AffectedRelease => "The listed release has a known vulnerability.",
            Self::SecurityUnavailable => "Security information could not be verified.",
        }
    }
}

#[derive(Default, Serialize)]
pub struct Report {
    pub skipped_items: BTreeMap<String, SkipReason>,
    pub items: Vec<Candidate>,
    pub checked: usize,
    pub unreadable: usize,
    pub ambiguous: usize,
    pub unsupported: usize,
    pub affected: usize,
    pub security_unavailable: usize,
    pub excluded: usize,
    pub protected_branch: usize,
    pub unconfirmed_receipts: usize,
}
impl Report {
    // A receipt can outlive a bundle or predate a self-update. Exact app
    // identities may veto stale hints but never create new update permissions.
    fn reconcile(&mut self, scan: impl FnOnce() -> std::io::Result<crate::inventory::Inventory>) {
        if !self.items.iter().any(|item| item.app_id().is_some()) {
            return;
        }
        let inventory = scan().ok().filter(|inv| inv.unreadable == 0);
        let before = self.items.len();
        self.items.retain_mut(|item| {
            let Some(id) = item.app_id() else {
                return true;
            };
            let Err(reason) = item.confirm_bundle(id, inventory.as_ref()) else {
                item.bundle_matched = true;
                return true;
            };
            self.skipped_items.insert(item.token.clone(), reason);
            false
        });
        let removed = before - self.items.len();
        self.unconfirmed_receipts += removed;
        self.checked -= removed;
    }
    fn filter_mapped(
        &mut self,
        security: impl Fn(&str, &str) -> Result<Option<crate::publication::plan::Security>>,
    ) {
        self.items.retain(|item| {
            let Some(id) = item.app_id() else {
                return true;
            };
            let Some((_, version)) = release_pair(&item.recorded, &item.available) else {
                self.skipped_items
                    .insert(item.token.clone(), SkipReason::UnsupportedVersion);
                self.unsupported += 1;
                self.checked -= 1;
                return false;
            };
            let reason = match security(id, version) {
                Ok(Some(check)) if !check.affected.is_empty() => {
                    self.affected += 1;
                    SkipReason::AffectedRelease
                }
                Err(_) => {
                    self.security_unavailable += 1;
                    SkipReason::SecurityUnavailable
                }
                _ => return true,
            };
            self.skipped_items.insert(item.token.clone(), reason);
            self.checked -= 1;
            false
        });
    }
    pub fn skipped(&self) -> usize {
        self.unreadable
            + self.ambiguous
            + self.unsupported
            + self.affected
            + self.security_unavailable
            + self.excluded
            + self.protected_branch
            + self.unconfirmed_receipts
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
        let mut text = format!(
            "{} unavailable entries, {} duplicate tokens, {} unsupported listings or versions, {} excluded, {} affected releases, {} security checks unavailable, {} protected runtime branches, {} receipts without a single matching installed version. Check Installed for apps that updated themselves.",
            self.unreadable,
            self.ambiguous,
            self.unsupported,
            self.excluded,
            self.affected,
            self.security_unavailable,
            self.protected_branch,
            self.unconfirmed_receipts
        );
        for (token, reason) in self.skipped_items.iter().take(50) {
            text.push_str(&format!("\n{token} · {}", reason.label()));
        }
        if self.skipped_items.len() > 50 {
            text.push_str("\nShowing the first 50 identified listings. Use cask-updates --json for all entries.");
        }
        text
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
    use crate::exclusions::mac_release as parts;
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
            | "android-commandlinetools"
            | "android-platform-tools"
            | "flutter"
            | "julia-app"
            | "mono-mdk"
            | "r-app"
            | "yubihsm2-sdk"
            | "connectiq-sdk-manager"
            | "gama-jdk"
            | "unity"
            | "unity-ios-support-for-editor"
            | "unity-webgl-support-for-editor"
            | "unity-windows-support-for-editor"
            | "anaconda"
            | "miniconda"
            | "miniforge"
            | "nvs"
            | "python"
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
    fn confirm_bundle(
        &self,
        id: &str,
        inventory: Option<&crate::inventory::Inventory>,
    ) -> std::result::Result<(), SkipReason> {
        let inventory = inventory.ok_or(SkipReason::IncompleteInventory)?;
        let mut copies = inventory.instances.iter().filter(|app| app.id == Some(id));
        let copy = copies.next().ok_or(SkipReason::MissingBundle)?;
        if copies.next().is_some() {
            return Err(SkipReason::MultipleCopies);
        }
        let installed = copy
            .version
            .as_deref()
            .filter(|_| copy.source == "Info.plist")
            .and_then(crate::numeric)
            .ok_or(SkipReason::UnverifiedBundle)?;
        let recorded = self.recorded.split(',').next().and_then(crate::numeric);
        if recorded != Some(installed) {
            return Err(SkipReason::VersionMismatch);
        }
        Ok(())
    }

    fn app_id(&self) -> Option<&'static str> {
        crate::known_products()
            .find(|p| p.2 == self.token)
            .map(|p| p.0)
    }
    pub fn checked_bundle(&self) -> bool {
        self.bundle_matched
    }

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
    // Manager and distribution releases do not establish the installed runtime version.
    if matches!(
        family,
        "anaconda"
            | "miniconda"
            | "miniforge"
            | "nvs"
            | "connectiq-sdk-manager"
            | "gama-jdk"
            | "unity"
            | "unity-ios-support-for-editor"
            | "unity-webgl-support-for-editor"
            | "unity-windows-support-for-editor"
    ) {
        return false;
    }
    if family == "python" {
        return a[..2] == b[..2]
            && old.split('.').count() == 3
            && new.split('.').count() == 3
            && token
                .split_once('@')
                .is_none_or(|(_, series)| series == format!("{}.{}", a[0], a[1]));
    }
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
        "oracle-jdk" | "corretto" | "temurin" | "microsoft-openjdk" | "semeru-jdk-open"
        | "zulu" | "zulufx" => a[0] >= 8,
        _ => a[1] == b[1],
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
        let key = crate::exclusions::listing_id("macos", &token);
        let available = entry.as_ref().and_then(|(_, _, v)| *v);
        let label = available.map_or("", |v| {
            if key.starts_with("macos:") {
                v.as_str()
            } else {
                crate::exclusions::mac_release(v).map_or("", |(release, _)| release)
            }
        });
        if excluded(&key, label) {
            report.excluded += 1;
            continue;
        }
        let Some((path, name, target)) = entry else {
            report.ambiguous += 1;
            report
                .skipped_items
                .insert(token, SkipReason::DuplicateToken);
            continue;
        };
        let Some(available) = target else {
            report.unsupported += 1;
            report
                .skipped_items
                .insert(token, SkipReason::MissingTarget);
            continue;
        };
        let Ok(recorded) = receipt(&path) else {
            report.unreadable += 1;
            report
                .skipped_items
                .insert(token, SkipReason::UnreadableReceipt);
            continue;
        };
        let Some((prior, target)) = release_pair(&recorded, available) else {
            report.unsupported += 1;
            report
                .skipped_items
                .insert(token, SkipReason::UnsupportedVersion);
            continue;
        };
        let (Some(old), Some(new)) = (crate::numeric(prior), crate::numeric(target)) else {
            report.unsupported += 1;
            report
                .skipped_items
                .insert(token, SkipReason::UnsupportedVersion);
            continue;
        };
        if !compatible(&token, prior, target) {
            report.protected_branch += 1;
            report
                .skipped_items
                .insert(token, SkipReason::ProtectedBranch);
            continue;
        }
        report.checked += 1;
        if old < new {
            report.items.push(Candidate {
                token,
                bundle_matched: false,
                name: name.clone(),
                recorded,
                available: available.clone(),
            });
        }
    }
    Ok(report)
}

#[cfg(target_os = "macos")]
fn local_system() -> Result<&'static str> {
    let output = crate::query::run(
        std::process::Command::new("/usr/bin/sw_vers")
            .env_remove("SYSTEM_VERSION_COMPAT")
            .arg("-productVersion"),
        std::time::Duration::from_secs(10),
        4096,
    )?;
    if !output.status.success() {
        return Err("Cannot determine macOS version.".into());
    }
    let version = std::str::from_utf8(&output.stdout)?.trim();
    if crate::numeric(version).is_none() {
        return Err("Invalid macOS release".into());
    }
    system(version.split('.').next().unwrap_or_default())
}

#[cfg(target_os = "macos")]
pub fn local_tag() -> Result<String> {
    let os = local_system()?;
    match std::env::consts::ARCH {
        "aarch64" => Ok(format!("arm64_{os}")),
        "x86_64" => Ok(os.to_owned()),
        _ => Err("Unsupported Mac architecture".into()),
    }
}

#[cfg(target_os = "macos")]
pub fn available_updates(folder: &Path, cache: &Path) -> Result<Report> {
    let _guard = crate::schedule::guard(cache)?;
    updates_locked(folder, cache)
}

#[cfg(target_os = "macos")]
pub(crate) fn updates_locked(folder: &Path, cache: &Path) -> Result<Report> {
    let directory = Directory::current(folder, cache)?;
    let policy = crate::exclusions::Policy::load(cache)?;
    let os = local_system()?;
    let mut report = compare(
        &directory,
        &[
            (Path::new("/opt/homebrew/Caskroom"), true),
            (Path::new("/usr/local/Caskroom"), false),
        ],
        os,
        |id, v| policy.excluded(id, v),
    )?;
    report.reconcile(crate::inventory::native_apps);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    report.filter_mapped(|id, v| {
        crate::publication::plan::Security::mapped(folder, cache, "macos", id, v, now)
    });
    Ok(report)
}

#[test]
fn mapped_mac_hints_compare_release_without_build_suffix() -> Result<()> {
    use crate::publication::plan::Security;
    let folder = Path::new("catalog");
    let cache = tempfile::tempdir()?;
    let now =
        serde_json::from_str::<Value>(include_str!("../../../catalog/publication.json"))?["issued"]
            .as_u64()
            .unwrap();
    let mut report = Report::default();
    for token in ["firefox", "google-chrome", "unrelated"] {
        report.items.push(Candidate {
            token: token.into(),
            bundle_matched: true,
            name: token.into(),
            recorded: "130.0,21".into(),
            available: "131.0.1,22".into(),
        });
        report.checked += 1;
    }
    report.filter_mapped(|id, v| {
        assert_eq!(v, "131.0.1");
        if id == "google.chrome" {
            return Err("unavailable".into());
        }
        Security::mapped(folder, cache.path(), "macos", id, v, now)
    });
    assert_eq!(
        (
            report.affected,
            report.security_unavailable,
            report.checked,
            report.skipped()
        ),
        (1, 1, 1, 2)
    );
    assert_eq!(report.skipped_items["firefox"], SkipReason::AffectedRelease);
    assert_eq!(
        report.skipped_items["google-chrome"],
        SkipReason::SecurityUnavailable
    );
    assert!(
        report
            .reasons()
            .contains("firefox · The listed release has a known vulnerability.")
    );
    assert_eq!(report.items[0].token, "unrelated");
    Ok(())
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
    let excluded = compare(&d, &[(root, true)], os, |_, _| true)?;
    assert!(excluded.skipped_items.is_empty() && !excluded.reasons().contains("firefox"));
    let duplicate = compare(&d, &[(root, true), (root, false)], os, |_, _| false)?;
    assert_eq!(
        duplicate.skipped_items["firefox"],
        SkipReason::DuplicateToken
    );
    fs::create_dir(root.join("private-fixture"))?;
    write("other/cask", "1.0")?;
    let hidden = check(true)?;
    assert_eq!(
        hidden.skipped_items["firefox"],
        SkipReason::UnreadableReceipt
    );
    assert!(!serde_json::to_string(&hidden)?.contains("private-fixture"));
    assert!(!hidden.reasons().contains("private-fixture"));
    fs::remove_dir(root.join("private-fixture"))?;
    assert_eq!(check(true)?.unreadable, 1);
    write("homebrew/cask", "1.0,123")?;
    assert_eq!(check(true)?.unsupported, 1);
    fs::write(&path, b"bad")?;
    assert_eq!(check(true)?.unreadable, 1);
    Ok(())
}

#[test]
fn cask_sdk_hints_stay_in_series_on_both_architectures() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    let mut directory = Directory::open(Path::new("catalog"))?;
    let tags = &mut directory.casks.get_mut("flutter").unwrap().1;
    for tag in ["sequoia", "arm64_sequoia"] {
        tags.insert(tag.into(), Some("3.50.1".into()));
    }
    let meta = root.join("flutter/.metadata");
    fs::create_dir_all(&meta)?;
    let path = meta.join("INSTALL_RECEIPT.json");
    for arm in [false, true] {
        for (version, blocked) in [("3.49.2", true), ("3.50.0", false)] {
            let bytes = serde_json::to_vec(&serde_json::json!({
                "source": {"tap": "homebrew/cask", "version": version}
            }))?;
            fs::write(&path, &bytes)?;
            let report = compare(&directory, &[(root, arm)], "sequoia", |_, _| false)?;
            assert_eq!(report.protected_branch, usize::from(blocked));
            assert_eq!(report.items.len(), usize::from(!blocked));
            assert!(report.items.iter().all(Candidate::protected_runtime));
            assert_eq!(fs::read(&path)?, bytes);
        }
    }
    Ok(())
}

#[test]
fn cask_versions_preserve_branches_and_build_labels() -> Result<()> {
    assert!(!compatible("nvs", "1.2.3", "1.2.4"));
    assert!(compatible("nvs-helper", "1.2.3", "1.2.4"));
    for (token, old, new, ok) in [
        ("python@3.13", "3.13.1", "3.13.2", true),
        ("python@3.13", "3.12.1", "3.12.2", false),
        ("python", "3.13.1", "3.14.0", false),
        ("python", "3.13.1", "4.13.1", false),
        ("python", "3.13", "3.13.2", false),
        ("anaconda", "2026.1.1", "2026.1.2", false),
        ("miniconda", "26.1.1", "26.1.2", false),
        ("miniforge", "26.1.1", "26.1.2", false),
        ("unity", "6000.1.0", "6000.1.1", false),
        ("unity-webgl-support-for-editor", "1.0.0", "1.0.1", false),
        ("unity-hub", "3.1.0", "3.2.0", true),
        ("connectiq-sdk-manager", "1.1.0", "1.1.1", false),
        ("gama-jdk", "17.1.0", "17.1.1", false),
        ("flutter", "3.50.0", "3.50.1", true),
        ("flutter", "3.49.0", "3.50.1", false),
        ("flutterflow", "3.49.0", "3.50.1", true),
        ("android-platform-tools", "37.0.2", "37.0.3", true),
        ("android-platform-tools", "36.0.2", "37.0.3", false),
        ("mono-mdk", "6.11.0.200", "6.12.0.206", false),
        ("julia-app@nightly", "1.15.0", "1.15.1", false),
        ("r-app", "4.5.2", "4.6.2", false),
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

#[test]
fn stale_cask_receipts_never_override_installed_bundles() {
    use crate::inventory::{Instance, Inventory};
    let candidate = |token: &str| Candidate {
        token: token.into(),
        bundle_matched: false,
        name: "Example".into(),
        recorded: "2.0.0,30".into(),
        available: "3.0.0,50".into(),
    };
    let app = |version: Option<&str>| Instance {
        id: Some("mozilla.firefox"),
        version: version.map(str::to_owned),
        staged_version: None,
        name: "Firefox".into(),
        identity: "org.mozilla.firefox".into(),
        source: "Info.plist",
        scope: "machine",
        publisher: None,
        location: Some("private-path".into()),
    };
    for (instances, unreadable, reason) in [
        (vec![app(Some("2.0"))], 0, None),
        (vec![app(Some("3.0"))], 0, Some(SkipReason::VersionMismatch)),
        (vec![app(Some("1.0"))], 0, Some(SkipReason::VersionMismatch)),
        (vec![app(None)], 0, Some(SkipReason::UnverifiedBundle)),
        (vec![], 0, Some(SkipReason::MissingBundle)),
        (
            vec![app(Some("2.0")), app(Some("2.0"))],
            0,
            Some(SkipReason::MultipleCopies),
        ),
        (
            vec![app(Some("2.0"))],
            1,
            Some(SkipReason::IncompleteInventory),
        ),
    ] {
        let keep = reason.is_none();
        let mut report = Report {
            items: vec![candidate("firefox"), candidate("firefox@beta")],
            checked: 2,
            ..Default::default()
        };
        report.reconcile(|| {
            Ok(Inventory {
                instances,
                unreadable,
            })
        });
        assert_eq!(report.skipped_items.get("firefox"), reason.as_ref());
        assert_eq!(report.checked, 1 + usize::from(keep));
        assert_eq!(report.items.len(), report.checked);
        assert_eq!(report.skipped(), usize::from(!keep));
        assert_eq!(report.items.iter().any(Candidate::checked_bundle), keep);
        assert!(
            !serde_json::to_string(&report)
                .unwrap()
                .contains("private-path")
        );
    }
    let mut report = Report {
        items: vec![candidate("inkscape")],
        checked: 1,
        ..Default::default()
    };
    report.reconcile(|| panic!("unmapped receipts do not need a native scan"));
    report.items.push(candidate("firefox"));
    report.checked += 1;
    report.reconcile(|| Err(std::io::Error::other("unavailable")));
    assert_eq!(report.unconfirmed_receipts, 1);
}
