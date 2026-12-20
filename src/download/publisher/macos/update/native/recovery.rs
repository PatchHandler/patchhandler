use super::*;
use crate::{
    advisory::{Feed, Finding},
    publication, updates,
};
use std::os::unix::fs::MetadataExt;
use std::{
    io::{IsTerminal, Write},
    time::{SystemTime, UNIX_EPOCH},
};
type Checked<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Pair {
    previous: Existing,
    current: Artifact,
    active: (u64, u64),
}
pub(super) fn save(
    dir: &Path,
    old: &Existing,
    current: &Artifact,
    active: (u64, u64),
) -> Result<(), Failure> {
    let record = Pair {
        previous: Existing {
            version: old.version.clone(),
            device: old.device,
            inode: old.inode,
        },
        current: current.clone(),
        active,
    };
    write(dir, "pair.json", &record).map_err(|_| Failure::Storage)
}

fn write(dir: &Path, name: &str, record: &impl serde::Serialize) -> Checked<()> {
    let mut file = fs::File::create_new(dir.join(name))?;
    file.write_all(&serde_json::to_vec(record)?)?;
    file.sync_all()?;
    Ok(())
}

fn now() -> Checked<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

impl Pair {
    fn unchanged(&self, root: &Path) -> bool {
        let dest = root.join("Firefox.app");
        let backup = root.join(RECOVERY).join("Firefox.app");
        identity(&dest) == Ok(self.active)
            && identity(&backup) == Ok((self.previous.device, self.previous.inode))
    }
    fn validate(&self, root: &Path) -> Checked<()> {
        let a = &self.current;
        let team = crate::download::publisher::expected(a).map_err(Failure::guidance)?;
        if a.id != "mozilla.firefox" || !self.unchanged(root) {
            return Err("Firefox copies changed".into());
        }
        upgrade(&self.previous.version, &a.version).map_err(Failure::guidance)?;
        let mut app = App::expected(a).map_err(Failure::guidance)?;
        if !matches!(
            (app.arch, std::env::consts::ARCH),
            ("arm64", "aarch64") | ("x86_64", "x86_64")
        ) {
            return Err("architecture mismatch".into());
        }
        let backup = root.join(RECOVERY);
        for (folder, version) in [
            (root, &a.version),
            (backup.as_path(), &self.previous.version),
        ] {
            app.version = version;
            inspect(folder, &app, team).map_err(Failure::guidance)?;
            stable(&folder.join(app.folder)).map_err(Failure::guidance)?;
        }
        if !self.unchanged(root) {
            return Err("Firefox changed during inspection".into());
        }
        Ok(())
    }
}

fn risks(feed: &Feed, version: &str) -> String {
    let mut lines = Vec::new();
    let mut unknown = 0;
    for entry in &feed.entries {
        match entry.assess("macos", "stable", version) {
            Finding::Affected => lines.push(format!("{} ({})", entry.cve, entry.severity)),
            Finding::Unknown => unknown += 1,
            _ => {}
        }
    }
    format!(
        "Known affected vulnerabilities: {}. Unknown ranges: {unknown}. Advisory coverage is partial.\n{}",
        lines.len(),
        lines.join("\n")
    )
}

fn review(folder: &Path, cache: &Path, root: &Path) -> Checked<(Pair, String, String, String)> {
    let backup = root.join(RECOVERY);
    let meta = backup.symlink_metadata()?;
    // SAFETY: geteuid returns the calling process's effective user ID.
    let user = unsafe { libc::geteuid() };
    if user == 0 || !meta.is_dir() || meta.uid() != user || meta.mode() & 0o077 != 0 {
        return Err("recovery folder must be private and owned by this user".into());
    }
    let file = backup.join("pair.json");
    let m = file.symlink_metadata()?;
    if !m.is_file()
        || m.len() > 8192
        || m.uid() != user
        || backup.join("restore-request.json").try_exists()?
    {
        return Err("missing, invalid or already used recovery record".into());
    }
    let pair: Pair = serde_json::from_slice(&fs::read(file)?)?;
    pair.validate(root)?;
    let rows = updates::results::history(cache)?;
    let last = rows
        .iter()
        .rev()
        .find(|r| r.artifact.id == "mozilla.firefox")
        .ok_or("no matching installer history")?;
    if last.artifact != pair.current || last.state != updates::results::State::Verified {
        return Err("current version must first be verified by a complete scan".into());
    }
    let (record, _, feed) = publication::lookup(folder, cache, "macos", "mozilla.firefox", now()?)?;
    let feed = feed.ok_or("Firefox advisory feed unavailable")?;
    let target = &pair.previous.version;
    updates::restore_checks(cache, &pair.current.version, target)?;
    let advisory = risks(&feed, target);
    let text = format!(
        "Restore Firefox {} to {} for all users at /Applications/Firefox.app.\nThe current bundle will be retained in /Applications/{RECOVERY}. No uninstall or profile restore. Older software may be vulnerable, fail to open a newer profile or change settings. Back up your profile before continuing.\n{}",
        pair.current.version, target, advisory
    );
    let digest = publication::hash(&serde_json::to_vec(&(
        "restore-firefox-v1",
        &pair,
        &record,
        &feed,
        last.finished,
    ))?);
    Ok((pair, text, digest, advisory))
}

fn summary(pair: &Pair, digest: &str, advisory: &str, start: u64) -> serde_json::Value {
    serde_json::json!({
    "action":"restore_previous_bundle","id":"mozilla.firefox","platform":"macos",
    "source":"local_recovery","scope":"machine","current":pair.current.version,
    "target":pair.previous.version,"architecture":pair.current.architecture,
    "fingerprint":digest,"expires":start+600,"advisories":advisory,
    "warning":"Older software may expose vulnerabilities or fail with newer profiles. Back up the profile first. No profile restore or uninstall.",
    "execution_available":false
    })
}

pub(in crate::download) fn rollback_preview(
    folder: &Path,
    cache: &Path,
) -> Checked<serde_json::Value> {
    let _guard = crate::schedule::guard(cache)?;
    let start = now()?;
    let (pair, _, digest, advisory) = review(folder, cache, Path::new("/Applications"))?;
    let end = now()?;
    if end < start || end - start >= 600 {
        return Err("review expired".into());
    }
    Ok(summary(&pair, &digest, &advisory, start))
}

fn restore(
    root: &Path,
    pair: &Pair,
    expected: &str,
    actual: &str,
    start: u64,
    end: u64,
) -> Checked<()> {
    if expected != actual || end < start || end - start >= 600 || !pair.unchanged(root) {
        return Err("review expired or changed".into());
    }
    let recovery = root.join(RECOVERY);
    write(&recovery, "restore-request.json", &(end, actual))?;
    let live = root.join("Firefox.app");
    let old = recovery.join("Firefox.app");
    exchange(&live, &old).map_err(|_| "exchange failed. Inspect both bundles before retrying")?;
    if identity(&live) != Ok((pair.previous.device, pair.previous.inode))
        || identity(&old) != Ok(pair.active)
    {
        return Err("unexpected bundle identity after exchange. Inspect both versions".into());
    }
    write(&recovery, "restore-complete.json", &(end, actual))
        .map_err(|_| "Firefox exchanged, could not record completion")?;
    Ok(())
}

pub(in crate::download) fn rollback(folder: &Path, cache: &Path, apply: bool) -> Checked<()> {
    if apply && (!std::io::stdin().is_terminal() || !std::io::stderr().is_terminal()) {
        return Err("interactive terminal required".into());
    }
    let root = Path::new("/Applications");
    let start = now()?;
    let (_, text, digest, _) = {
        let _guard = crate::schedule::guard(cache)?;
        review(folder, cache, root)?
    };
    eprintln!("{text}");
    if !apply {
        return Ok(());
    }
    let phrase = format!("RESTORE FIREFOX {}", &digest[..16]);
    eprintln!("Type {phrase} to accept the risks and restore the older bundle.");
    let mut input = String::new();
    std::io::stdin().read_line(&mut input)?;
    if input.trim() != phrase {
        return Err("cancelled".into());
    }
    let _guard = crate::schedule::guard(cache)?;
    let (pair, _, fresh, _) = review(folder, cache, root)?;
    restore(root, &pair, &digest, &fresh, start, now()?)?;
    eprintln!("Bundles exchanged. Check the installed version at the next scan.");
    Ok(())
}

#[test]
fn guarded_handoff_restore_requires_fresh_pair() -> Checked<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let recovery = root.join(RECOVERY);
    let live = root.join("Firefox.app");
    let old = recovery.join("Firefox.app");
    fs::create_dir_all(&old)?;
    fs::create_dir(&live)?;
    let (device, inode) = identity(&old).unwrap();
    let pair = Pair {
        previous: Existing {
            device,
            inode,
            version: "161.0".into(),
        },
        current: Artifact::expected("mozilla.firefox", "162.0", "macos", "x64").unwrap(),
        active: identity(&live).unwrap(),
    };
    let preview = summary(&pair, "test", "partial", 100);
    assert_eq!(preview["expires"], 700);
    assert_eq!(preview["target"], "161.0");
    assert_eq!(preview["execution_available"], false);
    assert!(!preview.to_string().contains("inode"));
    assert!(!recovery.join("restore-request.json").exists());
    assert!(restore(root, &pair, "a", "b", 1, 2).is_err());
    assert!(restore(root, &pair, "a", "a", 1, 601).is_err());
    assert!(pair.unchanged(root));
    restore(root, &pair, "a", "a", 1, 2)?;
    assert_eq!(identity(&old).unwrap(), pair.active);
    assert_eq!(identity(&live).unwrap(), (device, inode));
    assert!(recovery.join("restore-complete.json").is_file());
    assert!(restore(root, &pair, "a", "a", 1, 2).is_err());
    Ok(())
}

#[test]
fn guarded_handoff_rollback_lists_affected_cves() -> Checked<()> {
    let feed: Feed =
        serde_json::from_slice(&fs::read("catalog/vulnerabilities/mozilla.firefox.json")?)?;
    assert!(risks(&feed, "131.0.1").contains("CVE-2024-9680 (critical)"));
    assert!(!risks(&feed, "131.0.2").contains("CVE-2024-9680"));
    Ok(())
}
