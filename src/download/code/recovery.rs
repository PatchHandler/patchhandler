//! Local, one-use VS Code bundle recovery. No profiles or settings are restored.
use super::*;
use crate::{installer::Artifact, publication};
use std::io::Write;

const ID: &str = "microsoft.visualstudiocode";

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Pair {
    prior: Prior,
    current: Artifact,
    active: (u64, u64),
}

fn write(root: &Path, name: &str, value: &impl serde::Serialize) -> Result<()> {
    let mut f = fs::File::create_new(root.join(name))?;
    f.set_permissions(fs::Permissions::from_mode(0o600))?;
    f.write_all(&serde_json::to_vec(value)?)?;
    f.sync_all()?;
    Ok(())
}

pub(super) fn save(
    root: &Path,
    prior: &Prior,
    current: &Artifact,
    active: (u64, u64),
) -> Result<()> {
    write(
        root,
        "pair.json",
        &Pair {
            prior: prior.clone(),
            current: current.clone(),
            active,
        },
    )
}

fn now() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

impl Pair {
    fn matches(&self, apps: &Path) -> bool {
        macos::identity(&apps.join(APP)) == Ok(self.active)
            && macos::identity(&apps.join(BACKUP).join(APP)) == Ok(self.prior.identity)
    }
    fn load(location: &Location) -> Result<Self> {
        location.check()?;
        let backup = location.apps.join(BACKUP);
        let dir = backup.symlink_metadata()?;
        if !dir.is_dir() || dir.uid() != location.uid || dir.mode() & 0o077 != 0 {
            return Err("Backup folder must be private and user-owned".into());
        }
        for marker in ["restore-request.json", "restore-complete.json"] {
            match backup.join(marker).symlink_metadata() {
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                _ => {
                    return Err("A restore has already been attempted. Inspect both copies.".into());
                }
            }
        }
        let path = backup.join("pair.json");
        let meta = path.symlink_metadata()?;
        if !meta.is_file()
            || meta.uid() != location.uid
            || meta.mode() & 0o022 != 0
            || meta.len() > 8192
        {
            return Err("Invalid recovery record".into());
        }
        let pair: Self = serde_json::from_slice(&fs::read(path)?)?;
        let a = &pair.current;
        if a.id != ID
            || a.platform != "macos"
            || !a.valid()
            || !pair.matches(&location.apps)
            || !matches!(
                (a.architecture.as_str(), std::env::consts::ARCH),
                ("arm64", "aarch64") | ("x64", "x86_64")
            )
        {
            return Err("Recovery copies or target changed".into());
        }
        for root in [&location.apps, &backup] {
            let m = root.join(APP).symlink_metadata()?;
            if !m.is_dir() || m.uid() != location.uid || m.mode() & 0o022 != 0 {
                return Err("Unsafe bundle ownership or permissions".into());
            }
        }
        macos::installed(a, &location.apps.join(APP)).map_err(Failure::guidance)?;
        macos::inspect_current_code(a, &backup, &pair.prior.version).map_err(Failure::guidance)?;
        Ok(pair)
    }
}

struct Plan {
    location: Location,
    pair: Pair,
    digest: String,
    risks: String,
    start: u64,
}
impl Plan {
    fn review(folder: &Path, cache: &Path) -> Result<Self> {
        let start = now()?;
        let home = PathBuf::from(std::env::var_os("HOME").ok_or("Missing HOME")?);
        let location = Location::new(&home, current_user()?)?;
        let pair = Pair::load(&location)?;
        let rows = results::history(cache)?;
        let last = rows
            .iter()
            .rev()
            .find(|r| r.artifact.id == ID)
            .ok_or("No matching VS Code history")?;
        if last.artifact != pair.current || last.state != results::State::Verified {
            return Err("Verify the current VS Code installation with a full scan first".into());
        }
        let (record, _, feed) = publication::lookup(folder, cache, "macos", ID, start)?;
        let feed = feed.ok_or("VS Code advisory feed unavailable")?;
        let risks = macos::recovery_risks(&feed, &pair.prior.version);
        updates::restore_checks(
            cache,
            ID,
            "user",
            &location.apps.join(APP),
            &pair.current.version,
            &pair.prior.version,
        )?;
        let digest = publication::hash(&serde_json::to_vec(&(
            "restore-code-v1",
            &pair,
            &record,
            &feed,
            last,
            &location.apps,
            location.uid,
            location.identity,
        ))?);
        location.check()?;
        if !pair.matches(&location.apps) || !fresh(start, now()?) {
            return Err("Recovery review changed or expired".into());
        }
        Ok(Self {
            location,
            pair,
            digest,
            risks,
            start,
        })
    }
}
fn fresh(start: u64, end: u64) -> bool {
    end >= start && end - start < 600
}

pub fn rollback_preview(folder: &Path, cache: &Path) -> Result<serde_json::Value> {
    let _guard = crate::schedule::guard(cache)?;
    let p = Plan::review(folder, cache)?;
    Ok(
        serde_json::json!({"action":"restore_previous_bundle","id":ID,"platform":"macos","scope":"user","source":"local_recovery","current":p.pair.current.version,"target":p.pair.prior.version,"architecture":p.pair.current.architecture,"advisories":p.risks,"fingerprint":p.digest,"expires":p.start+600,"execution_available":false,"warning":"Older versions may be vulnerable or incompatible with your settings. Back up first. No profile restore."}),
    )
}

fn restore(
    apps: &Path,
    pair: &Pair,
    expected: &str,
    actual: &str,
    start: u64,
    end: u64,
) -> Result<()> {
    if expected != actual || !fresh(start, end) || !pair.matches(apps) {
        return Err("Review expired or changed".into());
    }
    let backup = apps.join(BACKUP);
    let live = apps.join(APP);
    let prior = backup.join(APP);
    write(&backup, "restore-request.json", &(end, actual))?;
    macos::exchange(&live, &prior).map_err(|_| "Exchange failed. Inspect both copies.")?;
    if macos::identity(&live) != Ok(pair.prior.identity)
        || macos::identity(&prior) != Ok(pair.active)
    {
        return Err("Unexpected identity after restore. Inspect both copies.".into());
    }
    write(&backup, "restore-complete.json", &(end, actual))
        .map_err(|_| "VS Code exchanged. Could not save completion.".into())
}

pub fn rollback(folder: &Path, cache: &Path) -> Result<()> {
    if !io::stdin().is_terminal() || !io::stderr().is_terminal() {
        return Err("Interactive terminal required".into());
    }
    let p = {
        let _guard = crate::schedule::guard(cache)?;
        Plan::review(folder, cache)?
    };
    let phrase = format!("RESTORE VSCODE {}", &p.digest[..16]);
    eprintln!(
        "Restore VS Code {} to {} for this user in {:?}. The newer app will remain in {}. Older versions may expose security flaws or break newer settings and extensions. Back up first. No profile restore.\n{}\nType {phrase} to restore.",
        p.pair.current.version, p.pair.prior.version, p.location.apps, BACKUP, p.risks
    );
    let mut answer = String::new();
    io::stdin().read_line(&mut answer)?;
    if answer.trim_end_matches(['\n', '\r']) != phrase {
        return Err("Cancelled".into());
    }
    let _guard = crate::schedule::guard(cache)?;
    let checked = Plan::review(folder, cache)?;
    restore(
        &checked.location.apps,
        &checked.pair,
        &p.digest,
        &checked.digest,
        p.start,
        now()?,
    )?;
    eprintln!("VS Code bundles exchanged. Check the installed version on the next scan.");
    Ok(())
}

#[test]
fn code_restore_requires_exact_unused_pair() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let backup = root.join(BACKUP);
    let live = root.join(APP);
    let saved = backup.join(APP);
    fs::create_dir_all(&saved)?;
    fs::create_dir(&live)?;
    let prior = Prior {
        version: "1.1".into(),
        identity: macos::identity(&saved).unwrap(),
    };
    let a: Artifact = serde_json::from_str(include_str!(
        "../../../catalog/installers/macos/arm64/microsoft.visualstudiocode.json"
    ))?;
    let active = macos::identity(&live).unwrap();
    save(&backup, &prior, &a, active)?;
    assert!(save(&backup, &prior, &a, active).is_err());
    let pair: Pair = serde_json::from_slice(&fs::read(backup.join("pair.json"))?)?;
    for (key, end) in [("changed", 2), ("ok", 0), ("ok", 601)] {
        assert!(restore(root, &pair, "ok", key, 1, end).is_err());
        assert!(pair.matches(root));
    }
    assert!(!backup.join("restore-request.json").exists());
    assert_eq!(backup.join("pair.json").metadata()?.mode() & 0o777, 0o600);
    let other = root.join("other");
    fs::rename(&live, &other)?;
    fs::create_dir(&live)?;
    assert!(restore(root, &pair, "ok", "ok", 1, 2).is_err());
    fs::rename(&live, root.join("changed"))?;
    fs::rename(&other, &live)?;
    assert!(!backup.join("restore-request.json").exists());
    restore(root, &pair, "ok", "ok", 1, 2)?;
    assert_eq!(macos::identity(&live).unwrap(), prior.identity);
    assert_eq!(macos::identity(&saved).unwrap(), active);
    assert!(backup.join("restore-complete.json").is_file());
    assert!(restore(root, &pair, "ok", "ok", 1, 3).is_err());
    Ok(())
}
