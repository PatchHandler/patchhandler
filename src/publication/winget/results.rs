//! Local manager outcomes. Never use this file for package selection or authority.
use super::{Path, Result, read, safe};
use serde::{Deserialize, Serialize};
const FILE: &str = "manager-actions.jsonl";
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Debug)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Approved,
    Failed,
    VerificationPending,
    VersionObserved,
    ObservedLater,
    Unconfirmed,
    ExistingCopy,
    CheckRuntimes,
}
impl State {
    pub fn label(self) -> &'static str {
        match self {
            Self::CheckRuntimes => "Check runtimes. Previous installations could not be confirmed.",
            Self::Approved => "No result recorded",
            Self::Failed => "Installer failed",
            Self::VerificationPending => "Pending verification",
            Self::ObservedLater => "Version detected on recheck",
            Self::VersionObserved => "Version detected",
            Self::Unconfirmed => "Version unconfirmed",
            Self::ExistingCopy => "Already installed",
        }
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Event {
    pub at: u64,
    pub id: String,
    pub version: String,
    pub sha256: String,
    pub state: State,
}

pub fn history(cache: &Path) -> Result<Vec<Event>> {
    let path = cache.join(FILE);
    if !path.try_exists()? {
        return Ok(vec![]);
    }
    let raw = read(&path, 1024 * 1024)?;
    let mut events = Vec::new();
    for line in std::str::from_utf8(&raw)?.lines() {
        let event: Event = serde_json::from_str(line)?;
        if !safe(&event.id, 160)
            || !safe(&event.version, 240)
            || event.sha256.len() != 64
            || !event.sha256.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err("Invalid manager receipt".into());
        }
        events.push(event);
    }
    Ok(events)
}
#[cfg(any(windows, test))]
pub(super) fn record(cache: &Path, id: &str, version: &str, sha: &str, state: State) -> Result<()> {
    let mut rows = history(cache)?;
    let at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    let next = Event {
        at,
        id: id.into(),
        version: version.into(),
        sha256: sha.into(),
        state,
    };
    if rows.last().is_some_and(|e| {
        e.id == id
            && e.version == version
            && e.sha256 == sha
            && matches!(
                (e.state, state),
                (
                    State::Approved,
                    State::Failed | State::VerificationPending | State::CheckRuntimes
                ) | (
                    State::VerificationPending,
                    State::VersionObserved | State::Unconfirmed
                )
            )
    }) {
        rows.pop();
    }
    rows.push(next);
    let mut bytes = Vec::new();
    for row in &rows[rows.len().saturating_sub(100)..] {
        serde_json::to_writer(&mut bytes, row)?;
        bytes.push(b'\n');
    }
    super::super::atomic(cache, FILE, &bytes)
}

#[cfg(any(windows, test))]
pub(super) fn recheck(
    cache: &Path,
    id: &str,
    versions: &[String],
    list: impl FnOnce() -> Result<Option<Vec<u8>>>,
) -> Result<State> {
    let last = history(cache)?
        .into_iter()
        .rev()
        .find(|e| e.id.eq_ignore_ascii_case(id))
        .filter(|e| {
            e.id == id
                && matches!(
                    e.state,
                    State::Approved | State::VerificationPending | State::Unconfirmed
                )
        })
        .ok_or("No unresolved installation for this package.")?;
    if !versions.contains(&last.version) {
        return Err("Recorded version absent from the signed directory.".into());
    }
    let detected = list()?.is_some_and(|bytes| {
        bytes.len() <= 1024 * 1024
            && std::str::from_utf8(&bytes).is_ok_and(|s| observed(s, id, &last.version))
    });
    if !detected {
        return Ok(State::Unconfirmed);
    }
    record(cache, id, &last.version, &last.sha256, State::ObservedLater)?;
    Ok(State::ObservedLater)
}

#[cfg(any(windows, test))]
pub(super) fn observed(text: &str, id: &str, version: &str) -> bool {
    let mut lines = text.lines().skip_while(|line| !line.starts_with("Name "));
    let Some(header) = lines.next() else {
        return false;
    };
    let Some(id_col) = header.find(" Id ").map(|p| p + 1) else {
        return false;
    };
    let Some(version_col) = header.find(" Version").map(|p| p + 1) else {
        return false;
    };
    if !lines
        .next()
        .is_some_and(|s| s.len() >= version_col && s.bytes().all(|b| b == b'-'))
    {
        return false;
    }
    let Some(row) = lines.next() else {
        return false;
    };
    if !row.is_ascii()
        || lines.any(|l| !l.trim().is_empty())
        || row.get(id_col..version_col).map(str::trim) != Some(id)
    {
        return false;
    }
    let Some(rest) = row.get(version_col..) else {
        return false;
    };
    let end = header[version_col..]
        .find(" Available")
        .map(|p| p + 1)
        .unwrap_or(rest.len());
    rest.get(..end.min(rest.len()))
        .is_some_and(|s| s.trim() == version)
}

#[test]
fn exact_version_only() {
    let check = |row: &str| {
        observed(
            &format!("Name   Id     Version Available\n-------------------------------\n{row}"),
            "App.Id",
            "2.0",
        )
    };
    assert!(check("An App App.Id 2.0     3.0"));
    assert!(check("App    App.Id 2.0"));
    assert!(observed(
        "Name Id      Version Available\n------------------------------\nGit  Git.Git 2.51.0  2.56.1.2",
        "Git.Git",
        "2.51.0"
    ));
    for row in [
        "App    App.Id 1.0     2.0",
        "App    App.Id.Beta 2.0",
        "App    App.Id 2.0\nApp    App.Id 1.0",
        "App    App.Id < 2.0",
        "App    App.Id 2.0.1",
        "App.Id 2.0    1.0",
        "",
    ] {
        assert!(!check(row))
    }
}

#[test]
fn completed_and_interrupted_actions() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    let write = |state| record(dir, "App.Id", "2.0", &"a".repeat(64), state);
    write(State::Approved)?;
    write(State::Approved)?;
    write(State::VerificationPending)?;
    write(State::VersionObserved)?;
    let rows = history(dir)?;
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].state, State::Approved);
    assert_eq!(rows[1].state, State::VersionObserved);
    std::fs::write(dir.join(FILE), b"invalid")?;
    assert!(write(State::Approved).is_err());
    Ok(())
}

#[test]
fn recheck_preserves_original_receipt() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    let sha = "a".repeat(64);
    let versions = ["2.0".to_owned()];
    let exact = || {
        Ok(Some(b"Name   Id     Version Available\n-------------------------------\nApp    App.Id 2.0     3.0".to_vec()))
    };
    for state in [
        State::Approved,
        State::VerificationPending,
        State::Unconfirmed,
    ] {
        record(dir, "App.Id", "2.0", &sha, state)?;
        let count = history(dir)?.len();
        assert!(recheck(dir, "App.Id", &[], || panic!()).is_err());
        assert!(recheck(dir, "App.Id", &versions, || Err("offline".into())).is_err());
        assert_eq!(
            recheck(dir, "App.Id", &versions, || Ok(None))?,
            State::Unconfirmed
        );
        assert_eq!(history(dir)?.len(), count);
        assert_eq!(
            recheck(dir, "App.Id", &versions, exact)?,
            State::ObservedLater
        );
        let rows = history(dir)?;
        assert_eq!(rows.len(), count + 1);
        assert_eq!(rows[count - 1].state, state);
        assert_eq!(rows[count].state, State::ObservedLater);
        assert!(recheck(dir, "App.Id", &versions, || panic!()).is_err());
    }
    record(dir, "App.Id", "2.0", &sha, State::Approved)?;
    record(dir, "App.Id", "2.0", &sha, State::CheckRuntimes)?;
    assert!(recheck(dir, "App.Id", &versions, || panic!()).is_err());
    Ok(())
}
