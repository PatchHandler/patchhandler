//! Local manager outcomes. Never use this file for package selection or authority.
use super::{Path, Result, read, safe};
use serde::{Deserialize, Serialize};
pub(super) fn needs_baseline(id: &str) -> bool {
    id.starts_with("Python.Python.")
        || [
            "SDK.",
            "Runtime.",
            "DesktopRuntime.",
            "AspNetCore.",
            "HostingBundle.",
        ]
        .iter()
        .any(|prefix| {
            id.strip_prefix("Microsoft.DotNet.")
                .is_some_and(|name| name.starts_with(prefix))
        })
}
const FILE: &str = "manager-actions.jsonl";
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Debug)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Approved,
    Failed,
    LaunchFailed,
    WaitFailed,
    VerificationPending,
    VersionObserved,
    ObservedLater,
    Unconfirmed,
    ExistingCopy,
    CheckRuntimes,
}
impl State {
    pub fn can_recheck(self) -> bool {
        matches!(
            self,
            Self::Approved | Self::VerificationPending | Self::Unconfirmed | Self::WaitFailed
        )
    }

    pub fn recheck_message(self) -> &'static str {
        match self {
            Self::ObservedLater => {
                "Version detected. This does not confirm that the original installer finished."
            }
            Self::Unconfirmed => {
                "Version unconfirmed. Check for a running installer before another review."
            }
            _ => self.guidance().unwrap_or(self.label()),
        }
    }

    /// Historical observations cannot authorize another install.
    pub fn guidance(self) -> Option<&'static str> {
        match self {
            Self::Approved | Self::WaitFailed => Some(
                "Check for a running installer and confirm the installed version before another review.",
            ),
            Self::CheckRuntimes => Some(
                "Compare installed runtime and SDK versions with the versions you intended to keep before another review.",
            ),
            Self::LaunchFailed => {
                Some("Check that WinGet is available to the current Windows account.")
            }
            Self::Failed => {
                Some("Check for an existing copy or required agreements before another review.")
            }
            Self::VerificationPending | Self::Unconfirmed => Some(
                "Check the installed version again. A successful exit alone cannot confirm installation.",
            ),
            Self::ExistingCopy => Some("Review the existing installation under Updates."),
            Self::VersionObserved | Self::ObservedLater => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::CheckRuntimes => {
                "Check runtimes. The expected installations could not be confirmed."
            }
            Self::Approved => "No result recorded",
            Self::LaunchFailed => "Windows could not start WinGet",
            Self::WaitFailed => "WinGet status unknown. Check for a running installer.",
            Self::Failed => "Installer failed",
            Self::VerificationPending => "Pending verification",
            Self::ObservedLater => "Version detected on recheck",
            Self::VersionObserved => "Version detected",
            Self::Unconfirmed => "Version unconfirmed",
            Self::ExistingCopy => "Already installed",
        }
    }
}
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
#[serde(deny_unknown_fields)]
pub struct Filters {
    pub architecture: Option<String>,
    pub scope: Option<String>,
}
impl Filters {
    fn valid(&self) -> bool {
        matches!(
            self.architecture.as_deref(),
            None | Some("x64" | "arm64" | "x86")
        ) && matches!(self.scope.as_deref(), None | Some("machine" | "user"))
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Event {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested: Option<Filters>,
    pub at: u64,
    pub id: String,
    /// Installed version checked immediately before an approved update attempt.
    /// Absence also covers legacy receipts whose intent is unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous: Option<String>,
    pub version: String,
    pub sha256: String,
    pub state: State,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manager_code: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(alias = "python_baseline")]
    runtime_baseline: Option<String>,
}

impl Event {
    pub fn fingerprint(&self) -> Result<String> {
        Ok(crate::publication::hash(&serde_json::to_vec(self)?))
    }

    pub fn code_source(&self) -> Option<&'static str> {
        self.manager_code.map(|_| match self.state {
            State::LaunchFailed | State::WaitFailed => "windows",
            _ => "winget",
        })
    }
    pub fn version_label(&self) -> String {
        match &self.previous {
            Some(old) => format!("{old} \u{2192} {}", self.version),
            None => self.version.clone(),
        }
    }

    pub fn description(&self) -> String {
        let mut label = self.state.label().to_owned();
        if let Some(filters) = &self.requested {
            let scope = match filters.scope.as_deref() {
                Some("user") => "Current user",
                Some("machine") => "All users",
                _ => "Automatic scope",
            };
            label.push_str(&format!(
                " · Requested {} / {scope}",
                filters
                    .architecture
                    .as_deref()
                    .unwrap_or("automatic architecture")
            ));
        }
        let Some(code) = self.manager_code else {
            return label;
        };
        let kind = if self.code_source() == Some("windows") {
            "Windows error"
        } else {
            "WinGet exit"
        };
        format!("{label} · {kind} {code} (0x{code:08X})")
    }
    fn valid_receipt(&self) -> bool {
        if let Some(old) = &self.previous
            && (!matches!((crate::numeric(old),crate::numeric(&self.version)),(Some(a),Some(b)) if a<b)
                || crate::runtime::winget::family(&self.id).is_some()
                || matches!(self.state, State::ExistingCopy | State::CheckRuntimes)
                || !self
                    .requested
                    .as_ref()
                    .is_some_and(|f| f.architecture.is_some() && f.scope.is_some()))
        {
            return false;
        }
        if self.requested.as_ref().is_some_and(|f| !f.valid()) {
            return false;
        }
        match self.state {
            State::Approved | State::ExistingCopy | State::ObservedLater => {
                self.manager_code.is_none()
            }
            State::Failed | State::LaunchFailed | State::WaitFailed => self.manager_code != Some(0),
            State::VerificationPending | State::VersionObserved | State::Unconfirmed => {
                self.manager_code.is_none_or(|n| n == 0)
            }
            State::CheckRuntimes => true,
        }
    }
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
        if !event.valid_receipt()
            || !safe(&event.id, 160)
            || !safe(&event.version, 240)
            || event.runtime_baseline.as_ref().is_some_and(|h| {
                !needs_baseline(&event.id)
                    || h.len() != 64
                    || !h.bytes().all(|b| b.is_ascii_hexdigit())
            })
            || event.sha256.len() != 64
            || !event.sha256.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err("Invalid manager receipt".into());
        }
        events.push(event);
    }
    Ok(events)
}
#[cfg(test)]
pub(super) fn record(
    cache: &Path,
    id: &str,
    version: &str,
    sha: &str,
    state: State,
    baseline: Option<&str>,
    manager_code: Option<u32>,
) -> Result<()> {
    record_selection(
        cache,
        (id, version, sha),
        None,
        state,
        baseline,
        manager_code,
        None,
    )
}
#[cfg(any(windows, test))]
pub(super) fn record_selection(
    cache: &Path,
    (id, version, sha): (&str, &str, &str),
    previous: Option<&str>,
    state: State,
    baseline: Option<&str>,
    manager_code: Option<u32>,
    requested: Option<Filters>,
) -> Result<()> {
    let mut rows = history(cache)?;
    let at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    let next = Event {
        previous: previous.map(str::to_owned),
        requested,
        at,
        id: id.into(),
        version: version.into(),
        sha256: sha.into(),
        runtime_baseline: baseline.map(str::to_owned),
        state,
        manager_code,
    };
    if !next.valid_receipt() {
        return Err("Inconsistent manager result".into());
    }
    if rows.last().is_some_and(|e| {
        e.id == id
            && e.previous == next.previous
            && e.version == version
            && e.sha256 == sha
            && e.requested == next.requested
            && e.runtime_baseline == next.runtime_baseline
            && matches!(
                (e.state, state),
                (
                    State::Approved,
                    State::Failed
                        | State::LaunchFailed
                        | State::WaitFailed
                        | State::VerificationPending
                        | State::CheckRuntimes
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

/// Rotate across recent unresolved upgrades without persisting a second queue.
/// The newest receipt wins even if it changed spelling or is no longer eligible.
#[cfg(any(windows, test))]
pub(super) fn daily_candidate(
    events: &[Event],
    now: u64,
    supported: impl Fn(&str) -> bool,
) -> Option<&str> {
    let mut seen = std::collections::BTreeSet::new();
    let candidates: Vec<_> = events
        .iter()
        .rev()
        .filter(|e| {
            seen.insert(e.id.to_ascii_lowercase())
                && e.previous.is_some()
                && e.manager_code == Some(0)
                && matches!(e.state, State::VerificationPending | State::Unconfirmed)
                && now.checked_sub(e.at).is_some_and(|age| age <= 30 * 86400)
                && supported(&e.id)
        })
        .collect();
    let index = (now / 86400).checked_rem(candidates.len() as u64)?;
    Some(&candidates[index as usize].id)
}

#[cfg(any(windows, test))]
pub(super) fn recheck(
    cache: &Path,
    id: &str,
    versions: &[String],
    list: impl FnOnce(Option<&str>) -> Result<Option<Vec<u8>>>,
) -> Result<State> {
    recheck_with_scan(cache, id, versions, list, crate::runtime::scan)
}
#[cfg(any(windows, test))]
fn recheck_with_scan(
    cache: &Path,
    id: &str,
    versions: &[String],
    list: impl FnOnce(Option<&str>) -> Result<Option<Vec<u8>>>,
    scan: impl FnOnce() -> crate::runtime::Runtimes,
) -> Result<State> {
    let last = history(cache)?
        .into_iter()
        .rev()
        .find(|e| e.id.eq_ignore_ascii_case(id))
        .filter(|e| e.id == id && e.state.can_recheck())
        .ok_or("No unresolved installation for this package.")?;
    if !versions.contains(&last.version) {
        return Err("Recorded version absent from the signed directory.".into());
    }
    let detected =
        list(last.requested.as_ref().and_then(|f| f.scope.as_deref()))?.is_some_and(|bytes| {
            bytes.len() <= 1024 * 1024
                && std::str::from_utf8(&bytes).is_ok_and(|s| observed(s, id, &last.version))
        });
    if !detected {
        return Ok(State::Unconfirmed);
    }
    let baseline = last.runtime_baseline.as_deref();
    let state = if needs_baseline(id)
        && !crate::runtime::parallel::Preservation::recover_runtime(
            id,
            &last.version,
            baseline,
            scan(),
        ) {
        State::CheckRuntimes
    } else {
        State::ObservedLater
    };
    record_selection(
        cache,
        (id, &last.version, &last.sha256),
        last.previous.as_deref(),
        state,
        baseline,
        None,
        last.requested.clone(),
    )?;
    Ok(state)
}

#[cfg(any(windows, test))]
pub(super) fn observed(text: &str, id: &str, version: &str) -> bool {
    let mut lines = text.lines().skip_while(|line| !line.starts_with("Name "));
    let Some(header) = lines.next() else {
        return false;
    };
    if !header.is_ascii() || header.bytes().any(|b| b.is_ascii_control()) {
        return false;
    }
    let columns = header.split_ascii_whitespace().take(6).collect::<Vec<_>>();
    let (available, source) = match columns.as_slice() {
        ["Name", "Id", "Version"] => (false, false),
        ["Name", "Id", "Version", "Source"] => (false, true),
        ["Name", "Id", "Version", "Available"] => (true, false),
        ["Name", "Id", "Version", "Available", "Source"] => (true, true),
        _ => return false,
    };
    let Some(row) = lines
        .next()
        .filter(|line| line.len() >= header.trim_end().len() && line.bytes().all(|b| b == b'-'))
        .and_then(|_| lines.next())
    else {
        return false;
    };
    if !row.is_ascii()
        || row.bytes().any(|b| b.is_ascii_control())
        || lines.any(|l| !l.trim().is_empty())
    {
        return false;
    }
    // WinGet aligns columns. Never accept a partial value at a column boundary.
    let column = |key| header.find(key).unwrap_or(row.len()).min(row.len());
    let id_col = column("Id");
    let version_col = column("Version");
    let source_col = column("Source");
    let version_end = if available {
        column("Available")
    } else {
        source_col
    };
    let field = |start, end| {
        let value = row.get(start..end)?;
        if end < row.len() && !value.ends_with(' ') {
            return None;
        }
        Some(value.trim())
    };
    field(0, id_col).is_some_and(|name| !name.is_empty())
        && field(id_col, version_col) == Some(id)
        && field(version_col, version_end) == Some(version)
        && (!available || field(version_end, source_col).is_some())
        && (!source || field(source_col, row.len()) == Some("winget"))
}

#[test]
fn manager_version_column_boundaries() {
    let check = |columns: &str, values: &str| {
        let header = format!("Name   Id     {columns}");
        observed(
            &format!(
                "{header}\r\n{}\r\nApp    App.Id {values}\r\n",
                "-".repeat(header.len())
            ),
            "App.Id",
            "2.0",
        )
    };
    assert!(check("Version", "2.0"));
    assert!(check("Version Source", "2.0     winget"));
    assert!(check(
        "Version Available Source",
        "2.0     3.0       winget"
    ));
    for (columns, values) in [
        ("Version Available Source", "2.0     1234567890winget"),
        ("Version Source", "2.0     msstore"),
        ("Version Source", "2.0"),
        ("Version Available Source", "2.0     3.0       winget extra"),
        ("Version Available", "2.0     2.1\nApp    App.Id 2.0"),
        ("Version Available", "2.0     1.0\t"),
        ("Version Extra", "2.0"),
        ("Version Source Source", "2.0     winget winget"),
        ("Version Source Available", "2.0     winget 3.0"),
    ] {
        assert!(!check(columns, values));
    }
    assert!(!observed(
        "Name   Id     Version Available\n-------------------------------\nApp    App.Id 123456789",
        "App.Id",
        "12345678"
    ));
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
    let write = |state| record(dir, "App.Id", "2.0", &"a".repeat(64), state, None, None);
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
    let exact = |_: Option<&str>| {
        Ok(Some(b"Name   Id     Version Available\n-------------------------------\nApp    App.Id 2.0     3.0".to_vec()))
    };
    for state in [
        State::Approved,
        State::VerificationPending,
        State::Unconfirmed,
        State::WaitFailed,
    ] {
        let code = (state == State::WaitFailed).then_some(6);
        record(dir, "App.Id", "2.0", &sha, state, None, code)?;
        let count = history(dir)?.len();
        assert!(recheck(dir, "App.Id", &[], |_| panic!()).is_err());
        assert!(recheck(dir, "App.Id", &versions, |_| Err("offline".into())).is_err());
        assert_eq!(
            recheck(dir, "App.Id", &versions, |_| Ok(None))?,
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
        assert_eq!(rows[count - 1].manager_code, code);
        assert_eq!(rows[count].state, State::ObservedLater);
        assert!(recheck(dir, "App.Id", &versions, |_| panic!()).is_err());
    }
    record(dir, "App.Id", "2.0", &sha, State::Approved, None, None)?;
    record(dir, "App.Id", "2.0", &sha, State::CheckRuntimes, None, None)?;
    assert!(recheck(dir, "App.Id", &versions, |_| panic!()).is_err());
    Ok(())
}

#[test]
fn interrupted_dotnet_requires_previous_frameworks() -> Result<()> {
    use crate::runtime::{Runtime, Runtimes};
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    let id = "Microsoft.DotNet.SDK.9";
    let version = "9.0.101";
    let item = |family, source, v: &str| Runtime {
        family,
        source,
        version: Some(v.into()),
        scope: "machine",
        tag: v.into(),
        architecture: None,
        location: format!("private-{family}-{v}").into(),
        policy: "preserve",
    };
    let old = item("dotnet-runtime", "dotnet-core", "8.0.1");
    let sdk = item("dotnet-sdk", "sdk-directory", version);
    let bundled = item("dotnet-runtime", "dotnet-core", "9.0.1");
    let hash = crate::publication::hash(&serde_json::to_vec(&vec![serde_json::to_vec(&old)?])?);
    let mut moved = old.clone();
    moved.location = "changed".into();
    for (baseline, instances, unreadable, expected) in [
        (
            Some(hash.as_str()),
            vec![sdk.clone(), bundled.clone(), old.clone()],
            0,
            State::ObservedLater,
        ),
        (
            Some(hash.as_str()),
            vec![sdk.clone(), moved],
            0,
            State::CheckRuntimes,
        ),
        (
            Some(hash.as_str()),
            vec![sdk.clone()],
            0,
            State::CheckRuntimes,
        ),
        (
            Some(hash.as_str()),
            vec![old.clone()],
            0,
            State::CheckRuntimes,
        ),
        (
            Some(hash.as_str()),
            vec![old.clone(), sdk.clone(), sdk.clone()],
            0,
            State::CheckRuntimes,
        ),
        (
            Some(hash.as_str()),
            vec![old.clone(), sdk.clone()],
            1,
            State::CheckRuntimes,
        ),
        (None, vec![old, sdk], 0, State::CheckRuntimes),
    ] {
        record(
            dir,
            id,
            version,
            &"a".repeat(64),
            State::WaitFailed,
            baseline,
            Some(6),
        )?;
        let table = format!(
            "Name   {0:<30}Version\n--------------------------------------------------\nSDK    {id:<30}{version}",
            "Id"
        );
        assert_eq!(
            recheck_with_scan(
                dir,
                id,
                &[version.into()],
                |_| Ok(Some(table.into_bytes())),
                || Runtimes {
                    instances,
                    unreadable
                }
            )?,
            expected
        );
        let events = history(dir)?;
        assert_eq!(events.last().unwrap().state, expected);
        assert_eq!(events[events.len() - 2].manager_code, Some(6));
        assert!(!std::fs::read_to_string(dir.join(FILE))?.contains("private-"));
    }
    Ok(())
}

#[test]
fn interrupted_python_receipt_retains_baseline() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    let id = "Python.Python.3.13";
    let version = "3.13.2";
    let sha = "a".repeat(64);
    let registration = || crate::runtime::Runtimes {
        unreadable: 0,
        instances: vec![crate::runtime::Runtime {
            family: "python",
            version: Some(version.into()),
            architecture: None,
            source: "pep514-64",
            scope: "user",
            tag: "3.13".into(),
            location: "fixture-local-path".into(),
            policy: "preserve",
        }],
    };
    let hash = crate::publication::hash(b"[]");
    for (baseline, expected) in [
        (None, State::CheckRuntimes),
        (Some(hash.as_str()), State::ObservedLater),
    ] {
        for state in [
            State::Approved,
            State::VerificationPending,
            State::Unconfirmed,
            State::WaitFailed,
        ] {
            record(dir, id, version, &sha, state, baseline, None)?;
        }
        assert_eq!(
            history(dir)?.last().unwrap().runtime_baseline.as_deref(),
            baseline
        );
        let table = format!(
            "Name   {0:<20}Version\n----------------------------------\nPython {id:<20}{version}",
            "Id"
        );
        assert_eq!(
            recheck_with_scan(
                dir,
                id,
                &[version.to_string()],
                |_| Ok(Some(table.into_bytes())),
                registration
            )?,
            expected
        );
        assert_eq!(history(dir)?.last().unwrap().state, expected);
        assert!(!std::fs::read_to_string(dir.join(FILE))?.contains("fixture-local-path"));
    }
    Ok(())
}

#[test]
fn update_receipts_keep_previous_through_failure_and_recheck() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let cache = dir.path();
    let write = |previous: &str, state| {
        record_selection(
            cache,
            ("Git.Git", "2.0", &"a".repeat(64)),
            Some(previous),
            state,
            None,
            None,
            Some(Filters {
                architecture: Some("x64".into()),
                scope: Some("machine".into()),
            }),
        )
    };
    for bad in ["", "1.0\n", "2.0.0", "2.1", "1.0-beta"] {
        assert!(write(bad, State::Approved).is_err());
    }
    assert!(write("1.0", State::ExistingCopy).is_err());
    write("1.0", State::Approved)?;
    write("1.0", State::Failed)?;
    write("1.1", State::Approved)?;
    write("1.1", State::VerificationPending)?;
    write("1.1", State::Unconfirmed)?;
    let rows = history(cache)?;
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].state, State::Failed);
    assert_eq!(rows[0].previous.as_deref(), Some("1.0"));
    assert_eq!(rows[1].state, State::Unconfirmed);
    assert_eq!(rows[1].version_label(), "1.1 \u{2192} 2.0");
    assert_eq!(
        recheck(cache, "Git.Git", &["2.0".into()], |scope| {
            assert_eq!(scope, Some("machine"));
            Ok(Some(
                b"Name Id      Version\n--------------------\nGit  Git.Git 2.0".to_vec(),
            ))
        })?,
        State::ObservedLater
    );
    let rows = history(cache)?;
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[2].previous.as_deref(), Some("1.1"));
    assert_eq!(rows[2].state, State::ObservedLater);
    let path = cache.join(FILE);
    let raw = std::fs::read_to_string(&path)?;
    std::fs::write(path, raw.replace("Git.Git", "Python.Python.3.12"))?;
    assert!(history(cache).is_err());
    Ok(())
}

#[test]
fn manager_code_consistency_and_legacy_receipts() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let write = |state, code| {
        record(
            dir.path(),
            "App.Id",
            "2.0",
            &"a".repeat(64),
            state,
            None,
            code,
        )
    };
    write(State::Failed, None)?;
    assert!(!std::fs::read_to_string(dir.path().join(FILE))?.contains("manager_code"));
    assert!(!std::fs::read_to_string(dir.path().join(FILE))?.contains("previous"));
    write(State::Failed, Some(0x8A150001))?;
    assert!(write(State::Failed, Some(0)).is_err());
    assert!(write(State::Approved, Some(0)).is_err());
    assert!(write(State::VersionObserved, Some(1)).is_err());
    write(State::WaitFailed, Some(6))?;
    let rows = history(dir.path())?;
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0].code_source(), None);
    assert_eq!(rows[1].code_source(), Some("winget"));
    assert!(rows[1].description().contains("0x8A150001"));
    assert_eq!(rows[2].code_source(), Some("windows"));
    assert!(
        rows[2]
            .state
            .guidance()
            .unwrap()
            .contains("running installer")
    );
    assert!(State::CheckRuntimes.guidance().unwrap().contains("runtime"));
    Ok(())
}

#[test]
fn daily_candidate_rotates_recent_successful_unresolved_upgrades() {
    let now = 100 * 86400;
    let receipt = |id: &str| Event {
        id: id.into(),
        version: "2.0".into(),
        previous: Some("1.0".into()),
        at: now,
        sha256: "a".repeat(64),
        runtime_baseline: None,
        manager_code: Some(0),
        requested: Some(Filters {
            scope: Some("user".into()),
            architecture: Some("x64".into()),
        }),
        state: State::Unconfirmed,
    };
    let mut rows = vec![receipt("Git.Git"), receipt("GitHub.cli")];
    assert_eq!(daily_candidate(&rows, now, |_| true), Some("GitHub.cli"));
    assert_eq!(
        daily_candidate(&rows, now + 86400, |_| true),
        Some("Git.Git")
    );
    assert_eq!(daily_candidate(&rows, now - 1, |_| true), None);
    assert_eq!(daily_candidate(&rows, now + 31 * 86400, |_| true), None);
    assert_eq!(daily_candidate(&rows, now, |_| false), None);
    rows.push(Event {
        state: State::ObservedLater,
        manager_code: None,
        ..receipt("github.CLI")
    });
    assert_eq!(daily_candidate(&rows, now, |_| true), Some("Git.Git"));
    rows.push(Event {
        previous: None,
        ..receipt("Git.Git")
    });
    rows.push(Event {
        state: State::Approved,
        manager_code: None,
        ..receipt("Other.App")
    });
    rows.push(Event {
        manager_code: None,
        ..receipt("Legacy.App")
    });
    assert_eq!(daily_candidate(&rows, now, |_| true), None);
}
