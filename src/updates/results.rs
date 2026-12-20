//! Local installer results are historical evidence only. They never grant approval.
use crate::{
    installer::Artifact,
    inventory::{Instance, Inventory},
};
use serde::{Deserialize, Serialize};
use std::{
    fs::File,
    io::{self, Read, Write},
    path::Path,
};

const NAME: &str = "install-results.json";
const KEEP: usize = 100;

#[derive(Clone, Copy, Serialize, Deserialize, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Pending,
    Verified,
    Failed,
    Unknown,
}
impl State {
    pub fn label(self) -> &'static str {
        match self {
            Self::Pending => "Pending verification",
            Self::Verified => "Version verified",
            Self::Failed => "Installer failed",
            Self::Unknown => "Unconfirmed",
        }
    }
}

/// Fixed categories only. Never persist other registrations or file paths.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum VerificationIssue {
    Superseded,
    UnsupportedProduct,
    DifferentPlatform,
    IncompleteInventory,
    PossibleConflict,
    MultipleCopies,
    NotDetected,
    DifferentScope,
    VersionMissing,
    DifferentVersion,
    UnexpectedRegistration,
    BinaryUnverified,
}
impl VerificationIssue {
    pub fn message(self) -> &'static str {
        match self {
            Self::Superseded => "A later installation attempt replaced this pending check.",
            Self::UnsupportedProduct => "This product has no supported verification method.",
            Self::DifferentPlatform => "The receipt belongs to a different operating system.",
            Self::IncompleteInventory => "The inventory scan was incomplete.",
            Self::PossibleConflict => {
                "A similar registration may belong to another edition. Check Installed."
            }
            Self::MultipleCopies => {
                "Several copies matched. Check their versions and locations in Installed."
            }
            Self::NotDetected => "The scan did not find a matching installation.",
            Self::DifferentScope => {
                "The copy found has a different installation scope. Check the user and all-users installations."
            }
            Self::VersionMissing => "The installed version could not be read.",
            Self::DifferentVersion => {
                "The installed version differs from the installer version. Check Installed before retrying."
            }
            Self::UnexpectedRegistration => {
                "The installation source or edition differs from the expected one."
            }
            Self::BinaryUnverified => {
                "The installed app could not be verified. Check its location, architecture and publisher signature."
            }
        }
    }
}

#[derive(Clone, Serialize, Deserialize, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification_issue: Option<VerificationIssue>,
    pub artifact: Artifact,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    started_ns: Option<u64>,
    pub finished: u64,
    pub exit_code: Option<i32>,
    pub checked: Option<u64>,
    pub state: State,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Restart {
    Required,
    Initiated,
}
impl Restart {
    pub fn label(self) -> &'static str {
        match self {
            Self::Required => "Installer requested a restart",
            Self::Initiated => "Installer reported starting a restart",
        }
    }
}

pub(crate) fn restart(a: &Artifact, code: Option<i32>) -> Option<Restart> {
    match (a.platform.as_str(), a.format.as_str(), code) {
        ("windows", "msi", Some(3010)) => Some(Restart::Required),
        ("windows", "msi", Some(1641)) => Some(Restart::Initiated),
        _ => None,
    }
}

// Windows Installer meanings apply only to MSI, never to arbitrary EXE codes.
// https://learn.microsoft.com/en-us/windows/win32/msi/error-codes
pub(crate) fn failure_guidance(a: &Artifact, code: Option<i32>) -> Option<&'static str> {
    if initial(a, code) != State::Failed {
        return None;
    }
    Some(match (a.platform.as_str(), a.format.as_str(), code?) {
        ("windows", "msi", 1602) => "Setup was cancelled. Review again if you want to continue.",
        ("windows", "msi", 1603) => {
            "Setup stopped with a fatal error. Check the installer log before retrying."
        }
        ("windows", "msi", 1618) => {
            "Another installation was running. Wait for it to finish, then review again."
        }
        ("windows", "msi", 1625) => "System policy blocked setup. Contact your administrator.",
        ("windows", "msi", 1633) => {
            "This package does not support this platform. Check the publisher's requirements."
        }
        ("windows", "msi", 1638) => "Another version is installed. Scan again and check Updates.",
        _ => "Check installed apps and the publisher's instructions before retrying.",
    })
}

fn initial(a: &Artifact, code: Option<i32>) -> State {
    match code {
        Some(0) => State::Pending,
        _ if restart(a, code).is_some() => State::Pending,
        Some(_) => State::Failed,
        None => State::Unknown,
    }
}
impl Receipt {
    pub fn failure_guidance(&self) -> Option<&'static str> {
        failure_guidance(&self.artifact, self.exit_code)
    }
    pub fn restart_report(&self) -> Option<Restart> {
        restart(&self.artifact, self.exit_code)
    }
    pub fn started(&self) -> Option<u64> {
        self.started_ns.map(|n| n / 1_000_000_000)
    }
    pub fn status(&self) -> String {
        if self.started_ns.is_some() && self.finished == 0 {
            return "Completion unknown. Check installed apps before retrying.".into();
        }
        if let Some(hint) = self.failure_guidance() {
            return format!("{} | {hint}", self.state.label());
        }
        match self.restart_report() {
            Some(r) => format!("{} | {}", self.state.label(), r.label()),
            None => self.state.label().to_owned(),
        }
    }
    pub fn description(&self) -> String {
        if let Some(at) = self.started().filter(|_| self.finished == 0) {
            return format!(
                "{} {} | {} | attempted {} UTC epoch",
                self.artifact.id,
                self.artifact.version,
                self.status(),
                at
            );
        }
        format!(
            "{} {} | {} | exit {} | finished {} UTC epoch | checked {}{}",
            self.artifact.id,
            self.artifact.version,
            self.status(),
            self.exit_code
                .map_or_else(|| "unknown".into(), |c| c.to_string()),
            self.finished,
            self.checked
                .map_or_else(|| "never".into(), |v| v.to_string()),
            self.verification_issue
                .map(|issue| format!(" | {}", issue.message()))
                .unwrap_or_default()
        )
    }
    fn valid(&self) -> bool {
        if let Some(at) = self.started()
            && (at == 0
                || (self.finished != 0 && self.finished < at)
                || (self.finished == 0 && self.exit_code.is_some()))
        {
            return false;
        }
        let start = initial(&self.artifact, self.exit_code);
        let consistent = match self.verification_issue {
            None => true,
            Some(VerificationIssue::IncompleteInventory) => false,
            Some(reason) => {
                self.state == State::Unknown
                    && start == State::Pending
                    && (reason == VerificationIssue::Superseded) == self.checked.is_none()
            }
        };
        consistent
            && self.artifact.valid()
            && match self.checked {
                None => {
                    self.state == start || (start == State::Pending && self.state == State::Unknown)
                }
                Some(at) => {
                    at > self.finished
                        && start == State::Pending
                        && matches!(self.state, State::Verified | State::Unknown)
                }
            }
    }
}
pub fn history(dir: &Path) -> io::Result<Vec<Receipt>> {
    let file = match File::open(dir.join(NAME)) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(vec![]),
        other => other?,
    };
    let mut data = vec![];
    file.take(1024 * 1024 + 1).read_to_end(&mut data)?;
    if data.len() > 1024 * 1024 {
        return Err(io::Error::other("oversized installer history"));
    }
    let rows: Vec<Receipt> = serde_json::from_slice(&data)?;
    if rows.len() > KEEP || !rows.iter().all(Receipt::valid) {
        return Err(io::Error::other("invalid installer history"));
    }
    Ok(rows)
}
fn change(dir: &Path, edit: impl FnOnce(&mut Vec<Receipt>) -> io::Result<bool>) -> io::Result<()> {
    let file = File::options()
        .create(true)
        .write(true)
        .truncate(false)
        .open(dir.join("install-results.lock"))?;
    file.lock()?;
    let _guard = crate::ProfileLock(file);
    let mut rows = history(dir)?;
    if edit(&mut rows)? {
        let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
        tmp.write_all(&serde_json::to_vec(&rows)?)?;
        tmp.as_file().sync_all()?;
        tmp.persist(dir.join(NAME))?;
    }
    Ok(())
}
/// For the native runner after process completion. No command-line import.
pub fn record_exit(
    dir: &Path,
    artifact: &Artifact,
    finished: u64,
    code: Option<i32>,
) -> io::Result<()> {
    append(dir, artifact, finished, code, None)
}

pub struct Attempt {
    dir: std::path::PathBuf,
    artifact: Artifact,
    started_ns: u64,
}

/// Persist the approved handoff before allowing the platform to change files.
pub fn begin_attempt(dir: &Path, artifact: &Artifact) -> io::Result<Attempt> {
    let started_ns = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_nanos()
        .try_into()
        .map_err(io::Error::other)?;
    append(dir, artifact, 0, None, Some(started_ns))?;
    Ok(Attempt {
        dir: dir.into(),
        artifact: artifact.clone(),
        started_ns,
    })
}
impl Attempt {
    pub fn finish(self, finished: u64, code: Option<i32>) -> io::Result<()> {
        change(&self.dir, |rows| {
            let row = rows
                .iter_mut()
                .rev()
                .find(|r| r.artifact.id == self.artifact.id)
                .ok_or_else(|| io::Error::other("missing installer attempt"))?;
            if row.artifact != self.artifact
                || row.started_ns != Some(self.started_ns)
                || row.finished != 0
                || finished == 0
            {
                return Err(io::Error::other("stale installer attempt"));
            }
            row.finished = finished;
            row.exit_code = code;
            row.state = initial(&self.artifact, code);
            if !row.valid() {
                return Err(io::Error::other("invalid installer result"));
            }
            Ok(true)
        })
    }
}
fn append(
    dir: &Path,
    artifact: &Artifact,
    finished: u64,
    code: Option<i32>,
    started_ns: Option<u64>,
) -> io::Result<()> {
    if !artifact.valid() {
        return Err(io::Error::other("invalid artifact"));
    }
    change(dir, |rows| {
        if let Some(ns) = started_ns
            && (ns < 1_000_000_000 || rows.iter().any(|r| r.started_ns == Some(ns)))
        {
            return Err(io::Error::other("invalid installer start time"));
        }
        for r in rows
            .iter_mut()
            .filter(|r| r.artifact.id == artifact.id && r.state == State::Pending)
        {
            r.state = State::Unknown;
            r.verification_issue = Some(VerificationIssue::Superseded);
        }
        if rows.len() == KEEP {
            let i = rows
                .iter()
                .position(|r| r.state != State::Pending)
                .ok_or_else(|| io::Error::other("too many pending results"))?;
            rows.remove(i);
        }
        rows.push(Receipt {
            started_ns,
            verification_issue: None,
            artifact: artifact.clone(),
            finished,
            exit_code: code,
            checked: None,
            state: initial(artifact, code),
        });
        Ok(true)
    })
}
pub fn recheck(dir: &Path, id: &str) -> io::Result<Observation> {
    let _guard = crate::schedule::guard(dir)?;
    let row = history(dir)?
        .into_iter()
        .rev()
        .find(|r| r.artifact.id == id)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "No local installer receipt for this product",
            )
        })?;
    row.observe_latest(dir, || Ok(row.observe(&crate::inventory::scan()?)))
}

/// Snapshot evidence only. A matching copy cannot establish which installer put it there.
#[derive(Serialize)]
pub struct Observation {
    pub id: String,
    pub version: String,
    pub original_state: State,
    pub matches_receipt: bool,
    pub issue: Option<VerificationIssue>,
}
impl Observation {
    pub fn description(&self) -> String {
        let message = self
            .issue
            .map(VerificationIssue::message)
            .unwrap_or("The installed copy matches the receipt version and installation checks.");
        format!("Latest scan · {message} The original result is unchanged.")
    }
}

fn receipt_compatible(item: &Instance, artifact: &Artifact) -> Option<bool> {
    #[cfg(windows)]
    {
        super::windows_compatible(item, artifact, true)
    }
    #[cfg(target_os = "macos")]
    {
        if super::compatible(item, artifact) != Some(true) {
            return None;
        }
        let app = Path::new(item.location.as_deref()?);
        Some(crate::download::publisher::installed_bundle(artifact, app).is_ok())
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        super::compatible(item, artifact)
    }
}

impl Receipt {
    /// Recheck exactly the receipt shown in History. Never silently switch to
    /// a newer attempt for the same product or overwrite the original result.
    pub fn recheck_latest(&self, dir: &Path) -> io::Result<Observation> {
        let _guard = crate::schedule::guard(dir)?;
        self.observe_latest(dir, || Ok(self.observe(&crate::inventory::scan()?)))
    }

    fn observe_latest(
        &self,
        dir: &Path,
        scan: impl FnOnce() -> io::Result<Observation>,
    ) -> io::Result<Observation> {
        let current = || -> io::Result<()> {
            let rows = history(dir)?;
            if rows
                .iter()
                .rev()
                .find(|r| r.artifact.id == self.artifact.id)
                != Some(self)
            {
                return Err(io::Error::other(
                    "Installation history changed. Refresh History and try again.",
                ));
            }
            Ok(())
        };
        current()?;
        let observation = scan()?;
        current()?;
        Ok(observation)
    }

    pub fn observe(&self, inv: &Inventory) -> Observation {
        self.observe_with(inv, std::env::consts::OS, receipt_compatible)
    }

    fn observe_with(
        &self,
        inv: &Inventory,
        platform: &str,
        check: impl FnOnce(&Instance, &Artifact) -> Option<bool>,
    ) -> Observation {
        let issue = if self.artifact.platform == platform {
            verify_copy(&self.artifact, inv, check).err()
        } else {
            Some(VerificationIssue::DifferentPlatform)
        };
        Observation {
            id: self.artifact.id.clone(),
            version: self.artifact.version.clone(),
            original_state: self.state,
            matches_receipt: issue.is_none(),
            issue,
        }
    }
}

fn verify_copy(
    a: &Artifact,
    inv: &Inventory,
    compatible: impl FnOnce(&Instance, &Artifact) -> Option<bool>,
) -> Result<(), VerificationIssue> {
    use VerificationIssue::*;
    let (_, _, _, title) = crate::PRODUCTS
        .iter()
        .find(|p| p.0 == a.id)
        .ok_or(UnsupportedProduct)?;
    if inv.unreadable != 0 {
        return Err(IncompleteInventory);
    }
    if super::conflicting_copy(&a.id, title, inv).is_some() {
        return Err(PossibleConflict);
    }
    let mut exact = inv.instances.iter().filter(|i| i.id == Some(a.id.as_str()));
    let i = exact.next().ok_or(NotDetected)?;
    if exact.next().is_some() {
        return Err(MultipleCopies);
    }
    let scope = if a.id == "microsoft.visualstudiocode" {
        "user"
    } else {
        "machine"
    };
    if i.scope != scope {
        return Err(DifferentScope);
    }
    if i.version.as_deref().ok_or(VersionMissing)? != a.version {
        return Err(DifferentVersion);
    }
    let registration = match a.platform.as_str() {
        "windows" => {
            i.source == "registry64"
                && (a.id != "mozilla.firefox" || i.name == "Mozilla Firefox (x64 en-US)")
        }
        "macos" => i.source == "Info.plist",
        _ => false,
    };
    if !registration {
        return Err(UnexpectedRegistration);
    }
    if compatible(i, a) != Some(true) {
        return Err(BinaryUnverified);
    }
    Ok(())
}
#[cfg(test)]
fn observed(
    a: &Artifact,
    inv: &Inventory,
    compatible: impl FnOnce(&Instance, &Artifact) -> Option<bool>,
) -> bool {
    verify_copy(a, inv, compatible).is_ok()
}
/// Confirm only this attempt. A slow registry refresh must not consume the
/// next normal scan or change pending receipts for unrelated applications.
#[cfg(any(
    test,
    all(
        windows,
        target_arch = "x86_64",
        any(feature = "firefox-pilot", feature = "code-pilot")
    )
))]
fn confirm_attempt(
    dir: &Path,
    artifact: &Artifact,
    finished: u64,
    now: u64,
    inv: &Inventory,
    compatible: impl FnOnce(&Instance, &Artifact) -> Option<bool>,
) -> io::Result<bool> {
    if now <= finished
        || artifact.platform != "windows"
        || verify_copy(artifact, inv, compatible).is_err()
    {
        return Ok(false);
    }
    let mut verified = false;
    change(dir, |rows| {
        let Some(row) = rows.iter_mut().rev().find(|r| r.artifact.id == artifact.id) else {
            return Ok(false);
        };
        if row.finished != finished
            || row.artifact != *artifact
            || row.exit_code != Some(0)
            || row.state != State::Pending
        {
            return Ok(false);
        }
        row.checked = Some(now);
        row.state = State::Verified;
        verified = true;
        Ok(true)
    })?;
    Ok(verified)
}

#[cfg(all(
    windows,
    target_arch = "x86_64",
    any(feature = "firefox-pilot", feature = "code-pilot")
))]
pub(crate) fn confirm_windows(dir: &Path, artifact: &Artifact, finished: u64) -> io::Result<bool> {
    use std::time::{SystemTime, UNIX_EPOCH};
    let inv = crate::inventory::scan()?;
    // Receipt timestamps use whole seconds and a check must follow the exit.
    let clock = || {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(io::Error::other)
    };
    let time = clock()?;
    if time.as_secs() == finished {
        std::thread::sleep(
            std::time::Duration::from_secs(1)
                - std::time::Duration::from_nanos(time.subsec_nanos().into()),
        );
    }
    confirm_attempt(
        dir,
        artifact,
        finished,
        clock()?.as_secs(),
        &inv,
        |item, a| super::windows_compatible(item, a, true),
    )
}
pub(crate) fn reconcile(dir: &Path, inv: &Inventory, now: u64) -> io::Result<()> {
    reconcile_with(dir, inv, now, std::env::consts::OS, receipt_compatible)
}
fn reconcile_with(
    dir: &Path,
    inv: &Inventory,
    now: u64,
    platform: &str,
    compatible: impl Fn(&Instance, &Artifact) -> Option<bool>,
) -> io::Result<()> {
    if inv.unreadable != 0 || !dir.join(NAME).try_exists()? {
        return Ok(());
    }
    change(dir, |rows| {
        let mut changed = false;
        for r in rows
            .iter_mut()
            .filter(|r| r.state == State::Pending && now > r.finished)
        {
            r.verification_issue = if r.artifact.platform == platform {
                verify_copy(&r.artifact, inv, &compatible).err()
            } else {
                Some(VerificationIssue::DifferentPlatform)
            };
            r.state = if r.verification_issue.is_none() {
                State::Verified
            } else {
                State::Unknown
            };
            r.checked = Some(now);
            changed = true;
        }
        Ok(changed)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture(platform: &str) -> (Artifact, Inventory) {
        let mut a = Artifact::expected("mozilla.firefox", "162.0", platform, "x64").unwrap();
        a.sha256 = "ab".repeat(32);
        let i = Instance {
            staged_version: None,
            name: "Mozilla Firefox (x64 en-US)".into(),
            publisher: None,
            version: Some(a.version.clone()),
            id: Some("mozilla.firefox"),
            scope: "machine",
            source: if platform == "windows" {
                "registry64"
            } else {
                "Info.plist"
            },
            identity: "firefox".into(),
            location: None,
        };
        (
            a,
            Inventory {
                instances: vec![i],
                unreadable: 0,
            },
        )
    }
    #[test]
    fn selected_receipt_recheck_rejects_a_new_attempt_during_scan() -> io::Result<()> {
        for platform in ["windows", "macos"] {
            let tmp = tempfile::tempdir()?;
            let dir = tmp.path();
            let (a, inv) = fixture(platform);
            record_exit(dir, &a, 10, Some(0))?;
            let receipt = history(dir)?.pop().unwrap();
            let before = std::fs::read(dir.join(NAME))?;
            let scan = || Ok(receipt.observe_with(&inv, platform, |_, _| Some(true)));
            let result = receipt.observe_latest(dir, scan)?;
            assert!(result.matches_receipt);
            assert_eq!(result.original_state, State::Pending);
            assert_eq!(before, std::fs::read(dir.join(NAME))?);
            assert!(
                receipt
                    .observe_latest(dir, || {
                        record_exit(dir, &a, 12, Some(0))?;
                        scan()
                    })
                    .is_err()
            );
            assert!(
                receipt
                    .observe_latest(dir, || panic!("stale selection"))
                    .is_err()
            );
        }
        Ok(())
    }
    #[test]
    fn late_observation_preserves_original_result() -> io::Result<()> {
        for platform in ["windows", "macos"] {
            let tmp = tempfile::tempdir()?;
            let dir = tmp.path();
            let (a, mut inv) = fixture(platform);
            record_exit(dir, &a, 10, Some(0))?;
            let copy = inv.instances.pop().unwrap();
            reconcile_with(dir, &inv, 11, platform, |_, _| panic!())?;
            let before = std::fs::read(dir.join(NAME))?;
            let rows = history(dir)?;
            let row = &rows[0];
            assert_eq!(row.verification_issue, Some(VerificationIssue::NotDetected));
            inv.instances.push(copy);
            let result = row.observe_with(&inv, platform, |_, _| Some(true));
            assert!(result.matches_receipt);
            assert_eq!(result.original_state, State::Unknown);
            assert!(!serde_json::to_string(&result)?.contains("location"));
            assert_eq!(
                row.observe_with(&inv, platform, |_, _| None).issue,
                Some(VerificationIssue::BinaryUnverified)
            );
            inv.unreadable = 1;
            assert_eq!(
                row.observe_with(&inv, platform, |_, _| panic!()).issue,
                Some(VerificationIssue::IncompleteInventory)
            );
            assert_eq!(
                row.observe_with(&inv, "other", |_, _| panic!()).issue,
                Some(VerificationIssue::DifferentPlatform)
            );
            assert_eq!(std::fs::read(dir.join(NAME))?, before);
        }
        Ok(())
    }
    #[test]
    fn interrupted_attempt_never_confirms() -> io::Result<()> {
        let tmp = tempfile::tempdir()?;
        let d = tmp.path();
        let (a, inv) = fixture("windows");
        record_exit(d, &a, 12, Some(0))?;
        let old = begin_attempt(d, &a)?;
        let at = history(d)?[1].started().unwrap();
        reconcile_with(d, &inv, at + 1, "windows", |_, _| Some(true))?;
        let rows = history(d)?;
        assert_eq!(
            rows[0].verification_issue,
            Some(VerificationIssue::Superseded)
        );
        assert_eq!(rows[1].state, State::Unknown);
        assert!(rows[1].description().contains("Completion unknown"));
        assert!(append(d, &a, 0, None, Some(old.started_ns)).is_err());
        let next = begin_attempt(d, &a)?;
        assert!(old.finish(at + 2, Some(0)).is_err());
        next.finish(at + 2, Some(1))?;
        assert_eq!(history(d)?[2].state, State::Failed);
        begin_attempt(d, &a)?.finish(at + 3, Some(0))?;
        assert_eq!(history(d)?[3].state, State::Pending);
        Ok(())
    }
    #[test]
    fn immediate_check_only_confirms_exact_success() -> io::Result<()> {
        let tmp = tempfile::tempdir()?;
        let dir = tmp.path();
        let (a, mut inv) = fixture("windows");
        let other: Artifact = serde_json::from_str(include_str!(
            "../../catalog/installers/windows/x64/microsoft.visualstudiocode.json"
        ))?;
        record_exit(dir, &other, 8, Some(0))?;
        record_exit(dir, &a, 10, Some(0))?;
        let check = |inv: &Inventory, finished, now| {
            confirm_attempt(dir, &a, finished, now, inv, |_, _| Some(true))
        };
        assert!(!check(&inv, 10, 10)?);
        assert!(!check(&inv, 9, 11)?);
        inv.unreadable = 1;
        assert!(!check(&inv, 10, 11)?);
        inv.unreadable = 0;
        assert!(!confirm_attempt(dir, &a, 10, 11, &inv, |_, _| None)?);
        let mut changed = a.clone();
        changed.sha256 = "1".repeat(64);
        assert!(!confirm_attempt(dir, &changed, 10, 11, &inv, |_, _| Some(
            true
        ))?);
        assert!(history(dir)?.iter().all(|r| r.state == State::Pending));
        assert!(check(&inv, 10, 12)?);
        assert!(!check(&inv, 10, 13)?);
        let rows = history(dir)?;
        assert_eq!(rows[0].state, State::Pending);
        assert_eq!(rows[1].state, State::Verified);
        assert_eq!(rows[1].checked, Some(12));
        for code in [3010, 1641, 1603] {
            record_exit(dir, &a, 14, Some(code))?;
            assert!(!check(&inv, 14, 15)?);
        }
        Ok(())
    }
    #[test]
    fn windows_code_receipt_requires_matching_user_setup() {
        let a: Artifact = serde_json::from_str(include_str!(
            "../../catalog/installers/windows/x64/microsoft.visualstudiocode.json"
        ))
        .unwrap();
        let (_, mut inv) = fixture("windows");
        let item = &mut inv.instances[0];
        item.id = Some("microsoft.visualstudiocode");
        item.name = "Microsoft Visual Studio Code (User)".into();
        item.publisher = Some("Microsoft Corporation".into());
        item.identity = "{771FD6B0-FA20-440A-A002-3B3BAC16DC50}_is1".into();
        item.version = Some(a.version.clone());
        assert!(!observed(&a, &inv, |_, _| Some(true)));
        inv.instances[0].scope = "user";
        let matching = |i: &Instance, artifact: &Artifact| {
            Some(
                super::super::code_user_status(i, &artifact.architecture, || {
                    Some((a.version.clone(), "x64"))
                }) == "verify_only",
            )
        };
        assert!(observed(&a, &inv, matching));
        assert!(!observed(&a, &inv, |_, _| None));
        inv.instances[0].identity.clear();
        assert!(!observed(&a, &inv, matching));
    }
    #[test]
    fn code_receipt_requires_a_single_user_copy() {
        let a: Artifact = serde_json::from_str(include_str!(
            "../../catalog/installers/macos/x64/microsoft.visualstudiocode.json"
        ))
        .unwrap();
        let (_, mut inv) = fixture("macos");
        let item = &mut inv.instances[0];
        item.name = "Visual Studio Code".into();
        item.id = Some("microsoft.visualstudiocode");
        item.version = Some(a.version.clone());
        assert!(!observed(&a, &inv, |_, _| Some(true)));
        inv.instances[0].scope = "user";
        assert!(observed(&a, &inv, |_, _| Some(true)));
        assert!(!observed(&a, &inv, |_, _| None));
        inv.instances[0].version = Some("1.0".into());
        assert!(!observed(&a, &inv, |_, _| Some(true)));
    }
    #[test]
    fn installer_failure_guidance_is_format_specific() -> io::Result<()> {
        let (mut a, _) = fixture("windows");
        let tmp = tempfile::tempdir()?;
        for (code, hint) in [
            (1602, "cancelled"),
            (1603, "fatal"),
            (1618, "running"),
            (1625, "policy"),
            (1633, "platform"),
            (1638, "Another version"),
            (42, "publisher"),
        ] {
            record_exit(tmp.path(), &a, code as u64 + 10, Some(code))?;
            let rows = history(tmp.path())?;
            let row = rows.last().unwrap();
            assert_eq!(row.state, State::Failed);
            assert!(row.description().contains(hint));
            assert!(row.description().contains(&format!("exit {code} ")));
        }
        for code in [None, Some(0), Some(3010), Some(1641)] {
            assert_eq!(failure_guidance(&a, code), None);
        }
        a.format = "exe".into();
        assert!(
            !failure_guidance(&a, Some(1618))
                .unwrap()
                .contains("running")
        );
        let (mac, _) = fixture("macos");
        assert!(
            !failure_guidance(&mac, Some(1625))
                .unwrap()
                .contains("policy")
        );
        Ok(())
    }
    #[test]
    fn restart_report_survives_verification() -> io::Result<()> {
        for (code, expected) in [(3010, Restart::Required), (1641, Restart::Initiated)] {
            let (a, inv) = fixture("windows");
            let tmp = tempfile::tempdir()?;
            record_exit(tmp.path(), &a, 10, Some(code))?;
            let rows = history(tmp.path())?;
            assert_eq!(rows[0].restart_report(), Some(expected));
            assert_eq!(rows[0].state, State::Pending);
            reconcile_with(tmp.path(), &inv, 11, "windows", |_, _| Some(true))?;
            let rows = history(tmp.path())?;
            assert_eq!(rows[0].state, State::Verified);
            assert!(rows[0].description().contains(expected.label()));
            let (mac, _) = fixture("macos");
            assert_eq!(restart(&mac, Some(code)), None);
            assert_eq!(initial(&mac, Some(code)), State::Failed);
            assert_eq!(restart(&a, Some(0)), None);
        }
        Ok(())
    }
    #[test]
    fn only_later_complete_scans_verify() -> io::Result<()> {
        for platform in ["windows", "macos"] {
            let tmp = tempfile::tempdir()?;
            let dir = tmp.path();
            let (a, mut inv) = fixture(platform);
            record_exit(dir, &a, 10, Some(0))?;
            reconcile_with(dir, &inv, 10, platform, |_, _| panic!())?;
            inv.unreadable = 1;
            reconcile_with(dir, &inv, 11, platform, |_, _| panic!())?;
            assert_eq!(history(dir)?[0].state, State::Pending);
            inv.unreadable = 0;
            reconcile_with(dir, &inv, 12, platform, |_, _| Some(true))?;
            let rows = history(dir)?;
            assert_eq!(rows[0].state, State::Verified);
            assert_eq!(rows[0].checked, Some(12));
            record_exit(dir, &a, 13, Some(0))?;
            record_exit(dir, &a, 14, Some(1603))?;
            record_exit(dir, &a, 15, None)?;
            reconcile_with(dir, &inv, 16, platform, |_, _| panic!())?;
            let states: Vec<_> = history(dir)?.iter().map(|r| r.state).collect();
            assert_eq!(
                states,
                [
                    State::Verified,
                    State::Unknown,
                    State::Failed,
                    State::Unknown
                ]
            );
        }
        Ok(())
    }
    #[test]
    fn diagnostics_do_not_promote_or_expose_ambiguous_receipts() -> io::Result<()> {
        use VerificationIssue::*;
        let (a, mut inv) = fixture("windows");
        let check = |inv: &Inventory| verify_copy(&a, inv, |_, _| Some(true));
        assert_eq!(verify_copy(&a, &inv, |_, _| None), Err(BinaryUnverified));
        inv.instances[0].source = "registry32";
        assert_eq!(check(&inv), Err(UnexpectedRegistration));
        inv.instances[0].source = "registry64";
        inv.instances[0].scope = "user";
        assert_eq!(check(&inv), Err(DifferentScope));
        inv.instances[0].scope = "machine";
        inv.instances[0].version = None;
        assert_eq!(check(&inv), Err(VersionMissing));
        inv.instances[0].version = Some("161.0".into());
        assert_eq!(check(&inv), Err(DifferentVersion));
        inv.instances.clear();
        assert_eq!(check(&inv), Err(NotDetected));
        let (_, mut inv) = fixture("windows");
        inv.instances.push(fixture("windows").1.instances.remove(0));
        inv.instances[1].location = Some("private-location".into());
        assert_eq!(check(&inv), Err(MultipleCopies));
        let tmp = tempfile::tempdir()?;
        let dir = tmp.path();
        record_exit(dir, &a, 1, Some(0))?;
        inv.unreadable = 1;
        reconcile_with(dir, &inv, 2, "windows", |_, _| panic!())?;
        let pending = history(dir)?.remove(0);
        assert_eq!(pending.state, State::Pending);
        assert!(pending.verification_issue.is_none());
        inv.unreadable = 0;
        reconcile_with(dir, &inv, 3, "windows", |_, _| panic!())?;
        let mut row = history(dir)?.remove(0);
        assert_eq!(row.verification_issue, Some(MultipleCopies));
        assert_eq!(row.state, State::Unknown);
        assert!(row.description().contains("Several copies"));
        assert!(!std::fs::read_to_string(dir.join(NAME))?.contains("private-location"));
        row.state = State::Verified;
        assert!(!row.valid());
        row.state = State::Unknown;
        row.verification_issue = None;
        let legacy = serde_json::to_vec(&[row])?;
        std::fs::write(dir.join(NAME), legacy)?;
        assert!(history(dir)?[0].verification_issue.is_none());
        Ok(())
    }
    #[test]
    fn ambiguous_evidence_never_confirms() -> io::Result<()> {
        let (a, mut inv) = fixture("windows");
        let good = |_: &Instance, _: &Artifact| Some(true);
        assert!(!observed(&a, &inv, |_, _| None));
        inv.instances[0].scope = "user";
        assert!(!observed(&a, &inv, good));
        inv.instances[0].scope = "machine";
        inv.instances[0].version = Some("163.0".into());
        assert!(!observed(&a, &inv, good));
        inv.instances[0].version = Some(a.version.clone());
        inv.instances.push(fixture("windows").1.instances.remove(0));
        assert!(!observed(&a, &inv, good));
        inv.instances[1].id = None;
        inv.instances[1].name = "Firefox ESR".into();
        let tmp = tempfile::tempdir()?;
        record_exit(tmp.path(), &a, 10, Some(3010))?;
        assert_eq!(history(tmp.path())?[0].state, State::Pending);
        reconcile_with(tmp.path(), &inv, 11, "windows", good)?;
        assert_eq!(history(tmp.path())?[0].state, State::Unknown);
        std::fs::write(tmp.path().join(NAME), b"bad")?;
        assert!(record_exit(tmp.path(), &a, 12, Some(0)).is_err());
        assert_eq!(std::fs::read(tmp.path().join(NAME))?, b"bad");
        Ok(())
    }
}
