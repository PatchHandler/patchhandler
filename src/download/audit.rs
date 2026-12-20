//! Local verification receipts. History never grants permission to resume a transfer.
use super::{Artifact, Failure, Limits, Outcome};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File},
    io::{self, Read, Write},
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

const KEEP: usize = 100;
const MAX: u64 = 1024 * 1024;
fn clock() -> io::Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_secs())
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Approved,
    Interrupted,
    Passed { bytes: u64 },
    Failed(Failure),
}
#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub enum Source {
    Cli,
    Desktop,
    DesktopUpdates,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub source: Source,
    pub event: u64,
    pub timestamp: u64,
    pub completed: Option<u64>,
    pub plan: String,
    pub publisher: bool,
    #[serde(default)]
    pub msi_identity: bool,
    #[serde(default)]
    pub exe_identity: bool,
    #[serde(default)]
    pub bundle_identity: bool,
    pub workers: usize,
    pub bytes_per_second: u64,
    pub artifact: Artifact,
    pub state: State,
}
impl Receipt {
    pub fn summary(&self) -> String {
        let check = if self.msi_identity {
            "SHA-256 + publisher + MSI identity"
        } else if self.exe_identity {
            "SHA-256 + publisher + EXE identity"
        } else if self.bundle_identity {
            "SHA-256 + publisher + app bundle"
        } else if self.publisher {
            "SHA-256 + publisher"
        } else {
            "SHA-256"
        };
        let state = match self.state {
            State::Approved => "Approved, outcome pending".into(),
            State::Interrupted => "Interrupted, outcome unknown".into(),
            State::Passed { bytes } => format!("Passed ({bytes} bytes)"),
            State::Failed(Failure::Stopped) => "Download stopped".into(),
            State::Failed(reason) => format!("Failed | {}", reason.guidance()),
        };
        format!("{check} | {state}")
    }
    fn valid(&self) -> bool {
        self.artifact.valid()
            && (!self.msi_identity
                || (self.publisher
                    && self.artifact.platform == "windows"
                    && self.artifact.id == "mozilla.firefox"
                    && self.artifact.format == "msi"))
            && (!self.exe_identity
                || (self.publisher
                    && self.artifact.platform == "windows"
                    && self.artifact.format == "exe"
                    && self.artifact.id == "microsoft.visualstudiocode"))
            && (!self.bundle_identity
                || (self.publisher
                    && self.artifact.platform == "macos"
                    && matches!(self.artifact.format.as_str(), "dmg" | "zip")))
            && self.event > 0
            && self.plan.len() == 64
            && self.plan.bytes().all(|b| b.is_ascii_hexdigit())
            && (Limits {
                workers: self.workers,
                bytes_per_second: self.bytes_per_second,
            })
            .slots(1)
            .is_ok()
            && match self.state {
                State::Approved | State::Interrupted => self.completed.is_none(),
                State::Passed { bytes } => {
                    self.completed.is_some() && bytes > 0 && bytes <= super::LIMIT
                }
                State::Failed(_) => self.completed.is_some(),
            }
    }
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Journal {
    schema: u8,
    events: Vec<Receipt>,
}
// Older clients reject new enum variants in verification.json. The optional
// index only selects a review screen and never grants permission to download.
const ROUTES: &str = "verification-updates.json";
fn route_key(e: &Receipt) -> (u64, String) {
    (e.event, e.plan.clone())
}
fn routes(dir: &Path) -> Option<Vec<(u64, String)>> {
    let mut bytes = Vec::new();
    File::open(dir.join(ROUTES))
        .ok()?
        .take(16385)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() > 16384 {
        return None;
    }
    let entries: Vec<(u64, String)> = serde_json::from_slice(&bytes).ok()?;
    (entries.len() <= KEEP).then_some(entries)
}
fn persist(dir: &Path, name: &str, bytes: &[u8]) -> io::Result<()> {
    let mut temp = tempfile::NamedTempFile::new_in(dir)?;
    temp.write_all(bytes)?;
    temp.as_file().sync_all()?;
    temp.persist(dir.join(name))?;
    Ok(())
}
impl Journal {
    fn load(dir: &Path) -> io::Result<Self> {
        let file = match File::open(dir.join("verification.json")) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Ok(Self {
                    schema: 1,
                    events: vec![],
                });
            }
            Err(e) => return Err(e),
        };
        let mut bytes = vec![];
        file.take(MAX + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX {
            return Err(io::Error::other("verification history too large"));
        }
        let mut journal: Self = serde_json::from_slice(&bytes)
            .map_err(|_| io::Error::other("invalid verification history"))?;
        if journal.schema != 1
            || journal.events.len() > KEEP
            || journal.events.iter().any(|e| !e.valid())
            || journal.events.windows(2).any(|w| w[0].event >= w[1].event)
        {
            return Err(io::Error::other("invalid verification history"));
        }
        if let Some(index) = routes(dir) {
            for e in &mut journal.events {
                if e.source == Source::Desktop && e.publisher && index.contains(&route_key(e)) {
                    e.source = Source::DesktopUpdates;
                }
            }
        }
        Ok(journal)
    }
    fn save(&self, dir: &Path) -> io::Result<()> {
        let mut compatible = self.clone();
        let mut index = Vec::new();
        for e in &mut compatible.events {
            if e.source == Source::DesktopUpdates {
                index.push(route_key(e));
                e.source = Source::Desktop;
            }
        }
        let bytes = serde_json::to_vec(&compatible)?;
        if bytes.len() as u64 > MAX {
            return Err(io::Error::other("verification history too large"));
        }
        persist(dir, "verification.json", &bytes)?;
        // A missing hint must never prevent recording an outcome.
        if !index.is_empty() || dir.join(ROUTES).exists() {
            let _ = persist(dir, ROUTES, &serde_json::to_vec(&index)?);
        }
        Ok(())
    }
    fn recover(&mut self) -> bool {
        let mut changed = false;
        for e in &mut self.events {
            if e.state == State::Approved {
                e.state = State::Interrupted;
                changed = true;
            }
        }
        changed
    }
}
fn acquire(dir: &Path) -> io::Result<Option<crate::ProfileLock>> {
    fs::create_dir_all(dir)?;
    let f = File::options()
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.join("verification.lock"))?;
    match f.try_lock() {
        Ok(()) => Ok(Some(crate::ProfileLock(f))),
        Err(std::fs::TryLockError::WouldBlock) => Ok(None),
        Err(std::fs::TryLockError::Error(e)) => Err(e),
    }
}
/// Observe persisted outcomes without locking or recovering unfinished work.
pub fn snapshot(dir: &Path) -> io::Result<Vec<Receipt>> {
    Ok(Journal::load(dir)?.events)
}

pub fn history(dir: &Path) -> io::Result<Vec<Receipt>> {
    let lock = acquire(dir)?;
    let mut journal = Journal::load(dir)?;
    if lock.is_some() && journal.recover() {
        journal.save(dir)?
    }
    Ok(journal.events)
}
pub(super) fn record(
    dir: &Path,
    plan: &str,
    source: Source,
    publisher: bool,
    limits: Limits,
    items: &[&Artifact],
    work: impl FnOnce() -> io::Result<Vec<Outcome>>,
) -> io::Result<Vec<Outcome>> {
    limits.slots(items.len())?;
    if items.len() > 32 {
        return Err(io::Error::other("oversized verification batch"));
    }
    let _guard =
        acquire(dir)?.ok_or_else(|| io::Error::other("another verification is in progress"))?;
    let mut journal = Journal::load(dir)?;
    journal.recover();
    let timestamp = clock()?;
    let events = &mut journal.events;
    events.drain(..(events.len() + items.len()).saturating_sub(KEEP));
    let start = events.len();
    for a in items {
        let event = events
            .last()
            .map_or(0, |e| e.event)
            .checked_add(1)
            .ok_or_else(|| io::Error::other("verification history exhausted"))?;
        let entry = Receipt {
            source,
            event,
            timestamp,
            completed: None,
            plan: plan.into(),
            publisher,
            bundle_identity: publisher
                && a.platform == "macos"
                && matches!(a.format.as_str(), "dmg" | "zip"),
            exe_identity: publisher
                && a.platform == "windows"
                && a.format == "exe"
                && a.id == "microsoft.visualstudiocode",
            msi_identity: publisher
                && a.platform == "windows"
                && a.id == "mozilla.firefox"
                && a.format == "msi",
            workers: limits.workers,
            bytes_per_second: limits.bytes_per_second,
            artifact: (*a).clone(),
            state: State::Approved,
        };
        if !entry.valid() {
            return Err(io::Error::other("invalid verification request"));
        }
        events.push(entry);
    }
    journal.save(dir)?;
    let results = work()?;
    let completed = clock()?;
    if results.len() != items.len() {
        return Err(io::Error::other("missing verification result"));
    }
    for (e, out) in journal.events[start..].iter_mut().zip(&results) {
        if e.artifact.id != out.id || e.artifact.version != out.version {
            return Err(io::Error::other("mismatched verification result"));
        }
        e.state = match out.result {
            Ok(bytes) => State::Passed { bytes },
            Err(reason) => State::Failed(reason),
        };
        e.completed = Some(completed);
        if !e.valid() {
            return Err(io::Error::other("invalid verification outcome"));
        }
    }
    journal.save(dir)?;
    Ok(results)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn sample() -> Artifact {
        let mut a = Artifact::expected("mozilla.firefox", "162.0", "windows", "x64").unwrap();
        a.sha256 = "2".repeat(64);
        a
    }
    const LIMITS: Limits = Limits {
        workers: 2,
        bytes_per_second: 4096,
    };
    fn outcome(a: &Artifact, result: Result<u64, Failure>) -> Outcome {
        Outcome {
            id: a.id.clone(),
            version: a.version.clone(),
            result,
        }
    }
    #[test]
    fn code_verification_receipts_match_platform() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let key = "a".repeat(64);
        for (platform, label) in [("windows", "EXE identity"), ("macos", "app bundle")] {
            let a: Artifact = serde_json::from_slice(&std::fs::read(format!(
                "catalog/installers/{platform}/x64/microsoft.visualstudiocode.json"
            ))?)?;
            record(
                dir.path(),
                &key,
                Source::Desktop,
                true,
                LIMITS,
                &[&a],
                || Ok(vec![outcome(&a, Ok(123))]),
            )?;
            let mut r = history(dir.path())?.pop().unwrap();
            assert!(r.summary().contains(label) && !r.summary().contains("MSI"));
            r.publisher = false;
            assert!(!r.valid());
        }
        Ok(())
    }
    #[test]
    fn update_retry_source_survives_history_reload() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let a = sample();
        let sources = [Source::Desktop, Source::DesktopUpdates];
        for source in sources {
            record(
                dir.path(),
                &"a".repeat(64),
                source,
                true,
                LIMITS,
                &[&a],
                || Ok(vec![outcome(&a, Err(Failure::Transport))]),
            )?;
        }
        let saved = history(dir.path())?;
        assert_eq!(saved.iter().map(|r| r.source).collect::<Vec<_>>(), sources);
        assert!(
            saved
                .iter()
                .all(|r| r.publisher && r.state == State::Failed(Failure::Transport))
        );
        let legacy: Journal =
            serde_json::from_slice(&fs::read(dir.path().join("verification.json"))?)?;
        assert!(legacy.events.iter().all(|e| e.source == Source::Desktop));
        for bad in [
            b"invalid".to_vec(),
            vec![0; 16385],
            serde_json::to_vec(&[(2, "b".repeat(64))])?,
        ] {
            fs::write(dir.path().join(ROUTES), bad)?;
            let fallback = history(dir.path())?;
            assert_eq!(fallback.len(), 2);
            assert!(fallback.iter().all(|e| e.source == Source::Desktop));
        }
        Ok(())
    }
    #[test]
    fn pending_exclusion_and_recovery() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let p = dir.path();
        let a = sample();
        let key = "a".repeat(64);
        let run = record(p, &key, Source::Cli, true, LIMITS, &[&a], || {
            assert_eq!(history(p)?[0].state, State::Approved);
            assert!(record(p, &key, Source::Desktop, false, LIMITS, &[&a], || panic!()).is_err());
            Err(io::Error::other("simulated interruption"))
        });
        assert!(run.is_err());
        assert_eq!(history(p)?[0].state, State::Interrupted);
        assert_eq!(history(p)?[0].state, State::Interrupted);
        let mut b = Artifact::expected("videolan.vlc", "3.0.24", "windows", "x64").unwrap();
        b.sha256 = "3".repeat(64);
        record(p, &key, Source::Desktop, false, LIMITS, &[&a, &b], || {
            Ok(vec![
                outcome(&a, Ok(123)),
                outcome(&b, Err(Failure::Redirect)),
            ])
        })?;
        let events = history(p)?;
        assert_eq!(events[1].state, State::Passed { bytes: 123 });
        assert_eq!(events[2].state, State::Failed(Failure::Redirect));
        assert_eq!(events[2].event, 3);
        assert_eq!(events[2].source, Source::Desktop);
        assert!(events[0].publisher && !events[1].publisher);
        assert!(events[0].msi_identity && !events[1].msi_identity);
        let mut old = serde_json::to_value(&events[0])?;
        old.as_object_mut().unwrap().remove("msi_identity");
        let prior: Receipt = serde_json::from_value(old)?;
        assert!(!prior.msi_identity);
        assert!(!prior.summary().contains("MSI"));
        Ok(())
    }
    #[test]
    fn bounded_and_fail_closed() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let p = dir.path();
        let a = sample();
        let key = "a".repeat(64);
        for _ in 0..4 {
            record(p, &key, Source::Desktop, false, LIMITS, &[&a; 32], || {
                Ok((0..32).map(|_| outcome(&a, Ok(1))).collect())
            })?;
        }
        let events = history(p)?;
        assert_eq!(events.len(), 100);
        assert_eq!(events[0].event, 29);
        assert_eq!(events[99].event, 128);
        let path = p.join("verification.json");
        fs::write(&path, b"invalid")?;
        assert!(record(p, &key, Source::Cli, true, LIMITS, &[&a], || panic!()).is_err());
        assert_eq!(fs::read(path)?, b"invalid");
        Ok(())
    }
}
