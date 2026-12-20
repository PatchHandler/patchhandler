//! Approved, non-executing download checks. Never return an installer path.
pub mod audit;
#[cfg(all(target_os = "macos", feature = "code-pilot"))]
pub mod code;
#[cfg(all(windows, target_arch = "x86_64", feature = "code-pilot"))]
pub mod code_windows;
#[cfg(any(
    all(windows, target_arch = "x86_64", any(feature = "firefox-pilot", test)),
    all(target_os = "macos", feature = "firefox-pilot")
))]
pub mod pilot;
pub mod publisher;
use crate::{
    installer::Artifact,
    publication::plan::{Confirmed, Plan},
};
use serde::Serialize;
use std::{
    fs::File,
    io::{self, Read, Seek},
    process::{Command, Stdio},
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
const LIMIT: u64 = 512 * 1024 * 1024;
#[derive(Clone, Copy, Debug, Serialize)]
pub struct Limits {
    pub workers: usize,
    pub bytes_per_second: u64,
}
impl Limits {
    fn slots(self, count: usize) -> io::Result<(usize, u64)> {
        if !(1..=8).contains(&self.workers)
            || count == 0
            || self.bytes_per_second > 0 && self.bytes_per_second < 1024
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "use 1-8 workers and 0 or at least 1024 bytes/s",
            ));
        }
        let slots = self.workers.min(count);
        Ok((slots, self.bytes_per_second / slots as u64))
    }
}
#[derive(Debug, PartialEq, Eq, Serialize, serde::Deserialize, Clone, Copy)]
#[serde(rename_all = "snake_case")]
pub enum Failure {
    Stopped,
    Expired,
    Transport,
    Http,
    Redirect,
    InvalidSource,
    Storage,
    TooLarge,
    DigestMismatch,
    UnsupportedPublisher,
    PublisherRejected,
    VerifierUnavailable,
    PackageMismatch,
    PackageUnreadable,
    MacSystemRequirement,
    AttachFailed,
    DetachFailed,
    Worker,
}
impl Failure {
    pub fn retryable(self) -> bool {
        matches!(
            self,
            Self::Transport | Self::Http | Self::Storage | Self::Worker | Self::VerifierUnavailable
        )
    }
    pub fn guidance(self) -> &'static str {
        match self {
            Self::MacSystemRequirement => {
                "This Mac does not meet the app’s declared system requirements, or they could not be verified. Check the publisher’s compatibility information."
            }
            Self::Stopped => "Download stopped.",
            Self::Transport => "Download interrupted. Check your connection and try again.",
            Self::Http => "The publisher's server did not provide the file. Try again later.",
            Self::Expired => {
                "The review expired or the update information changed. Check for updates and review again."
            }
            Self::Storage => {
                "Could not use temporary storage. Check available space and permissions."
            }
            Self::Worker => {
                "The check stopped unexpectedly. Try again or contact support if it happens again."
            }
            Self::VerifierUnavailable => {
                "The system verification tool was unavailable. Check your system and try again."
            }
            Self::Redirect => {
                "The download moved to another address. Check for updates before continuing."
            }
            Self::TooLarge => {
                "The file exceeded the download limit. Check the publisher's release information."
            }
            Self::DigestMismatch => {
                "The file did not match the expected checksum. Do not install it. Report this to support."
            }
            Self::PublisherRejected => {
                "The publisher signature could not be trusted. Do not install this file."
            }
            Self::PackageMismatch => {
                "The package did not match the expected app or version. Do not install this file."
            }
            Self::PackageUnreadable => {
                "The package could not be inspected. Check for updates before continuing."
            }
            Self::InvalidSource => {
                "The download source could not be verified. Check for updates before continuing."
            }
            Self::UnsupportedPublisher => {
                "Publisher verification is unavailable for this app. Check the publisher's website."
            }
            Self::AttachFailed => {
                "The disk image could not be opened. Check the disk image and available space."
            }
            Self::DetachFailed => {
                "The disk image may still be mounted. Eject it in Finder before continuing."
            }
        }
    }
}
#[derive(Debug, Serialize)]
pub struct Outcome {
    pub id: String,
    pub version: String,
    pub result: Result<u64, Failure>,
}
fn status(code: &[u8]) -> Result<(), Failure> {
    match code {
        b"200" => Ok(()),
        [b'3', _, _] => Err(Failure::Redirect),
        _ => Err(Failure::Http),
    }
}
// curl interprets a zero timeout as unlimited. Round down and refuse to
// start if less than one whole second remains after any planned delay.
fn transfer_budget(expires: u64, elapsed: Duration, delay: Duration) -> Result<u64, Failure> {
    let left = Duration::from_secs(expires)
        .saturating_sub(elapsed)
        .saturating_sub(delay)
        .as_secs();
    if left == 0 {
        Err(Failure::Expired)
    } else {
        Ok(left.min(600))
    }
}
fn remaining(expires: u64, delay: Duration) -> Result<u64, Failure> {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Failure::Expired)?;
    transfer_budget(expires, elapsed, delay)
}
// The reader can block on a silent network connection. Keep the child handle
// on a separate thread so Stop can interrupt that read without polling the pipe.
fn drain_transfer(
    mut child: std::process::Child,
    file: &mut File,
    stop: Option<&QueueStop>,
) -> Result<(u64, std::process::Output), Failure> {
    let mut stream = child.stdout.take().expect("piped transfer").take(LIMIT + 1);
    let (written, stopped) = if let Some(stop) = stop {
        thread::scope(|scope| {
            let (done, rx) = std::sync::mpsc::channel::<()>();
            let handle = &mut child;
            let watcher = scope.spawn(move || {
                loop {
                    if stop.requested() {
                        let _ = handle.kill();
                        return true;
                    }
                    if !matches!(
                        rx.recv_timeout(Duration::from_millis(75)),
                        Err(std::sync::mpsc::RecvTimeoutError::Timeout)
                    ) {
                        return false;
                    }
                }
            });
            let written = io::copy(&mut stream, file);
            drop(done);
            (written, watcher.join().expect("transfer watcher"))
        })
    } else {
        (io::copy(&mut stream, file), false)
    };
    drop(stream);
    if !matches!(written,Ok(n) if n<=LIMIT) {
        let _ = child.kill();
    }
    let out = child.wait_with_output().map_err(|_| Failure::Transport)?;
    if stopped || stop.is_some_and(QueueStop::requested) {
        return Err(Failure::Stopped);
    }
    Ok((written.map_err(|_| Failure::Storage)?, out))
}
fn transfer(
    a: &Artifact,
    rate: u64,
    file: &mut File,
    expires: u64,
    stop: Option<&QueueStop>,
) -> Result<(), Failure> {
    if stop.is_some_and(QueueStop::requested) {
        return Err(Failure::Stopped);
    }
    let seconds = remaining(expires, Duration::ZERO)?;
    #[cfg(windows)]
    let curl = std::path::PathBuf::from(std::env::var_os("SystemRoot").ok_or(Failure::Transport)?)
        .join("System32/curl.exe");
    #[cfg(not(windows))]
    let curl = "/usr/bin/curl";
    let mut cmd = Command::new(curl);
    cmd.args([
        "-q",
        "-s",
        "--proto",
        "=https",
        "--max-redirs",
        "0",
        "--connect-timeout",
        &seconds.min(12).to_string(),
        "--max-time",
        &seconds.to_string(),
        "--max-filesize",
        &LIMIT.to_string(),
        "-A",
        "PatchHandler/0.1",
        "-w",
        "%{stderr}%{response_code}",
    ]);
    if rate > 0 {
        cmd.args(["--limit-rate", &rate.to_string()]);
    }
    let child = cmd
        .arg(&a.url)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|_| Failure::Transport)?;
    let (written, out) = drain_transfer(child, file, stop)?;
    if written > LIMIT || out.status.code() == Some(63) {
        return Err(Failure::TooLarge);
    }
    fresh(expires)?;
    if !out.status.success() {
        return Err(Failure::Transport);
    }
    status(&out.stderr)
}
/// Own the anonymous temporary file until the ordered consumer finishes.
/// No installer path or approval is exposed to callers.
struct Staged {
    file: File,
    bytes: u64,
}
fn stage(
    a: &Artifact,
    rate: u64,
    expires: u64,
    fetch: &impl Fn(&Artifact, u64, &mut File) -> Result<(), Failure>,
    wait: impl Fn(Duration) -> Result<(), Failure>,
) -> Result<Staged, Failure> {
    if !a.valid() {
        return Err(Failure::InvalidSource);
    }
    for attempt in 0..3 {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Failure::Expired)?
            .as_secs();
        if now >= expires {
            return Err(Failure::Expired);
        }
        let mut file = tempfile::tempfile().map_err(|_| Failure::Storage)?;
        match fetch(a, rate, &mut file) {
            Err(Failure::Transport) if attempt < 2 => {
                drop(file);
                let delay = Duration::from_secs(1 << attempt);
                remaining(expires, delay)?;
                wait(delay)?;
                continue;
            }
            Err(e) => return Err(e),
            Ok(()) => {}
        }
        file.rewind().map_err(|_| Failure::Storage)?;
        let bytes = a.verify_stream(&mut file, LIMIT).map_err(|e| {
            if e.kind() == io::ErrorKind::InvalidData {
                Failure::DigestMismatch
            } else {
                Failure::Storage
            }
        })?;
        fresh(expires)?;
        return Ok(Staged { file, bytes });
    }
    Err(Failure::Transport)
}
fn fresh(expires: u64) -> Result<(), Failure> {
    let time = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Failure::Expired)?
        .as_secs();
    if time >= expires {
        Err(Failure::Expired)
    } else {
        Ok(())
    }
}
#[cfg(windows)]
fn lock_stage(path: &std::path::Path, directory: bool) -> Result<File, Failure> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use windows::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_SHARE_READ,
    };
    let mut options = File::options();
    let mut flags = FILE_FLAG_OPEN_REPARSE_POINT.0;
    if directory {
        flags |= FILE_FLAG_BACKUP_SEMANTICS.0;
    }
    let guard = options
        .read(true)
        .share_mode(FILE_SHARE_READ.0)
        .custom_flags(flags)
        .open(path)
        .map_err(|_| Failure::Storage)?;
    let meta = guard.metadata().map_err(|_| Failure::Storage)?;
    if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0
        || if directory {
            !meta.is_dir()
        } else {
            !meta.is_file()
        }
    {
        return Err(Failure::Storage);
    }
    Ok(guard)
}

fn inspect(
    a: &Artifact,
    file: &mut File,
    check: impl FnOnce(&Artifact, &std::path::Path) -> Result<(), Failure>,
) -> Result<(), Failure> {
    let storage = |_: io::Error| Failure::Storage;
    let mut builder = tempfile::Builder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(std::fs::Permissions::from_mode(0o700));
    }
    let dir = builder.prefix("patchhandler-").tempdir().map_err(storage)?;
    // Publisher checks and the pilot reopen by name. Hold both handles until they return.
    #[cfg(windows)]
    let directory_guard = lock_stage(dir.path(), true)?;
    let path = dir.path().join(match a.format.as_str() {
        "exe" if a.id == "microsoft.visualstudiocode" => "package.exe",
        "msi" => "package.msi",
        "dmg" => "package.dmg",
        "zip" if a.id == "microsoft.visualstudiocode" => "package.zip",
        _ => return Err(Failure::UnsupportedPublisher),
    });
    file.rewind().map_err(storage)?;
    let mut copy = File::create_new(&path).map_err(storage)?;
    io::copy(file, &mut copy).map_err(storage)?;
    drop(copy);
    #[cfg(windows)]
    let guard = lock_stage(&path, false)?;
    #[cfg(not(windows))]
    let guard = File::open(&path).map_err(storage)?;
    a.verify_stream(&guard, LIMIT)
        .map_err(|_| Failure::DigestMismatch)?;
    let result = check(a, &path);
    drop(guard);
    #[cfg(windows)]
    drop(directory_guard);
    dir.close().map_err(storage)?;
    result
}
fn finish_stage(
    artifact: &Artifact,
    mut staged: Staged,
    signatures: bool,
    current: impl Fn() -> Result<(), Failure>,
    check: impl FnOnce(&Artifact, &std::path::Path) -> Result<(), Failure>,
) -> Result<u64, Failure> {
    current()?;
    if signatures {
        inspect(artifact, &mut staged.file, |a, path| {
            current()?;
            check(a, path)
        })?;
    }
    current()?;
    Ok(staged.bytes)
}

/// Stages of one verification request, indexed by the approved item order.
/// No paths, package bytes or confirmation material are sent to observers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Progress {
    Downloading,
    WaitingForCheck,
    Checking,
    Verified,
    Stopped,
    Failed,
}

/// A one-way stop request scoped to a single verification batch.
#[derive(Default, Clone)]
pub struct QueueStop(std::sync::Arc<std::sync::atomic::AtomicBool>);

impl QueueStop {
    fn wait_for_retry(&self, mut delay: Duration, sleep: impl Fn(Duration)) -> Result<(), Failure> {
        loop {
            if self.requested() {
                return Err(Failure::Stopped);
            }
            if delay.is_zero() {
                return Ok(());
            }
            let slice = delay.min(Duration::from_millis(75));
            sleep(slice);
            delay -= slice;
        }
    }

    pub fn request(&self) {
        self.0.store(true, std::sync::atomic::Ordering::Release);
    }
    pub fn requested(&self) -> bool {
        self.0.load(std::sync::atomic::Ordering::Acquire)
    }
}

fn queue<T: Send>(
    stop: &QueueStop,
    items: &[&Artifact],
    limits: Limits,
    work: impl Fn(&Artifact, u64) -> Result<T, Failure> + Sync,
    finish: impl Fn(&Artifact, T) -> Result<u64, Failure> + Sync,
    notify: impl Fn(usize, Progress) + Sync,
) -> io::Result<Vec<Outcome>> {
    let (slots, rate) = limits.slots(items.len())?;
    let mut outcomes = Vec::with_capacity(items.len());
    let work = &work;
    let notify = &notify;
    let finish = &finish;
    thread::scope(|scope| {
        let spawn = |index: usize| {
            let artifact = items[index];
            scope.spawn(move || {
                if stop.requested() {
                    return Err(Failure::Stopped);
                }
                notify(index, Progress::Downloading);
                let staged = work(artifact, rate)?;
                notify(index, Progress::WaitingForCheck);
                Ok(staged)
            })
        };
        // A slot accounts for both transfer and staged file lifetime. Refill only
        // after the ordered inspector has released that file, even on failure.
        let mut tasks = (0..slots)
            .map(spawn)
            .collect::<std::collections::VecDeque<_>>();
        for (index, &a) in items.iter().enumerate() {
            let task = tasks.pop_front().expect("one queued task per active slot");
            let result = task
                .join()
                .unwrap_or(Err(Failure::Worker))
                .and_then(|package| {
                    scope
                        .spawn(move || {
                            notify(index, Progress::Checking);
                            finish(a, package)
                        })
                        .join()
                        .unwrap_or(Err(Failure::Worker))
                });
            notify(
                index,
                if result.is_ok() {
                    Progress::Verified
                } else if result == Err(Failure::Stopped) {
                    Progress::Stopped
                } else {
                    Progress::Failed
                },
            );
            outcomes.push(Outcome {
                id: a.id.clone(),
                version: a.version.clone(),
                result,
            });
            if index + slots < items.len() {
                tasks.push_back(spawn(index + slots));
            }
        }
    });
    Ok(outcomes)
}
#[derive(Serialize, Clone, Debug)]
pub struct Skipped {
    pub id: String,
    pub name: String,
    pub version: String,
    pub reason: &'static str,
}

// Reproduced on Apple silicon. See docs/MACOS_PUBLISHER_VALIDATION.md.
// Match bytes, never a product or version alone. A new digest gets a fresh check.
pub(crate) const UNSIGNED_IMAGE: &str = "This disk image lacks the required outer signature. Use the app’s built-in updater or check its publisher’s website.";
/// A known outer-signature failure for these exact bytes. Absence of a
/// finding is not proof of trust. The native publisher check is still required.
pub fn unsigned_image(a: &Artifact) -> Option<&'static str> {
    if a.platform == "macos"
        && a.format == "dmg"
        && matches!(
            a.sha256.as_str(),
            "f992f44077efb801d011b7930d8767683281653d1b7ca8c17c0e8251c2b65835"
                | "64a89d93cdd30b0e97131743e246373db82d6826ea882d265d46d74b136da2b7"
        )
    {
        Some(UNSIGNED_IMAGE)
    } else {
        None
    }
}

pub fn desktop_skip_reason(item: &crate::publication::plan::Selection) -> Option<&'static str> {
    item.artifact
        .as_ref()
        .and_then(unsigned_image)
        .or_else(|| skip_reason(item, true))
}

pub fn skip_reason(
    item: &crate::publication::plan::Selection,
    signatures: bool,
) -> Option<&'static str> {
    match &item.artifact {
        None if item.status == "blocked_affected" => {
            Some("This release matches a published affected range.")
        }
        None => Some("No verified download for this platform."),
        Some(a) if signatures && publisher::expected(a).is_err() => {
            Some("Publisher verification is unavailable on this device.")
        }
        _ => None,
    }
}

/// One immutable request for temporary verification. No installation capability.
#[derive(Serialize)]
pub struct Review {
    plan: Plan,
    skipped: Vec<Skipped>,
    limits: Limits,
    signatures: bool,
    source: audit::Source,
}
impl Review {
    pub fn batch(
        mut plan: Plan,
        limits: Limits,
        signatures: bool,
        source: audit::Source,
    ) -> io::Result<Self> {
        let mut skipped = vec![];
        plan.retain_for_verification(|item| {
            let reason = match source {
                audit::Source::Cli => skip_reason(item, signatures),
                _ => desktop_skip_reason(item),
            };
            if let Some(reason) = reason {
                skipped.push(Skipped {
                    id: item.id.clone(),
                    name: item.name.clone(),
                    version: item.version.clone(),
                    reason,
                });
                false
            } else {
                true
            }
        });
        if plan.items().is_empty() {
            if let Some(first) = skipped.first()
                && skipped.iter().all(|s| s.reason == first.reason)
            {
                return Err(io::Error::other(first.reason));
            }
            return Err(io::Error::other("No selected downloads can be verified."));
        }
        let mut request = Self::new(plan, limits, signatures, source)?;
        request.skipped = skipped;
        Ok(request)
    }
    pub fn review_seconds(&self, now: u64) -> u64 {
        self.plan.review_seconds(now)
    }
    pub fn source(&self) -> audit::Source {
        self.source
    }
    pub fn skipped(&self) -> &[Skipped] {
        &self.skipped
    }
    pub fn items(&self) -> &[crate::publication::plan::Selection] {
        self.plan.items()
    }
    pub fn new(
        plan: Plan,
        limits: Limits,
        signatures: bool,
        source: audit::Source,
    ) -> io::Result<Self> {
        limits.slots(plan.items().len())?;
        if source != audit::Source::Cli && !signatures {
            return Err(io::Error::other("desktop requires publisher checks"));
        }
        for item in plan.items() {
            let a = item
                .artifact
                .as_ref()
                .ok_or_else(|| io::Error::other("unsupported installer"))?;
            if signatures {
                publisher::expected(a)
                    .map_err(|_| io::Error::other("no reviewed native signer"))?;
            }
        }
        Ok(Self {
            plan,
            skipped: vec![],
            limits,
            signatures,
            source,
        })
    }
    pub fn fingerprint(&self) -> io::Result<String> {
        use ring::digest::{SHA256, digest};
        Ok(
            digest(&SHA256, &serde_json::to_vec(&("verify-only-v1", self))?)
                .as_ref()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect(),
        )
    }
    fn approve(self, reviewed: &str, now: u64, dir: &std::path::Path) -> io::Result<Confirmed> {
        if self.fingerprint()? != reviewed {
            return Err(io::Error::other("verification choices changed"));
        }
        let key = self
            .plan
            .fingerprint()
            .map_err(|_| io::Error::other("cannot validate review"))?;
        let approval = self
            .plan
            .confirm(&key, now)
            .map_err(|e| io::Error::other(e.to_string()))?;
        approval
            .ensure_current(dir)
            .map_err(|_| io::Error::other("catalog changed or unavailable, review again"))?;
        Ok(approval)
    }
    pub fn verify(self, dir: &std::path::Path, reviewed: &str) -> io::Result<Vec<Outcome>> {
        self.verify_with_progress(dir, reviewed, |_, _| {})
    }
    pub fn verify_with_progress(
        self,
        dir: &std::path::Path,
        reviewed: &str,
        notify: impl Fn(usize, Progress) + Sync,
    ) -> io::Result<Vec<Outcome>> {
        self.verify_with_stop(dir, reviewed, &QueueStop::default(), notify)
    }
    pub fn verify_with_stop(
        self,
        dir: &std::path::Path,
        reviewed: &str,
        stop: &QueueStop,
        notify: impl Fn(usize, Progress) + Sync,
    ) -> io::Result<Vec<Outcome>> {
        let _activity = crate::schedule::guard(dir)?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(io::Error::other)?
            .as_secs();
        let (limits, signatures, source) = (self.limits, self.signatures, self.source);
        let approval = self.approve(reviewed, now, dir)?;
        let artifacts = approval
            .items()
            .iter()
            .map(|i| {
                i.artifact
                    .as_ref()
                    .ok_or_else(|| io::Error::other("unsupported selection"))
            })
            .collect::<io::Result<Vec<_>>>()?;
        fresh(approval.expires()).map_err(|_| io::Error::other("expired approval"))?;
        audit::record(
            dir,
            reviewed,
            source,
            signatures,
            limits,
            &artifacts,
            || {
                let current = || {
                    fresh(approval.expires())?;
                    approval.ensure_current(dir).map_err(|_| Failure::Expired)
                };
                queue(
                    stop,
                    &artifacts,
                    limits,
                    |a, rate| {
                        if signatures {
                            publisher::expected(a)?;
                        }
                        stage(
                            a,
                            rate,
                            approval.expires(),
                            &|a, rate, file| {
                                current()?;
                                transfer(a, rate, file, approval.expires(), Some(stop))
                            },
                            |delay| stop.wait_for_retry(delay, thread::sleep),
                        )
                    },
                    |a, staged| finish_stage(a, staged, signatures, current, publisher::check),
                    notify,
                )
            },
        )
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        cell::Cell,
        io::Write,
        sync::atomic::{AtomicUsize, Ordering::SeqCst},
    };
    fn sample() -> Artifact {
        let mut a = Artifact::expected("videolan.vlc", "3.0.24", "windows", "x64").unwrap();
        a.sha256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad".into();
        a
    }
    #[test]
    fn unsigned_images_only_match_observed_bytes() {
        for (id, arch, digest) in [
            (
                "mozilla.firefox",
                "arm64",
                "f992f44077efb801d011b7930d8767683281653d1b7ca8c17c0e8251c2b65835",
            ),
            (
                "mozilla.firefox",
                "x64",
                "f992f44077efb801d011b7930d8767683281653d1b7ca8c17c0e8251c2b65835",
            ),
            (
                "videolan.vlc",
                "arm64",
                "64a89d93cdd30b0e97131743e246373db82d6826ea882d265d46d74b136da2b7",
            ),
        ] {
            let mut a = Artifact::expected(
                id,
                if id == "mozilla.firefox" {
                    "162.0.1"
                } else {
                    "3.0.24"
                },
                "macos",
                arch,
            )
            .unwrap();
            a.sha256 = digest.into();
            assert!(unsigned_image(&a).unwrap().contains("outer signature"));
            a.sha256 = "ab".repeat(32);
            assert!(unsigned_image(&a).is_none());
        }
    }

    #[test]
    fn desktop_explains_unsigned_mac_image_before_transfer() {
        let dir = tempfile::tempdir().unwrap();
        let issued =
            serde_json::from_str::<serde_json::Value>(include_str!("../catalog/publication.json"))
                .unwrap()["issued"]
                .as_u64()
                .unwrap();
        for arch in ["arm64", "x64"] {
            let plan = crate::publication::plan::preview(
                std::path::Path::new("catalog"),
                dir.path(),
                "macos",
                arch,
                &["mozilla.firefox".into()],
                issued,
            )
            .unwrap();
            let item = &plan.items()[0];
            if item.version != "162.0.1" {
                continue;
            }
            assert!(skip_reason(item, false).is_none());
            assert!(
                desktop_skip_reason(item)
                    .unwrap()
                    .contains("outer signature")
            );
            let limits = Limits {
                workers: 1,
                bytes_per_second: 0,
            };
            for source in [audit::Source::Desktop, audit::Source::DesktopUpdates] {
                let err = Review::batch(plan.clone(), limits, true, source)
                    .err()
                    .unwrap();
                assert!(err.to_string().contains("outer signature"));
            }
            assert!(Review::batch(plan, limits, false, audit::Source::Cli).is_ok());
        }
    }

    #[test]
    fn approval_scope() {
        use crate::publication::plan::preview;
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path();
        let issued =
            serde_json::from_str::<serde_json::Value>(include_str!("../catalog/publication.json"))
                .unwrap()["issued"]
                .as_u64()
                .unwrap();
        let platform = if cfg!(target_os = "macos") {
            "macos"
        } else {
            "windows"
        };
        let plan = || {
            preview(
                std::path::Path::new("catalog"),
                cache,
                platform,
                "x64",
                &["mozilla.firefox".into()],
                issued,
            )
            .unwrap()
        };
        let limits = Limits {
            workers: 1,
            bytes_per_second: 0,
        };
        let mixed = |ids: &[&str]| {
            preview(
                std::path::Path::new("catalog"),
                cache,
                platform,
                "x64",
                &ids.iter().map(|id| id.to_string()).collect::<Vec<_>>(),
                issued,
            )
            .unwrap()
        };
        let batch = |ids: &[&str]| Review::batch(mixed(ids), limits, false, audit::Source::Cli);
        assert!(batch(&["google.chrome"]).is_err());
        let items = ["google.chrome", "mozilla.firefox", "microsoft.edge"];
        assert!(Review::new(mixed(&items), limits, false, audit::Source::Cli).is_err());
        let request = batch(&items).unwrap();
        assert_eq!(request.skipped().len(), 2);
        assert_eq!(request.skipped()[0].id, "google.chrome");
        assert_eq!(request.skipped()[1].id, "microsoft.edge");
        assert_eq!(request.items().len(), 1);
        let key = request.fingerprint().unwrap();
        assert!(
            batch(&["mozilla.firefox"])
                .unwrap()
                .approve(&key, issued, cache)
                .is_err()
        );
        let confirmed = request.approve(&key, issued, cache).unwrap();
        assert_eq!(confirmed.items().len(), 1);
        assert_eq!(confirmed.items()[0].id, "mozilla.firefox");
        let cli = || Review::new(plan(), limits, false, audit::Source::Cli).unwrap();
        let fingerprint = cli().fingerprint().unwrap();
        assert!(cli().approve(&fingerprint, issued, cache).is_ok());
        assert!(cli().approve(&fingerprint, issued + 600, cache).is_err());
        for changed in [
            Limits {
                workers: 2,
                ..limits
            },
            Limits {
                bytes_per_second: 4096,
                ..limits
            },
        ] {
            assert!(
                Review::new(plan(), changed, false, audit::Source::Cli)
                    .unwrap()
                    .approve(&fingerprint, issued, cache)
                    .is_err()
            );
        }
        assert!(Review::new(plan(), limits, false, audit::Source::Desktop).is_err());
        assert!(Review::new(plan(), limits, false, audit::Source::DesktopUpdates).is_err());
        #[cfg(any(windows, target_os = "macos"))]
        {
            let native = Review::new(plan(), limits, true, audit::Source::Cli).unwrap();
            let desktop = Review::new(plan(), limits, true, audit::Source::Desktop).unwrap();
            assert_ne!(
                native.fingerprint().unwrap(),
                desktop.fingerprint().unwrap()
            );
            assert!(native.approve(&fingerprint, issued, cache).is_err());
            let token = desktop.fingerprint().unwrap();
            let update = Review::new(plan(), limits, true, audit::Source::DesktopUpdates).unwrap();
            assert_ne!(update.fingerprint().unwrap(), token);
            assert!(update.approve(&token, issued, cache).is_err());
            assert!(desktop.approve(&token, issued, cache).is_ok());
        }
        let pending = cli();
        std::fs::write(
            cache.join("checkpoint"),
            br#"{"sequence":9999,"hash":"different"}"#,
        )
        .unwrap();
        assert!(pending.approve(&fingerprint, issued, cache).is_err());
        assert!(!cache.join("verification.json").exists());
    }
    #[test]
    fn retries_share_the_original_deadline() {
        let seconds = Duration::from_secs;
        let budget = |ms, delay| transfer_budget(1000, Duration::from_millis(ms), seconds(delay));
        assert_eq!(budget(0, 0), Ok(600));
        assert_eq!(budget(991_800, 0), Ok(8));
        assert_eq!(budget(991_800, 2), Ok(6));
        assert_eq!(budget(997_000, 2), Ok(1));
        for (ms, delay) in [(997_001, 2), (999_001, 0), (1_000_000, 0), (1_001_000, 0)] {
            assert_eq!(budget(ms, delay), Err(Failure::Expired));
        }
    }
    #[test]
    fn stop_during_backoff_prevents_another_transfer() {
        let stop = QueueStop::default();
        let attempts = Cell::new(0);
        let elapsed = Cell::new(Duration::ZERO);
        let result = stage(
            &sample(),
            0,
            u64::MAX,
            &|_, _, _| {
                attempts.set(attempts.get() + 1);
                Err(Failure::Transport)
            },
            |delay| {
                stop.wait_for_retry(delay, |slice| {
                    elapsed.set(elapsed.get() + slice);
                    stop.request();
                })
            },
        );
        assert_eq!(result.map(|s| s.bytes), Err(Failure::Stopped));
        assert_eq!(attempts.get(), 1);
        assert_eq!(elapsed.get(), Duration::from_millis(75));
        assert_eq!(
            stop.wait_for_retry(Duration::from_secs(2), |_| panic!()),
            Err(Failure::Stopped)
        );
        let uninterrupted = QueueStop::default();
        for seconds in [1, 2] {
            elapsed.set(Duration::ZERO);
            let delay = Duration::from_secs(seconds);
            uninterrupted
                .wait_for_retry(delay, |slice| elapsed.set(elapsed.get() + slice))
                .unwrap();
            assert_eq!(elapsed.get(), delay);
        }
    }

    #[test]
    fn isolated_retries() {
        let a = sample();
        let attempts = Cell::new(0);
        let fetch = |_: &Artifact, _, f: &mut File| {
            attempts.set(attempts.get() + 1);
            if attempts.get() < 3 {
                f.write_all(b"discard").unwrap();
                return Err(Failure::Transport);
            }
            f.write_all(b"abc").unwrap();
            Ok(())
        };
        assert_eq!(
            stage(&a, 0, 0, &fetch, |_| Ok(())).map(|s| s.bytes),
            Err(Failure::Expired)
        );
        assert_eq!(
            stage(&a, 0, u64::MAX, &fetch, |_| Ok(())).map(|s| s.bytes),
            Ok(3)
        );
        assert_eq!(attempts.get(), 3);
        assert_eq!(
            stage(
                &a,
                0,
                u64::MAX,
                &|_, _, f| {
                    f.write_all(b"bad").unwrap();
                    Ok(())
                },
                |_| panic!(),
            )
            .map(|s| s.bytes),
            Err(Failure::DigestMismatch)
        );
        assert_eq!(status(b"302"), Err(Failure::Redirect));
        assert_eq!(status(b"206"), Err(Failure::Http));
    }
    #[cfg(windows)]
    #[test]
    fn windows_stage_holds_package_and_directory() {
        let mut exe: Artifact = serde_json::from_str(include_str!(
            "../catalog/installers/windows/x64/microsoft.visualstudiocode.json"
        ))
        .unwrap();
        exe.sha256 = sample().sha256;
        for artifact in [sample(), exe] {
            let mut f = tempfile::tempfile().unwrap();
            f.write_all(b"abc").unwrap();
            let mut staged = None;
            inspect(&artifact, &mut f, |_, path| {
                let dir = path.parent().unwrap();
                staged = Some(dir.to_owned());
                assert!(File::options().write(true).open(path).is_err());
                assert!(std::fs::rename(path, dir.join("moved")).is_err());
                assert!(std::fs::rename(dir, dir.with_extension("moved")).is_err());
                assert_eq!(std::fs::read(path).unwrap(), b"abc");
                Ok(())
            })
            .unwrap();
            assert!(!staged.unwrap().exists());
        }
    }

    #[test]
    fn staged_check_and_cleanup() {
        let mut staged = None;
        let mut f = tempfile::tempfile().unwrap();
        f.write_all(b"abc").unwrap();
        let result = inspect(&sample(), &mut f, |_, path| {
            assert_eq!(std::fs::read(path).unwrap(), b"abc");
            staged = Some(path.to_path_buf());
            Err(Failure::PublisherRejected)
        });
        assert_eq!(result, Err(Failure::PublisherRejected));
        assert!(!staged.unwrap().exists());
        f.write_all(b"more").unwrap();
        assert_eq!(
            inspect(&sample(), &mut f, |_, _| panic!()),
            Err(Failure::DigestMismatch)
        );
    }
    #[test]
    fn silent_transfer_fixture() {
        if std::env::var_os("PH_TEST_SILENT_TRANSFER").is_some() {
            thread::sleep(Duration::from_secs(10));
        }
    }
    #[test]
    fn normal_transfer_preserves_output_with_and_without_stop_control() -> io::Result<()> {
        let stop = QueueStop::default();
        for control in [Some(&stop), None] {
            let child = Command::new(std::env::current_exe()?)
                .args(["--exact", "download::tests::silent_transfer_fixture"])
                .env_remove("PH_TEST_SILENT_TRANSFER")
                .stdout(Stdio::piped())
                .spawn()?;
            let mut file = tempfile::tempfile()?;
            let (bytes, output) = drain_transfer(child, &mut file, control).unwrap();
            assert!(output.status.success());
            assert_eq!(bytes, file.metadata()?.len());
            file.rewind()?;
            let mut body = String::new();
            file.read_to_string(&mut body)?;
            assert!(body.contains("1 passed"));
        }
        Ok(())
    }
    #[test]
    fn stop_interrupts_silent_transfer() -> io::Result<()> {
        let child = Command::new(std::env::current_exe()?)
            .args(["--exact", "download::tests::silent_transfer_fixture"])
            .env("PH_TEST_SILENT_TRANSFER", "1")
            .stdout(Stdio::piped())
            .spawn()?;
        let stop = QueueStop::default();
        let request = stop.clone();
        let mut file = tempfile::tempfile()?;
        let start = std::time::Instant::now();
        let signal = thread::spawn(move || {
            thread::sleep(Duration::from_millis(150));
            request.request();
        });
        let result = drain_transfer(child, &mut file, Some(&stop));
        signal.join().unwrap();
        assert_eq!(result.unwrap_err(), Failure::Stopped);
        assert!(start.elapsed() < Duration::from_secs(5));
        Ok(())
    }
    #[test]
    fn stop_preserves_active_checks_and_prevents_refill() -> io::Result<()> {
        let stop = QueueStop::default();
        let a = sample();
        let calls = AtomicUsize::new(0);
        let results = queue(
            &stop,
            &[&a, &a, &a],
            Limits {
                workers: 1,
                bytes_per_second: 8192,
            },
            |_, _| {
                calls.fetch_add(1, SeqCst);
                stop.request();
                Ok(42)
            },
            |_, bytes| Ok(bytes),
            |index, event| {
                if index > 0 {
                    assert_eq!(event, Progress::Stopped)
                }
            },
        )?;
        assert_eq!(calls.load(SeqCst), 1);
        assert_eq!(results[0].result, Ok(42));
        assert_eq!(results.len(), 3);
        assert!(
            results[1..]
                .iter()
                .all(|r| r.result == Err(Failure::Stopped))
        );
        assert!(!Failure::Stopped.retryable());
        Ok(())
    }
    #[test]
    fn bounded_queue() -> io::Result<()> {
        let a = sample();
        let mut b = sample();
        b.id = "other".into();
        let active = AtomicUsize::new(0);
        let peak = AtomicUsize::new(0);
        let events = std::sync::Mutex::new(vec![Vec::new(); 3]);
        let result = queue(
            &QueueStop::default(),
            &[&a, &b, &a],
            Limits {
                workers: 2,
                bytes_per_second: 8192,
            },
            |item, rate| {
                assert_eq!(rate, 4096);
                peak.fetch_max(active.fetch_add(1, SeqCst) + 1, SeqCst);
                thread::sleep(Duration::from_millis(10));
                active.fetch_sub(1, SeqCst);
                if item.id == "other" {
                    Err(Failure::Redirect)
                } else {
                    Ok(3)
                }
            },
            |_, bytes| Ok(bytes),
            |index, phase| events.lock().unwrap()[index].push(phase),
        )?;
        use Progress::*;
        let events = events.into_inner().unwrap();
        assert_eq!(
            events[0],
            [Downloading, WaitingForCheck, Checking, Verified]
        );
        assert_eq!(events[1], [Downloading, Failed]);
        assert_eq!(events[2], events[0]);
        assert!(peak.load(SeqCst) <= 2);
        assert_eq!(result[1].result, Err(Failure::Redirect));
        assert_eq!(result[2].result, Ok(3));
        assert!(
            Limits {
                workers: 0,
                bytes_per_second: 0
            }
            .slots(1)
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn refill_before_slow_neighbor_completes() -> io::Result<()> {
        use std::sync::{Mutex, mpsc};
        let a = sample();
        let mut b = a.clone();
        b.id = "slow".into();
        let mut c = a.clone();
        c.id = "refill".into();
        let (tx, rx) = mpsc::channel();
        let rx = Mutex::new(rx);
        let inspected = Mutex::new(Vec::new());
        let outcomes = queue(
            &QueueStop::default(),
            &[&a, &b, &c],
            Limits {
                workers: 2,
                bytes_per_second: 8193,
            },
            |item, rate| {
                assert_eq!(rate, 4096);
                match item.id.as_str() {
                    "slow" => rx
                        .lock()
                        .unwrap()
                        .recv_timeout(Duration::from_secs(5))
                        .map_err(|_| Failure::Worker)?,
                    "refill" => tx.send(()).unwrap(),
                    _ => (),
                }
                Ok(item.id.clone())
            },
            |_, name| {
                inspected.lock().unwrap().push(name);
                Ok(1)
            },
            |_, _| {},
        )?;
        assert!(outcomes.iter().all(|out| out.result == Ok(1)));
        assert_eq!(inspected.into_inner().unwrap(), [a.id, b.id, c.id]);
        Ok(())
    }

    #[test]
    fn refill_releases_files_after_failures() -> io::Result<()> {
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
        struct Held<'a>(&'a AtomicUsize);
        impl Drop for Held<'_> {
            fn drop(&mut self) {
                self.0.fetch_sub(1, SeqCst);
            }
        }
        let live = AtomicUsize::new(0);
        let peak = AtomicUsize::new(0);
        let items: Vec<_> = (0..12)
            .map(|i| {
                let mut a = sample();
                a.id = i.to_string();
                a
            })
            .collect();
        for slots in [1, 2, 5, 8] {
            peak.store(0, SeqCst);
            let results = queue(
                &QueueStop::default(),
                &items.iter().collect::<Vec<_>>(),
                Limits {
                    workers: slots,
                    bytes_per_second: 0,
                },
                |item, rate| {
                    assert_eq!(rate, 0);
                    peak.fetch_max(live.fetch_add(1, SeqCst) + 1, SeqCst);
                    let file = Held(&live);
                    match item.id.as_str() {
                        "0" => panic!("interrupted transfer"),
                        "2" => Err(Failure::Transport),
                        _ => Ok(file),
                    }
                },
                |item, _file| match item.id.as_str() {
                    "1" => panic!("interrupted inspection"),
                    "3" => Err(Failure::Expired),
                    _ => Ok(1),
                },
                |_, _| {},
            )?;
            assert_eq!(live.load(SeqCst), 0);
            assert!(peak.load(SeqCst) <= slots);
            assert_eq!(results.len(), items.len());
            assert_eq!(results[0].result, Err(Failure::Worker));
            assert_eq!(results[1].result, Err(Failure::Worker));
            assert_eq!(results[2].result, Err(Failure::Transport));
            assert_eq!(results[3].result, Err(Failure::Expired));
            assert!(results[4..].iter().all(|item| item.result == Ok(1)));
        }
        Ok(())
    }

    #[test]
    fn queued_expiry_never_passes() {
        let a = sample();
        for cutoff in 1..=4 {
            let staged = stage(
                &a,
                0,
                u64::MAX,
                &|_, _, file| {
                    file.write_all(b"abc").unwrap();
                    Ok(())
                },
                |_| panic!(),
            )
            .unwrap();
            let checks = Cell::new(0);
            let mut inspected = None;
            let result = finish_stage(
                &a,
                staged,
                true,
                || {
                    checks.set(checks.get() + 1);
                    if checks.get() == cutoff {
                        Err(Failure::Expired)
                    } else {
                        Ok(())
                    }
                },
                |_, path| {
                    assert_eq!(std::fs::read(path).unwrap(), b"abc");
                    inspected = Some(path.to_owned());
                    Ok(())
                },
            );
            assert_eq!(
                result,
                if cutoff <= 3 {
                    Err(Failure::Expired)
                } else {
                    Ok(3)
                }
            );
            assert_eq!(inspected.is_some(), cutoff >= 3);
            if let Some(path) = inspected {
                assert!(!path.exists());
            }
        }
    }

    #[test]
    fn ordered_stages_continue_after_rejection_and_panic() -> io::Result<()> {
        use std::sync::Mutex;
        let a = sample();
        let mut b = a.clone();
        b.id = "second".into();
        let mut c = a.clone();
        c.id = "third".into();
        let seen = Mutex::new(Vec::new());
        let paths = Mutex::new(Vec::new());
        let finished = Mutex::new(vec![]);
        let outcomes = queue(
            &QueueStop::default(),
            &[&a, &b, &c],
            Limits {
                workers: 3,
                bytes_per_second: 0,
            },
            |item, _| {
                if item.id == a.id {
                    thread::sleep(Duration::from_millis(15));
                }
                let temp = tempfile::NamedTempFile::new().unwrap();
                paths.lock().unwrap().push(temp.path().to_owned());
                Ok(temp)
            },
            |item, temp| {
                assert!(temp.path().exists());
                seen.lock().unwrap().push(item.id.clone());
                match item.id.as_str() {
                    "second" => panic!("fixture"),
                    "third" => Ok(3),
                    _ => Err(Failure::PublisherRejected),
                }
            },
            |index, phase| {
                if matches!(phase, Progress::Failed | Progress::Verified) {
                    finished.lock().unwrap().push((index, phase))
                }
            },
        )?;
        assert_eq!(
            finished.into_inner().unwrap(),
            [
                (0, Progress::Failed),
                (1, Progress::Failed),
                (2, Progress::Verified)
            ]
        );
        assert_eq!(*seen.lock().unwrap(), [a.id, b.id, c.id]);
        assert_eq!(outcomes[0].result, Err(Failure::PublisherRejected));
        assert_eq!(outcomes[1].result, Err(Failure::Worker));
        assert_eq!(outcomes[2].result, Ok(3));
        assert!(paths.lock().unwrap().iter().all(|p| !p.exists()));
        Ok(())
    }
}
