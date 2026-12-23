//! Optional Windows package manager handoff. No shell interpolation or automatic upgrades.
use super::{
    Directory,
    results::{self, State},
};
use crate::runtime::parallel::Preservation;
use std::{
    path::{Path, PathBuf},
    process::Command,
    time::Instant,
};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
#[derive(Debug, PartialEq)]
struct Offer {
    previous: Option<String>,
    /// An older listed version replacing `previous`: `winget install --force`, never `upgrade`.
    rollback: bool,
    /// A saved automatic-update choice: `--silent` instead of `--interactive`.
    unattended: bool,
    architecture: Option<&'static str>,
    scope: Option<&'static str>,
    security: Option<Security>,
    preserve: Option<Preservation>,
    exe: PathBuf,
    id: String,
    version: String,
    url: String,
    sha: String,
    kind: String,
}
pub struct Review {
    offer: Offer,
    prior_receipt: Option<String>,
    shown: Instant,
    summary: String,
}

// Scope the check to this package. Earlier items in the same approved
// batch will write their own receipts before this item is reached.
fn prior_receipt(cache: &Path, id: &str) -> Result<Option<String>> {
    let rows = results::history(cache)?;
    let Some(last) = rows
        .iter()
        .rev()
        .find(|row| row.id.eq_ignore_ascii_case(id))
    else {
        return Ok(None);
    };
    Ok(Some(last.fingerprint()?))
}
const QUERY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(45);
const QUERY_LIMIT: usize = 1024 * 1024;

fn query(
    cmd: &mut Command,
    timeout: std::time::Duration,
) -> Result<(std::process::ExitStatus, Vec<u8>)> {
    let out = crate::query::run(cmd, timeout, QUERY_LIMIT)?;
    Ok((out.status, out.stdout))
}

fn run(cmd: &mut Command) -> Result<String> {
    let (status, bytes) = query(cmd, QUERY_TIMEOUT)?;
    if !status.success() {
        return Err("Windows Package Manager unavailable or package needs manual review.".into());
    }
    Ok(String::from_utf8(bytes)?.trim().into())
}
fn installed(exe: &Path, id: &str, scope: Option<&str>) -> Result<Option<Vec<u8>>> {
    let mut cmd = Command::new(exe);
    cmd.args([
        "list",
        "--id",
        id,
        "--exact",
        "--source",
        "winget",
        "--disable-interactivity",
    ]);
    match scope {
        Some("machine") => {
            cmd.args(["--scope", "machine"]);
        }
        Some("user") => {
            cmd.args(["--scope", "user"]);
        }
        None => {}
        _ => return Err("Invalid installation scope".into()),
    }
    let (status, bytes) = query(&mut cmd, QUERY_TIMEOUT)?;
    if status.success() {
        return Ok(Some(bytes));
    }
    // APPINSTALLER_CLI_ERROR_NO_APPLICATIONS_FOUND
    if status.code() == Some(0x8a150014_u32 as i32) {
        return Ok(None);
    }
    Err("Unable to check for an existing installation.".into())
}

pub fn recheck(folder: &Path, cache: &Path, id: &str) -> Result<State> {
    let _guard = crate::schedule::guard(cache)?;
    recheck_locked(folder, cache, id)
}

pub fn recheck_selected(folder: &Path, cache: &Path, id: &str, expected: &str) -> Result<State> {
    let _guard = crate::schedule::guard(cache)?;
    if prior_receipt(cache, id)?.as_deref() != Some(expected) {
        return Err("Installation history changed. Refresh History and try again.".into());
    }
    recheck_locked(folder, cache, id)
}

fn recheck_locked(folder: &Path, cache: &Path, id: &str) -> Result<State> {
    let directory = Directory::current(folder, cache)?;
    let package = directory
        .packages
        .iter()
        .find(|p| p.id == id && !id.starts_with('-'))
        .ok_or("Choose an exact signed package ID.")?;
    let versions = directory.versions(&package.id)?;
    results::recheck(cache, &package.id, &versions, |scope| {
        installed(&manager()?, &package.id, scope)
    })
}

fn manager() -> Result<PathBuf> {
    let root = PathBuf::from(std::env::var_os("SystemRoot").ok_or("Windows unavailable")?);
    let location=run(Command::new(root.join("System32/WindowsPowerShell/v1.0/powershell.exe")).args(["-NoProfile","-NonInteractive","-Command",r#"$p=Get-AppxPackage -Name Microsoft.DesktopAppInstaller; if ($p.PackageFamilyName -ceq 'Microsoft.DesktopAppInstaller_8wekyb3d8bbwe' -and $p.Status -eq 'Ok' -and !$p.IsDevelopmentMode) { $p.InstallLocation }"#]))?;
    let exe = Path::new(&location).join("winget.exe");
    if !exe.is_absolute() || !exe.is_file() {
        return Err("Install or repair Microsoft App Installer first.".into());
    }
    let source: serde_json::Value = serde_json::from_str(&run(
        Command::new(&exe).args(["source", "export", "--name", "winget"])
    )?)?;
    if source["Arg"] != "https://cdn.winget.microsoft.com/cache"
        || source["Identifier"] != "Microsoft.Winget.Source_8wekyb3d8bbwe"
        || source["Type"] != "Microsoft.PreIndexed.Package"
        || source["Name"] != "winget"
    {
        return Err("Unexpected Windows package source.".into());
    }
    Ok(exe)
}
pub fn available_updates(folder: &Path, cache: &Path) -> Result<super::updates::Report> {
    let _guard = crate::schedule::guard(cache)?;
    updates_locked(folder, cache)
}

fn updates_locked(folder: &Path, cache: &Path) -> Result<super::updates::Report> {
    check_packages(folder, cache, false).map(|(report, _)| report)
}

pub(crate) fn daily_locked(folder: &Path, cache: &Path) -> Result<(super::updates::Report, bool)> {
    check_packages(folder, cache, true)
}

fn check_packages(
    folder: &Path,
    cache: &Path,
    daily: bool,
) -> Result<(super::updates::Report, bool)> {
    let directory = Directory::current(folder, cache)?;
    let exe = manager()?;
    let text = run(Command::new(&exe).args([
        "list",
        "--source",
        "winget",
        "--upgrade-available",
        "--disable-interactivity",
    ]))?;
    let mut report = super::updates::review(&directory, &text)?;
    let policy = crate::exclusions::Policy::load(cache)?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    report.filter_mapped(
        |id, v| policy.excluded(id, v),
        |id, v| Security::mapped(folder, cache, "windows", id, v, now),
    );
    report.reconcile(crate::inventory::native_apps);
    let incomplete = daily
        && observe_upgrade(cache, &directory, now, |id, scope| {
            installed(&exe, id, scope)
        })
        .is_err();
    Ok((report, incomplete))
}

fn observe_upgrade(
    cache: &Path,
    directory: &Directory,
    now: u64,
    lookup: impl FnOnce(&str, Option<&str>) -> Result<Option<Vec<u8>>>,
) -> Result<()> {
    let events = results::history(cache)?;
    if let Some(id) = results::daily_candidate(&events, now, update_supported)
        && directory.packages.iter().any(|p| p.id == id)
    {
        let versions = directory.versions(id)?;
        results::recheck(cache, id, &versions, |scope| lookup(id, scope))?;
    }
    Ok(())
}

#[test]
fn daily_observation_requires_exact_scope_and_signed_target() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    let directory = Directory::open(Path::new("catalog"))?;
    let id = "Git.Git";
    let target = directory
        .versions(id)?
        .into_iter()
        .find(|v| crate::numeric(v).is_some_and(|n| n[0] >= 2))
        .unwrap();
    results::record_selection(
        dir,
        (id, &target, &"a".repeat(64)),
        Some("1.0"),
        State::Unconfirmed,
        None,
        Some(0),
        Some(results::Filters {
            scope: Some("user".into()),
            architecture: Some("x64".into()),
        }),
    )?;
    let now = results::history(dir)?[0].at;
    observe_upgrade(dir, &directory, now, |_, _| Ok(None))?;
    assert!(observe_upgrade(dir, &directory, now, |_, _| Err("offline".into())).is_err());
    assert_eq!(results::history(dir)?.len(), 1);
    observe_upgrade(dir, &directory, now, |key, scope| {
        assert_eq!(key, id);
        assert_eq!(scope, Some("user"));
        Ok(Some(
            format!("Name Id      Version\n--------------------\nGit  Git.Git {target}")
                .into_bytes(),
        ))
    })?;
    let history = results::history(dir)?;
    assert_eq!(history.len(), 2);
    assert_eq!(history[1].state, State::ObservedLater);
    let stale = history[0].fingerprint()?;
    assert_ne!(history[1].fingerprint()?, stale);
    assert!(
        recheck_selected(dir, dir, id, &stale)
            .unwrap_err()
            .to_string()
            .contains("history changed")
    );
    observe_upgrade(dir, &directory, now, |_, _| panic!())?;
    Ok(())
}
fn field<'a>(text: &'a str, key: &str) -> Result<&'a str> {
    let mut values = text
        .lines()
        .filter_map(|s| s.trim().strip_prefix(key))
        .map(str::trim);
    let v = values
        .next()
        .ok_or("Missing package details. English WinGet output required.")?;
    if values.next().is_some() || !super::safe(v, 2048) {
        return Err("Ambiguous installer metadata.".into());
    }
    Ok(v)
}
fn selector(kind: &str) -> Result<&'static str> {
    Ok(match kind.strip_suffix(" (zip)").unwrap_or(kind) {
        "msi" => "msi",
        "wix" => "wix",
        "inno" => "inno",
        "nullsoft" => "nullsoft",
        "burn" => "burn",
        "exe" => "exe",
        "msix" => "msix",
        "appx" => "appx",
        "portable" => "portable",
        "zip" => "zip",
        _ => return Err("Installer type unavailable for exact selection.".into()),
    })
}

fn confirm_selection(text: &str, offer: &Offer) -> Result<()> {
    let mut identities = text.lines().filter(|line| line.starts_with("Found "));
    if !identities
        .next()
        .is_some_and(|line| line.ends_with(&format!(" [{}]", offer.id)))
        || identities.next().is_some()
        || field(text, "Version:")? != offer.version
        || field(text, "Installer Url:")? != offer.url
        || field(text, "Installer SHA256:")? != offer.sha
        || field(text, "Installer Type:")? != offer.kind
    {
        return Err("Installer selection changed. Review the package again.".into());
    }
    Ok(())
}

use crate::publication::plan::Security;
impl Security {
    fn lookup(
        folder: &Path,
        cache: &Path,
        id: &str,
        version: &str,
        now: u64,
    ) -> Result<Option<Self>> {
        let Some((product, _, _, _)) = crate::known_products().find(|p| p.1 == id) else {
            return Ok(None);
        };
        let security = Self::mapped(folder, cache, "windows", product, version, now)?;
        if let Some(check) = &security
            && !check.affected.is_empty()
        {
            return Err(check.notice().into());
        }
        Ok(security)
    }
}
fn offer(folder: &Path, cache: &Path, id: &str) -> Result<Offer> {
    offer_at(folder, cache, id, None)
}
/// The newest listed installer, or the one for `pinned` when it is a listed version.
fn offer_at(folder: &Path, cache: &Path, id: &str, pinned: Option<&str>) -> Result<Offer> {
    let d = Directory::current(folder, cache)?;
    let p = d
        .packages
        .iter()
        .find(|p| p.id == id && !id.starts_with('-'))
        .ok_or("Unknown package.")?;
    if crate::runtime::manual_toolchain(&p.id) {
        return Err("Use the publisher's setup tool. PatchHandler cannot verify preservation of existing versions and defaults.".into());
    }
    let versions = d.versions(&p.id)?;
    let exe = manager()?;
    if pinned.is_some_and(|v| v.starts_with('-') || !versions.iter().any(|listed| listed == v)) {
        return Err("That version is not in the signed directory.".into());
    }
    let mut show = Command::new(&exe);
    show.args(["show", "--id", id, "--exact"]);
    if let Some(v) = pinned {
        show.args(["--version", v]);
    }
    let text = run(show.args(["--source", "winget", "--disable-interactivity"]))?;
    let version = field(&text, "Version:")?;
    if pinned.is_some_and(|v| v != version) {
        return Err(
            "Installer identity, version or checksum unavailable. Refresh and try again.".into(),
        );
    }
    let url = field(&text, "Installer Url:")?;
    let sha = field(&text, "Installer SHA256:")?;
    let kind = field(&text, "Installer Type:")?;
    if !text.lines().any(|l| l.ends_with(&format!("[{id}]")))
        || !versions.iter().any(|v| v == version)
        || version.starts_with('-')
        || id.starts_with('-')
        || !url.starts_with("https://")
        || sha.len() != 64
        || !sha.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(
            "Installer identity, version or checksum unavailable. Refresh and try again.".into(),
        );
    }
    let mut offer = Offer {
        previous: None,
        rollback: false,
        unattended: false,
        architecture: None,
        scope: None,
        security: Security::lookup(
            folder,
            cache,
            id,
            version,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_secs(),
        )?,
        preserve: Preservation::capture(id, version)?,
        exe,
        id: id.into(),
        version: version.into(),
        url: url.into(),
        sha: sha.into(),
        kind: kind.into(),
    };
    let pinned = run(Command::new(&offer.exe)
        .arg("show")
        .args(offer.selection()?)
        .arg("--disable-interactivity"))?;
    confirm_selection(&pinned, &offer)?;
    offer.pin_filters(|candidate| {
        run(Command::new(&candidate.exe)
            .arg("show")
            .args(candidate.selection()?)
            .arg("--disable-interactivity"))
    })?;
    Ok(offer)
}
// Explicit opt-in per package. Keep mapped products on their native update path.
pub fn update_supported(id: &str) -> bool {
    crate::managers::WINDOWS_UPDATES
        .iter()
        .any(|(key, _)| *key == id)
        && !super::updates::protected_runtime(id)
        && crate::updates::has_process_check(id)
        && !crate::known_products().any(|p| p.1 == id)
        && !results::needs_baseline(id)
}

fn update_offer(
    folder: &Path,
    cache: &Path,
    id: &str,
    report: &super::updates::Report,
) -> Result<Offer> {
    if !update_supported(id) {
        return Err("This app does not support interactive updates here.".into());
    }
    let item = report
        .items
        .iter()
        .find(|i| i.id == id)
        .ok_or("No eligible update in the current Windows check.")?;
    let mut o = offer(folder, cache, id)?;
    if o.version != item.available
        || o.architecture.is_none()
        || o.preserve.is_some()
        || !matches!(o.kind.as_str(), "msi" | "wix" | "inno" | "nullsoft" | "exe")
    {
        return Err("Cannot confirm the exact update installer.".into());
    }
    o.previous = Some(item.installed.clone());
    let user = installed(&o.exe, id, Some("user"))?;
    let machine = installed(&o.exe, id, Some("machine"))?;
    o.scope = Some(match (user, machine) {
        (Some(bytes), None) if o.matches_previous(Some(&bytes)) => "user",
        (None, Some(bytes)) if o.matches_previous(Some(&bytes)) => "machine",
        _ => return Err("Cannot confirm one installed copy and scope.".into()),
    });
    let pinned = run(Command::new(&o.exe)
        .arg("show")
        .args(o.selection()?)
        .arg("--disable-interactivity"))?;
    confirm_selection(&pinned, &o)?;
    Ok(o)
}

/// The scheduled check's automatic step. `None` when the choice is off or nothing is due.
pub fn run_automatic(folder: &Path, cache: &Path) -> Result<Option<BatchReport>> {
    let policy = crate::automatic::Policy::load(cache)?;
    if policy.is_empty() {
        return Ok(None);
    }
    // Battery and metered-network limits apply even when the check itself stayed offline.
    if let Some(reason) = crate::schedule::power::deferred(cache) {
        return Err(format!(
            "Waiting. {}",
            reason.label().trim_end_matches(" Using saved data.")
        )
        .into());
    }
    let Some(batch) = Batch::prepare_automatic(folder, cache, &policy)? else {
        return Ok(None);
    };
    // Installs refuse approvals younger than one second.
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let summary = batch.summary().to_owned();
    batch
        .install(folder, cache, &summary, |i, n, id| {
            eprintln!("Automatic update {i} of {n} · {id}")
        })
        .map(Some)
}

/// Silent installs only for current-user copies where PatchHandler can tell the app is open.
fn automatic(mut o: Offer) -> Result<Offer> {
    if !crate::updates::has_process_check(&o.id) {
        return Err("Skipped. PatchHandler cannot check whether this app is open.".into());
    }
    // An all-users installer would raise an administrator prompt nobody is there to answer.
    if o.scope != Some("user") {
        return Err("Skipped. All-users apps need an administrator. Review this update.".into());
    }
    o.unattended = true;
    Ok(o)
}

/// Older listed versions only, for apps opted into in-app updates. The installed version is read
/// back from WinGet and must be exactly one listed version in exactly one scope.
fn rollback_offer(folder: &Path, cache: &Path, id: &str, target: &str) -> Result<Offer> {
    if !update_supported(id) {
        return Err("This app does not support rollback here.".into());
    }
    let target_key = order_key(target).ok_or("Expected a numeric target version.")?;
    if crate::exclusions::Policy::load(cache)
        .map_err(|_| "Exclusions could not be verified.")?
        .excluded(id, target)
    {
        return Err("Your exclusions block this version.".into());
    }
    let mut o = offer_at(folder, cache, id, Some(target))?;
    if o.architecture.is_none()
        || o.preserve.is_some()
        || !matches!(o.kind.as_str(), "msi" | "wix" | "inno" | "nullsoft" | "exe")
    {
        return Err("Cannot confirm the exact rollback installer.".into());
    }
    let listed = Directory::current(folder, cache)?.versions(id)?;
    let user = installed(&o.exe, id, Some("user"))?;
    let machine = installed(&o.exe, id, Some("machine"))?;
    let (scope, bytes) = match (user, machine) {
        (Some(bytes), None) => ("user", bytes),
        (None, Some(bytes)) => ("machine", bytes),
        _ => return Err("Cannot confirm one installed copy and scope.".into()),
    };
    o.previous = Some(current_listed(&bytes, id, &listed, target_key)?);
    o.scope = Some(scope);
    o.rollback = true;
    let pinned = run(Command::new(&o.exe)
        .arg("show")
        .args(o.selection()?)
        .arg("--disable-interactivity"))?;
    confirm_selection(&pinned, &o)?;
    Ok(o)
}

/// The one listed version WinGet reports as installed, when it is newer than the target.
/// Two to four dot-separated numbers; leading zeros allowed ("24.08"), so only for ordering.
fn order_key(v: &str) -> Option<[u32; 4]> {
    let parts: Vec<_> = v.split('.').collect();
    if !(2..=4).contains(&parts.len()) {
        return None;
    }
    let mut key = [0; 4];
    for (slot, part) in key.iter_mut().zip(parts) {
        if part.is_empty() || part.len() > 9 || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        *slot = part.parse().ok()?;
    }
    Some(key)
}

fn current_listed(list: &[u8], id: &str, listed: &[String], target: [u32; 4]) -> Result<String> {
    let text = std::str::from_utf8(list).map_err(|_| "Cannot read the installed version.")?;
    let mut found = listed.iter().filter(|v| results::observed(text, id, v));
    let (Some(current), None) = (found.next(), found.next()) else {
        return Err("Cannot confirm the installed version.".into());
    };
    if !order_key(current).is_some_and(|v| v > target) {
        return Err("The requested version is not older.".into());
    }
    Ok(current.clone())
}

impl Offer {
    #[cfg(test)]
    fn clone_for_test(&self) -> Self {
        Self {
            previous: self.previous.clone(),
            exe: self.exe.clone(),
            id: self.id.clone(),
            version: self.version.clone(),
            url: self.url.clone(),
            sha: self.sha.clone(),
            kind: self.kind.clone(),
            security: None,
            preserve: None,
            ..*self
        }
    }
    fn matches_previous(&self, bytes: Option<&[u8]>) -> bool {
        match &self.previous {
            None => bytes.is_none(),
            Some(old) => bytes
                .and_then(|b| std::str::from_utf8(b).ok())
                .is_some_and(|s| results::observed(s, &self.id, old)),
        }
    }

    // Filters constrain WinGet's selection. They do not attest to the binary or its privileges.
    fn pin_filters(&mut self, mut show: impl FnMut(&Self) -> Result<String>) -> Result<()> {
        self.architecture = match std::env::consts::ARCH {
            "x86_64" => Some("x64"),
            "aarch64" => Some("arm64"),
            "x86" => Some("x86"),
            _ => None,
        };
        if self.architecture.is_some() && confirm_selection(&show(self)?, self).is_err() {
            self.architecture = None;
        }
        for scope in ["user", "machine"] {
            self.scope = Some(scope);
            if confirm_selection(&show(self)?, self).is_ok() {
                return Ok(());
            }
        }
        self.scope = None;
        Ok(())
    }
    fn selection(&self) -> Result<Vec<&str>> {
        let mut args = vec![
            "--id",
            &self.id,
            "--exact",
            "--version",
            &self.version,
            "--source",
            "winget",
            "--installer-type",
            selector(&self.kind)?,
        ];
        if let Some(arch) = self.architecture {
            args.extend(["--architecture", arch]);
        }
        if let Some(scope) = self.scope {
            args.extend(["--scope", scope]);
        }
        Ok(args)
    }
    fn args(&self) -> Result<Vec<&str>> {
        let upgrade = self.previous.is_some();
        if upgrade
            && (!update_supported(&self.id) || self.scope.is_none() || self.architecture.is_none())
        {
            return Err("Unsupported update selection.".into());
        }
        if ((self.rollback || self.unattended) && !upgrade) || (self.rollback && self.unattended) {
            return Err("Unsupported rollback selection.".into());
        }
        let mut args = vec![if upgrade && !self.rollback {
            "upgrade"
        } else {
            "install"
        }];
        args.extend(self.selection()?);
        args.push(if self.unattended {
            "--silent"
        } else {
            "--interactive"
        });
        if self.rollback {
            // WinGet refuses to install over a newer copy without --force. Hash checks still apply.
            args.push("--force");
        } else if !upgrade {
            args.push("--no-upgrade");
        }
        args.push("--disable-interactivity");
        Ok(args)
    }
}
#[derive(serde::Serialize)]
struct Skipped {
    id: String,
    reason: String,
}
impl Skipped {
    fn message(&self) -> String {
        if self.reason.starts_with("Skipped while open.") {
            return format!("{} — {}", self.id, self.reason);
        }
        format!("{} — Skipped. {}", self.id, self.reason)
    }
}

/// A review without any eligible offer never carries installation authority.
#[derive(Debug)]
pub struct DeferredReview {
    message: String,
    retry: Vec<String>,
}
impl DeferredReview {
    pub fn retry_ids<'a>(error: &'a (dyn std::error::Error + 'static)) -> &'a [String] {
        error
            .downcast_ref::<Self>()
            .map_or(&[], |blocked| blocked.retry.as_slice())
    }
}
impl std::fmt::Display for DeferredReview {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}
impl std::error::Error for DeferredReview {}

/// A single desktop confirmation freezes the order and exact text of every offer.
pub struct Batch {
    selected: Vec<String>,
    reviews: Vec<Review>,
    skipped: Vec<Skipped>,
    summary: String,
    ready: Instant,
}

// Only final lookups before launching an installer can produce this marker.
// A failed observation after launch stays in History for manual verification.
#[derive(Debug)]
struct LookupFailed(Box<dyn std::error::Error>);
impl std::fmt::Display for LookupFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Skipped before installation. {}", self.0)
    }
}
impl std::error::Error for LookupFailed {}

#[derive(Debug)]
struct ReviewExpired;
impl std::fmt::Display for ReviewExpired {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Skipped. Review expired.")
    }
}
impl std::error::Error for ReviewExpired {}

#[derive(Debug)]
struct UnrecordedResult(State);
impl std::fmt::Display for UnrecordedResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} History could not be saved. Check installed apps before retrying.",
            self.0.label()
        )
    }
}
impl std::error::Error for UnrecordedResult {}

#[derive(serde::Serialize)]
pub struct BatchItem {
    pub id: String,
    pub version: Option<String>,
    pub state: Option<State>,
    pub detail: String,
}

#[derive(serde::Serialize)]
pub struct BatchReport {
    pub items: Vec<BatchItem>,
    pub message: String,
    /// IDs only. A retry must build new offers and obtain fresh approval.
    pub retry: Vec<String>,
}

impl BatchReport {
    pub fn complete(&self) -> bool {
        !self.items.is_empty()
            && self
                .items
                .iter()
                .all(|item| item.state == Some(State::VersionObserved))
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Confirmation {
    Waiting,
    Ready,
    Expired,
}

impl Batch {
    pub const LIMIT: usize = 5;
    pub fn prepare(folder: &Path, cache: &Path, ids: &[String]) -> Result<Self> {
        let _guard = crate::schedule::guard(cache)?;
        Self::collect(ids, |id| Review::prepare_locked(folder, cache, id))
    }

    pub fn prepare_updates(folder: &Path, cache: &Path, ids: &[String]) -> Result<Self> {
        let _guard = crate::schedule::guard(cache)?;
        let mut report = None;
        Self::collect(ids, |id| {
            if !update_supported(id) {
                return Err("This app does not support interactive updates here.".into());
            }
            if report.is_none() {
                report = Some(updates_locked(folder, cache)?);
            }
            let o = update_offer(folder, cache, id, report.as_ref().unwrap())?;
            Review::checked(cache, o)
        })
    }

    /// Updates the saved automatic choice covers, up to five, oldest-listed order. `None` when
    /// nothing is due. Running apps, unclear scopes and changed installers are skipped, as in a
    /// reviewed batch; the choice itself replaces the on-screen confirmation.
    pub fn prepare_automatic(
        folder: &Path,
        cache: &Path,
        policy: &crate::automatic::Policy,
    ) -> Result<Option<Self>> {
        if policy.is_empty() {
            return Ok(None);
        }
        let _guard = crate::schedule::guard(cache)?;
        let report = updates_locked(folder, cache)?;
        let ids: Vec<String> = report
            .items
            .iter()
            .filter(|item| policy.covers(&item.id, update_supported))
            .map(|item| item.id.clone())
            .take(Self::LIMIT)
            .collect();
        if ids.is_empty() {
            return Ok(None);
        }
        Self::collect(&ids, |id| {
            Review::checked(cache, automatic(update_offer(folder, cache, id, &report)?)?)
        })
        .map(Some)
    }

    /// One older listed version of one app opted into in-app updates.
    pub fn prepare_rollback(folder: &Path, cache: &Path, id: &str, target: &str) -> Result<Self> {
        let _guard = crate::schedule::guard(cache)?;
        Self::collect(&[id.to_owned()], |id| {
            Review::checked(cache, rollback_offer(folder, cache, id, target)?)
        })
    }

    fn collect(ids: &[String], mut prepare: impl FnMut(&str) -> Result<Review>) -> Result<Self> {
        let mut seen = std::collections::BTreeSet::new();
        if ids.is_empty()
            || ids.len() > Self::LIMIT
            || ids.iter().any(|id| {
                !super::safe(id, 160)
                    || id.starts_with('-')
                    || !seen.insert(id.to_ascii_lowercase())
            })
        {
            return Err("Choose one to five distinct apps.".into());
        }
        let mut reviews = Vec::new();
        let mut summaries = Vec::new();
        let mut skipped = Vec::new();
        let mut retry = Vec::new();
        for id in ids {
            let review = match prepare(id) {
                Ok(item) => item,
                Err(error) => {
                    if error.is::<crate::updates::ProcessBlock>() {
                        retry.push(id.clone());
                    }
                    skipped.push(Skipped {
                        id: id.clone(),
                        reason: error.to_string(),
                    });
                    continue;
                }
            };
            if review.offer.id != *id {
                return Err("Package selection changed.".into());
            }
            summaries.push(review.summary.clone());
            reviews.push(review);
        }
        let skipped_text = skipped
            .iter()
            .map(Skipped::message)
            .collect::<Vec<_>>()
            .join("\n\n");
        if reviews.is_empty() {
            return Err(DeferredReview {
                message: skipped_text,
                retry,
            }
            .into());
        }
        let mut summary = summaries.join("\n\n");
        if ids.len() > 1 {
            let action = if reviews[0].offer.previous.is_some() {
                "update"
            } else {
                "install"
            };
            summary = format!(
                "Ready to {action} {} of {} selected apps. Windows may prompt for each app. Unstarted offers expire after five minutes.\n\n{summary}",
                reviews.len(),
                ids.len()
            );
        }
        if !skipped.is_empty() {
            summary = format!("Excluded from approval\n{skipped_text}\n\n{summary}");
        }
        Ok(Self {
            skipped,
            reviews,
            summary,
            selected: ids.to_vec(),
            ready: Instant::now(),
        })
    }

    /// Read-only output intentionally omits profile paths and approval material.
    pub fn preview(&self) -> serde_json::Value {
        let ready = self
            .reviews
            .iter()
            .map(|review| {
                let o = &review.offer;
                serde_json::json!({
                    "id":o.id,"previous":o.previous,"version":o.version,"installer_type":o.kind,
                    "architecture_filter":o.architecture,"scope_filter":o.scope,
                    "interactive":true,"may_request_elevation":true,
                    "url":o.url,"sha256":o.sha,
                    "security":o.security,
                    "process_check":crate::updates::has_process_check(&o.id),
                    "runtime_notice":o.preserve.as_ref().map(Preservation::notice),
                })
            })
            .collect::<Vec<_>>();
        serde_json::json!({
            "schema":1,"action":if self.is_update() {"review-winget-update"}else{"review-winget"},"read_only":true,
            "ready":ready,"skipped":self.skipped
        })
    }

    pub fn summary(&self) -> &str {
        &self.summary
    }

    /// Restart only the minimum display delay. Individual offers keep their original expiry.
    pub fn displayed(&mut self) {
        self.ready = Instant::now();
    }

    pub fn confirmation(&self) -> (Confirmation, Option<std::time::Duration>) {
        use std::time::Duration;
        let now = Instant::now();
        let remaining = self
            .reviews
            .iter()
            .map(|review| {
                Duration::from_secs(300).saturating_sub(now.saturating_duration_since(review.shown))
            })
            .min()
            .unwrap_or_default();
        let delay =
            Duration::from_secs(1).saturating_sub(now.saturating_duration_since(self.ready));
        if remaining.is_zero() {
            (Confirmation::Expired, None)
        } else if !delay.is_zero() {
            (Confirmation::Waiting, Some(delay.min(remaining)))
        } else {
            (Confirmation::Ready, Some(remaining))
        }
    }

    pub fn is_update(&self) -> bool {
        self.reviews[0].offer.previous.is_some()
    }

    /// Rebuild in the original order, including skipped IDs. No approval transfers.
    pub fn selected_ids(&self) -> &[String] {
        &self.selected
    }

    pub fn install(
        self,
        folder: &Path,
        cache: &Path,
        displayed: &str,
        mut progress: impl FnMut(usize, usize, &str),
    ) -> Result<BatchReport> {
        self.run(cache, displayed, |review, lock, index, count| {
            progress(index, count, &review.offer.id);
            let text = review.summary.clone();
            review.install_locked(folder, (cache, lock), &text)
        })
    }

    fn run(
        self,
        cache: &Path,
        displayed: &str,
        mut install: impl FnMut(Review, &crate::ProfileLock, usize, usize) -> Result<State>,
    ) -> Result<BatchReport> {
        if displayed != self.summary || !(1..300).contains(&self.ready.elapsed().as_secs()) {
            return Err("Review the selected apps again before installing.".into());
        }
        let lock = crate::schedule::guard(cache)?;
        let count = self.reviews.len();
        let mut results = self
            .skipped
            .iter()
            .map(Skipped::message)
            .collect::<Vec<_>>();
        let mut items = self
            .skipped
            .into_iter()
            .map(|skip| BatchItem {
                id: skip.id,
                version: None,
                state: None,
                detail: skip.reason,
            })
            .collect::<Vec<_>>();
        // Preparation skips have no approved offer. Only carry their IDs into a new review.
        let mut retry = items.iter().map(|item| item.id.clone()).collect::<Vec<_>>();
        let mut needs_check = false;
        let mut stopped: Option<&str> = None;
        const CHECK_RUNTIME: &str = "Skipped. Check installed runtimes before reviewing again.";
        const CHECK_WAIT: &str =
            "Skipped. Confirm the previous installer finished before reviewing again.";
        const CHECK_RESULT: &str =
            "Skipped. Check installed apps and History storage before reviewing again.";
        for (index, review) in self.reviews.into_iter().enumerate() {
            let id = review.offer.id.clone();
            let version = review.offer.version.clone();
            let mut observed = None;
            let outcome = if let Some(reason) = stopped {
                reason.to_owned()
            } else if review.shown.elapsed().as_secs() >= 300 {
                retry.push(id.clone());
                "Skipped. Review expired.".to_string()
            } else {
                let result = install(review, &lock, index + 1, count);
                observed = result.as_ref().ok().copied();
                match result {
                    Ok(State::WaitFailed) => {
                        stopped = Some(CHECK_WAIT);
                        State::WaitFailed.label().into()
                    }
                    Ok(State::CheckRuntimes) => {
                        stopped = Some(CHECK_RUNTIME);
                        needs_check = true;
                        State::CheckRuntimes.label().into()
                    }
                    Ok(State::LaunchFailed) => {
                        retry.push(id.clone());
                        State::LaunchFailed.label().into()
                    }
                    Ok(State::Failed) => {
                        retry.push(id.clone());
                        "Installer failed. Check for an existing copy or required agreements."
                            .into()
                    }
                    Ok(state) => {
                        needs_check |= matches!(
                            state,
                            State::Unconfirmed | State::VerificationPending | State::Approved
                        );
                        state.label().to_owned()
                    }
                    Err(e) => {
                        stopped = e.downcast_ref::<UnrecordedResult>().map(|err| match err.0 {
                            State::CheckRuntimes => CHECK_RUNTIME,
                            State::WaitFailed => CHECK_WAIT,
                            _ => CHECK_RESULT,
                        });
                        if e.is::<ReviewExpired>()
                            || e.is::<LookupFailed>()
                            || e.is::<crate::updates::ProcessBlock>()
                        {
                            retry.push(id.clone());
                        }
                        e.to_string()
                    }
                }
            };
            results.push(format!("{id} — {outcome}"));
            items.push(BatchItem {
                id,
                version: Some(version),
                state: observed,
                detail: outcome,
            });
        }
        if needs_check {
            results.push("Check unresolved installations in History before trying again.".into());
        }
        if stopped.is_some() {
            retry.clear();
            results.push("Resolve the installation warning before starting another batch.".into());
        } else if !retry.is_empty() {
            results
                .push("Skipped, failed or expired apps require a new review and approval.".into());
        }
        Ok(BatchReport {
            items,
            message: results.join("\n\n"),
            retry,
        })
    }
}

#[derive(Clone, Copy)]
enum ProcessResult {
    Exit(u32),
    LaunchFailed(Option<u32>),
    WaitFailed(Option<u32>),
}

impl Review {
    pub fn prepare(folder: &Path, cache: &Path, id: &str) -> Result<Self> {
        let _review = crate::schedule::guard(cache)
            .map_err(|_| "Another check is running. Try again when it finishes.")?;
        Self::prepare_locked(folder, cache, id)
    }
    fn prepare_locked(folder: &Path, cache: &Path, id: &str) -> Result<Self> {
        Self::checked(cache, offer(folder, cache, id)?)
    }
    fn checked(cache: &Path, o: Offer) -> Result<Self> {
        let mut review = Self::from_offer(o, |item| installed(&item.exe, &item.id, None))?;
        crate::updates::check_manager_install(cache, &review.offer.id, &review.offer.version)?;
        review.prior_receipt = prior_receipt(cache, &review.offer.id)?;
        Ok(review)
    }
    fn from_offer(o: Offer, list: impl FnOnce(&Offer) -> Result<Option<Vec<u8>>>) -> Result<Self> {
        if !o.matches_previous(list(&o)?.as_deref()) {
            if o.previous.is_some() {
                return Err("Installed version changed. Review again.".into());
            }
            return Err("Already installed. Check Installed for the current version.".into());
        }
        let notice = o
            .preserve
            .as_ref()
            .map(Preservation::notice)
            .unwrap_or_default();
        let security = o
            .security
            .as_ref()
            .map(Security::notice)
            .unwrap_or_else(|| "Security coverage unavailable for this installer.\n\n".into());
        let process_notice = if crate::updates::has_process_check(&o.id) {
            ""
        } else {
            "Close this app first. PatchHandler cannot check whether it is open.\n\n"
        };
        let arch = o.architecture.unwrap_or("Automatic architecture");
        let scope = match o.scope {
            Some("user") => "Current user",
            Some("machine") => "All users",
            _ => "Automatic scope",
        };
        let (title, intent) = match &o.previous {
            Some(old) if o.rollback => (
                format!("Roll back {}  |  {old} to {}", o.id, o.version),
                "This replaces the installed version with an older one. Older versions can expose security flaws or break newer profiles and data. Back up first.",
            ),
            Some(old) => (
                format!("Update {}  |  {old} to {}", o.id, o.version),
                "This replaces the installed version.",
            ),
            None => (
                format!("Install {}  |  {}", o.id, o.version),
                "No upgrade requested.",
            ),
        };
        let mode = if o.unattended {
            "Automatic, silent"
        } else {
            "Interactive"
        };
        let summary = format!(
            "{title}\nRequested: {arch} · {scope} · {mode}\n\n{security}{notice}{process_notice}Windows Package Manager will run the {} installer. It may request administrator access, install dependencies or change PATH and defaults. {intent} No automatic rollback.\n\n{}\nSHA-256  {}\n\nWinGet handles download and verification. Publisher signature not independently checked by PatchHandler.",
            o.kind, o.url, o.sha
        );
        Ok(Self {
            offer: o,
            prior_receipt: None,
            summary,
            shown: Instant::now(),
        })
    }
    pub fn summary(&self) -> &str {
        &self.summary
    }
    pub fn install(self, folder: &Path, cache: &Path, displayed: &str) -> Result<State> {
        let lock = crate::schedule::guard(cache)?;
        match self.install_locked(folder,(cache,&lock),displayed)? {
            State::LaunchFailed|State::WaitFailed=>Err("Check WinGet status in History.".into()),
            State::Failed=>Err("Windows could not complete the installation. Check for an existing copy or required agreements.".into()),
            state=>Ok(state),
        }
    }
    fn install_locked(
        self,
        folder: &Path,
        profile: (&Path, &crate::ProfileLock),
        displayed: &str,
    ) -> Result<State> {
        use std::os::windows::process::CommandExt;
        let cache = profile.0;
        let shown = self.shown;
        let upgrade = self.offer.previous.is_some();
        let rollback = self.offer.rollback.then(|| self.offer.version.clone());
        let unattended = self.offer.unattended;
        self.execute_at(
            profile,
            displayed,
            |id| {
                if let Some(target) = &rollback {
                    rollback_offer(folder, cache, id, target)
                } else if upgrade {
                    let mut o = update_offer(folder, cache, id, &updates_locked(folder, cache)?)?;
                    if unattended {
                        o = automatic(o)?;
                    }
                    Ok(o)
                } else {
                    offer(folder, cache, id)
                }
            },
            |(o, scope)| installed(&o.exe, &o.id, scope),
            |o| {
                let Ok(args) = o.args() else {
                    return ProcessResult::LaunchFailed(None);
                };
                let mut child = match Command::new(&o.exe)
                    .args(args)
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .creation_flags(0x08000000)
                    .spawn()
                {
                    Ok(child) => child,
                    Err(e) => {
                        return ProcessResult::LaunchFailed(e.raw_os_error().map(|n| n as u32));
                    }
                };
                match child.wait() {
                    Ok(status) => status.code().map_or(ProcessResult::WaitFailed(None), |n| {
                        ProcessResult::Exit(n as u32)
                    }),
                    Err(e) => ProcessResult::WaitFailed(e.raw_os_error().map(|n| n as u32)),
                }
            },
            || shown.elapsed().as_secs(),
        )
    }

    #[cfg(test)]
    fn execute(
        self,
        cache: &Path,
        displayed: &str,
        recheck: impl FnOnce(&str) -> Result<Offer>,
        mut list: impl FnMut(&Offer) -> Result<Option<Vec<u8>>>,
        start: impl FnOnce(&Offer) -> ProcessResult,
    ) -> Result<State> {
        let shown = self.shown;
        self.execute_at(
            (cache, &crate::schedule::guard(cache)?),
            displayed,
            recheck,
            |(offer, _)| list(offer),
            start,
            || shown.elapsed().as_secs(),
        )
    }
    fn execute_at(
        self,
        (cache, _lock): (&Path, &crate::ProfileLock),
        displayed: &str,
        recheck: impl FnOnce(&str) -> Result<Offer>,
        mut list: impl FnMut((&Offer, Option<&str>)) -> Result<Option<Vec<u8>>>,
        start: impl FnOnce(&Offer) -> ProcessResult,
        age: impl Fn() -> u64,
    ) -> Result<State> {
        if displayed != self.summary || !(1..300).contains(&age()) {
            return Err("Review the package again before installing.".into());
        }
        let o = self.offer;
        if prior_receipt(cache, &o.id)? != self.prior_receipt {
            return Err(
                "Installation history changed. Check the latest result and review again.".into(),
            );
        }
        if recheck(&o.id).map_err(LookupFailed)? != o {
            return Err(
                "Package, security data or installed runtimes changed. Review again.".into(),
            );
        }
        let baseline = if results::needs_baseline(&o.id) {
            Some(
                o.preserve
                    .as_ref()
                    .ok_or("Missing runtime review.")?
                    .fingerprint()?,
            )
        } else {
            None
        };
        let record = |state, code| {
            results::record_selection(
                cache,
                (&o.id, &o.version, &o.sha),
                o.previous.as_deref(),
                state,
                baseline.as_deref(),
                code,
                Some(results::Filters {
                    architecture: o.architecture.map(str::to_owned),
                    scope: o.scope.map(str::to_owned),
                }),
            )
        };

        if !o.matches_previous(list((&o, None)).map_err(LookupFailed)?.as_deref()) {
            if o.previous.is_some() {
                return Err("Installed version changed. Review again.".into());
            }
            record(State::ExistingCopy, None)?;
            return Ok(State::ExistingCopy);
        }
        if o.previous.is_some()
            && !o.matches_previous(list((&o, o.scope)).map_err(LookupFailed)?.as_deref())
        {
            return Err("Installed scope changed. Review again.".into());
        }
        if o.preserve
            .as_ref()
            .is_some_and(|p| !p.unchanged(&crate::runtime::scan()))
        {
            return Err("Installed runtimes changed during package checks. Review again.".into());
        }
        crate::updates::check_manager_install(cache, &o.id, &o.version)?;
        if age() >= 300 {
            return Err(ReviewExpired.into());
        }
        record(State::Approved, None)?;
        let exit = match start(&o) {
            ProcessResult::LaunchFailed(code) => {
                record(State::LaunchFailed, code)
                    .map_err(|_| UnrecordedResult(State::LaunchFailed))?;
                return Ok(State::LaunchFailed);
            }
            ProcessResult::WaitFailed(code) => {
                // Never advance to another installer, even if the local receipt cannot be updated.
                record(State::WaitFailed, code).map_err(|_| UnrecordedResult(State::WaitFailed))?;
                return Ok(State::WaitFailed);
            }
            ProcessResult::Exit(n) => n,
        };
        let success = exit == 0;
        let record = |state| record(state, Some(exit)).map_err(|_| UnrecordedResult(state));
        if o.preserve
            .as_ref()
            .is_some_and(|p| !p.verified_after(&crate::runtime::scan(), &o.id, &o.version, success))
        {
            record(State::CheckRuntimes)?;
            return Ok(State::CheckRuntimes);
        }
        if !success {
            record(State::Failed)?;
            return Ok(State::Failed);
        }
        record(State::VerificationPending)?;

        let detected = list((&o, o.scope)).is_ok_and(|output| {
            output.is_some_and(|bytes| {
                bytes.len() <= 1024 * 1024
                    && std::str::from_utf8(&bytes)
                        .is_ok_and(|text| results::observed(text, &o.id, &o.version))
            })
        });
        let outcome = if detected {
            State::VersionObserved
        } else {
            State::Unconfirmed
        };
        record(outcome)?;
        Ok(outcome)
    }
}
#[test]
fn bounded_manager_query() -> Result<()> {
    use std::time::Duration;
    let root = PathBuf::from(std::env::var_os("SystemRoot").unwrap());
    let probe = |script: &str, timeout| {
        query(
            Command::new(root.join("System32/WindowsPowerShell/v1.0/powershell.exe")).args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                script,
            ]),
            timeout,
        )
    };
    let (status, out) = probe("[Console]::Write('fixture'); exit 7", QUERY_TIMEOUT)?;
    assert_eq!(status.code(), Some(7));
    assert_eq!(out, b"fixture");
    assert!(
        probe("[Console]::Write(('x' * 1048577))", QUERY_TIMEOUT)
            .unwrap_err()
            .to_string()
            .contains("too large")
    );
    assert!(
        probe("Start-Sleep -Seconds 30", Duration::from_millis(150))
            .unwrap_err()
            .to_string()
            .contains("timed out")
    );
    Ok(())
}

#[test]
fn rollback_installs_the_pinned_older_version_with_force() {
    let mut o = Offer {
        previous: Some("24.09".into()),
        rollback: true,
        unattended: false,
        architecture: Some("x64"),
        scope: Some("machine"),
        security: None,
        preserve: None,
        exe: "winget.exe".into(),
        id: "7zip.7zip".into(),
        version: "24.08".into(),
        url: String::new(),
        sha: String::new(),
        kind: "msi".into(),
    };
    assert_eq!(
        o.args().unwrap(),
        [
            "install",
            "--id",
            "7zip.7zip",
            "--exact",
            "--version",
            "24.08",
            "--source",
            "winget",
            "--installer-type",
            "msi",
            "--architecture",
            "x64",
            "--scope",
            "machine",
            "--interactive",
            "--force",
            "--disable-interactivity"
        ]
    );
    // A rollback always replaces one known copy, in a known scope.
    o.scope = None;
    assert!(o.args().is_err());
    o.scope = Some("machine");
    o.previous = None;
    assert!(o.args().is_err());
    // Only apps opted into in-app updates.
    o.previous = Some("24.09".into());
    o.id = "Python.Python.3.12".into();
    assert!(o.args().is_err());
}

#[test]
fn automatic_updates_run_silently_and_only_as_upgrades() {
    let mut o = Offer {
        previous: Some("24.08".into()),
        rollback: false,
        unattended: true,
        architecture: Some("x64"),
        scope: Some("machine"),
        security: None,
        preserve: None,
        exe: "winget.exe".into(),
        id: "7zip.7zip".into(),
        version: "24.09".into(),
        url: String::new(),
        sha: String::new(),
        kind: "msi".into(),
    };
    let args = o.args().unwrap();
    assert_eq!(args[0], "upgrade");
    assert!(args.contains(&"--silent") && !args.contains(&"--interactive"));
    assert!(!args.contains(&"--force") && !args.iter().any(|a| a.contains("accept")));
    // Never silent for a new install or a rollback.
    o.previous = None;
    assert!(o.args().is_err());
    o.previous = Some("24.10".into());
    o.rollback = true;
    assert!(o.args().is_err());
    // automatic() takes current-user copies of apps with an open-app check only.
    o.rollback = false;
    o.unattended = false;
    o.previous = Some("24.08".into());
    assert!(automatic(o.clone_for_test()).is_err(), "all users");
    o.scope = Some("user");
    assert!(automatic(o.clone_for_test()).unwrap().unattended);
    o.id = "Demo.Unknown".into();
    assert!(automatic(o).is_err());
}

#[test]
fn rollback_reads_one_newer_listed_version() {
    let list = |version: &str| {
        format!(
            "Name   Id        Version Source\r\n{}\r\n7-Zip  7zip.7zip {version}   winget\r\n",
            "-".repeat(32)
        )
    };
    let listed = ["24.07".to_owned(), "24.08".into(), "24.09".into()];
    assert_eq!(order_key("24.08"), Some([24, 8, 0, 0]));
    for bad in ["24", "24.x", "1.2.3.4.5", "1..2", "-1.2", "9999999999.1"] {
        assert_eq!(order_key(bad), None, "{bad}");
    }
    let target = order_key("24.08").unwrap();
    let current = list("24.09");
    assert_eq!(
        current_listed(current.as_bytes(), "7zip.7zip", &listed, target).unwrap(),
        "24.09"
    );
    for (text, why) in [
        (list("24.08"), "same version"),
        (list("24.07"), "older installed"),
        (list("25.01"), "installed version not listed"),
        (String::from("No installed package found"), "not installed"),
    ] {
        assert!(
            current_listed(text.as_bytes(), "7zip.7zip", &listed, target).is_err(),
            "{why}"
        );
    }
}

#[test]
fn exact_install_arguments() {
    let o = Offer {
        previous: None,
        rollback: false,
        unattended: false,
        architecture: Some("x64"),
        scope: Some("user"),
        security: None,
        preserve: None,
        exe: "winget.exe".into(),
        id: "Python.Python.3.12".into(),
        version: "3.12.1".into(),
        url: String::new(),
        sha: String::new(),
        kind: "burn".into(),
    };
    assert_eq!(
        o.args().unwrap(),
        [
            "install",
            "--id",
            "Python.Python.3.12",
            "--exact",
            "--version",
            "3.12.1",
            "--source",
            "winget",
            "--installer-type",
            "burn",
            "--architecture",
            "x64",
            "--scope",
            "user",
            "--interactive",
            "--no-upgrade",
            "--disable-interactivity"
        ]
    );
    assert!(field("Version: 1\nVersion: 2", "Version:").is_err());
}

#[cfg(test)]
mod workflow {
    use super::*;
    fn sample() -> Offer {
        Offer {
            previous: None,
            rollback: false,
            unattended: false,
            architecture: None,
            scope: None,
            security: None,
            preserve: None,
            exe: "fixture.exe".into(),
            id: "Demo.App".into(),
            version: "1.2".into(),
            url: "https://example.org/app".into(),
            sha: "e".repeat(64),
            kind: "msi".into(),
        }
    }
    #[test]
    fn update_requires_current_copy_and_matching_scope() -> Result<()> {
        for id in [
            "Python.Python.3.12",
            "Microsoft.DotNet.SDK.9",
            "Git.Git.Beta",
            "RProject.R",
            "Demo.App",
        ] {
            assert!(!update_supported(id));
        }
        let mut o = sample();
        o.previous = Some("1.0".into());
        o.id = "Git.Git".into();
        o.scope = Some("machine");
        o.architecture = Some("x64");
        let args = o.args()?;
        assert_eq!(args[0], "upgrade");
        assert!(args.contains(&"--interactive"));
        assert!(!args.contains(&"--no-upgrade"));
        let current = b"Name   Id       Version\n-----------------------\nGit    Git.Git  1.0\n";
        assert!(o.matches_previous(Some(current)));
        assert!(!o.matches_previous(None));
        assert!(!o.matches_previous(Some(
            b"Name   Id       Version\n-----------------------\nGit    Git.Git  1.1\n"
        )));
        assert!(!o.matches_previous(Some(&[current.as_slice(), current.as_slice()].concat())));
        let mut fresh = sample();
        fresh.previous = o.previous.clone();
        fresh.id = o.id.clone();
        fresh.scope = o.scope;
        fresh.architecture = o.architecture;
        let review = Review::from_offer(o, |_| Ok(Some(current.to_vec())))?;
        let summary = review.summary.clone();
        assert!(summary.contains("Update Git.Git  |  1.0 to 1.2"));
        let tmp = tempfile::tempdir()?;
        let cache = tmp.path();
        let error = review
            .execute_at(
                (cache, &crate::schedule::guard(cache)?),
                &summary,
                |_| Ok(fresh),
                |(_, scope)| Ok(scope.is_none().then(|| current.to_vec())),
                |_| panic!("scope changed"),
                || 2,
            )
            .unwrap_err();
        assert!(error.to_string().contains("scope changed"));
        Ok(())
    }
    #[test]
    fn simulated_update_tracks_attempt_and_observation() -> Result<()> {
        let fixture = || {
            let mut o = sample();
            o.previous = Some("1.0".into());
            o.architecture = Some("x64");
            o.scope = Some("user");
            o
        };
        for (exit, observed, expected) in [
            (1, "1.0", State::Failed),
            (0, "1.0", State::Unconfirmed),
            (0, "1.2", State::VersionObserved),
        ] {
            let tmp = tempfile::tempdir()?;
            let cache = tmp.path();
            let listing = |v: &str| {
                format!("Name Id       Version\n---------------------\nDemo Demo.App {v}")
                    .into_bytes()
            };
            let review = Review::from_offer(fixture(), |_| Ok(Some(listing("1.0"))))?;
            let summary = review.summary.clone();
            let mut calls = 0;
            let state = review.execute_at(
                (cache, &crate::schedule::guard(cache)?),
                &summary,
                |_| Ok(fixture()),
                |(_, scope)| {
                    calls += 1;
                    assert_eq!(scope, (calls > 1).then_some("user"));
                    Ok(Some(listing(if calls <= 2 { "1.0" } else { observed })))
                },
                |_| {
                    let rows = results::history(cache).unwrap();
                    assert_eq!(rows[0].state, State::Approved);
                    assert_eq!(rows[0].previous.as_deref(), Some("1.0"));
                    ProcessResult::Exit(exit)
                },
                || 2,
            )?;
            assert_eq!(state, expected);
            let rows = results::history(cache)?;
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].state, expected);
            assert_eq!(rows[0].version_label(), "1.0 \u{2192} 1.2");
        }
        Ok(())
    }
    #[test]
    fn installer_security_uses_exact_package_and_fresh_signed_evidence() -> Result<()> {
        let cache = tempfile::tempdir()?;
        let folder = Path::new("catalog");
        let manifest: serde_json::Value =
            serde_json::from_slice(&std::fs::read(folder.join("publication.json"))?)?;
        let now = manifest["issued"].as_u64().unwrap();
        let check =
            |id: &str, version: &str| Security::lookup(folder, cache.path(), id, version, now);
        assert!(
            check("Mozilla.Firefox", "131.0.1")
                .unwrap_err()
                .to_string()
                .contains("CVE-2024-9680")
        );
        assert!(check("Mozilla.Firefox.ESR", "131.0.1")?.is_none());
        assert!(check("Google.Chrome.Beta", "159.0.8154.111")?.is_none());
        assert!(check("Google.Chrome", "unknown").is_err());
        let before = check("Google.Chrome", "159.0.8154.111")?.unwrap();
        assert!(before.unknown.iter().any(|s| s == "CVE-2026-155242"));
        assert!(before.notice().contains("Impact unverified"));
        let exact = check("Google.Chrome", "159.0.8154.112")?.unwrap();
        assert!(exact.fixed >= 3);
        assert!(check("Google.Chrome", "159.0.8154.113")?.unwrap().earlier >= 3);
        assert!(
            Security::lookup(
                folder,
                cache.path(),
                "Google.Chrome",
                "159.0.8154.112",
                manifest["expires"].as_u64().unwrap()
            )
            .is_err()
        );
        let mut original = review(2);
        original.offer.security = Some(exact);
        let mut changed = sample();
        changed.security = check("Google.Chrome", "159.0.8154.112")?;
        changed.security.as_mut().unwrap().fingerprint = "different".into();
        let error = original
            .execute(
                cache.path(),
                "review",
                |_| Ok(changed),
                |_| panic!("stale review"),
                |_| panic!("unexpected installer"),
            )
            .unwrap_err();
        assert!(error.to_string().contains("security data"));
        let batch = Batch::collect(&["Google.Chrome".into()], |id| {
            let mut o = sample();
            o.id = id.into();
            o.version = "159.0.8154.111".into();
            o.security = check(id, &o.version)?;
            Review::from_offer(o, |_| Ok(None))
        })?;
        assert!(batch.summary().contains("CVE-2026-155242"));
        let json = batch.preview();
        assert!(json["ready"][0]["security"]["unknown"].is_array());
        assert!(!json.to_string().contains("fingerprint"));
        Ok(())
    }

    #[test]
    fn process_coverage_matches_visible_review_and_json() -> Result<()> {
        for (id, covered) in [
            ("Spotify.Spotify", true),
            ("Mozilla.Firefox", true),
            ("Python.Python.3.14", true),
            ("Demo.App", false),
        ] {
            let batch = Batch::collect(&[id.to_string()], |package| {
                let mut offer = sample();
                offer.id = package.to_string();
                Review::from_offer(offer, |_| Ok(None))
            })?;
            assert_eq!(batch.preview()["ready"][0]["process_check"], covered);
            assert_eq!(
                batch.summary().contains("cannot check whether it is open"),
                !covered
            );
        }
        Ok(())
    }
    #[test]
    fn existing_copy_cannot_get_an_install_confirmation() {
        assert!(Review::from_offer(sample(), |_| Ok(Some(Vec::new()))).is_err());
        assert!(Review::from_offer(sample(), |_| Err("offline".into())).is_err());
        assert!(Review::from_offer(sample(), |_| Ok(None)).is_ok());
    }

    #[test]
    fn scoped_verification_keeps_duplicate_guard_broad() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let cache = tmp.path();
        let mut o = sample();
        o.architecture = Some("x64");
        o.scope = Some("user");
        let review = Review::from_offer(o, |_| Ok(None))?;
        let displayed = review.summary.clone();
        let mut calls = Vec::new();
        let state = review.execute_at(
            (cache, &crate::schedule::guard(cache)?),
            &displayed,
            |_| {
                let mut fresh = sample();
                fresh.architecture = Some("x64");
                fresh.scope = Some("user");
                Ok(fresh)
            },
            |(_, scope)| {
                calls.push(scope.map(str::to_owned));
                Ok(None)
            },
            |_| ProcessResult::Exit(0),
            || 2,
        )?;
        assert_eq!(calls, [None, Some("user".to_string())]);
        assert_eq!(state, State::Unconfirmed);
        let versions = ["1.2".to_string()];
        let state = results::recheck(cache, "Demo.App", &versions, |scope| {
            assert_eq!(scope, Some("user"));
            Ok(Some(b"Name   Id        Version Available\n-----------------------------------\nDemo   Demo.App  1.2     1.3".to_vec()))
        })?;
        assert_eq!(state, State::ObservedLater);
        let rows = results::history(cache)?;
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].state, State::Unconfirmed);
        assert_eq!(rows[0].requested, rows[1].requested);
        assert!(rows[1].description().contains("x64 / Current user"));
        let path = cache.join("manager-actions.jsonl");
        let data = std::fs::read_to_string(&path)?;
        for bad in [
            data.replace("user", "--force"),
            data.replace("x64", "unrecognized"),
        ] {
            std::fs::write(&path, bad)?;
            assert!(results::history(cache).is_err());
        }
        Ok(())
    }

    #[test]
    fn manager_filters_require_same_artifact_and_bind_approval() -> Result<()> {
        let mut o = sample();
        let text = format!(
            "Found Demo [Demo.App]\nVersion: 1.2\nInstaller:\n  Installer Type: msi\n  Installer Url: {}\n  Installer SHA256: {}",
            o.url, o.sha
        );
        o.pin_filters(|candidate| {
            Ok(if candidate.scope == Some("user") {
                text.replace("example.org", "different.org")
            } else {
                text.clone()
            })
        })?;
        assert_eq!(o.scope, Some("machine"));
        assert!(o.architecture.is_some());
        assert!(o.args()?.windows(2).any(|w| w == ["--scope", "machine"]));
        let mut another = sample();
        another.pin_filters(|_| Ok("No applicable installer found".into()))?;
        assert_eq!(another, sample());
        let mut user = sample();
        user.pin_filters(|_| Ok(text.clone()))?;
        assert_eq!(user.scope, Some("user"));
        let cache = tempfile::tempdir()?;
        let review = Review::from_offer(user, |_| Ok(None))?;
        assert!(review.summary.contains("Current user"));
        let displayed = review.summary.clone();
        assert!(
            review
                .execute_at(
                    (cache.path(), &crate::schedule::guard(cache.path())?),
                    &displayed,
                    |_| Ok(o),
                    |_| panic!(),
                    |_| panic!(),
                    || 2
                )
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn pinned_selection_requires_identical_metadata() {
        let o = sample();
        let text = format!(
            "Found Demo [Demo.App]\nVersion: 1.2\nInstaller:\n  Installer Type: msi\n  Installer Url: {}\n  Installer SHA256: {}",
            o.url, o.sha
        );
        confirm_selection(&text, &o).unwrap();
        for (from, to) in [
            ("Demo.App", "Demo.Other"),
            ("1.2", "1.3"),
            ("msi", "wix"),
            ("https://", "http://"),
            ("eeee", "aaaa"),
        ] {
            assert!(confirm_selection(&text.replace(from, to), &o).is_err());
        }
        assert!(confirm_selection(&format!("{text}\nFound Other [Other.App]"), &o).is_err());
        assert_eq!(selector("portable (zip)").unwrap(), "portable");
        assert!(selector("--override").is_err());
        assert!(selector("exe (unknown)").is_err());
    }

    fn review(seconds: u64) -> Review {
        Review {
            offer: sample(),
            prior_receipt: None,
            summary: "review".into(),
            shown: Instant::now() - std::time::Duration::from_secs(seconds),
        }
    }
    #[test]
    fn expired_update_keeps_intent_and_selection() -> Result<()> {
        let ids = ["Python.Python.3.12".into(), "Git.Git".into()];
        let mut batch = Batch::collect(&ids, |id| {
            if !update_supported(id) {
                return Err("unsupported".into());
            }
            let mut r = review(301);
            r.offer.id = id.into();
            r.offer.previous = Some("1.0".into());
            Ok(r)
        })?;
        batch.displayed();
        assert_eq!(batch.confirmation().0, Confirmation::Expired);
        assert!(batch.is_update());
        assert_eq!(batch.preview()["action"], "review-winget-update");
        assert_eq!(batch.selected_ids(), ids);
        assert!(batch.summary().contains("Ready to update 1 of 2"));
        Ok(())
    }
    #[test]
    fn batch_confirmation_tracks_oldest_offer_and_preserves_skips() -> Result<()> {
        let ids = ["Demo.App".into(), "Demo.Skip".into(), "Demo.Last".into()];
        let mut batch = Batch::collect(&ids, |id| {
            if id == "Demo.Skip" {
                return Err("unavailable".into());
            }
            let mut r = review(2);
            r.offer.id = id.into();
            Ok(r)
        })?;
        assert_eq!(batch.selected_ids(), ids);
        batch.displayed();
        assert_eq!(batch.confirmation().0, Confirmation::Waiting);
        batch.ready -= std::time::Duration::from_secs(2);
        assert_eq!(batch.confirmation().0, Confirmation::Ready);
        batch.reviews[0].shown -= std::time::Duration::from_secs(300);
        batch.displayed();
        assert_eq!(batch.confirmation(), (Confirmation::Expired, None));
        Ok(())
    }

    #[test]
    fn batch_approval_order_and_failure_isolation() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let cache = temp.path();
        let ids = ["Demo.App".into(), "Demo.Other".into(), "Demo.Last".into()];
        let prepare = |id: &str| {
            let mut r = review(2);
            r.offer.id = id.into();
            r.summary = format!("Review {id}");
            Ok(r)
        };
        for bad in [
            vec![],
            vec!["Demo.App".into(), "demo.app".into()],
            (0..6).map(|i| i.to_string()).collect(),
        ] {
            assert!(Batch::collect(&bad, |_| panic!()).is_err());
        }
        let batch = || {
            let mut b = Batch::collect(&ids, prepare).unwrap();
            b.ready -= std::time::Duration::from_secs(2);
            b
        };
        assert!(
            batch()
                .run(cache, "changed", |_, _, _, _| panic!())
                .is_err()
        );
        let mut b = batch();
        let text = b.summary.clone();
        assert!(text.contains("Review Demo.Last"));
        b.reviews[1].shown -= std::time::Duration::from_secs(301);
        let mut calls = Vec::new();
        let result = b.run(cache, &text, |r, _, i, n| {
            assert!(crate::schedule::guard(cache).is_err());
            assert_eq!(n, 3);
            calls.push(r.offer.id);
            if i == 1 {
                Err("offline".into())
            } else {
                Ok(State::VersionObserved)
            }
        })?;
        assert_eq!(calls, ["Demo.App", "Demo.Last"]);
        assert_eq!(result.retry, ["Demo.Other"]);
        let result = result.message;
        assert!(
            result.contains("offline")
                && result.contains("Review expired")
                && result.contains("Version detected")
        );
        Ok(())
    }
    #[test]
    fn batch_retry_reviews_skips_and_failures_without_reusing_approval() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let ids = [
            "Demo.Skip",
            "Demo.Fail",
            "Demo.Done",
            "Demo.Pending",
            "Demo.Existing",
        ]
        .map(str::to_owned);
        let mut batch = Batch::collect(&ids, |id| {
            if id == "Demo.Skip" {
                return Err("temporarily unavailable".into());
            }
            let mut r = review(2);
            r.offer.id = id.into();
            Ok(r)
        })?;
        batch.ready -= std::time::Duration::from_secs(2);
        let shown = batch.summary.clone();
        let result = batch.run(tmp.path(), &shown, |r, _, _, _| {
            Ok(match r.offer.id.as_str() {
                "Demo.Fail" => State::Failed,
                "Demo.Done" => State::VersionObserved,
                "Demo.Pending" => State::Unconfirmed,
                "Demo.Existing" => State::ExistingCopy,
                _ => panic!("skipped app started"),
            })
        })?;
        assert_eq!(result.retry, ["Demo.Skip", "Demo.Fail"]);
        let mut fresh = Batch::collect(&result.retry, |id| {
            let mut r = review(2);
            r.offer.id = id.into();
            r.summary = format!("New review {id}");
            Ok(r)
        })?;
        fresh.ready -= std::time::Duration::from_secs(2);
        assert!(
            fresh
                .run(tmp.path(), &shown, |_, _, _, _| panic!(
                    "old approval reused"
                ))
                .is_err()
        );
        Ok(())
    }
    #[test]
    fn batch_excludes_unavailable_and_stops_retries_on_runtime_warning() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let ids = [
            "Demo.Missing",
            "Demo.Failed",
            "Demo.Unknown",
            "Demo.Installed",
            "Demo.Runtime",
        ]
        .map(str::to_owned);
        assert!(Batch::collect(&ids, |_| Err("offline".into())).is_err());
        assert!(Batch::collect(&["bad\nname".into()], |_| panic!()).is_err());
        let mut batch = Batch::collect(&ids, |id| {
            if id == "Demo.Missing" {
                return Err("unsupported".into());
            }
            let mut r = review(2);
            r.offer.id = id.to_string();
            r.summary = format!("Install {id}");
            Ok(r)
        })?;
        let summary = batch.summary().to_string();
        let doc = batch.preview();
        assert_eq!(doc["read_only"], true);
        assert_eq!(doc["ready"].as_array().unwrap().len(), 4);
        assert_eq!(doc["ready"][0]["id"], "Demo.Failed");
        assert_eq!(doc["ready"][0]["sha256"], "e".repeat(64));
        assert_eq!(doc["skipped"][0]["id"], "Demo.Missing");
        assert_eq!(doc["skipped"][0]["reason"], "unsupported");
        assert!(!doc.to_string().contains("fixture.exe"));
        assert!(summary.contains("Demo.Missing — Skipped") && summary.contains("4 of 5"));
        batch.ready -= std::time::Duration::from_secs(2);
        let report = batch.run(temp.path(), &summary, |r, _, _, n| {
            assert_eq!(n, 4);
            Ok(match r.offer.id.as_str() {
                "Demo.Failed" => State::Failed,
                "Demo.Unknown" => State::Unconfirmed,
                "Demo.Installed" => State::ExistingCopy,
                "Demo.Runtime" => State::CheckRuntimes,
                _ => panic!("unreviewed app"),
            })
        })?;
        assert!(report.retry.is_empty());
        assert!(!report.complete());
        let json = serde_json::to_value(&report)?;
        assert_eq!(json["items"][0]["id"], "Demo.Missing");
        assert!(json["items"][0]["version"].is_null());
        assert_eq!(json["items"][1]["state"], "failed");
        assert_eq!(json["items"][2]["state"], "unconfirmed");
        for id in ids {
            assert!(report.message.contains(&id));
        }
        assert!(report.message.contains("History"));
        Ok(())
    }
    #[test]
    fn process_blocks_allow_fresh_review_before_and_after_approval() -> Result<()> {
        use crate::updates::ProcessBlock;
        let ids = ["Demo.Open", "Demo.Unavailable", "Demo.Unknown"].map(str::to_owned);
        let err = Batch::collect(&ids, |id| match id {
            "Demo.Open" => Err(ProcessBlock::Open.into()),
            "Demo.Unknown" => Err(ProcessBlock::Unknown.into()),
            _ => Err("Unsupported app".into()),
        })
        .err()
        .ok_or("unexpected approval")?;
        assert_eq!(
            DeferredReview::retry_ids(err.as_ref()),
            ["Demo.Open", "Demo.Unknown"]
        );
        assert!(err.to_string().contains("Unsupported app"));
        let dir = tempfile::tempdir()?;
        let mut batch = Batch::collect(&ids, |id| {
            let mut r = review(2);
            r.offer.id = id.into();
            Ok(r)
        })?;
        batch.ready -= std::time::Duration::from_secs(2);
        let shown = batch.summary.clone();
        let result = batch.run(dir.path(), &shown, |review, _, _, _| {
            match review.offer.id.as_str() {
                "Demo.Open" => Err(ProcessBlock::Open.into()),
                "Demo.Unknown" => Err(ProcessBlock::Unknown.into()),
                _ => Ok(State::VersionObserved),
            }
        })?;
        assert_eq!(result.retry, ["Demo.Open", "Demo.Unknown"]);
        assert_eq!(result.items[1].state, Some(State::VersionObserved));
        assert!(results::history(dir.path())?.is_empty());
        Ok(())
    }
    #[test]
    fn final_lookup_failure_retries_only_before_launch() -> Result<()> {
        for mode in ["offer", "inventory", "changed", "after"] {
            let tmp = tempfile::tempdir()?;
            let mut batch = Batch::collect(&["Demo.App".into()], |_| Ok(review(2)))?;
            batch.ready -= std::time::Duration::from_secs(2);
            let started = std::cell::Cell::new(false);
            let report = batch.run(tmp.path(), "review", |r, lock, _, _| {
                r.execute_at(
                    (tmp.path(), lock),
                    "review",
                    |_| {
                        if mode == "offer" {
                            return Err("offline".into());
                        }
                        let mut offer = sample();
                        if mode == "changed" {
                            offer.sha = "f".repeat(64);
                        }
                        Ok(offer)
                    },
                    |_| {
                        if mode == "inventory" || started.get() {
                            Err("offline".into())
                        } else {
                            Ok(None)
                        }
                    },
                    |_| {
                        assert_eq!(mode, "after");
                        started.set(true);
                        ProcessResult::Exit(0)
                    },
                    || 2,
                )
            })?;
            assert!(!report.complete());
            assert_eq!(started.get(), mode == "after");
            if matches!(mode, "offer" | "inventory") {
                assert_eq!(report.retry, ["Demo.App"]);
                assert!(
                    report
                        .message
                        .contains("Skipped before installation. offline")
                );
            } else {
                assert!(report.retry.is_empty());
            }
            if mode == "after" {
                assert_eq!(report.items[0].state, Some(State::Unconfirmed));
            } else {
                assert!(results::history(tmp.path())?.is_empty());
            }
        }
        Ok(())
    }

    #[test]
    fn expired_during_preflight_requires_fresh_review() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let mut batch = Batch::collect(&["Demo.App".to_string()], |_| Ok(review(2)))?;
        batch.ready -= std::time::Duration::from_secs(2);
        let summary = batch.summary().to_string();
        let result = batch.run(tmp.path(), &summary, |r, lock, _, _| {
            let age = std::cell::Cell::new(299);
            r.execute_at(
                (tmp.path(), lock),
                "review",
                |_| Ok(sample()),
                |_| {
                    age.set(300);
                    Ok(None)
                },
                |_| panic!("expired"),
                || age.get(),
            )
        })?;
        assert_eq!(result.retry, ["Demo.App"]);
        assert!(results::history(tmp.path())?.is_empty());
        Ok(())
    }
    #[test]
    fn batch_success_requires_every_version_observed() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        for state in [
            State::VersionObserved,
            State::Unconfirmed,
            State::ExistingCopy,
            State::CheckRuntimes,
        ] {
            let mut batch = Batch::collect(&["Demo.App".into()], |_| Ok(review(2)))?;
            batch.ready -= std::time::Duration::from_secs(2);
            let report = batch.run(tmp.path(), "review", |_, _, _, _| Ok(state))?;
            assert_eq!(report.complete(), state == State::VersionObserved);
            assert_eq!(report.items[0].version.as_deref(), Some("1.2"));
        }
        Ok(())
    }
    #[test]
    fn no_handoff_without_current_approval() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let cache = tmp.path();
        for (age, text) in [(0, "review"), (300, "review"), (2, "cancelled")] {
            assert!(
                review(age)
                    .execute(
                        cache,
                        text,
                        |_| panic!("lookup before approval"),
                        |_| panic!(),
                        |_| panic!()
                    )
                    .is_err()
            );
        }
        let age = std::cell::Cell::new(299);
        assert!(
            review(2)
                .execute_at(
                    (cache, &crate::schedule::guard(cache)?),
                    "review",
                    |_| Ok(sample()),
                    |_| {
                        age.set(300);
                        Ok(None)
                    },
                    |_| panic!("expired review reached installer"),
                    || age.get()
                )
                .is_err()
        );
        let mut changed = sample();
        changed.sha = "f".repeat(64);
        assert!(
            review(2)
                .execute(cache, "review", |_| Ok(changed), |_| panic!(), |_| panic!())
                .is_err()
        );
        assert!(
            review(2)
                .execute(
                    cache,
                    "review",
                    |_| Ok(sample()),
                    |_| Err("offline".into()),
                    |_| panic!()
                )
                .is_err()
        );
        let lock = crate::schedule::guard(cache)?;
        assert!(
            review(2)
                .execute(cache, "review", |_| panic!(), |_| panic!(), |_| panic!())
                .is_err()
        );
        drop(lock);
        assert!(results::history(cache)?.is_empty());
        let skipped = review(2).execute(
            cache,
            "review",
            |_| Ok(sample()),
            |_| Ok(Some(vec![])),
            |_| panic!(),
        )?;
        assert_eq!(skipped, State::ExistingCopy);
        assert_eq!(results::history(cache)?[0].state, State::ExistingCopy);
        Ok(())
    }
    #[test]
    fn exclusion_added_during_final_lookup_vetoes_handoff() -> Result<()> {
        use crate::exclusions::{Policy, Rule};
        let tmp = tempfile::tempdir()?;
        let cache = tmp.path();
        let mut request = review(2);
        request.offer.id = "Mozilla.Firefox".into();
        let mut current = sample();
        current.id = "Mozilla.Firefox".into();
        let result = request.execute(
            cache,
            "review",
            |_| Ok(current),
            |_| {
                // Model a policy file written after the offer was reviewed.
                let rule = Rule::new("mozilla.firefox", "all", None)?;
                let mut policy = Policy::load(cache)?;
                policy.rules.push(rule);
                std::fs::write(cache.join("exclusions.json"), serde_json::to_vec(&policy)?)?;
                Ok(None)
            },
            |_| panic!("excluded application reached installer"),
        );
        assert!(result.unwrap_err().to_string().contains("settings"));
        assert!(results::history(cache)?.is_empty());
        Ok(())
    }
    #[test]
    fn receipt_change_invalidates_only_the_selected_package() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let cache = tmp.path();
        let request = review(2);
        let write = |id: &str| {
            results::record(
                cache,
                id,
                "1.2",
                &"e".repeat(64),
                State::Approved,
                None,
                None,
            )
        };
        write("Demo.Other")?;
        assert_eq!(prior_receipt(cache, "Demo.App")?, None);
        write("demo.app")?;
        let prior = prior_receipt(cache, "Demo.App")?;
        assert!(prior.is_some());
        assert!(
            request
                .execute(
                    cache,
                    "review",
                    |_| panic!("stale lookup"),
                    |_| panic!(),
                    |_| panic!()
                )
                .unwrap_err()
                .to_string()
                .contains("history changed")
        );
        write("Demo.Last")?;
        assert_eq!(prior_receipt(cache, "Demo.App")?, prior);
        Ok(())
    }
    #[test]
    fn launch_and_wait_failures_have_distinct_diagnostics() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let cache = tmp.path();
        for (process, state, code) in [
            (ProcessResult::LaunchFailed(Some(5)), State::LaunchFailed, 5),
            (ProcessResult::WaitFailed(Some(6)), State::WaitFailed, 6),
        ] {
            let mut request = review(2);
            request.prior_receipt = prior_receipt(cache, &request.offer.id)?;
            let result =
                request.execute(cache, "review", |_| Ok(sample()), |_| Ok(None), |_| process)?;
            assert_eq!(result, state);
            let rows = results::history(cache)?;
            let row = rows.last().unwrap();
            assert_eq!(row.state, state);
            assert_eq!(row.manager_code, Some(code));
            assert!(
                row.description()
                    .contains(&format!("Windows error {code} (0x{code:08X})"))
            );
        }
        Ok(())
    }

    #[test]
    fn journal_failure_after_handoff_reaches_batch_controller() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let cache = tmp.path();
        let mut batch = Batch::collect(&["Demo.App".into(), "Demo.Next".into()], |id| {
            let mut r = review(2);
            r.offer.id = id.into();
            Ok(r)
        })?;
        batch.ready -= std::time::Duration::from_secs(2);
        let summary = batch.summary.clone();
        let report = batch.run(cache, &summary, |r, lock, index, _| {
            assert_eq!(index, 1);
            r.execute_at(
                (cache, lock),
                "review",
                |_| Ok(sample()),
                |_| Ok(None),
                |_| {
                    assert_eq!(results::history(cache).unwrap()[0].state, State::Approved);
                    std::fs::write(cache.join("manager-actions.jsonl"), b"truncated").unwrap();
                    ProcessResult::Exit(0)
                },
                || 2,
            )
        })?;
        assert!(!report.complete());
        assert!(report.retry.is_empty());
        assert!(
            report.items[0]
                .detail
                .contains("History could not be saved")
        );
        assert!(report.items[1].detail.contains("Skipped"));
        Ok(())
    }
    #[test]
    fn uncertain_runtime_wait_or_lost_receipt_stops_remaining_installers() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        for (state, recorded, reason) in [
            (State::WaitFailed, true, "previous installer"),
            (State::WaitFailed, false, "previous installer"),
            (State::CheckRuntimes, true, "installed runtimes"),
            (State::CheckRuntimes, false, "installed runtimes"),
            (State::VerificationPending, false, "History storage"),
            (State::Failed, false, "History storage"),
            (State::VersionObserved, false, "History storage"),
        ] {
            let ids = ["Demo.One", "Demo.Two", "Demo.Three"].map(str::to_owned);
            let mut batch = Batch::collect(&ids, |id| {
                let mut r = review(2);
                r.offer.id = id.to_string();
                Ok(r)
            })?;
            batch.ready -= std::time::Duration::from_secs(2);
            let summary = batch.summary.clone();
            let mut calls = 0;
            let report = batch.run(tmp.path(), &summary, |_, _, i, _| {
                calls += 1;
                match i {
                    1 => Ok(State::LaunchFailed),
                    2 if recorded => Ok(state),
                    2 => Err(UnrecordedResult(state).into()),
                    _ => panic!("installer may still be running"),
                }
            })?;
            assert_eq!(calls, 2);
            assert!(report.retry.is_empty());
            assert!(report.message.contains("Demo.Three — Skipped"));
            assert!(report.items[2].detail.contains(reason));
            assert!(!report.complete());
        }
        Ok(())
    }
    #[test]
    fn manager_exit_requires_exact_version_evidence() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let cache = tmp.path();
        for (success, evidence, expected) in [
            (false, None, State::Failed),
            (true, None, State::Unconfirmed),
            (true, Some("1.1"), State::Unconfirmed),
            (true, Some("1.2"), State::VersionObserved),
        ] {
            let mut calls = 0;
            let mut request = review(2);
            request.prior_receipt = prior_receipt(cache, &request.offer.id)?;
            let result=request.execute(cache,"review",|id|{assert_eq!(id,"Demo.App");Ok(sample())},|_|{
            calls+=1;
            if calls==1{return Ok(None)}
            assert_eq!(results::history(cache)?.last().unwrap().state,State::VerificationPending);
            let v=evidence.ok_or("post-check unavailable")?;
            Ok(Some(format!("Name Id       Version Available\n-------------------------------\nDemo Demo.App {v}     1.3").into_bytes()))
        },|offer|{
            assert_eq!(offer,&sample());
            assert_eq!(results::history(cache).unwrap().last().unwrap().state,State::Approved);
            ProcessResult::Exit(if success {0} else {0x8A150001})
        });
            assert_eq!(calls, if success { 2 } else { 1 });
            assert_eq!(result?, expected);
            assert_eq!(
                results::history(cache)?.last().unwrap().manager_code,
                Some(if success { 0 } else { 0x8A150001 })
            );
            assert_eq!(results::history(cache)?.last().unwrap().state, expected);
        }
        assert_eq!(results::history(cache)?.len(), 4);
        Ok(())
    }
}
