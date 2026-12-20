//! Explicit approval for one fresh user-scoped macOS installation.
use super::{Failure, publisher::macos};
use crate::{
    preferences::Preferences,
    updates::{self, InstallState, results},
};
use std::{
    fs,
    io::{self, IsTerminal},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn destination(home: &Path, uid: u32) -> Result<PathBuf> {
    let apps = home.join("Applications");
    for path in [home, apps.as_path()] {
        let m = path.symlink_metadata()?;
        if uid == 0
            || !m.is_dir()
            || m.uid() != uid
            || m.mode() & 0o022 != 0
            || path.canonicalize()? != path
        {
            return Err("Require an existing user-owned home and Applications directory without shared write access".into());
        }
    }
    Ok(apps)
}

fn current_user() -> Result<u32> {
    // SAFETY: these identity queries take no pointers and cannot fail.
    let (uid, euid) = unsafe { (libc::getuid(), libc::geteuid()) };
    if uid == 0 || uid != euid {
        return Err("Elevated session".into());
    }
    Ok(uid)
}

struct Location {
    home: PathBuf,
    apps: PathBuf,
    uid: u32,
    identity: (u64, u64, u64, u64),
}
impl Location {
    fn new(home: &Path, uid: u32) -> Result<Self> {
        let apps = destination(home, uid)?;
        let a = home.symlink_metadata()?;
        let b = apps.symlink_metadata()?;
        Ok(Self {
            home: home.to_owned(),
            apps,
            uid,
            identity: (a.dev(), a.ino(), b.dev(), b.ino()),
        })
    }
    fn check(&self) -> Result<()> {
        if current_user()? != self.uid {
            return Err("Installation user changed".into());
        }
        let fresh = Self::new(&self.home, self.uid)?;
        if fresh.apps != self.apps || fresh.identity != self.identity {
            return Err("Installation destination changed. Review again.".into());
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InstallStage {
    CheckingReview,
    Downloading,
    VerifyingBundle,
    Installing,
    SavingResult,
    AwaitingScan,
}
impl InstallStage {
    pub fn label(self) -> &'static str {
        match self {
            Self::CheckingReview => "Rechecking the approved VS Code installation plan",
            Self::Downloading => "Downloading VS Code",
            Self::VerifyingBundle => "Verifying and staging the signed VS Code app",
            Self::Installing => "Placing VS Code in the approved Applications folder",
            Self::SavingResult => "Saving the local installation result",
            Self::AwaitingScan => "VS Code copied. Version verification is pending the next scan.",
        }
    }
    pub fn text(self) -> String {
        format!(
            "VS Code installation\n\n{}\n\nClosing this view does not cancel the operation.",
            self.label()
        )
    }
}

pub struct InstallRequest {
    location: Location,
    review: updates::InstallPreview,
    cache: PathBuf,
    token: String,
    summary: String,
    rate: u64,
}
impl InstallRequest {
    pub fn prepare(folder: &Path, cache: &Path) -> Result<Self> {
        let uid = current_user()?;
        let home = PathBuf::from(std::env::var_os("HOME").ok_or("Missing HOME")?);
        let location = Location::new(&home, uid)?;
        let review =
            updates::install_preview(folder, cache, &["microsoft.visualstudiocode".into()])?;
        if review.states == [InstallState::PendingVerification] {
            return Err(InstallState::PendingVerification.message().into());
        }
        if review.states != [InstallState::NoCopyDetected] {
            return Err(
                "Fresh install unavailable. Check install-plan microsoft.visualstudiocode".into(),
            );
        }
        let id = review.review_id().ok_or("missing review")?;
        let a = review.plan.items()[0]
            .artifact
            .as_ref()
            .ok_or("missing archive")?;
        let team = super::publisher::expected(a).map_err(Failure::guidance)?;
        let rate = Preferences::load(cache)?.limits().slots(1)?.1;
        let hash = ring::digest::digest(
            &ring::digest::SHA256,
            &serde_json::to_vec(&(
                "code-install-v2",
                id,
                &location.apps,
                location.uid,
                location.identity,
                team,
                rate,
            ))?,
        );
        let token: String = hash.as_ref()[..8]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let summary = format!(
            "Install Visual Studio Code {} ({}) for this user in {:?}\nURL {}\nSHA-256 {}\nApple team {}. Rate limit {} bytes/sec (0 unlimited).\nNo elevation, replacement, launch or automatic rollback. The next complete scan checks the installed version.",
            a.version,
            a.architecture,
            location.apps.join("Visual Studio Code.app"),
            a.url,
            a.sha256,
            team,
            rate
        );
        Ok(Self {
            location,
            review,
            cache: cache.to_owned(),
            token,
            summary,
            rate,
        })
    }
    pub fn review_seconds(&self, now: u64) -> u64 {
        self.review.plan.review_seconds(now)
    }
    pub fn summary(&self) -> &str {
        &self.summary
    }
    pub fn token(&self) -> &str {
        &self.token
    }
    pub fn install(self, approved: &str) -> Result<String> {
        self.install_with_progress(approved, |_| {})
    }
    pub fn install_with_progress(
        self,
        approved: &str,
        progress: impl Fn(InstallStage),
    ) -> Result<String> {
        if approved != self.token {
            return Err("Installation approval does not match review".into());
        }
        progress(InstallStage::CheckingReview);
        let id = self.review.review_id().ok_or("missing review")?;
        let a = self.review.plan.items()[0]
            .artifact
            .as_ref()
            .ok_or("missing archive")?;
        let deadline = self.review.plan.deadline();
        self.location.check()?;
        let _guard = crate::schedule::guard(&self.cache)?;
        results::history(&self.cache)?;
        if Preferences::load(&self.cache)?.limits().slots(1)?.1 != self.rate {
            return Err("Transfer settings changed".into());
        }
        self.review.recheck_locked(&self.cache, id)?;
        progress(InstallStage::Downloading);
        let mut staged = super::stage(
            a,
            self.rate,
            deadline,
            &|a, r, file| super::transfer(a, r, file, deadline, None),
            |delay| {
                std::thread::sleep(delay);
                Ok(())
            },
        )
        .map_err(Failure::guidance)?;
        self.location.check()?;
        let dir = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(&self.location.apps)?;
        progress(InstallStage::VerifyingBundle);
        macos::stage_code(a, &mut staged.file, &dir).map_err(Failure::guidance)?;
        let mut attempt = None;
        macos::place_code(&dir, &self.location.apps, || {
            self.location.check().map_err(|_| Failure::Storage)?;
            self.review
                .recheck_locked(&self.cache, id)
                .map_err(|_| Failure::Expired)?;
            super::fresh(deadline)?;
            attempt = Some(results::begin_attempt(&self.cache, a).map_err(|_| Failure::Storage)?);
            progress(InstallStage::Installing);
            Ok(())
        })
        .map_err(Failure::guidance)?;
        progress(InstallStage::SavingResult);
        attempt.ok_or("missing installer attempt")?.finish(
            SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
            Some(0),
        )
        .map_err(
            |_| "VS Code copied but result could not be saved. Check Applications before retrying",
        )?;
        progress(InstallStage::AwaitingScan);
        Ok(InstallStage::AwaitingScan.label().into())
    }
}

pub fn interactive(folder: &Path, cache: &Path) -> Result<()> {
    if !io::stdin().is_terminal() || !io::stderr().is_terminal() {
        return Err("Interactive terminal required".into());
    }
    let request = InstallRequest::prepare(folder, cache)?;
    let token = request.token().to_owned();
    eprintln!("{}\nType INSTALL {token} to continue.", request.summary());
    let mut answer = String::new();
    io::stdin().read_line(&mut answer)?;
    if answer.trim() != format!("INSTALL {token}") {
        return Err("Cancelled".into());
    }
    let result = request.install_with_progress(&token, |stage| eprintln!("{}", stage.label()))?;
    eprintln!("{result}");
    Ok(())
}
use std::os::unix::fs::PermissionsExt;

#[test]
fn code_destination_and_exclusive_move() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().canonicalize().unwrap();
    let apps = home.join("Applications");
    fs::create_dir(&apps).unwrap();
    for path in [&home, &apps] {
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let uid = home.metadata().unwrap().uid();
    assert!(destination(&home, 0).is_err());
    if uid != 0 {
        assert_eq!(destination(&home, uid).unwrap(), apps);
    }
    let stage = tempfile::tempdir_in(&apps).unwrap();
    let name = "Visual Studio Code.app";
    fs::create_dir(stage.path().join(name)).unwrap();
    assert!(macos::place_code(&stage, &apps, || Err(Failure::Expired)).is_err());
    assert!(!apps.join(name).exists());
    macos::place_code(&stage, &apps, || Ok(())).unwrap();
    fs::create_dir(stage.path().join(name)).unwrap();
    assert!(macos::place_code(&stage, &apps, || Ok(())).is_err());
    fs::set_permissions(&apps, fs::Permissions::from_mode(0o777)).unwrap();
    assert!(destination(&home, uid).is_err());
}

#[test]
fn code_location_rejects_replaced_parent_and_permission_changes() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().canonicalize().unwrap();
    let apps = home.join("Applications");
    fs::create_dir(&apps).unwrap();
    let uid = home.metadata().unwrap().uid();
    if uid == 0 {
        assert!(Location::new(&home, uid).is_err());
        return;
    }
    let location = Location::new(&home, uid).unwrap();
    assert!(location.check().is_ok());
    fs::set_permissions(&apps, fs::Permissions::from_mode(0o777)).unwrap();
    assert!(location.check().is_err());
    fs::set_permissions(&apps, fs::Permissions::from_mode(0o700)).unwrap();
    fs::rename(&apps, home.join("previous-applications")).unwrap();
    fs::create_dir(&apps).unwrap();
    assert!(location.check().is_err());
    assert!(home.join("previous-applications").is_dir());
}

#[test]
fn code_install_progress_requires_consent_and_a_local_review() {
    use std::cell::RefCell;
    let root = tempfile::tempdir().unwrap();
    let home = root.path().canonicalize().unwrap();
    fs::create_dir(home.join("Applications")).unwrap();
    let uid = home.metadata().unwrap().uid();
    if uid == 0 {
        assert!(Location::new(&home, uid).is_err());
        return;
    }
    let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("catalog");
    let manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(folder.join("publication.json")).unwrap()).unwrap();
    let request = || {
        let plan = crate::publication::plan::preview(
            &folder,
            &home.join("plan"),
            "macos",
            "arm64",
            &["microsoft.visualstudiocode".into()],
            manifest["issued"].as_u64().unwrap(),
        )
        .unwrap();
        InstallRequest {
            location: Location::new(&home, uid).unwrap(),
            review: updates::InstallPreview::demo(plan),
            cache: home.join("untouched"),
            token: "fixture-consent".into(),
            summary: "offline fixture; never installs".into(),
            rate: 0,
        }
    };
    let stages = RefCell::new(Vec::new());
    let error = request()
        .install_with_progress("wrong", |s| stages.borrow_mut().push(s))
        .unwrap_err();
    assert!(error.to_string().contains("approval does not match"));
    assert!(stages.borrow().is_empty());
    assert!(!home.join("untouched").exists());
    let error = request()
        .install_with_progress("fixture-consent", |s| stages.borrow_mut().push(s))
        .unwrap_err();
    assert!(error.to_string().contains("missing review"));
    assert_eq!(*stages.borrow(), [InstallStage::CheckingReview]);
    assert!(!home.join("untouched").exists());
    assert!(!home.join("Applications/Visual Studio Code.app").exists());
}
