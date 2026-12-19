//! Explicit terminal approval for one fresh user-scoped macOS installation.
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

pub fn interactive(folder: &Path, cache: &Path) -> Result<()> {
    if !io::stdin().is_terminal() || !io::stderr().is_terminal() {
        return Err("Interactive terminal required".into());
    }
    // SAFETY: these identity queries take no pointers and cannot fail.
    let (uid, euid) = unsafe { (libc::getuid(), libc::geteuid()) };
    if uid != euid {
        return Err("Elevated session".into());
    }
    let home = PathBuf::from(std::env::var_os("HOME").ok_or("Missing HOME")?);
    let apps = destination(&home, uid)?;
    let review = updates::install_preview(folder, cache, &["microsoft.visualstudiocode".into()])?;
    if review.states != [InstallState::NoCopyDetected] {
        return Err(
            "Fresh install unavailable. Check install-plan microsoft.visualstudiocode".into(),
        );
    }
    let id = review.review_id().ok_or("missing review")?.to_owned();
    let a = review.plan.items()[0]
        .artifact
        .as_ref()
        .ok_or("missing archive")?
        .clone();
    let team = super::publisher::expected(&a).map_err(Failure::guidance)?;
    let rate = Preferences::load(cache)?.limits().slots(1)?.1;
    let deadline = review.plan.deadline();
    let hash = ring::digest::digest(
        &ring::digest::SHA256,
        &serde_json::to_vec(&("code-install-v1", &id, &apps, team, rate))?,
    );
    let token: String = hash.as_ref()[..8]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    eprintln!(
        "Install Visual Studio Code {} ({}) for this user in {:?}\nURL {}\nSHA256 {}\nApple team {}. Rate limit {} bytes/sec (0 unlimited).\nNo elevation, replacement, launch or automatic rollback. Type INSTALL {token} to continue.",
        a.version,
        a.architecture,
        apps.join("Visual Studio Code.app"),
        a.url,
        a.sha256,
        team,
        rate
    );
    let mut answer = String::new();
    io::stdin().read_line(&mut answer)?;
    if answer.trim() != format!("INSTALL {token}") {
        return Err("Cancelled".into());
    }
    let _guard = crate::schedule::guard(cache)?;
    results::history(cache)?;
    if Preferences::load(cache)?.limits().slots(1)?.1 != rate {
        return Err("Transfer settings changed".into());
    }
    review.recheck_locked(cache, &id)?;
    let mut staged = super::stage(
        &a,
        rate,
        deadline,
        &|a, r, file| super::transfer(a, r, file, deadline),
        std::thread::sleep,
    )
    .map_err(Failure::guidance)?;
    let dir = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(destination(&home, uid)?)?;
    macos::stage_code(&a, &mut staged.file, &dir).map_err(Failure::guidance)?;
    macos::place_code(&dir, &apps, || {
        destination(&home, uid).map_err(|_| Failure::Storage)?;
        review
            .recheck_locked(cache, &id)
            .map_err(|_| Failure::Expired)?;
        super::fresh(deadline)
    })
    .map_err(Failure::guidance)?;
    results::record_exit(
        cache,
        &a,
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
        Some(0),
    )
    .map_err(
        |_| "VS Code copied but result could not be saved. Check Applications before retrying",
    )?;
    eprintln!("VS Code copied. Verification pending the next scan.");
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
