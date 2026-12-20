//! Opt-in fresh Firefox pilot. No path, switch or package can be supplied by a caller.
#[cfg(windows)]
use super::Artifact;
use super::Failure;
use std::path::Path;
#[cfg(windows)]
use std::process::Command;

#[cfg(windows)]
const OPTIONS: [&str; 4] = [
    "/norestart",
    "PREVENT_REBOOT_REQUIRED=true",
    "REMOVE_DISTRIBUTION_DIR=false",
    "OPTIONAL_EXTENSIONS=false",
];

#[cfg(windows)]
fn command(system: &Path, path: &Path) -> Command {
    let mut cmd = Command::new(system.join("msiexec.exe"));
    cmd.current_dir(system)
        .arg("/i")
        .arg(path)
        .args(OPTIONS)
        .stdin(std::process::Stdio::null());
    cmd
}

#[cfg(windows)]
fn handoff(
    artifact: &Artifact,
    staged: &mut std::fs::File,
    verify: impl FnOnce(&Artifact, &Path) -> Result<(), Failure>,
    recheck: impl FnOnce() -> Result<(), Failure>,
    run: impl FnOnce(&Path),
) -> Result<(), Failure> {
    if artifact.id != "mozilla.firefox"
        || artifact.architecture != "x64"
        || super::publisher::expected(artifact).is_err()
    {
        return Err(Failure::UnsupportedPublisher);
    }
    super::inspect(artifact, staged, |a, path| {
        verify(a, path)?;
        recheck()?;
        run(path);
        Ok(())
    })
}

#[cfg(feature = "firefox-pilot")]
#[cfg(windows)]
fn system_directory() -> std::io::Result<std::path::PathBuf> {
    use std::{ffi::OsString, os::windows::ffi::OsStringExt, path::PathBuf};
    let mut buf = [0u16; 32768];
    // SAFETY: the Windows binding receives the entire writable slice and its length.
    let n =
        unsafe { windows::Win32::System::SystemInformation::GetSystemDirectoryW(Some(&mut buf)) }
            as usize;
    if n == 0 || n >= buf.len() {
        return Err(std::io::Error::other("system directory unavailable"));
    }
    let system = PathBuf::from(OsString::from_wide(&buf[..n]));
    let root = std::env::var_os("SystemRoot")
        .ok_or_else(|| std::io::Error::other("missing system root"))?;
    if !system.is_absolute()
        || system.canonicalize()? != Path::new(&root).join("System32").canonicalize()?
        || !system.join("msiexec.exe").is_file()
    {
        return Err(std::io::Error::other("unexpected system directory"));
    }
    Ok(system)
}

#[cfg(feature = "firefox-pilot")]
pub fn interactive(
    folder: &Path,
    cache: &Path,
    update: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    use std::io::IsTerminal;
    if !std::io::stdin().is_terminal() || !std::io::stderr().is_terminal() {
        return Err("interactive terminal required".into());
    }
    let request = InstallRequest::prepare_action(folder, cache, update)?;
    let verb = if update { "UPDATE" } else { "INSTALL" };
    let token = request.token().to_owned();
    eprintln!(
        "{}\nType {verb} FIREFOX {token} to proceed.",
        request.summary()
    );
    let mut input = String::new();
    std::io::stdin().read_line(&mut input)?;
    if input.trim() != format!("{verb} FIREFOX {token}") {
        return Err("cancelled before download".into());
    }
    let result = request.install_with_progress(&token, |stage| eprintln!("{}", stage.label()))?;
    eprintln!("{result}");
    Ok(())
}

#[cfg(feature = "firefox-pilot")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InstallStage {
    CheckingReview,
    Downloading,
    VerifyingPackage,
    StagingBundle,
    VerifyingStagedBundle,
    Installing,
    SavingResult,
    #[cfg(windows)]
    CheckingInstalled,
    AwaitingScan,
}
#[cfg(feature = "firefox-pilot")]
impl InstallStage {
    pub fn label(self) -> &'static str {
        match self {
            Self::CheckingReview => "Rechecking the approved installation plan",
            Self::Downloading => "Downloading Firefox",
            Self::VerifyingPackage => "Verifying the download and publisher",
            Self::StagingBundle => "Copying Firefox into private staging",
            Self::VerifyingStagedBundle => "Verifying the staged Firefox app",
            Self::Installing => "Applying the approved Firefox installation",
            #[cfg(windows)]
            Self::CheckingInstalled => "Checking the installed Firefox version and publisher",
            Self::SavingResult => "Saving the local installation result",
            Self::AwaitingScan => {
                "Installation reported success. Version verification is pending the next scan."
            }
        }
    }
    pub fn text(self) -> String {
        format!(
            "Firefox installation\n\n{}\n\nClosing this view does not cancel the operation. No other installation is started.",
            self.label()
        )
    }
}
#[cfg(feature = "firefox-pilot")]
pub struct InstallRequest {
    #[cfg(target_os = "macos")]
    previous: Option<super::publisher::macos::update::Existing>,
    review: crate::updates::InstallPreview,
    cache: std::path::PathBuf,
    token: String,
    summary: String,
    rate: u64,
}
#[cfg(feature = "firefox-pilot")]
impl InstallRequest {
    pub fn review_seconds(&self, now: u64) -> u64 {
        self.review.plan.review_seconds(now)
    }
    pub fn summary(&self) -> &str {
        &self.summary
    }
    pub fn token(&self) -> &str {
        &self.token
    }
    pub fn prepare(folder: &Path, cache: &Path) -> Result<Self, Box<dyn std::error::Error>> {
        Self::prepare_action(folder, cache, false)
    }
    pub fn is_update(&self) -> bool {
        #[cfg(target_os = "macos")]
        {
            self.previous.is_some()
        }
        #[cfg(windows)]
        {
            false
        }
    }
    pub fn prepare_action(
        folder: &Path,
        cache: &Path,
        update: bool,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        use crate::{
            preferences::Preferences,
            updates::{self, InstallState},
        };
        #[cfg(windows)]
        system_directory()?;
        let review = updates::install_preview(folder, cache, &["mozilla.firefox".into()])?;
        if review.states == [InstallState::PendingVerification] {
            return Err(InstallState::PendingVerification.message().into());
        }
        if review.states == [InstallState::UnsignedImage] {
            return Err(super::UNSIGNED_IMAGE.into());
        }
        if update {
            if !cfg!(target_os = "macos") || review.states != [InstallState::ExistingCopy] {
                return Err("no eligible update. Check install-plan mozilla.firefox".into());
            }
        } else if review.states != [InstallState::NoCopyDetected] {
            return Err("fresh install unavailable. Check install-plan mozilla.firefox".into());
        }
        let id = review.review_id().ok_or("missing review")?.to_owned();
        let a = review.plan.items()[0]
            .artifact
            .as_ref()
            .ok_or("missing Firefox installer")?
            .clone();
        if let Some(reason) = super::unsigned_image(&a) {
            return Err(reason.into());
        }

        let limits = Preferences::load(cache)?.limits();
        let (_, rate) = limits.slots(1)?;
        #[cfg(target_os = "macos")]
        let previous = if update {
            Some(super::publisher::macos::update::existing(&a).map_err(Failure::guidance)?)
        } else {
            None
        };
        #[cfg(target_os = "macos")]
        let options = ("/Applications/Firefox.app", &previous, "43AQ936H96");
        #[cfg(windows)]
        let options = OPTIONS;
        let fingerprint = ring::digest::digest(
            &ring::digest::SHA256,
            &serde_json::to_vec(&("firefox-action-v2", update, &id, options, rate))?,
        );
        let token: String = fingerprint.as_ref()[..8]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let speed = if rate == 0 {
            "Unlimited".to_string()
        } else {
            format!("{} MiB/s", rate / 1048576)
        };
        #[cfg(windows)]
        let impact = "All users in Program Files. Windows may ask for administrator approval.\n\nThe silent installer adds shortcuts, Mozilla Maintenance Service and the default browser agent. Optional extensions are disabled. Distribution files are preserved. No forced restart or automatic rollback.";
        #[cfg(target_os = "macos")]
        let impact = "All users at /Applications/Firefox.app. Write access is required.\n\nPatchHandler checks the app before and after copying it. It will not request elevation, replace an existing copy or launch Firefox. No automatic rollback.";
        #[cfg(target_os = "macos")]
        let impact = if let Some(old) = &previous {
            format!(
                "Update Firefox {} in /Applications for all users. The app must stay closed. The previous bundle will remain in /Applications/.patchhandler-firefox-previous. Settings and profiles are not backed up. Restoring older software can expose vulnerabilities or incompatible profile data. No automatic rollback.",
                old.version
            )
        } else {
            impact.to_owned()
        };
        let signer = super::publisher::expected(&a).map_err(Failure::guidance)?;
        let summary = format!(
            "Mozilla Firefox {}   /   Stable   /   {}   /   en-US\n{impact}\n\nExpected signer   {signer}\nTemporary download speed limit   {speed}\n{}\nSHA-256   {}",
            a.version, a.architecture, a.url, a.sha256
        );

        Ok(Self {
            #[cfg(target_os = "macos")]
            previous,
            review,
            cache: cache.to_owned(),
            token,
            summary,
            rate,
        })
    }
    pub fn install(self, approved: &str) -> Result<String, Box<dyn std::error::Error>> {
        self.install_with_progress(approved, |_| {})
    }
    /// Reports named stages only. Progress cannot grant consent or authorize a retry.
    pub fn install_with_progress(
        self,
        approved: &str,
        progress: impl Fn(InstallStage),
    ) -> Result<String, Box<dyn std::error::Error>> {
        use crate::{preferences::Preferences, updates::results};
        use std::time::{SystemTime, UNIX_EPOCH};
        if approved != self.token {
            return Err("installation approval does not match review".into());
        }
        progress(InstallStage::CheckingReview);
        let cache = &self.cache;
        let rate = self.rate;
        let review = self.review;
        let id = review.review_id().ok_or("missing review")?.to_owned();
        let a = review.plan.items()[0]
            .artifact
            .as_ref()
            .ok_or("missing installer")?
            .clone();
        let deadline = review.plan.deadline();
        #[cfg(windows)]
        let system = system_directory()?;
        let _guard = crate::schedule::guard(cache)?;
        results::history(cache)?;
        if Preferences::load(cache)?.limits().slots(1)?.1 != rate {
            return Err("transfer settings changed".into());
        }
        review.recheck_locked(cache, &id)?;
        progress(InstallStage::Downloading);
        let mut staged = super::stage(
            &a,
            rate,
            deadline,
            &|a, r, file| super::transfer(a, r, file, deadline, None),
            |delay| {
                std::thread::sleep(delay);
                Ok(())
            },
        )
        .map_err(Failure::guidance)?;
        progress(InstallStage::VerifyingPackage);
        let mut attempt = None;
        #[cfg(target_os = "macos")]
        {
            let mut copied = false;
            let checked = super::inspect(&a, &mut staged.file, |artifact, path| {
                super::fresh(deadline)?;
                super::publisher::macos::install_firefox(
                    self.previous.as_ref(),
                    artifact,
                    path,
                    || {
                        review
                            .recheck_locked(cache, &id)
                            .map_err(|_| Failure::Expired)?;
                        attempt =
                            Some(results::begin_attempt(cache, &a).map_err(|_| Failure::Storage)?);
                        progress(InstallStage::Installing);
                        Ok(())
                    },
                    &progress,
                )?;
                copied = true;
                Ok(())
            });
            if copied {
                progress(InstallStage::SavingResult);
                let at = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
                attempt.ok_or("missing installer attempt")?.finish(at,Some(0)).map_err(|_|"Firefox copied but result could not be saved. Check Applications before retrying")?;
                eprintln!("Firefox copied. Version verification pending the next scan.");
            }
            checked.map_err(Failure::guidance)?;
        }
        #[cfg(target_os = "macos")]
        let restart: Option<results::Restart> = None;
        #[cfg(windows)]
        let restart = {
            let mut outcome = None;
            let checked = handoff(
                &a,
                &mut staged.file,
                |artifact, path| {
                    super::fresh(deadline)?;
                    super::publisher::check(artifact, path)
                },
                || {
                    review
                        .recheck_locked(cache, &id)
                        .map_err(|_| Failure::Expired)?;
                    attempt =
                        Some(results::begin_attempt(cache, &a).map_err(|_| Failure::Storage)?);
                    Ok(())
                },
                |path| {
                    progress(InstallStage::Installing);
                    outcome = Some(command(&system, path).status());
                },
            );
            if let Some(exit) = outcome {
                progress(InstallStage::SavingResult);
                let code = exit.as_ref().ok().and_then(|status| status.code());
                let at = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
                attempt.ok_or("missing installer attempt")?.finish(at,code).map_err(|_|format!("installer attempted, exit {code:?}, result could not be saved. Check installed apps before retrying"))?;
                eprintln!("Installer exit {code:?}. Check installation history before retrying.");
                checked.map_err(|_| "installer attempted but temporary package cleanup failed")?;
                exit?;
                let restart = results::restart(&a, code);
                if code != Some(0) && restart.is_none() {
                    if let (Some(exit), Some(hint)) = (code, results::failure_guidance(&a, code)) {
                        return Err(format!("Setup exited with {exit}. {hint}").into());
                    }
                    return Err(
                        "Setup completion unknown. Check installed apps before retrying.".into(),
                    );
                }
                if code == Some(0) {
                    progress(InstallStage::CheckingInstalled);
                    match results::confirm_windows(cache, &a, at) {
                        Ok(true) => {
                            return Ok(format!(
                                "Firefox {} installed. Version and Mozilla signature verified.",
                                a.version
                            ));
                        }
                        Ok(false) => {}
                        Err(_) => {
                            return Ok("Firefox setup finished, but the installation check could not be completed. Scan again before retrying.".into());
                        }
                    }
                }
                restart
            } else {
                checked.map_err(Failure::guidance)?;
                return Err("installer was not started".into());
            }
        };
        progress(InstallStage::AwaitingScan);
        Ok(match restart {
            Some(r) => format!(
                "{}. After Windows restarts, scan again to verify Firefox. Do not repeat the installation.",
                r.label()
            ),
            None => {
                "Firefox installation finished. The next scan will check the installed version."
                    .into()
            }
        })
    }
}

#[cfg(all(test, feature = "firefox-pilot"))]
mod progress_tests {
    use super::*;
    use std::cell::RefCell;

    fn fixture() -> (tempfile::TempDir, InstallRequest) {
        let root = tempfile::tempdir().unwrap();
        let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("catalog");
        let manifest: serde_json::Value =
            serde_json::from_slice(&std::fs::read(folder.join("publication.json")).unwrap())
                .unwrap();
        let plan = crate::publication::plan::preview(
            &folder,
            &root.path().join("plan"),
            "windows",
            "x64",
            &["mozilla.firefox".into()],
            manifest["issued"].as_u64().unwrap(),
        )
        .unwrap();
        let request = InstallRequest {
            #[cfg(target_os = "macos")]
            previous: None,
            review: crate::updates::InstallPreview::demo(plan),
            cache: root.path().join("untouched"),
            token: "fixture-approval".into(),
            summary: "offline fixture; never installs".into(),
            rate: 0,
        };
        (root, request)
    }

    #[test]
    fn install_progress_never_promotes_missing_consent_or_review() {
        let (root, request) = fixture();
        let stages = RefCell::new(Vec::new());
        let error = request
            .install_with_progress("wrong", |stage| stages.borrow_mut().push(stage))
            .unwrap_err();
        assert!(error.to_string().contains("approval does not match"));
        assert!(stages.borrow().is_empty());
        assert!(!root.path().join("untouched").exists());

        let (root, request) = fixture();
        let error = request
            .install_with_progress("fixture-approval", |stage| stages.borrow_mut().push(stage))
            .unwrap_err();
        assert!(error.to_string().contains("missing review"));
        assert_eq!(*stages.borrow(), [InstallStage::CheckingReview]);
        assert!(!root.path().join("untouched").exists());
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use std::io::Write;
    #[test]
    fn guarded_handoff_never_executes_in_tests() {
        let mut a = Artifact::expected("mozilla.firefox", "162.0.1", "windows", "x64").unwrap();
        a.sha256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad".into();
        let mut f = tempfile::tempfile().unwrap();
        f.write_all(b"abc").unwrap();
        let never = |_: &Path| panic!("unexpected launch");
        let code: Artifact = serde_json::from_str(include_str!(
            "../../catalog/installers/windows/x64/microsoft.visualstudiocode.json"
        ))
        .unwrap();
        assert_eq!(
            handoff(&code, &mut f, |_, _| panic!(), || panic!(), never),
            Err(Failure::UnsupportedPublisher)
        );
        assert_eq!(
            handoff(
                &a,
                &mut f,
                |_, _| Err(Failure::PublisherRejected),
                || panic!(),
                never
            ),
            Err(Failure::PublisherRejected)
        );
        assert_eq!(
            handoff(&a, &mut f, |_, _| Ok(()), || Err(Failure::Expired), never),
            Err(Failure::Expired)
        );
        let mut seen = None;
        handoff(
            &a,
            &mut f,
            |_, _| Ok(()),
            || Ok(()),
            |path| {
                assert!(std::fs::OpenOptions::new().write(true).open(path).is_err());
                let system = Path::new(r"C:\Windows\System32");
                let cmd = command(system, path);
                assert_eq!(cmd.get_program(), system.join("msiexec.exe"));
                let args: Vec<_> = cmd.get_args().collect();
                assert_eq!(args[0], "/i");
                assert_eq!(args[1], path);
                assert_eq!(args[2..], OPTIONS);
                seen = Some(path.to_owned());
            },
        )
        .unwrap();
        assert!(!seen.unwrap().exists());
        f.write_all(b"x").unwrap();
        assert_eq!(
            handoff(&a, &mut f, |_, _| panic!(), || panic!(), never),
            Err(Failure::DigestMismatch)
        );
    }
}

#[cfg(all(target_os = "macos", feature = "firefox-pilot"))]
pub fn rollback_preview(
    folder: &Path,
    cache: &Path,
) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    super::publisher::macos::update::rollback_preview(folder, cache)
}

#[cfg(all(target_os = "macos", feature = "firefox-pilot"))]
pub fn rollback(
    folder: &Path,
    cache: &Path,
    apply: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    super::publisher::macos::update::rollback(folder, cache, apply)
}
