//! Interactive Windows x64 update of an existing, signed VS Code User installation.
use super::{Artifact, Failure, publisher};
use crate::{
    preferences::Preferences,
    updates::{self, results},
};
use std::{
    io::{self, IsTerminal},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn destination() -> Result<PathBuf> {
    let root = PathBuf::from(std::env::var_os("LOCALAPPDATA").ok_or("Missing local app folder")?);
    if !root.is_absolute() {
        return Err("Invalid local app folder".into());
    }
    // Match the account's known folder independently of the inherited environment.
    publisher::run(publisher::powershell().map_err(Failure::guidance)?.arg(
        r#"
$ErrorActionPreference='Stop'
$p=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if ($p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -or
    $env:LOCALAPPDATA -ne [Environment]::GetFolderPath('LocalApplicationData')) {exit 1}
exit 0
"#,
    ))
    .map_err(|_| "Run from a standard Windows session with the original local app folder.")?;
    let mut path = root;
    for component in ["Programs", "Microsoft VS Code"] {
        path.push(component);
        use std::os::windows::fs::MetadataExt;
        let meta = path.symlink_metadata()?;
        if !meta.is_dir() || meta.file_attributes() & 0x400 != 0 {
            return Err("Unexpected VS Code folder".into());
        }
    }
    Ok(path)
}

// Fixed Inno Setup preferences. Never take switches from a catalog field.
const SETUP_OPTIONS: [&str; 5] = [
    "/NORESTART",
    "/NOCLOSEAPPLICATIONS",
    "/NOFORCECLOSEAPPLICATIONS",
    "/NORESTARTAPPLICATIONS",
    "/MERGETASKS=!addtopath,!runcode",
];

fn setup(path: &Path) -> Command {
    let mut cmd = Command::new(path);
    cmd.args(SETUP_OPTIONS)
        .current_dir(path.parent().expect("internal staging path"))
        .stdin(Stdio::null());
    cmd
}

fn handoff(
    a: &Artifact,
    file: &mut std::fs::File,
    verify: impl FnOnce(&Artifact, &Path) -> std::result::Result<(), Failure>,
    recheck: impl FnOnce() -> std::result::Result<(), Failure>,
    launch: impl FnOnce(&Path),
) -> std::result::Result<(), Failure> {
    if a.id != "microsoft.visualstudiocode"
        || a.architecture != "x64"
        || a.platform != "windows"
        || a.format != "exe"
        || publisher::expected(a) != Ok("Microsoft Corporation")
    {
        return Err(Failure::UnsupportedPublisher);
    }
    super::inspect(a, file, |a, path| {
        verify(a, path)?;
        recheck()?;
        launch(path);
        Ok(())
    })
}

fn approved(input: &str, token: &str) -> bool {
    !token.is_empty()
        && input
            .strip_suffix("\r\n")
            .or_else(|| input.strip_suffix('\n'))
            == Some(format!("UPDATE VSCODE {token}").as_str())
}

pub fn interactive(folder: &Path, cache: &Path) -> Result<()> {
    if !io::stdin().is_terminal() || !io::stderr().is_terminal() {
        return Err("Interactive terminal required".into());
    }
    let request = InstallRequest::prepare(folder, cache)?;
    let token = request.token().to_owned();
    eprintln!(
        "{}\nType UPDATE VSCODE {token} to proceed or press Enter to cancel.",
        request.summary()
    );
    let mut input = String::new();
    io::stdin().read_line(&mut input)?;
    if !approved(&input, &token) {
        return Err("Cancelled before download".into());
    }
    println!(
        "{}",
        request.install_with_progress(&token, |stage| eprintln!("{}", stage.text()))?
    );
    Ok(())
}

pub enum InstallStage {
    CheckingReview,
    Downloading,
    Verifying,
    Setup,
    CheckingResult,
}
impl InstallStage {
    pub fn text(self) -> String {
        match self {
            Self::CheckingReview => "Checking the VS Code update approval",
            Self::Downloading => "Downloading Microsoft User Setup",
            Self::Verifying => "Checking Microsoft signature and setup version",
            Self::Setup => "Complete the update in Microsoft User Setup",
            Self::CheckingResult => "Checking the installed version and publisher",
        }
        .into()
    }
}

pub struct InstallRequest {
    cache: PathBuf,
    dest: PathBuf,
    review: updates::InstallPreview,
    rate: u64,
    summary: String,
    token: String,
}
impl InstallRequest {
    pub fn prepare(folder: &Path, cache: &Path) -> Result<Self> {
        let dest = destination()?;
        let (review, current) = updates::code_update_review(folder, cache)?;
        let id = review.review_id().ok_or("Missing local review")?;
        let a = review.plan.items()[0]
            .artifact
            .as_ref()
            .ok_or("Missing User Setup")?;
        let rate = Preferences::load(cache)?.limits().slots(1)?.1;
        let token = crate::publication::hash(&serde_json::to_vec(&(
            "update-code-user-v2",
            SETUP_OPTIONS,
            id,
            &dest,
            rate,
        ))?)[..12]
            .to_owned();
        let summary = format!(
            "Update Visual Studio Code {current} -> {} (Windows x64, current user)\n{}\nMicrosoft Corporation\n{}\nSHA-256 {}\n\nPatchHandler checks the download and opens Microsoft User Setup. It asks Setup to leave apps open, avoid restarts and skip adding to PATH. Keep the existing location and settings. Cancel if asked to elevate, change PATH or close apps. Setup may change shortcuts or open Code. No automatic rollback.",
            a.version,
            dest.display(),
            a.url,
            a.sha256
        );

        Ok(Self {
            cache: cache.into(),
            dest,
            review,
            rate,
            summary,
            token,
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
    pub fn install_with_progress(
        self,
        approved: &str,
        progress: impl Fn(InstallStage),
    ) -> Result<String> {
        if approved != self.token || approved.is_empty() {
            return Err("Update approval does not match review".into());
        }
        progress(InstallStage::CheckingReview);
        let cache = &self.cache;
        let dest = self.dest;
        let rate = self.rate;
        let review = self.review;
        let id = review.review_id().ok_or("Missing local review")?;
        let a = review.plan.items()[0]
            .artifact
            .as_ref()
            .ok_or("Missing User Setup")?;
        let deadline = review.plan.deadline();
        let _guard = crate::schedule::guard(cache)?;
        results::history(cache)?;
        let check = || -> Result<()> {
            if destination()? != dest || Preferences::load(cache)?.limits().slots(1)?.1 != rate {
                return Err("Update settings changed".into());
            }
            review.recheck_locked(cache, id)
        };
        check()?;
        progress(InstallStage::Downloading);
        let mut staged = super::stage(
            a,
            rate,
            deadline,
            &|a, r, file| super::transfer(a, r, file, deadline, None),
            |delay| {
                std::thread::sleep(delay);
                Ok(())
            },
        )
        .map_err(Failure::guidance)?;
        progress(InstallStage::Verifying);
        let mut attempt = None;
        let mut outcome = None;
        let checked = handoff(
            a,
            &mut staged.file,
            publisher::check,
            || {
                check().map_err(|_| Failure::Expired)?;
                super::fresh(deadline)?;
                attempt = Some(results::begin_attempt(cache, a).map_err(|_| Failure::Storage)?);
                Ok(())
            },
            |path| {
                progress(InstallStage::Setup);
                outcome = Some(setup(path).status());
            },
        );
        let Some(exit) = outcome else {
            checked.map_err(Failure::guidance)?;
            return Err("Setup did not start".into());
        };
        let code = exit.as_ref().ok().and_then(|s| s.code());
        let at = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        attempt
            .ok_or("missing installer attempt")?
            .finish(at, code)
            .map_err(
                |_| "Setup attempted. Could not save result. Check installed apps before retrying.",
            )?;
        checked.map_err(
        |_| "Setup attempted. Temporary file cleanup failed. Check installed apps before retrying.",
    )?;
        exit?;
        if code != Some(0) {
            if let (Some(exit), Some(hint)) = (code, results::failure_guidance(a, code)) {
                return Err(format!("Setup exited with {exit}. {hint}").into());
            }
            return Err("Setup completion unknown. Check installed apps before retrying.".into());
        }
        progress(InstallStage::CheckingResult);
        Ok(if results::confirm_windows(cache, a, at)? {
            format!("VS Code {} verified with Microsoft signature.", a.version)
        } else {
            "Setup finished. Scan again to confirm the installed version before retrying.".into()
        })
    }
}

#[test]
fn code_windows_guarded_handoff() {
    use std::io::Write;
    let mut a: Artifact = serde_json::from_str(include_str!(
        "../../catalog/installers/windows/x64/microsoft.visualstudiocode.json"
    ))
    .unwrap();
    let mut f = tempfile::tempfile().unwrap();
    f.write_all(b"abc").unwrap();
    assert_eq!(
        handoff(&a, &mut f, |_, _| panic!(), || panic!(), |_| panic!()),
        Err(Failure::DigestMismatch)
    );
    a.sha256 = crate::publication::hash(b"abc");
    assert_eq!(
        handoff(
            &a,
            &mut f,
            |_, _| Err(Failure::PublisherRejected),
            || panic!(),
            |_| panic!()
        ),
        Err(Failure::PublisherRejected)
    );
    assert_eq!(
        handoff(
            &a,
            &mut f,
            |_, _| Ok(()),
            || Err(Failure::Expired),
            |_| panic!()
        ),
        Err(Failure::Expired)
    );
    let mut called = false;
    handoff(
        &a,
        &mut f,
        |_, _| Ok(()),
        || Ok(()),
        |path| {
            called = true;
            let cmd = setup(path);
            assert_eq!(cmd.get_program(), path);
            assert!(cmd.get_args().eq([
                "/NORESTART",
                "/NOCLOSEAPPLICATIONS",
                "/NOFORCECLOSEAPPLICATIONS",
                "/NORESTARTAPPLICATIONS",
                "/MERGETASKS=!addtopath,!runcode",
            ]));
            assert_eq!(cmd.get_current_dir(), path.parent());
            assert!(std::fs::File::options().write(true).open(path).is_err());
        },
    )
    .unwrap();
    assert!(called);
    assert!(approved("UPDATE VSCODE abc\r\n", "abc"));
    for input in [
        "",
        "UPDATE VSCODE abc",
        "UPDATE VSCODE def\n",
        "INSTALL VSCODE abc\n",
    ] {
        assert!(!approved(input, "abc"))
    }
}

#[test]
fn code_windows_stale_consent_never_starts_work() {
    let temp = tempfile::tempdir().unwrap();
    let cache = temp.path().join("untouched");
    let manifest: serde_json::Value =
        serde_json::from_str(include_str!("../../catalog/publication.json")).unwrap();
    let plan = crate::publication::plan::preview(
        Path::new("catalog"),
        temp.path(),
        "windows",
        "x64",
        &["microsoft.visualstudiocode".into()],
        manifest["issued"].as_u64().unwrap(),
    )
    .unwrap();
    for input in ["", "different"] {
        let request = InstallRequest {
            cache: cache.clone(),
            dest: temp.path().into(),
            review: updates::InstallPreview::demo(plan.clone()),
            rate: 0,
            summary: "fixture".into(),
            token: "expected".into(),
        };
        assert!(request.install_with_progress(input, |_| panic!()).is_err());
        assert!(!cache.exists());
    }
}
