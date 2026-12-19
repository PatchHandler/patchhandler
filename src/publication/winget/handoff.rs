//! Optional Windows package manager handoff. No shell interpolation or automatic upgrades.
use super::{
    Directory,
    results::{self, State},
};
use std::{
    path::{Path, PathBuf},
    process::Command,
    time::Instant,
};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
#[derive(Debug, PartialEq)]
struct Offer {
    exe: PathBuf,
    id: String,
    version: String,
    url: String,
    sha: String,
    kind: String,
}
pub struct Review {
    offer: Offer,
    shown: Instant,
    summary: String,
}
fn run(cmd: &mut Command) -> Result<String> {
    use std::os::windows::process::CommandExt;
    let out = cmd.creation_flags(0x08000000).output()?;
    if !out.status.success() || out.stdout.len() > 1024 * 1024 {
        return Err("Windows Package Manager unavailable or package needs manual review.".into());
    }
    Ok(String::from_utf8(out.stdout)?.trim().into())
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
fn offer(folder: &Path, cache: &Path, id: &str) -> Result<Offer> {
    let d = Directory::current(folder, cache)?;
    let p = d
        .packages
        .iter()
        .find(|p| p.id == id)
        .ok_or("Unknown package.")?;
    let versions = d.versions(&p.id)?;
    let exe = manager()?;
    let text = run(Command::new(&exe).args([
        "show",
        "--id",
        id,
        "--exact",
        "--source",
        "winget",
        "--disable-interactivity",
    ]))?;
    let version = field(&text, "Version:")?;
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
    Ok(Offer {
        exe,
        id: id.into(),
        version: version.into(),
        url: url.into(),
        sha: sha.into(),
        kind: kind.into(),
    })
}
impl Offer {
    fn args(&self) -> [&str; 11] {
        [
            "install",
            "--id",
            &self.id,
            "--exact",
            "--version",
            &self.version,
            "--source",
            "winget",
            "--interactive",
            "--no-upgrade",
            "--disable-interactivity",
        ]
    }
}
impl Review {
    pub fn prepare(folder: &Path, cache: &Path, id: &str) -> Result<Self> {
        let o = offer(folder, cache, id)?;
        let summary = format!(
            "Install {}  |  {}\n\nWindows Package Manager will run the {} installer. It may request administrator access, install dependencies or change PATH and defaults. No upgrade requested. No automatic rollback.\n\n{}\nSHA-256  {}\n\nWinGet handles download and verification. Publisher signature not independently checked by PatchHandler.",
            o.id, o.version, o.kind, o.url, o.sha
        );
        Ok(Self {
            offer: o,
            summary,
            shown: Instant::now(),
        })
    }
    pub fn summary(&self) -> &str {
        &self.summary
    }
    pub fn install(self, folder: &Path, cache: &Path, displayed: &str) -> Result<State> {
        use std::os::windows::process::CommandExt;
        if displayed != self.summary || !(1..300).contains(&self.shown.elapsed().as_secs()) {
            return Err("Review the package again before installing.".into());
        }
        let _guard = crate::schedule::guard(cache)?;
        let o = self.offer;
        if offer(folder, cache, &o.id)? != o {
            return Err("Package changed. Review again.".into());
        }
        let record = |state| results::record(cache, &o.id, &o.version, &o.sha, state);
        let list = || {
            Command::new(&o.exe)
                .args([
                    "list",
                    "--id",
                    &o.id,
                    "--exact",
                    "--source",
                    "winget",
                    "--disable-interactivity",
                ])
                .creation_flags(0x08000000)
                .output()
        };
        let before = list()?;
        if before.status.success() {
            record(State::ExistingCopy)?;
            return Ok(State::ExistingCopy);
        }
        // APPINSTALLER_CLI_ERROR_NO_APPLICATIONS_FOUND
        if before.status.code() != Some(0x8a150014_u32 as i32) {
            return Err("Unable to check for an existing installation.".into());
        }
        record(State::Approved)?;
        let status = Command::new(&o.exe)
            .args(o.args())
            .creation_flags(0x08000000)
            .status();
        if !status.is_ok_and(|s| s.success()) {
            record(State::Failed)?;
            return Err("Windows could not complete the installation. Check for an existing copy or required agreements.".into());
        }
        record(State::VerificationPending)?;
        let detected = list().is_ok_and(|p| {
            p.status.success()
                && p.stdout.len() <= 1024 * 1024
                && std::str::from_utf8(&p.stdout)
                    .is_ok_and(|text| results::observed(text, &o.id, &o.version))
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
fn exact_install_arguments() {
    let o = Offer {
        exe: "winget.exe".into(),
        id: "Python.Python.3.12".into(),
        version: "3.12.1".into(),
        url: String::new(),
        sha: String::new(),
        kind: String::new(),
    };
    assert_eq!(
        o.args(),
        [
            "install",
            "--id",
            "Python.Python.3.12",
            "--exact",
            "--version",
            "3.12.1",
            "--source",
            "winget",
            "--interactive",
            "--no-upgrade",
            "--disable-interactivity"
        ]
    );
    assert!(field("Version: 1\nVersion: 2", "Version:").is_err());
}
