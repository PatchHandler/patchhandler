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
fn installed(exe: &Path, id: &str) -> Result<Option<Vec<u8>>> {
    use std::os::windows::process::CommandExt;

    let p = Command::new(exe)
        .args([
            "list",
            "--id",
            id,
            "--exact",
            "--source",
            "winget",
            "--disable-interactivity",
        ])
        .creation_flags(0x08000000)
        .output()?;

    if p.status.success() {
        return Ok(Some(p.stdout));
    }
    // APPINSTALLER_CLI_ERROR_NO_APPLICATIONS_FOUND
    if p.status.code() == Some(0x8a150014_u32 as i32) {
        return Ok(None);
    }
    Err("Unable to check for an existing installation.".into())
}

pub fn recheck(folder: &Path, cache: &Path, id: &str) -> Result<State> {
    let _guard = crate::schedule::guard(cache)?;
    let directory = Directory::current(folder, cache)?;
    let package = directory
        .packages
        .iter()
        .find(|p| p.id == id && !id.starts_with('-'))
        .ok_or("Choose an exact signed package ID.")?;
    let versions = directory.versions(&package.id)?;
    results::recheck(cache, &package.id, &versions, || {
        installed(&manager()?, &package.id)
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
        preserve: Preservation::capture(id, version)?,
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
        let _review = crate::schedule::guard(cache)
            .map_err(|_| "Another check is running. Try again when it finishes.")?;
        let o = offer(folder, cache, id)?;
        let notice = o
            .preserve
            .as_ref()
            .map(Preservation::notice)
            .unwrap_or_default();
        let summary = format!(
            "Install {}  |  {}\n\n{notice}Windows Package Manager will run the {} installer. It may request administrator access, install dependencies or change PATH and defaults. No upgrade requested. No automatic rollback.\n\n{}\nSHA-256  {}\n\nWinGet handles download and verification. Publisher signature not independently checked by PatchHandler.",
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
        self.execute(
            cache,
            displayed,
            |id| offer(folder, cache, id),
            |o| installed(&o.exe, &o.id),
            |o| {
                Command::new(&o.exe)
                    .args(o.args())
                    .creation_flags(0x08000000)
                    .status()
                    .is_ok_and(|s| s.success())
            },
        )
    }

    fn execute(
        self,
        cache: &Path,
        displayed: &str,
        recheck: impl FnOnce(&str) -> Result<Offer>,
        list: impl FnMut(&Offer) -> Result<Option<Vec<u8>>>,
        start: impl FnOnce(&Offer) -> bool,
    ) -> Result<State> {
        let shown = self.shown;
        self.execute_at(cache, displayed, recheck, list, start, || {
            shown.elapsed().as_secs()
        })
    }
    fn execute_at(
        self,
        cache: &Path,
        displayed: &str,
        recheck: impl FnOnce(&str) -> Result<Offer>,
        mut list: impl FnMut(&Offer) -> Result<Option<Vec<u8>>>,
        start: impl FnOnce(&Offer) -> bool,
        age: impl Fn() -> u64,
    ) -> Result<State> {
        if displayed != self.summary || !(1..300).contains(&age()) {
            return Err("Review the package again before installing.".into());
        }
        let _guard = crate::schedule::guard(cache)?;
        let o = self.offer;
        if recheck(&o.id)? != o {
            return Err("Package or installed runtimes changed. Review again.".into());
        }
        let record = |state| results::record(cache, &o.id, &o.version, &o.sha, state);

        if list(&o)?.is_some() {
            record(State::ExistingCopy)?;
            return Ok(State::ExistingCopy);
        }
        if age() >= 300 {
            return Err("Review expired during package checks.".into());
        }
        record(State::Approved)?;
        let success = start(&o);
        if o.preserve
            .as_ref()
            .is_some_and(|p| !p.retained(&crate::runtime::scan()))
        {
            record(State::CheckRuntimes)?;
            return Ok(State::CheckRuntimes);
        }
        if !success {
            record(State::Failed)?;
            return Err("Windows could not complete the installation. Check for an existing copy or required agreements.".into());
        }
        record(State::VerificationPending)?;

        let detected = list(&o).is_ok_and(|output| {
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
fn exact_install_arguments() {
    let o = Offer {
        preserve: None,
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

#[cfg(test)]
mod workflow {
    use super::*;
    fn sample() -> Offer {
        Offer {
            preserve: None,
            exe: "fixture.exe".into(),
            id: "Demo.App".into(),
            version: "1.2".into(),
            url: "https://example.org/app".into(),
            sha: "e".repeat(64),
            kind: "msi".into(),
        }
    }
    fn review(seconds: u64) -> Review {
        Review {
            offer: sample(),
            summary: "review".into(),
            shown: Instant::now() - std::time::Duration::from_secs(seconds),
        }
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
                    cache,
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
            let result=review(2).execute(cache,"review",|id|{assert_eq!(id,"Demo.App");Ok(sample())},|_|{
            calls+=1;
            if calls==1{return Ok(None)}
            assert_eq!(results::history(cache)?.last().unwrap().state,State::VerificationPending);
            let v=evidence.ok_or("post-check unavailable")?;
            Ok(Some(format!("Name Id       Version Available\n-------------------------------\nDemo Demo.App {v}     1.3").into_bytes()))
        },|offer|{
            assert_eq!(offer,&sample());
            assert_eq!(results::history(cache).unwrap().last().unwrap().state,State::Approved);
            success
        });
            assert_eq!(calls, if success { 2 } else { 1 });
            assert_eq!(result.is_ok(), success);
            assert_eq!(results::history(cache)?.last().unwrap().state, expected);
        }
        assert_eq!(results::history(cache)?.len(), 4);
        Ok(())
    }
}
