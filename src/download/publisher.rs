#[cfg(any(target_os = "macos", test))]
pub(super) mod macos;
use super::{Artifact, Failure};
#[cfg(target_os = "macos")]
pub(crate) use macos::installed as installed_bundle;
use std::path::Path;
#[cfg(any(windows, target_os = "macos"))]
use std::process::{Command, Stdio};

fn identity(a: &Artifact) -> Result<&'static str, Failure> {
    match (a.id.as_str(), a.platform.as_str(), a.format.as_str()) {
        ("microsoft.visualstudiocode", "macos", "zip") => Ok("UBF8T346G9"),
        ("microsoft.visualstudiocode", "windows", "exe") => Ok("Microsoft Corporation"),
        ("mozilla.firefox", "windows", "msi") => Ok("Mozilla Corporation"),
        ("mozilla.firefox", "macos", "dmg") => Ok("43AQ936H96"),
        ("videolan.vlc", "macos", "dmg") => Ok("75GAHG3SZQ"),
        _ => Err(Failure::UnsupportedPublisher),
    }
}
pub fn expected(a: &Artifact) -> Result<&'static str, Failure> {
    if !a.valid() || a.platform != std::env::consts::OS {
        return Err(Failure::UnsupportedPublisher);
    }
    identity(a)
}

#[cfg(any(windows, target_os = "macos"))]
pub(super) fn run(cmd: &mut Command) -> Result<(), Failure> {
    run_output(cmd, Stdio::null())
}
#[cfg(any(windows, target_os = "macos"))]
fn run_output(cmd: &mut Command, output: Stdio) -> Result<(), Failure> {
    use std::time::{Duration, Instant};
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(output)
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| Failure::VerifierUnavailable)?;
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => return Ok(()),
            #[cfg(windows)]
            Ok(Some(status)) if status.code() == Some(5) => return Err(Failure::PackageMismatch),
            #[cfg(windows)]
            Ok(Some(status)) if status.code() == Some(6) => return Err(Failure::PackageUnreadable),
            Ok(Some(_)) => return Err(Failure::PublisherRejected),
            Ok(None) if start.elapsed() < Duration::from_secs(60) => {
                std::thread::sleep(Duration::from_millis(50))
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(Failure::VerifierUnavailable);
            }
        }
    }
}
#[cfg(windows)]
pub(super) fn powershell() -> Result<Command, Failure> {
    let root = std::env::var_os("SystemRoot").ok_or(Failure::VerifierUnavailable)?;
    let shell = Path::new(&root).join("System32/WindowsPowerShell/v1.0");
    let mut cmd = Command::new(shell.join("powershell.exe"));
    cmd.current_dir(&shell)
        .env("PSModulePath", shell.join("Modules"))
        .args(["-NoLogo", "-NoProfile", "-NonInteractive", "-Command"]);
    Ok(cmd)
}
#[cfg(windows)]
fn native(path: &Path, signer: &str) -> Result<(), Failure> {
    // Never interpolate a path or feed field into a script.
    let script = r#"
 $ErrorActionPreference='Stop'
 try {
 $s=Microsoft.PowerShell.Security\Get-AuthenticodeSignature -LiteralPath $env:PATCHHANDLER_MSI
 if ($s.Status -ne 'Valid' -or $s.SignatureType -ne 'Authenticode' -or !$s.SignerCertificate) {exit 2}
 $name=$s.SignerCertificate.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName,$false)
 if (![string]::Equals($name,$env:PATCHHANDLER_EXPECTED,[StringComparison]::OrdinalIgnoreCase)) {exit 3}
 exit 0
 } catch {exit 4}
 "#;
    run(powershell()?
        .env("PATCHHANDLER_MSI", path)
        .env("PATCHHANDLER_EXPECTED", signer)
        .arg(script))
}
#[cfg(windows)]
fn package(path: &Path, a: &Artifact) -> Result<(), Failure> {
    if a.id == "microsoft.visualstudiocode"
        && a.platform == "windows"
        && a.format == "exe"
        && a.valid()
    {
        return run(powershell()?
            .env("PATCHHANDLER_SETUP", path)
            .env("PATCHHANDLER_VERSION", &a.version)
            .arg(include_str!("code-setup.ps1")));
    }
    if a.id != "mozilla.firefox"
        || a.architecture != "x64"
        || a.platform != "windows"
        || a.format != "msi"
    {
        return Err(Failure::UnsupportedPublisher);
    }
    let [major, minor, patch, build] =
        crate::numeric(&a.version).ok_or(Failure::PackageMismatch)?;
    run(powershell()?
        .env("PATCHHANDLER_MSI", path)
        .env("PATCHHANDLER_VERSION", &a.version)
        .env(
            "PATCHHANDLER_EMBEDDED",
            format!("{major}.{minor}.{patch}.{build}"),
        )
        .arg(include_str!("firefox-msi.ps1")))
}
#[cfg(target_os = "macos")]
fn requirement(team: &str) -> String {
    format!(
        r#"-R=anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = "{team}""#
    )
}
#[cfg(target_os = "macos")]
fn native(path: &Path, team: &str) -> Result<(), Failure> {
    let requirement = requirement(team);
    run(Command::new("/usr/bin/codesign")
        .args(["--verify", "--strict", &requirement])
        .arg(path))?;
    run(Command::new("/usr/sbin/spctl")
        .args(["-a", "-t", "open", "--context", "context:primary-signature"])
        .arg(path))
}
#[cfg(not(any(windows, target_os = "macos")))]
fn native(_: &Path, _: &str) -> Result<(), Failure> {
    Err(Failure::VerifierUnavailable)
}

/// Check the installed executable's signer. MSI and setup metadata checks
/// apply only to the downloaded installer, not the installed executable.
#[cfg(windows)]
pub(crate) fn installed_executable(a: &Artifact, path: &Path) -> Result<(), Failure> {
    native(path, expected(a)?)
}

pub(super) fn check(a: &Artifact, path: &Path) -> Result<(), Failure> {
    let signer = expected(a)?;
    // ZIP is an unsigned transport. Verify the extracted bundle instead.
    #[cfg(target_os = "macos")]
    if a.format == "zip" {
        return macos::verify(a, path, signer);
    }
    native(path, signer)?;
    #[cfg(target_os = "macos")]
    macos::verify(a, path, signer)?;
    #[cfg(windows)]
    package(path, a)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn allowlist() {
        let mut a = Artifact::expected("videolan.vlc", "3.0.24", "windows", "x64").unwrap();
        assert_eq!(identity(&a), Err(Failure::UnsupportedPublisher));
        a.id = "mozilla.firefox".into();
        assert_eq!(identity(&a), Ok("Mozilla Corporation"));
        assert!(expected(&a).is_err());
        let mac = Artifact::expected("videolan.vlc", "3.0.24", "macos", "arm64").unwrap();
        assert_eq!(identity(&mac), Ok("75GAHG3SZQ"));
    }
    #[cfg(windows)]
    #[test]
    fn reject_other_executable_metadata() {
        let a: Artifact = serde_json::from_str(include_str!(
            "../../catalog/installers/windows/x64/microsoft.visualstudiocode.json"
        ))
        .unwrap();
        assert_eq!(expected(&a), Ok("Microsoft Corporation"));
        assert_eq!(
            package(&std::env::current_exe().unwrap(), &a),
            Err(Failure::PackageMismatch)
        );
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "requires a local Microsoft-signed VS Code setup fixture"]
    fn signed_code_setup_fixture() {
        let file =
            std::path::PathBuf::from(std::env::var_os("PATCHHANDLER_TEST_CODE_SETUP").unwrap());
        let version = std::env::var("PATCHHANDLER_TEST_CODE_VERSION").unwrap();
        let mut a: Artifact = serde_json::from_str(include_str!(
            "../../catalog/installers/windows/x64/microsoft.visualstudiocode.json"
        ))
        .unwrap();
        let adjust = |a: &mut Artifact, v: &str| {
            a.url = a
                .url
                .replace(&format!("-{}.exe", a.version), &format!("-{v}.exe"));
            a.version = v.into();
        };
        adjust(&mut a, &version);
        a.sha256 = std::env::var("PATCHHANDLER_TEST_CODE_SHA256").unwrap();
        let mut staged = std::fs::File::open(file).unwrap();
        assert_eq!(super::super::inspect(&a, &mut staged, check), Ok(()));
        adjust(&mut a, "0.0.1");
        assert_eq!(
            super::super::inspect(&a, &mut staged, check),
            Err(Failure::PackageMismatch)
        );
        a.sha256 = "ab".repeat(32);
        assert_eq!(
            super::super::inspect(&a, &mut staged, |_, _| panic!("hash must fail first")),
            Err(Failure::DigestMismatch)
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    #[ignore = "requires the catalog's local Microsoft-signed native VS Code ZIP"]
    fn signed_mac_code_zip_fixture() {
        let file = Path::new(&std::env::var_os("PATCHHANDLER_TEST_CODE_ZIP").unwrap()).to_owned();
        let record = match std::env::consts::ARCH {
            "aarch64" => {
                include_str!("../../catalog/installers/macos/arm64/microsoft.visualstudiocode.json")
            }
            "x86_64" => {
                include_str!("../../catalog/installers/macos/x64/microsoft.visualstudiocode.json")
            }
            _ => panic!("unsupported native architecture"),
        };
        let a: Artifact = serde_json::from_str(record).unwrap();
        let mut staged = std::fs::File::open(file).unwrap();
        let mut wrong_hash = a.clone();
        wrong_hash.sha256 = "ab".repeat(32);
        assert_eq!(
            super::super::inspect(&wrong_hash, &mut staged, |_, _| panic!(
                "hash must fail first"
            )),
            Err(Failure::DigestMismatch)
        );
        assert_eq!(super::super::inspect(&a, &mut staged, check), Ok(()));
        let mut wrong_version = a;
        wrong_version.version = "0.0.1".into();
        assert_eq!(
            super::super::inspect(&wrong_version, &mut staged, check),
            Err(Failure::PackageMismatch)
        );
    }

    #[cfg(windows)]
    #[test]
    fn inspect_synthetic_msi() {
        let dir = tempfile::tempdir().unwrap();
        for (template, expected) in [
            ("x64;0", Ok(())),
            ("Intel;0", Err(Failure::PackageMismatch)),
        ] {
            let path = dir.path().join(format!("fixture [{}].msi", template));
            run(powershell()
                .unwrap()
                .env("PATCHHANDLER_MSI", &path)
                .env("PATCHHANDLER_TEMPLATE", template)
                .arg(include_str!("../../tests/fixtures/metadata-msi.ps1")))
            .unwrap();
            use std::os::windows::fs::OpenOptionsExt;
            let _guard = std::fs::File::options()
                .read(true)
                .share_mode(1)
                .open(&path)
                .unwrap();
            let mut a = Artifact::expected("mozilla.firefox", "162.0.1", "windows", "x64").unwrap();
            a.sha256 = "a".repeat(64);
            assert_eq!(package(&path, &a), expected);
            assert_eq!(check(&a, &path), Err(Failure::PublisherRejected));
            a.version = "162.0.2".into();
            assert_eq!(package(&path, &a), Err(Failure::PackageMismatch));
        }
    }
    #[cfg(windows)]
    #[test]
    #[ignore = "requires an installed Authenticode-signed GitHub CLI"]
    fn installed_signed_fixture() {
        let path = std::path::PathBuf::from(
            std::env::var_os("PATCHHANDLER_TEST_GH").expect("set PATCHHANDLER_TEST_GH"),
        );
        assert_eq!(native(&path, "GitHub, Inc."), Ok(()));
        assert_eq!(
            native(&path, "Mozilla Corporation"),
            Err(Failure::PublisherRejected)
        );
    }
    #[cfg(any(windows, target_os = "macos"))]
    #[test]
    fn reject_unsigned_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(if cfg!(windows) {
            "unsigned [test].msi"
        } else {
            "unsigned [test].dmg"
        });
        std::fs::write(&path, b"unsigned fixture").unwrap();
        assert_eq!(
            native(&path, "Mozilla Corporation"),
            Err(Failure::PublisherRejected)
        );
    }
}
