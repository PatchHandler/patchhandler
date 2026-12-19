use super::{Artifact, Failure};
use std::path::Path;
#[cfg(any(windows, target_os = "macos"))]
use std::process::{Command, Stdio};

fn identity(a: &Artifact) -> Result<&'static str, Failure> {
    match (a.id.as_str(), a.platform.as_str(), a.format.as_str()) {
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
fn run(cmd: &mut Command) -> Result<(), Failure> {
    use std::time::{Duration, Instant};
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| Failure::VerifierUnavailable)?;
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => return Ok(()),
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
fn native(path: &Path, signer: &str) -> Result<(), Failure> {
    let root = std::env::var_os("SystemRoot").ok_or(Failure::VerifierUnavailable)?;
    let shell = Path::new(&root).join("System32/WindowsPowerShell/v1.0");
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
    run(Command::new(shell.join("powershell.exe"))
        .current_dir(&shell)
        .env("PSModulePath", shell.join("Modules"))
        .env("PATCHHANDLER_MSI", path)
        .env("PATCHHANDLER_EXPECTED", signer)
        .args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            script,
        ]))
}
#[cfg(target_os = "macos")]
fn native(path: &Path, team: &str) -> Result<(), Failure> {
    let requirement = format!(
        r#"-R=anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = "{team}""#
    );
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

pub(super) fn check(a: &Artifact, path: &Path) -> Result<(), Failure> {
    native(path, expected(a)?)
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
