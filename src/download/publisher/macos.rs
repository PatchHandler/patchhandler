use super::{Artifact, Failure};
#[cfg(target_os = "macos")]
use super::{Command, run};
use std::{
    fs,
    path::{Path, PathBuf},
};

struct App<'a> {
    folder: &'static str,
    id: &'static str,
    binary: &'static str,
    arch: &'static str,
    version: &'a str,
}
impl<'a> App<'a> {
    fn expected(a: &'a Artifact) -> Result<Self, Failure> {
        if !a.valid() || a.platform != "macos" || a.format != "dmg" {
            return Err(Failure::PackageMismatch);
        }
        let (folder, id, binary) = match a.id.as_str() {
            "mozilla.firefox" => ("Firefox.app", "org.mozilla.firefox", "firefox"),
            "videolan.vlc" => ("VLC.app", "org.videolan.vlc", "VLC"),
            _ => return Err(Failure::PackageMismatch),
        };
        let arch = match a.architecture.as_str() {
            "x64" => "x86_64",
            "arm64" => "arm64",
            _ => return Err(Failure::PackageMismatch),
        };
        Ok(Self {
            folder,
            id,
            binary,
            arch,
            version: &a.version,
        })
    }
    fn paths(&self, mount: &Path) -> Result<(PathBuf, PathBuf, PathBuf), Failure> {
        let app = mount.join(self.folder);
        let contents = app.join("Contents");
        let binaries = contents.join("MacOS");
        let plist = contents.join("Info.plist");
        let binary = binaries.join(self.binary);
        for dir in [&app, &contents, &binaries] {
            if !fs::symlink_metadata(dir).is_ok_and(|m| m.is_dir()) {
                return Err(Failure::PackageMismatch);
            }
        }
        for file in [&plist, &binary] {
            if !fs::symlink_metadata(file).is_ok_and(|m| m.is_file() && m.len() > 0) {
                return Err(Failure::PackageMismatch);
            }
        }
        if fs::symlink_metadata(&plist)
            .map_err(|_| Failure::PackageUnreadable)?
            .len()
            > 1024 * 1024
        {
            return Err(Failure::PackageUnreadable);
        }
        Ok((app, plist, binary))
    }
    fn properties(
        &self,
        mut get: impl FnMut(&str) -> Result<String, Failure>,
    ) -> Result<(), Failure> {
        for (key, value) in [
            ("CFBundleIdentifier", self.id),
            ("CFBundlePackageType", "APPL"),
            ("CFBundleExecutable", self.binary),
            ("CFBundleShortVersionString", self.version),
        ] {
            if get(key)? != value {
                return Err(Failure::PackageMismatch);
            }
        }
        Ok(())
    }
}
#[cfg(target_os = "macos")]
fn property(plist: &Path, key: &str) -> Result<String, Failure> {
    use std::io::{Read, Seek};
    let bad = |_| Failure::PackageUnreadable;
    let mut file = tempfile::tempfile().map_err(bad)?;
    let mut cmd = Command::new("/usr/bin/plutil");
    cmd.args(["-extract", key, "raw", "-expect", "string", "-n", "--"])
        .arg(plist);
    super::run_output(&mut cmd, file.try_clone().map_err(bad)?.into())
        .map_err(|_| Failure::PackageUnreadable)?;
    file.rewind().map_err(bad)?;
    let mut value = String::new();
    file.take(257).read_to_string(&mut value).map_err(bad)?;
    if value.len() > 256 {
        return Err(Failure::PackageUnreadable);
    }
    Ok(value)
}
#[cfg(target_os = "macos")]
fn inspect(mount: &Path, spec: &App<'_>, team: &str) -> Result<(), Failure> {
    let (app, plist, binary) = spec.paths(mount)?;
    let requirement = format!(
        r#"{} and identifier "{}""#,
        super::requirement(team),
        spec.id
    );
    run(Command::new("/usr/bin/codesign")
        .args(["--verify", "--deep", "--strict", "--all-architectures"])
        .arg(&app))?;
    // Apply the main bundle identifier to the app only. Helpers have distinct identifiers.
    run(Command::new("/usr/bin/codesign")
        .args(["--verify", "--strict", "--all-architectures", &requirement])
        .arg(&app))?;
    run(Command::new("/usr/sbin/spctl")
        .args(["--assess", "--type", "execute"])
        .arg(&app))?;
    spec.properties(|key| property(&plist, key))?;
    run(Command::new("/usr/bin/lipo")
        .arg(binary)
        .args(["-verify_arch", spec.arch]))
    .map_err(|_| Failure::PackageMismatch)
}
#[cfg(target_os = "macos")]
struct Mount(PathBuf);
#[cfg(target_os = "macos")]
impl Mount {
    fn detach(&self) -> Result<(), Failure> {
        run(Command::new("/usr/bin/hdiutil").arg("detach").arg(&self.0))
            .map_err(|_| Failure::DetachFailed)
    }
}
#[cfg(target_os = "macos")]
fn mounted(path: &Path, check: impl FnOnce(&Path) -> Result<(), Failure>) -> Result<(), Failure> {
    use std::os::unix::fs::PermissionsExt;
    let root = tempfile::Builder::new()
        .prefix("ph-volume-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()
        .map_err(|_| Failure::Storage)?
        .keep();
    // Never recursively remove a mount point, including on timeout or panic.
    let volume = Mount(root.join("image"));
    let result = run(Command::new("/usr/bin/hdiutil")
        .args([
            "attach",
            "-readonly",
            "-nobrowse",
            "-noautoopen",
            "-mountpoint",
        ])
        .arg(&volume.0)
        .arg(path));
    let inspected = if result.is_ok() {
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| check(&volume.0)))
            .unwrap_or(Err(Failure::Worker));
        volume.detach()?;
        outcome
    } else {
        if volume.0.exists() {
            volume.detach()?;
        }
        Err(Failure::AttachFailed)
    };
    if volume.0.exists() {
        fs::remove_dir(&volume.0).map_err(|_| Failure::Storage)?
    }
    fs::remove_dir(root).map_err(|_| Failure::Storage)?;
    inspected
}
#[cfg(target_os = "macos")]
pub(super) fn verify(a: &Artifact, path: &Path, team: &str) -> Result<(), Failure> {
    let app = App::expected(a)?;
    mounted(path, |mount| inspect(mount, &app, team))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn sample(id: &str, arch: &str) -> Artifact {
        let mut a = Artifact::expected(id, "3.0.24", "macos", arch).unwrap();
        a.sha256 = "a".repeat(64);
        a
    }
    #[test]
    fn match_bundle_evidence() {
        for (product, arch, expected) in [
            ("mozilla.firefox", "arm64", "arm64"),
            ("videolan.vlc", "x64", "x86_64"),
        ] {
            let a = sample(product, arch);
            let spec = App::expected(&a).unwrap();
            assert_eq!(spec.arch, expected);
            let get = |key: &str| {
                Ok(match key {
                    "CFBundleIdentifier" => spec.id,
                    "CFBundlePackageType" => "APPL",
                    "CFBundleExecutable" => spec.binary,
                    "CFBundleShortVersionString" => "3.0.24",
                    _ => panic!(),
                }
                .to_string())
            };
            assert_eq!(spec.properties(get), Ok(()));
            for bad in [
                "CFBundlePackageType",
                "CFBundleShortVersionString",
                "CFBundleIdentifier",
                "CFBundleExecutable",
            ] {
                assert_eq!(
                    spec.properties(|k| if k == bad {
                        Ok("../unexpected".into())
                    } else {
                        get(k)
                    }),
                    Err(Failure::PackageMismatch)
                )
            }
            let temp = tempfile::tempdir().unwrap();
            let contents = temp.path().join(spec.folder).join("Contents");
            fs::create_dir_all(contents.join("MacOS")).unwrap();
            assert!(spec.paths(temp.path()).is_err());
            fs::write(contents.join("Info.plist"), "fixture").unwrap();
            fs::write(contents.join("MacOS").join(spec.binary), "fixture").unwrap();
            assert!(spec.paths(temp.path()).is_ok());
            #[cfg(unix)]
            {
                fs::rename(contents.join("MacOS"), contents.join("other")).unwrap();
                std::os::unix::fs::symlink("other", contents.join("MacOS")).unwrap();
                assert!(spec.paths(temp.path()).is_err());
            }
        }
    }
    #[cfg(target_os = "macos")]
    #[test]
    fn synthetic_disk_image_cleanup() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("source");
        fs::create_dir(&source).unwrap();
        fs::write(source.join("fixture"), b"read-only").unwrap();
        let image = dir.path().join("sample.dmg");
        run(Command::new("/usr/bin/hdiutil")
            .args([
                "create",
                "-quiet",
                "-fs",
                "HFS+",
                "-format",
                "UDZO",
                "-srcfolder",
            ])
            .arg(&source)
            .arg(&image))
        .unwrap();
        let mut seen = None;
        let result = mounted(&image, |mount| {
            seen = Some(mount.to_owned());
            assert_eq!(fs::read(mount.join("fixture")).unwrap(), b"read-only");
            assert!(fs::write(mount.join("test-write"), b"blocked").is_err());
            Err(Failure::PackageMismatch)
        });
        assert_eq!(result, Err(Failure::PackageMismatch));
        assert!(!seen.unwrap().exists());
    }
    #[cfg(target_os = "macos")]
    #[test]
    fn native_property_reader() {
        let dir = tempfile::tempdir().unwrap();
        let plist = dir.path().join("Info.plist");
        fs::write(&plist,r#"<plist version="1.0"><dict><key>CFBundleIdentifier</key><string>org.videolan.vlc</string></dict></plist>"#).unwrap();
        assert_eq!(
            property(&plist, "CFBundleIdentifier").unwrap(),
            "org.videolan.vlc"
        );
        assert!(property(&plist, "CFBundleExecutable").is_err());
    }
}
