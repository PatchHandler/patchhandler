mod archive;
#[cfg(any(
    all(target_os = "macos", feature = "firefox-pilot"),
    all(test, not(target_os = "macos"))
))]
pub(in crate::download) mod update;
use super::{Artifact, Failure};
#[cfg(target_os = "macos")]
use super::{Command, run};
use std::{
    fs,
    path::{Path, PathBuf},
};

#[cfg(any(
    test,
    all(
        target_os = "macos",
        any(feature = "firefox-pilot", feature = "code-pilot")
    )
))]
fn system_requirement(info: &serde_json::Value, arch: &str, host: &str) -> Result<(), Failure> {
    let error = Failure::MacSystemRequirement;
    let parse = |s: &str| {
        crate::numeric(s)
            .filter(|v| v[0] > 0 && s.split('.').count() <= 3)
            .ok_or(error)
    };
    let current = parse(host)?;
    let info = info.as_object().ok_or(error)?;
    let general = info.get("LSMinimumSystemVersion");
    let specific = match info.get("LSMinimumSystemVersionByArchitecture") {
        Some(map) => map.as_object().ok_or(error)?.get(arch),
        None => None,
    };
    if !matches!(arch, "arm64" | "x86_64") || general.is_none() && specific.is_none() {
        return Err(error);
    }
    for minimum in [general, specific].into_iter().flatten() {
        if current < parse(minimum.as_str().ok_or(error)?)? {
            return Err(error);
        }
    }
    Ok(())
}

#[cfg(all(
    target_os = "macos",
    any(test, feature = "firefox-pilot", feature = "code-pilot")
))]
fn check_staged_system(root: &Path, spec: &App<'_>) -> Result<(), Failure> {
    let (_, plist, _) = spec.paths(root)?;
    let query = |cmd: &mut Command, limit| {
        let output = crate::query::run(cmd, std::time::Duration::from_secs(10), limit)
            .map_err(|_| Failure::MacSystemRequirement)?;
        output
            .status
            .success()
            .then_some(output.stdout)
            .ok_or(Failure::MacSystemRequirement)
    };
    let host = query(
        Command::new("/usr/bin/sw_vers")
            .env_remove("SYSTEM_VERSION_COMPAT")
            .arg("-productVersion"),
        128,
    )?;
    let raw = query(
        Command::new("/usr/bin/plutil")
            .args(["-convert", "json", "-o", "-", "--"])
            .arg(plist),
        1024 * 1024,
    )?;
    let info = serde_json::from_slice(&raw).map_err(|_| Failure::MacSystemRequirement)?;
    system_requirement(
        &info,
        spec.arch,
        std::str::from_utf8(&host)
            .map_err(|_| Failure::MacSystemRequirement)?
            .trim(),
    )
}

struct App<'a> {
    folder: &'static str,
    id: &'static str,
    binary: &'static str,
    arch: &'static str,
    version: &'a str,
}
impl<'a> App<'a> {
    fn expected(a: &'a Artifact) -> Result<Self, Failure> {
        if !a.valid() || a.platform != "macos" {
            return Err(Failure::PackageMismatch);
        }
        let (folder, id, binary) = match (a.id.as_str(), a.format.as_str()) {
            ("microsoft.visualstudiocode", "zip") => {
                ("Visual Studio Code.app", "com.microsoft.VSCode", "Code")
            }
            ("mozilla.firefox", "dmg") => ("Firefox.app", "org.mozilla.firefox", "firefox"),
            ("videolan.vlc", "dmg") => ("VLC.app", "org.videolan.vlc", "VLC"),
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
    inspect_bundle(mount, spec, team, true)
}

/// Recheck the installed bundle locally. Gatekeeper assessment remains part of installation.
#[cfg(target_os = "macos")]
pub(crate) fn installed(a: &Artifact, app: &Path) -> Result<(), Failure> {
    let spec = App::expected(a)?;
    let parent = app.parent().ok_or(Failure::PackageMismatch)?;
    if !app.is_absolute()
        || parent.join(spec.folder) != app
        || app.canonicalize().map_err(|_| Failure::PackageUnreadable)? != app
    {
        return Err(Failure::PackageMismatch);
    }
    inspect_bundle(parent, &spec, super::expected(a)?, false)
}

#[cfg(target_os = "macos")]
fn inspect_bundle(mount: &Path, spec: &App<'_>, team: &str, assess: bool) -> Result<(), Failure> {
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
    if assess {
        run(Command::new("/usr/sbin/spctl")
            .args(["--assess", "--type", "execute"])
            .arg(&app))?;
    }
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
    if a.format == "zip" {
        let mut zip = fs::File::open(path).map_err(|_| Failure::Storage)?;
        a.verify_stream(&mut zip, crate::download::LIMIT)
            .map_err(|_| Failure::DigestMismatch)?;
        return archive::inspect_zip(zip, |root| inspect(root, &app, team));
    }
    mounted(path, |mount| inspect(mount, &app, team))
}

#[cfg(all(
    target_os = "macos",
    any(feature = "firefox-pilot", feature = "code-pilot")
))]
fn exclusive_move(source: &Path, destination: &Path) -> Result<(), Failure> {
    use std::{ffi::CString, os::unix::ffi::OsStrExt};
    let path = |p: &Path| CString::new(p.as_os_str().as_bytes()).map_err(|_| Failure::Storage);
    let from = path(source)?;
    let to = path(destination)?;
    // SAFETY: Both C strings live through the call. RENAME_EXCL forbids replacement,
    // including when a directory or dangling symlink appeared after review.
    if unsafe { libc::renamex_np(from.as_ptr(), to.as_ptr(), libc::RENAME_EXCL) } != 0 {
        return Err(Failure::Storage);
    }
    Ok(())
}

#[cfg(all(
    target_os = "macos",
    any(feature = "firefox-pilot", feature = "code-pilot")
))]
pub(in crate::download) fn identity(path: &Path) -> Result<(u64, u64), Failure> {
    use std::os::unix::fs::MetadataExt;
    let m = path.symlink_metadata().map_err(|_| Failure::Storage)?;
    if !m.is_dir() {
        return Err(Failure::PackageMismatch);
    }
    Ok((m.dev(), m.ino()))
}

#[cfg(all(
    target_os = "macos",
    any(feature = "firefox-pilot", feature = "code-pilot")
))]
pub(in crate::download) fn exchange(app: &Path, other: &Path) -> Result<(), Failure> {
    use std::{ffi::CString, os::unix::ffi::OsStrExt};
    let path = |p: &Path| CString::new(p.as_os_str().as_bytes()).map_err(|_| Failure::Storage);
    let a = path(app)?;
    let b = path(other)?;
    // SAFETY: both C strings are live for this call. No fallback to replacing a directory.
    if unsafe { libc::renamex_np(a.as_ptr(), b.as_ptr(), libc::RENAME_SWAP) } != 0 {
        return Err(Failure::Storage);
    }
    Ok(())
}

#[cfg(all(
    target_os = "macos",
    any(feature = "firefox-pilot", feature = "code-pilot")
))]
pub(in crate::download) fn swap_bundle(
    name: &str,
    backup: &str,
    root: &Path,
    dir: tempfile::TempDir,
    old: (u64, u64),
    new: (u64, u64),
) -> Result<(), Failure> {
    let live = root.join(name);
    let recovery = root.join(backup);
    if identity(&live)? != old || identity(&dir.path().join(name))? != new {
        return Err(Failure::PackageMismatch);
    }
    // Relocate staging before swapping. Its destructor must never own the original app.
    exclusive_move(dir.path(), &recovery)?;
    let _ = dir.keep();
    let staged = recovery.join(name);
    if identity(&live)? != old || identity(&staged)? != new {
        return Err(Failure::PackageMismatch);
    }
    exchange(&live, &staged)?;
    if identity(&staged)? != old || identity(&live)? != new {
        return Err(Failure::PackageMismatch);
    }
    Ok(())
}

#[cfg(all(target_os = "macos", feature = "code-pilot"))]
pub(in crate::download) fn inspect_current_code(
    a: &Artifact,
    root: &Path,
    current: &str,
) -> Result<(), Failure> {
    let mut spec = App::expected(a)?;
    if a.id != "microsoft.visualstudiocode"
        || !matches!((crate::numeric(current),crate::numeric(&a.version)),(Some(old),Some(new)) if old<new)
    {
        return Err(Failure::PackageMismatch);
    }
    spec.version = current;
    inspect(root, &spec, super::expected(a)?)?;
    check_staged_system(root, &spec)
}

#[cfg(all(target_os = "macos", feature = "firefox-pilot"))]
fn copy_bundle(source: &Path, staged: &Path) -> Result<(), Failure> {
    if staged.symlink_metadata().is_ok() {
        return Err(Failure::Storage);
    }
    let status = Command::new("/usr/bin/ditto")
        .env_clear()
        .arg("--qtn")
        .arg(source)
        .arg(staged)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map_err(|_| Failure::Storage)?;
    if !status.success() {
        return Err(Failure::Storage);
    }
    Ok(())
}

#[cfg(all(target_os = "macos", feature = "firefox-pilot"))]
pub(in crate::download) fn install_firefox(
    previous: Option<&update::Existing>,
    a: &Artifact,
    path: &Path,
    recheck: impl FnOnce() -> Result<(), Failure>,
    progress: impl Fn(crate::download::pilot::InstallStage),
) -> Result<(), Failure> {
    use std::os::unix::fs::PermissionsExt;
    let spec = App::expected(a)?;
    if a.id != "mozilla.firefox"
        || !matches!(
            (spec.arch, std::env::consts::ARCH),
            ("arm64", "aarch64") | ("x86_64", "x86_64")
        )
    {
        return Err(Failure::PackageMismatch);
    }
    let team = super::expected(a)?;
    super::native(path, team)?;
    let apps = Path::new("/Applications");
    if !apps.symlink_metadata().is_ok_and(|m| m.is_dir()) {
        return Err(Failure::Storage);
    }
    let dir = tempfile::Builder::new()
        .prefix(".patchhandler-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(apps)
        .map_err(|_| Failure::Storage)?;
    let staged = dir.path().join(spec.folder);
    mounted(path, |mount| {
        inspect(mount, &spec, team)?;
        progress(crate::download::pilot::InstallStage::StagingBundle);
        copy_bundle(&mount.join(spec.folder), &staged)
    })?;
    progress(crate::download::pilot::InstallStage::VerifyingStagedBundle);
    inspect(dir.path(), &spec, team)?;
    check_staged_system(dir.path(), &spec)?;
    if let Some(old) = previous {
        return update::replace(a, old, dir, recheck);
    }
    recheck()?;
    exclusive_move(&staged, &apps.join(spec.folder))
}

#[cfg(all(target_os = "macos", feature = "code-pilot"))]
pub(in crate::download) fn stage_code(
    a: &Artifact,
    zip: &mut fs::File,
    dir: &tempfile::TempDir,
) -> Result<(), Failure> {
    use std::io::Seek;
    let spec = App::expected(a)?;
    if a.id != "microsoft.visualstudiocode"
        || !matches!(
            (spec.arch, std::env::consts::ARCH),
            ("arm64", "aarch64") | ("x86_64", "x86_64")
        )
    {
        return Err(Failure::PackageMismatch);
    }
    zip.rewind().map_err(|_| Failure::Storage)?;
    a.verify_stream(&mut *zip, crate::download::LIMIT)
        .map_err(|_| Failure::DigestMismatch)?;
    zip.rewind().map_err(|_| Failure::Storage)?;
    archive::inspect_zip_inner(zip, dir.path())?;
    inspect(dir.path(), &spec, super::expected(a)?)?;
    check_staged_system(dir.path(), &spec)
}

#[cfg(all(target_os = "macos", feature = "code-pilot"))]
pub(in crate::download) fn place_code(
    dir: &tempfile::TempDir,
    apps: &Path,
    recheck: impl FnOnce() -> Result<(), Failure>,
) -> Result<(), Failure> {
    let name = "Visual Studio Code.app";
    recheck()?;
    exclusive_move(&dir.path().join(name), &apps.join(name))
}

#[cfg(all(
    target_os = "macos",
    any(feature = "code-pilot", feature = "firefox-pilot")
))]
pub(in crate::download) fn recovery_risks(feed: &crate::advisory::Feed, version: &str) -> String {
    use crate::advisory::Finding;
    let mut lines = Vec::new();
    let mut unknown = 0;
    for entry in &feed.entries {
        match entry.assess("macos", "stable", version) {
            Finding::Affected => lines.push(format!("{} ({})", entry.cve, entry.severity)),
            Finding::Unknown => unknown += 1,
            _ => {}
        }
    }
    format!(
        "Known affected vulnerabilities: {}. Unknown ranges: {unknown}. Advisory coverage is partial.\n{}",
        lines.len(),
        lines.join("\n")
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn mac_system_requirements_check_both_floors() {
        use serde_json::json;
        let info = json!({"LSMinimumSystemVersion":"12.3","LSMinimumSystemVersionByArchitecture":{"x86_64":"11.0","arm64":"13.2.1"}});
        assert!(system_requirement(&info, "x86_64", "12.3.0").is_ok());
        assert!(system_requirement(&info, "x86_64", "12.2.9").is_err());
        assert!(system_requirement(&info, "arm64", "13.2").is_err());
        assert!(system_requirement(&info, "arm64", "13.2.1").is_ok());
        assert!(system_requirement(&info, "arm64", "unknown").is_err());
        let specific = json!({"LSMinimumSystemVersionByArchitecture":{"arm64":"14.1"}});
        assert!(system_requirement(&specific, "arm64", "14.10").is_ok());
        assert!(system_requirement(&specific, "x86_64", "14.10").is_err());
        for bad in [
            json!({}),
            json!({"LSMinimumSystemVersion":12}),
            json!({"LSMinimumSystemVersion":"10.0","LSMinimumSystemVersionByArchitecture":[]}),
            json!({"LSMinimumSystemVersion":"12.0beta"}),
            json!({"LSMinimumSystemVersion":"12.0.0.1"}),
        ] {
            assert_eq!(
                system_requirement(&bad, "arm64", "26.0"),
                Err(Failure::MacSystemRequirement)
            );
        }
    }
    #[cfg(all(target_os = "macos", feature = "firefox-pilot"))]
    #[test]
    fn guarded_handoff_preserves_competing_destination() {
        use std::os::unix::fs::symlink;
        let root = tempfile::tempdir().unwrap();
        let source = root.path().join("source.app");
        let staging = root.path().join("staged.app");
        let target = root.path().join("target.app");
        fs::create_dir(&source).unwrap();
        fs::write(source.join("fixture"), b"original").unwrap();
        copy_bundle(&source, &staging).unwrap();
        fs::create_dir(&target).unwrap();
        assert!(exclusive_move(&staging, &target).is_err());
        fs::remove_dir(&target).unwrap();
        symlink(root.path().join("missing"), &target).unwrap();
        assert!(exclusive_move(&staging, &target).is_err());
        assert!(target.is_symlink());
        fs::remove_file(&target).unwrap();
        exclusive_move(&staging, &target).unwrap();
        assert_eq!(fs::read(target.join("fixture")).unwrap(), b"original");
        assert!(!staging.exists());
    }
    fn sample(id: &str, arch: &str) -> Artifact {
        let mut a = Artifact::expected(id, "3.0.24", "macos", arch).unwrap();
        a.sha256 = "a".repeat(64);
        a
    }
    #[cfg(target_os = "macos")]
    #[test]
    fn native_mac_system_requirement_reads_only_staged_metadata() {
        let dir = tempfile::tempdir().unwrap();
        let contents = dir.path().join("Firefox.app/Contents");
        fs::create_dir_all(contents.join("MacOS")).unwrap();
        fs::write(contents.join("MacOS/firefox"), b"inert").unwrap();
        let a = sample("mozilla.firefox", "arm64");
        let spec = App::expected(&a).unwrap();
        for (minimum, passes) in [("10.0", true), ("999.0", false), ("malformed", false)] {
            fs::write(contents.join("Info.plist"),format!(r#"<plist version="1.0"><dict><key>LSMinimumSystemVersion</key><string>{minimum}</string></dict></plist>"#)).unwrap();
            assert_eq!(check_staged_system(dir.path(), &spec).is_ok(), passes);
        }
    }
    #[cfg(target_os = "macos")]
    #[test]
    fn installed_bundle_rejects_unsigned_copy_and_alias() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let app = root.join("Firefox.app");
        let contents = app.join("Contents");
        fs::create_dir_all(contents.join("MacOS")).unwrap();
        fs::write(contents.join("MacOS/firefox"), b"unsigned fixture").unwrap();
        fs::write(
            contents.join("Info.plist"),
            br#"<plist version="1.0"><dict>
        <key>CFBundleIdentifier</key><string>org.mozilla.firefox</string>
        <key>CFBundlePackageType</key><string>APPL</string>
        <key>CFBundleExecutable</key><string>firefox</string>
        <key>CFBundleShortVersionString</key><string>3.0.24</string>
        </dict></plist>"#,
        )
        .unwrap();
        let a = sample("mozilla.firefox", "x64");
        let spec = App::expected(&a).unwrap();
        let (_, plist, _) = spec.paths(&root).unwrap();
        spec.properties(|key| property(&plist, key)).unwrap();
        assert_eq!(installed(&a, &app), Err(Failure::PublisherRejected));
        let alias = root.join("alias");
        symlink(&root, &alias).unwrap();
        assert_eq!(
            installed(&a, &alias.join("Firefox.app")),
            Err(Failure::PackageMismatch)
        );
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
