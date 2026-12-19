use super::Failure;
#[cfg(target_os = "macos")]
use super::{App, Artifact, Path, fs};

fn release_metadata(constants: &str, locale: &str) -> Result<(), Failure> {
    let mut values = constants
        .lines()
        .map(str::trim)
        .filter_map(|line| line.strip_prefix("MOZ_UPDATE_CHANNEL:"));
    if values.next().map(str::trim) != Some(r#""release","#)
        || values.next().is_some()
        || locale.trim() != "en-US"
    {
        return Err(Failure::PackageMismatch);
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn member(archive: &Path, name: &str) -> Result<Option<String>, Failure> {
    use std::{
        io::Read,
        process::{Command, Stdio},
    };
    let bad = |_| Failure::PackageUnreadable;
    if !archive.symlink_metadata().map_err(bad)?.is_file()
        || archive.canonicalize().map_err(bad)? != archive
    {
        return Err(Failure::PackageMismatch);
    }
    // Only stream fixed resource names from a bundle that passed signature checks.
    let mut child = Command::new("/usr/bin/unzip")
        .env_clear()
        .arg("-p")
        .arg(archive)
        .arg(name)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(bad)?;
    let mut body = String::new();
    let read = child
        .stdout
        .take()
        .unwrap()
        .take(65537)
        .read_to_string(&mut body);
    if read.is_err() || body.len() > 65536 {
        let _ = child.kill();
    }
    let status = child.wait().map_err(bad)?;
    read.map_err(bad)?;
    match status.code() {
        Some(0) if body.len() <= 65536 => Ok(Some(body)),
        Some(11) if body.is_empty() => Ok(None),
        _ => Err(Failure::PackageUnreadable),
    }
}

#[cfg(target_os = "macos")]
fn stable(app: &Path) -> Result<(), Failure> {
    let resources = app.join("Contents/Resources");
    for relative in [
        "distribution",
        "defaults/pref/channel-prefs.js",
        "browser/default.locale",
        "default.locale",
    ] {
        match resources.join(relative).symlink_metadata() {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            _ => return Err(Failure::PackageMismatch),
        }
    }
    let gre = resources.join("omni.ja");
    let constants =
        member(&gre, "modules/AppConstants.sys.mjs")?.ok_or(Failure::PackageMismatch)?;
    let locale = match member(&resources.join("browser/omni.ja"), "default.locale")? {
        Some(value) => value,
        None => member(&gre, "default.locale")?.ok_or(Failure::PackageMismatch)?,
    };
    release_metadata(&constants, &locale)
}

fn upgrade(from: &str, to: &str) -> Result<(), Failure> {
    match (crate::numeric(from), crate::numeric(to)) {
        (Some(a), Some(b)) if a < b => Ok(()),
        _ => Err(Failure::PackageMismatch),
    }
}

#[cfg(target_os = "macos")]
mod native {
    use super::super::{exclusive_move, inspect, property};
    use super::*;
    use std::os::unix::fs::MetadataExt;

    #[derive(serde::Serialize, serde::Deserialize, PartialEq, Eq)]
    #[serde(deny_unknown_fields)]
    pub(in crate::download) struct Existing {
        pub(in crate::download) version: String,
        device: u64,
        inode: u64,
    }
    const RECOVERY: &str = ".patchhandler-firefox-previous";

    fn identity(path: &Path) -> Result<(u64, u64), Failure> {
        let m = path.symlink_metadata().map_err(|_| Failure::Storage)?;
        if !m.is_dir() {
            return Err(Failure::PackageMismatch);
        }
        Ok((m.dev(), m.ino()))
    }

    pub(in crate::download) fn existing(a: &Artifact) -> Result<Existing, Failure> {
        let root = Path::new("/Applications");
        match root.join(RECOVERY).symlink_metadata() {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            _ => return Err(Failure::Storage),
        }
        let team = super::super::super::expected(a)?;
        let mut spec = App::expected(a)?;
        let (app, plist, _) = spec.paths(root)?;
        let (device, inode) = identity(&app)?;
        let version = property(&plist, "CFBundleShortVersionString")?;
        upgrade(&version, &a.version)?;
        spec.version = &version;
        inspect(root, &spec, team)?;
        stable(&app)?;
        if identity(&app)? != (device, inode) {
            return Err(Failure::PackageMismatch);
        }
        Ok(Existing {
            version,
            device,
            inode,
        })
    }

    fn exchange(app: &Path, other: &Path) -> Result<(), Failure> {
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

    fn commit(
        root: &Path,
        dir: tempfile::TempDir,
        old: (u64, u64),
        new: (u64, u64),
    ) -> Result<(), Failure> {
        let live = root.join("Firefox.app");
        let recovery = root.join(RECOVERY);
        if identity(&live)? != old || identity(&dir.path().join("Firefox.app"))? != new {
            return Err(Failure::PackageMismatch);
        }
        // Relocate staging before swapping. Its destructor must never own the original app.
        exclusive_move(dir.path(), &recovery)?;
        let _ = dir.keep();
        let staged = recovery.join("Firefox.app");
        if identity(&live)? != old || identity(&staged)? != new {
            return Err(Failure::PackageMismatch);
        }
        exchange(&live, &staged)?;
        if identity(&staged)? != old || identity(&live)? != new {
            return Err(Failure::PackageMismatch);
        }
        Ok(())
    }

    pub(in crate::download) fn replace(
        a: &Artifact,
        prior: &Existing,
        dir: tempfile::TempDir,
        recheck: impl FnOnce() -> Result<(), Failure>,
    ) -> Result<(), Failure> {
        let staged = dir.path().join("Firefox.app");
        let new = identity(&staged)?;
        stable(&staged)?;
        if &existing(a)? != prior {
            return Err(Failure::PackageMismatch);
        }
        recovery::save(dir.path(), prior, a, new)?;
        recheck()?;
        commit(
            Path::new("/Applications"),
            dir,
            (prior.device, prior.inode),
            new,
        )
    }

    mod recovery;
    pub(in crate::download) use recovery::{rollback, rollback_preview};

    #[test]
    fn guarded_handoff_preserves_old_copy_and_rejects_collisions() {
        let root = tempfile::tempdir().unwrap();
        let live = root.path().join("Firefox.app");
        let prior = root.path().join(RECOVERY).join("Firefox.app");
        let stage = || {
            let dir = tempfile::tempdir_in(root.path()).unwrap();
            let app = dir.path().join("Firefox.app");
            fs::create_dir(&app).unwrap();
            fs::write(app.join("marker"), b"new").unwrap();
            (dir, identity(&app).unwrap())
        };
        fs::create_dir(&live).unwrap();
        fs::write(live.join("marker"), b"old").unwrap();
        let old = identity(&live).unwrap();
        let (dir, new) = stage();
        assert!(commit(root.path(), dir, (0, 0), new).is_err());
        let (dir, new) = stage();
        commit(root.path(), dir, old, new).unwrap();
        assert_eq!(fs::read(live.join("marker")).unwrap(), b"new");
        assert_eq!(fs::read(prior.join("marker")).unwrap(), b"old");
        let (dir, third) = stage();
        assert!(commit(root.path(), dir, new, third).is_err());
        assert_eq!(identity(&prior).unwrap(), old);
        exchange(&live, &prior).unwrap();
        assert_eq!(identity(&live).unwrap(), old);
        assert_eq!(identity(&prior).unwrap(), new);
    }
}
#[cfg(target_os = "macos")]
pub(in crate::download) use native::{Existing, existing, replace, rollback, rollback_preview};

#[test]
fn guarded_handoff_requires_stable_english_upgrade() {
    let constants = r#"  MOZ_UPDATE_CHANNEL: "release","#;
    release_metadata(constants, "en-US\n").unwrap();
    assert!(release_metadata(constants, "fr").is_err());
    assert!(release_metadata(&constants.replace("release", "esr"), "en-US").is_err());
    assert!(release_metadata(&format!("{constants}\n{constants}"), "en-US").is_err());
    for v in ["162.0", "163.0", "161.0esr", ""] {
        assert!(upgrade(v, "162.0").is_err());
    }
    upgrade("161.0", "162.0").unwrap();
}

#[cfg(all(test, target_os = "macos"))]
#[test]
fn guarded_handoff_reads_omni_resources_without_extraction() {
    let dir = tempfile::tempdir().unwrap();
    let app = dir.path().canonicalize().unwrap();
    let resources = app.join("Contents/Resources");
    fs::create_dir_all(resources.join("modules")).unwrap();
    fs::create_dir_all(resources.join("browser")).unwrap();
    fs::write(
        resources.join("modules/AppConstants.sys.mjs"),
        r#"MOZ_UPDATE_CHANNEL: "release","#,
    )
    .unwrap();
    fs::write(resources.join("default.locale"), "en-US").unwrap();
    let zip = |args: &[&str]| {
        assert!(
            std::process::Command::new("/usr/bin/zip")
                .current_dir(&resources)
                .args(args)
                .status()
                .unwrap()
                .success()
        )
    };
    zip(&[
        "-q",
        "omni.ja",
        "modules/AppConstants.sys.mjs",
        "default.locale",
    ]);
    zip(&["-q", "browser/omni.ja", "modules/AppConstants.sys.mjs"]);
    fs::remove_file(resources.join("default.locale")).unwrap();
    stable(&app).unwrap();
    fs::write(resources.join("default.locale"), "fr").unwrap();
    zip(&["-q", "browser/omni.ja", "default.locale"]);
    fs::remove_file(resources.join("default.locale")).unwrap();
    assert!(stable(&app).is_err());
}
