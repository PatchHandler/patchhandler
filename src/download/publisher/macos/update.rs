#[cfg(target_os = "macos")]
use super::{App, Artifact};
use super::{Failure, Path, fs};

fn stable(app: &Path) -> Result<(), Failure> {
    let resources = app.join("Contents/Resources");
    let read = |relative: &str| -> Result<String, Failure> {
        let path = resources.join(relative);
        let m = path
            .symlink_metadata()
            .map_err(|_| Failure::PackageUnreadable)?;
        if !m.is_file()
            || m.len() > 16384
            || path
                .canonicalize()
                .map_err(|_| Failure::PackageUnreadable)?
                != path
        {
            return Err(Failure::PackageMismatch);
        }
        fs::read_to_string(path).map_err(|_| Failure::PackageUnreadable)
    };
    let channel = read("defaults/pref/channel-prefs.js")?;
    let mut lines = channel
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with("//"));
    if read("update.locale")?.trim() != "en-US"
        || !matches!(
            lines.next(),
            Some(
                r#"pref("app.update.channel", "release");"#
                    | r#"pref("app.update.channel","release");"#
            )
        )
        || lines.next().is_some()
    {
        return Err(Failure::PackageMismatch);
    }
    match resources.join("distribution").symlink_metadata() {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        _ => Err(Failure::PackageMismatch),
    }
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

    #[derive(serde::Serialize, PartialEq, Eq)]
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
        recheck()?;
        commit(
            Path::new("/Applications"),
            dir,
            (prior.device, prior.inode),
            new,
        )
    }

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
pub(in crate::download) use native::{Existing, existing, replace};

#[test]
fn guarded_handoff_requires_stable_english_upgrade() {
    let d = tempfile::tempdir().unwrap();
    let app = d.path().canonicalize().unwrap();
    let resources = app.join("Contents/Resources");
    fs::create_dir_all(resources.join("defaults/pref")).unwrap();
    let prefs = resources.join("defaults/pref/channel-prefs.js");
    let locale = resources.join("update.locale");
    fs::write(&prefs, r#"pref("app.update.channel", "release");"#).unwrap();
    fs::write(&locale, "en-US\n").unwrap();
    stable(&app).unwrap();
    fs::write(&locale, "fr").unwrap();
    assert!(stable(&app).is_err());
    fs::write(&locale, "en-US").unwrap();
    fs::write(prefs, r#"pref("app.update.channel", "esr");"#).unwrap();
    assert!(stable(&app).is_err());
    for v in ["162.0", "163.0", "161.0esr", ""] {
        assert!(upgrade(v, "162.0").is_err());
    }
    upgrade("161.0", "162.0").unwrap();
}
