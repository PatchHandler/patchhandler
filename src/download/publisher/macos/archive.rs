//! Extract only into a private staging directory. Placement requires a separate review.
use super::Failure;
use Failure::{PackageMismatch as Invalid, PackageUnreadable as Unreadable};
use std::{
    fs,
    io::{self, Read, Seek},
    path::{Path, PathBuf},
};
const APP: &str = "Visual Studio Code.app";
const MAX_TOTAL: u64 = 2 * 1024 * 1024 * 1024;
const MAX_FILE: u64 = 512 * 1024 * 1024;

fn safe(name: &str) -> bool {
    name.len() <= 1024
        && !name.contains(['\\', ':'])
        && !name.chars().any(char::is_control)
        && name.split('/').count() <= 48
        && name
            .split('/')
            .all(|part| !matches!(part, "" | "." | "..") && part.len() <= 255)
}

pub(super) fn inspect_zip_inner<R: Read + Seek>(reader: R, root: &Path) -> Result<(), Failure> {
    let mut zip = zip::ZipArchive::new(reader).map_err(|_| Unreadable)?;
    if zip.is_empty()
        || zip.len() > 60_000
        || zip.offset() != 0
        || zip.has_duplicate_names()
        || zip.has_overlapping_entries().map_err(|_| Unreadable)?
    {
        return Err(Invalid);
    }
    let mut remaining = MAX_TOTAL;
    let mut links = Vec::<(PathBuf, String)>::new();
    for i in 0..zip.len() {
        let mut entry = zip.by_index(i).map_err(|_| Unreadable)?;
        let raw = std::str::from_utf8(entry.name_raw()).map_err(|_| Invalid)?;
        let name = raw.strip_suffix('/').unwrap_or(raw);
        if !safe(name)
            || name.split('/').next() != Some(APP)
            || entry.encrypted()
            || entry.size() > MAX_FILE
        {
            return Err(Invalid);
        }
        let path = root.join(name);
        let mode = entry.unix_mode().unwrap_or(0);
        let kind = mode & 0o170000;
        if mode & 0o7000 != 0 {
            return Err(Invalid);
        }
        if entry.is_dir() {
            if entry.size() != 0 || !matches!(kind, 0 | 0o040000) {
                return Err(Invalid);
            }
            fs::create_dir_all(path).map_err(|_| Failure::Storage)?;
            continue;
        }
        let size = entry.size();
        remaining = remaining.checked_sub(size).ok_or(Invalid)?;
        fs::create_dir_all(path.parent().ok_or(Invalid)?).map_err(|_| Failure::Storage)?;
        if entry.is_symlink() {
            if !name.starts_with("Visual Studio Code.app/Contents/Frameworks/")
                || size > 1024
                || links.len() >= 1024
            {
                return Err(Invalid);
            }
            let mut target = String::new();
            entry
                .take(size + 1)
                .read_to_string(&mut target)
                .map_err(|_| Unreadable)?;
            if target.len() as u64 != size || !safe(&target) {
                return Err(Invalid);
            }
            links.push((path, target));
            continue;
        }
        if !matches!(kind, 0 | 0o100000) {
            return Err(Invalid);
        }
        let mut out = fs::File::create_new(path).map_err(|_| Failure::Storage)?;
        if io::copy(&mut entry.by_ref().take(size + 1), &mut out).map_err(|_| Unreadable)? != size {
            return Err(Invalid);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            out.set_permissions(fs::Permissions::from_mode(if mode & 0o111 != 0 {
                0o700
            } else {
                0o600
            }))
            .map_err(|_| Failure::Storage)?;
        }
    }
    // Only create forward relative framework links after all regular writes.
    #[cfg(unix)]
    {
        let app = root.join(APP).canonicalize().map_err(|_| Invalid)?;
        for (path, target) in &links {
            std::os::unix::fs::symlink(target, path).map_err(|_| Invalid)?;
        }
        for (path, _) in links {
            if !path.canonicalize().is_ok_and(|p| p.starts_with(&app)) {
                return Err(Invalid);
            }
        }
    }
    #[cfg(not(unix))]
    if !links.is_empty() {
        return Err(Invalid);
    }
    Ok(())
}

pub(super) fn inspect_zip(
    reader: impl Read + Seek,
    inspect: impl FnOnce(&Path) -> Result<(), Failure>,
) -> Result<(), Failure> {
    let mut builder = tempfile::Builder::new();
    builder.prefix("patchhandler-review-");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(fs::Permissions::from_mode(0o700));
    }
    let dir = builder.tempdir().map_err(|_| Failure::Storage)?;
    let result = inspect_zip_inner(reader, dir.path()).and_then(|_| inspect(dir.path()));
    dir.close().map_err(|_| Failure::Storage)?;
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Cursor, Write};
    use zip::{ZipWriter, write::SimpleFileOptions};

    fn sample(name: &str, link: Option<&str>) -> Cursor<Vec<u8>> {
        let mut z = ZipWriter::new(Cursor::new(vec![]));
        let options = SimpleFileOptions::default().unix_permissions(0o755);
        z.start_file(name, options).unwrap();
        z.write_all(b"fixture").unwrap();
        if let Some(target) = link {
            z.add_symlink(
                "Visual Studio Code.app/Contents/Frameworks/Current",
                target,
                options,
            )
            .unwrap();
        }
        z.finish().unwrap()
    }

    #[test]
    fn code_framework_chain_is_resolved_only_after_extraction() {
        let base = "Visual Studio Code.app/Contents/Frameworks/Electron Framework.framework";
        for target in ["A", "Missing", "Current"] {
            let mut z = ZipWriter::new(Cursor::new(vec![]));
            let options = SimpleFileOptions::default().unix_permissions(0o755);
            z.add_symlink(
                format!("{base}/Electron Framework"),
                "Versions/Current/Electron Framework",
                options,
            )
            .unwrap();
            z.add_symlink(format!("{base}/Versions/Current"), target, options)
                .unwrap();
            z.start_file(format!("{base}/Versions/A/Electron Framework"), options)
                .unwrap();
            z.write_all(b"fixture").unwrap();
            let result = inspect_zip(z.finish().unwrap(), |root| {
                assert_eq!(target, "A");
                let file = root.join(base).join("Electron Framework");
                assert_eq!(fs::read(file).unwrap(), b"fixture");
                Ok(())
            });
            assert_eq!(result.is_ok(), cfg!(unix) && target == "A");
        }
    }

    #[test]
    fn zip_review_limits_and_code_identity() {
        let mut a: crate::installer::Artifact = serde_json::from_str(include_str!(
            "../../../../catalog/installers/macos/arm64/microsoft.visualstudiocode.json"
        ))
        .unwrap();
        let spec = super::super::App::expected(&a).unwrap();
        assert_eq!(
            (spec.folder, spec.id, spec.binary, spec.arch),
            (APP, "com.microsoft.VSCode", "Code", "arm64")
        );
        assert!(spec.properties(|_| Ok("wrong".into())).is_err());
        a.format = "dmg".into();
        assert!(super::super::App::expected(&a).is_err());
        let mut bytes = sample("Visual Studio Code.app/Contents/Info.plist", None).into_inner();
        let index = bytes.windows(4).rposition(|s| s == b"PK\x01\x02").unwrap();
        bytes[index + 24..index + 28].copy_from_slice(&((MAX_FILE + 1) as u32).to_le_bytes());
        assert!(inspect_zip(Cursor::new(bytes), |_| panic!("oversized file")).is_err());
        assert!(inspect_zip(Cursor::new(b"invalid"), |_| panic!("not a ZIP")).is_err());
    }

    #[test]
    fn zip_review_rejects_unsafe_paths_and_removes_staging() {
        for path in [
            "../escape",
            "Other.app/file",
            "Visual Studio Code.app/../escape",
            "Visual Studio Code.app/a//b",
            "Visual Studio Code.app/a:b",
            "Visual Studio Code.app/a\\b",
        ] {
            assert!(
                inspect_zip(sample(path, None), |_| panic!(
                    "invalid archive reached verifier"
                ))
                .is_err()
            );
        }
        let file = "Visual Studio Code.app/Contents/Frameworks/A/test";
        for link in [
            "/outside",
            "..",
            "A/../../escape",
            "bad\\link",
            "missing",
            "Current",
        ] {
            assert!(inspect_zip(sample(file, Some(link)), |_| panic!("bad link")).is_err());
        }
        let mut saved = None;
        assert_eq!(
            inspect_zip(sample(file, None), |root| {
                assert_eq!(fs::read(root.join(file)).unwrap(), b"fixture");
                saved = Some(root.to_owned());
                Err(Failure::PublisherRejected)
            }),
            Err(Failure::PublisherRejected)
        );
        assert!(!saved.unwrap().exists());
        #[cfg(unix)]
        inspect_zip(sample(file, Some("A")), |root| {
            assert_eq!(
                fs::read(root.join(file.replace("/A/", "/Current/"))).unwrap(),
                b"fixture"
            );
            Ok(())
        })
        .unwrap();
    }
}
