//! Explicit, local, non-recursive portable application discovery.
use super::{Instance, Inventory};
use std::{
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
};
const NAME: &str = "search-folders.json";
const MAX: usize = 12;
const LIMIT: usize = 256;
fn clean(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 2048
        && !s
            .chars()
            .any(|c| c.is_control() || matches!(c,'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}'))
}
fn valid(path: &Path) -> bool {
    #[cfg(windows)]
    if !matches!(path.components().next(),Some(std::path::Component::Prefix(p)) if matches!(p.kind(),std::path::Prefix::Disk(_)))
    {
        return false;
    }
    path.is_absolute()
        && path.parent().is_some()
        && path.to_str().is_some_and(clean)
        && !path
            .components()
            .any(|p| p == std::path::Component::ParentDir)
}
pub(crate) fn ordinary(m: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if m.file_attributes() & 0x400 != 0 {
            return false;
        }
    }
    !m.is_symlink()
}
pub(crate) fn accessible(path: &Path) -> bool {
    valid(path)
        && path
            .ancestors()
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .all(|p| {
                p.symlink_metadata()
                    .is_ok_and(|m| m.is_dir() && ordinary(&m))
            })
}
pub fn load(cache: &Path) -> io::Result<Vec<PathBuf>> {
    let path = cache.join(NAME);
    if !path.try_exists()? {
        return Ok(Vec::new());
    }
    let mut data = Vec::new();
    fs::File::open(path)?.take(65537).read_to_end(&mut data)?;
    if data.len() > 65536 {
        return Err(io::Error::other("Folder list too large"));
    }
    let paths: Vec<PathBuf> = serde_json::from_slice(&data)?;
    if paths.len() > MAX || paths.iter().any(|p| !valid(p)) {
        return Err(io::Error::other("Invalid search folder"));
    }
    Ok(paths)
}
pub fn change(cache: &Path, path: &Path, add: bool) -> io::Result<()> {
    let _guard = crate::schedule::guard(cache)?;
    let mut paths = load(cache)?;
    if add {
        if !accessible(path) {
            return Err(io::Error::other("Choose an existing folder without links"));
        }
        fs::read_dir(path)?;
        if paths.iter().any(|p| {
            p == path
                || p.canonicalize()
                    .is_ok_and(|x| Some(x) == path.canonicalize().ok())
        }) {
            return Ok(());
        }
        if paths.len() >= MAX {
            return Err(io::Error::other("Up to 12 search folders"));
        }
        paths.push(path.to_owned());
    } else {
        paths.retain(|p| p != path)
    }
    let bytes = serde_json::to_vec(&paths)?;
    if bytes.len() > 65536 {
        return Err(io::Error::other("Folder list too large"));
    }
    let mut tmp = tempfile::NamedTempFile::new_in(cache)?;
    tmp.write_all(&bytes)?;
    tmp.as_file().sync_all()?;
    tmp.persist(cache.join(NAME))?;
    Ok(())
}
pub(crate) fn configured() -> io::Result<Vec<PathBuf>> {
    let root = std::env::var_os("LOCALAPPDATA")
        .or_else(|| std::env::var_os("HOME"))
        .ok_or_else(|| io::Error::other("Profile unavailable"))?;
    load(&PathBuf::from(root).join(".patchhandler/pilot-v1"))
}

#[cfg(target_os = "macos")]
fn version(path: &Path) -> Option<String> {
    let contents = path.join("Contents");
    let plist = contents.join("Info.plist");
    if !contents
        .symlink_metadata()
        .is_ok_and(|m| m.is_dir() && ordinary(&m))
        || !plist
            .symlink_metadata()
            .is_ok_and(|m| m.is_file() && ordinary(&m) && m.len() <= 1048576)
    {
        return None;
    }
    let out = crate::query::run(
        std::process::Command::new("/usr/bin/plutil")
            .args([
                "-extract",
                "CFBundleShortVersionString",
                "raw",
                "-o",
                "-",
                "--",
            ])
            .arg(plist),
        std::time::Duration::from_secs(10),
        4096,
    )
    .ok()?;
    let s = String::from_utf8(out.stdout).ok()?.trim().to_string();
    (out.status.success() && s.len() <= 128 && clean(&s)).then_some(s)
}
#[cfg(windows)]
fn version(path: &Path) -> Option<String> {
    crate::runtime::windows_version::file_version(path)
}
#[cfg(not(any(windows, target_os = "macos")))]
fn version(_: &Path) -> Option<String> {
    None
}

fn inspect(root: &Path, out: &mut Inventory) -> io::Result<()> {
    if !accessible(root) {
        return Err(io::Error::other("Search folder unavailable"));
    }
    for (i, entry) in fs::read_dir(root)?.enumerate() {
        if i >= LIMIT {
            out.unreadable += 1;
            break;
        }
        let Ok(entry) = entry else {
            out.unreadable += 1;
            continue;
        };
        let path = entry.path();
        let suffix = if cfg!(target_os = "macos") {
            "app"
        } else {
            "exe"
        };
        if !path
            .extension()
            .is_some_and(|s| s.eq_ignore_ascii_case(suffix))
        {
            continue;
        }
        let Ok(m) = path.symlink_metadata() else {
            out.unreadable += 1;
            continue;
        };
        if !ordinary(&m)
            || !(if cfg!(target_os = "macos") {
                m.is_dir()
            } else {
                m.is_file()
            })
        {
            continue;
        }
        let Some(location) = path.to_str().filter(|s| clean(s)) else {
            out.unreadable += 1;
            continue;
        };
        if out
            .instances
            .iter()
            .any(|r| r.location.as_deref() == Some(location))
        {
            continue;
        }
        let name = path
            .file_stem()
            .and_then(|n| n.to_str())
            .unwrap_or("Unknown");
        out.instances.push(Instance {
            name: name.into(),
            publisher: None,
            version: version(&path),
            staged_version: None,
            id: None,
            scope: "user",
            source: "portable-folder",
            identity: entry.file_name().to_string_lossy().into_owned(),
            location: Some(location.into()),
        });
    }
    Ok(())
}
pub(super) fn append(out: &mut Inventory) {
    let Ok(roots) = configured() else {
        out.unreadable += 1;
        return;
    };
    for root in roots {
        if inspect(&root, out).is_err() {
            out.unreadable += 1
        }
    }
}

#[test]
fn a_damaged_list_is_refused_and_never_rewritten() -> io::Result<()> {
    // The desktop shows "Folder list unavailable" on Err and an empty panel on Ok([]).
    let tmp = tempfile::tempdir()?;
    let cache = tmp.path().join("state");
    fs::create_dir(&cache)?;
    assert!(load(&cache)?.is_empty());
    let folder = tmp.path().join("tools");
    fs::create_dir(&folder)?;
    for damaged in [&b"{not json"[..], b"", b"[\"relative\"]"] {
        fs::write(cache.join(NAME), damaged)?;
        assert!(load(&cache).is_err());
        assert!(change(&cache, &folder, true).is_err());
        assert!(change(&cache, &folder, false).is_err());
        assert_eq!(fs::read(cache.join(NAME))?, damaged);
    }
    Ok(())
}
#[test]
fn explicit_roots_only() -> io::Result<()> {
    let tmp = tempfile::tempdir()?;
    #[cfg(windows)]
    let root = tmp.path().to_owned();
    #[cfg(not(windows))]
    let root = tmp.path().canonicalize()?;
    let cache = root.join("state");
    let tools = root.join("tools");
    fs::create_dir_all(tools.join("nested"))?;
    fs::write(tools.join("nested/other.exe"), b"ignore")?;
    fs::create_dir(tools.join("nested/Other.app"))?;
    if cfg!(target_os = "macos") {
        fs::create_dir(tools.join("Demo.app"))?
    } else {
        fs::write(tools.join("Demo.exe"), b"not a program")?
    }
    assert!(change(&cache, Path::new("relative"), true).is_err());
    change(&cache, &tools, true)?;
    change(&cache, &tools, true)?;
    assert_eq!(load(&cache)?, std::slice::from_ref(&tools));
    let mut out = Inventory::default();
    inspect(&tools, &mut out)?;
    inspect(&tools, &mut out)?;
    assert_eq!(out.instances.len(), 1);
    assert_eq!(out.instances[0].name, "Demo");
    assert!(out.instances[0].id.is_none() && out.instances[0].version.is_none());
    #[cfg(unix)]
    {
        let link = root.join("link");
        std::os::unix::fs::symlink(&tools, &link)?;
        assert!(change(&cache, &link, true).is_err());
    }
    fs::rename(&tools, root.join("moved"))?;
    change(&cache, &tools, false)?;
    assert!(load(&cache)?.is_empty());
    Ok(())
}
