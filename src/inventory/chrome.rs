//! Distinguish Chrome's main executable from a pending, registered replacement.
fn versions(registered: &str, main: String, staged: String) -> Option<(String, String)> {
    if staged != registered
        || main.split('.').count() != 4
        || staged.split('.').count() != 4
        || crate::numeric(&main)? >= crate::numeric(&staged)?
    {
        return None;
    }
    Some((main, staged))
}
#[cfg(windows)]
pub(super) fn detect(
    scope: &str,
    location: Option<&str>,
    registered: Option<&str>,
) -> Option<(String, String)> {
    use std::{os::windows::fs::MetadataExt, path::PathBuf};
    let roots: &[&str] = match scope {
        "machine" => &["ProgramFiles", "ProgramFiles(x86)"],
        "user" => &["LOCALAPPDATA"],
        _ => return None,
    };
    let folder = location?.trim_end_matches(['\\', '/']);
    let base = roots
        .iter()
        .filter_map(std::env::var_os)
        .map(PathBuf::from)
        .find(|root| {
            root.to_str()
                .is_some_and(|s| s.as_bytes().get(1..3) == Some(b":\\"))
                && root
                    .join(r"Google\Chrome\Application")
                    .to_str()
                    .is_some_and(|s| s.eq_ignore_ascii_case(folder))
        })?;
    let mut dir = base;
    for part in ["Google", "Chrome", "Application"] {
        dir.push(part);
        let meta = dir.symlink_metadata().ok()?;
        if !meta.is_dir() || meta.file_attributes() & 0x400 != 0 {
            return None;
        }
    }
    let read = |name: &str| {
        let file = dir.join(name);
        let meta = file.symlink_metadata().ok()?;
        if !meta.is_file() || meta.file_attributes() & 0x400 != 0 {
            return None;
        }
        crate::runtime::windows_version::resource(&file, "Google Chrome", "chrome.exe")
    };
    let staged = read("new_chrome.exe")?;
    versions(registered?, read("chrome.exe")?, staged)
}
#[test]
fn staged_requires_two_distinct_versions_and_matching_registration() {
    let check = |v: &str, w: &str| versions("159.0.8154.112", v.into(), w.into());
    assert!(check("158.0.8127.108", "159.0.8154.112").is_some());
    for bad in ["159.0.8154.112", "160.0.0.0", "158.0", "not-a-version"] {
        assert!(check(bad, "159.0.8154.112").is_none());
    }
    assert!(check("158.0.8127.108", "159.0.8154.113").is_none());
}
