use super::{Path, Runtime, Runtimes, numeric};

fn record(
    root: &Path,
    scope: &'static str,
    source: &'static str,
    version: String,
    out: &mut Runtimes,
) {
    if version.split('.').count() != 3 || numeric(&version).is_none() {
        return;
    }
    if out
        .instances
        .iter()
        .any(|r| r.family == "nodejs" && r.location == root)
    {
        return;
    }
    out.instances.push(Runtime {
        family: "nodejs",
        tag: root
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned(),
        version: Some(version),
        architecture: None,
        scope,
        source,
        location: root.to_owned(),
        policy: "preserve",
    });
}

#[cfg(any(target_os = "macos", test))]
pub(super) fn unix(root: &Path, scope: &'static str, out: &mut Runtimes) {
    use std::io::Read;
    for dir in ["", "bin", "include", "include/node"] {
        if !root.join(dir).symlink_metadata().is_ok_and(|m| m.is_dir()) {
            return;
        }
    }
    let header = root.join("include/node/node_version.h");
    if !root
        .join("bin/node")
        .symlink_metadata()
        .is_ok_and(|m| m.is_file())
        || !header.symlink_metadata().is_ok_and(|m| m.is_file())
    {
        return;
    }
    let mut text = String::new();
    if !std::fs::File::open(header)
        .and_then(|f| f.take(65537).read_to_string(&mut text))
        .is_ok_and(|n| n <= 65536)
    {
        out.unreadable += 1;
        return;
    }
    let field = |key: &str| {
        let mut values = text.lines().map(|s| s.split_whitespace()).filter(|parts| {
            let mut fields = parts.clone();
            fields.next() == Some("#define") && fields.next() == Some(key)
        });
        let mut line = values.next()?;
        let value = line.nth(2)?;
        (line.next().is_none()
            && values.next().is_none()
            && value.bytes().all(|b| b.is_ascii_digit()))
        .then_some(value)
    };
    if let (Some(a), Some(b), Some(c), Some("1")) = (
        field("NODE_MAJOR_VERSION"),
        field("NODE_MINOR_VERSION"),
        field("NODE_PATCH_VERSION"),
        field("NODE_VERSION_IS_RELEASE"),
    ) {
        record(root, scope, "node-header", format!("{a}.{b}.{c}"), out)
    } else {
        out.unreadable += 1;
    }
}

#[cfg(any(target_os = "macos", test))]
pub(super) fn brew(root: &Path, out: &mut Runtimes) {
    for formula in super::directories(root, out) {
        let Some(name) = formula.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if name != "node"
            && !name
                .strip_prefix("node@")
                .is_some_and(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
        {
            continue;
        }
        for dir in super::directories(&formula, out) {
            unix(&dir, "machine", out);
        }
    }
}

#[cfg(windows)]
pub(super) fn windows(root: &Path, scope: &'static str, out: &mut Runtimes) {
    use std::os::windows::fs::MetadataExt;
    let exe = root.join("node.exe");
    if !root
        .symlink_metadata()
        .is_ok_and(|m| m.is_dir() && m.file_attributes() & 0x400 == 0)
        || !exe
            .symlink_metadata()
            .is_ok_and(|m| m.is_file() && m.file_attributes() & 0x400 == 0)
    {
        return;
    }
    if let Some(version) = resource(&exe) {
        record(root, scope, "node-resource", version, out)
    } else {
        out.unreadable += 1;
    }
}

#[cfg(windows)]
fn resource(exe: &Path) -> Option<String> {
    use ::windows::{
        Win32::Storage::FileSystem::{
            GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW,
        },
        core::{HSTRING, PCWSTR, w},
    };
    let filename = HSTRING::from(exe.as_os_str());
    let path = PCWSTR(filename.as_ptr());
    // SAFETY: filename is a live nul-terminated HSTRING for both calls.
    let size = unsafe { GetFileVersionInfoSizeW(path, None) };
    if !(1..=1048576).contains(&size) {
        return None;
    }
    let mut data = vec![0u32; (size as usize).div_ceil(4)];
    // SAFETY: the initialized DWORD buffer has at least size bytes.
    unsafe { GetFileVersionInfoW(path, None, size, data.as_mut_ptr().cast()) }.ok()?;
    let mut query = |key: PCWSTR, wide: bool| {
        let mut ptr = std::ptr::null_mut();
        let mut len = 0;
        // SAFETY: data holds the native version block, keys are live wide strings.
        // Treat the result only as an offset into our own allocation.
        if !unsafe { VerQueryValueW(data.as_mut_ptr().cast(), key, &mut ptr, &mut len) }.as_bool() {
            return None;
        }
        let offset = (ptr as usize).checked_sub(data.as_ptr() as usize)?;
        let end = offset.checked_add((len as usize).checked_mul(if wide { 2 } else { 1 })?)?;
        if end > size as usize || offset % 2 != 0 || end % 2 != 0 {
            return None;
        }
        Some(
            (offset..end)
                .step_by(2)
                .map(|i| (data[i / 4] >> (8 * (i % 4))) as u16)
                .collect::<Vec<_>>(),
        )
    };
    let translations = query(w!("\\VarFileInfo\\Translation"), false)?;
    let [lang, cp] = translations.as_slice() else {
        return None;
    };
    let mut field = |name: &str| {
        let key = HSTRING::from(format!("\\StringFileInfo\\{lang:04x}{cp:04x}\\{name}"));
        let units = query(PCWSTR(key.as_ptr()), true)?;
        String::from_utf16(units.strip_suffix(&[0])?).ok()
    };
    if field("ProductName")? != "Node.js"
        || !field("OriginalFilename")?.eq_ignore_ascii_case("node.exe")
    {
        return None;
    }
    field("ProductVersion")
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn separate_releases_require_matching_files() -> std::io::Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        for (folder, major, release) in [
            ("node@20/20.1.0", 20, 1),
            ("node/24.1.0", 24, 1),
            ("node@24/24.1.0", 24, 1),
            ("node@26/26.1.0", 26, 0),
            ("node-other/18.1.0", 18, 1),
        ] {
            let dir = root.join(folder);
            fs::create_dir_all(dir.join("include/node"))?;
            fs::create_dir_all(dir.join("bin"))?;
            fs::write(dir.join("bin/node"), "fixture")?;
            fs::write(
                dir.join("include/node/node_version.h"),
                format!(
                    "#define NODE_MAJOR_VERSION {major}\n#define NODE_MINOR_VERSION 1\n#define NODE_PATCH_VERSION 0\n#define NODE_VERSION_IS_RELEASE {release}\n"
                ),
            )?;
        }
        let mut out = Runtimes::default();
        brew(root, &mut out);
        assert_eq!(out.instances.len(), 3);
        assert_eq!(out.unreadable, 1);
        assert_eq!(
            out.instances
                .iter()
                .filter(|r| r.version.as_deref() == Some("24.1.0"))
                .count(),
            2
        );
        for r in &out.instances {
            assert_eq!(r.policy, "preserve");
            assert_eq!(
                r.proposal("24.1.2"),
                crate::runtime::Decision::SeparateInstall
            );
        }
        let header = root.join("node/24.1.0/include/node/node_version.h");
        fs::write(
            &header,
            format!(
                "{}#define NODE_PATCH_VERSION 9\n",
                fs::read_to_string(&header)?
            ),
        )?;
        fs::remove_file(root.join("node@20/20.1.0/bin/node"))?;
        let mut out = Runtimes::default();
        brew(root, &mut out);
        assert_eq!(out.instances.len(), 1);
        assert_eq!(out.unreadable, 2);
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn unrelated_binary_is_not_node() -> std::io::Result<()> {
        let temp = tempfile::tempdir()?;
        let exe = temp.path().join("node.exe");
        let system = std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap());
        fs::copy(system.join("System32/cmd.exe"), &exe)?;
        assert!(resource(&exe).is_none());
        fs::write(&exe, b"not an executable")?;
        assert!(resource(&exe).is_none());
        Ok(())
    }
}
