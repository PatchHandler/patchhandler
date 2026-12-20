use std::path::Path;
pub(crate) fn resource(exe: &Path, product: &str, filename_expected: &str) -> Option<String> {
    metadata(exe, Some((product, filename_expected)))
}
pub(crate) fn file_version(exe: &Path) -> Option<String> {
    metadata(exe, None)
}
fn metadata(exe: &Path, identity: Option<(&str, &str)>) -> Option<String> {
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
    let Some((product, filename_expected)) = identity else {
        let words = query(w!("\\"), false)?;
        if words.len() < 8 || words[0] != 0x04bd || words[1] != 0xfeef {
            return None;
        }
        return Some(format!(
            "{}.{}.{}.{}",
            words[5], words[4], words[7], words[6]
        ));
    };
    let translations = query(w!("\\VarFileInfo\\Translation"), false)?;
    let [lang, cp] = translations.as_slice() else {
        return None;
    };
    let mut field = |name: &str| {
        let key = HSTRING::from(format!("\\StringFileInfo\\{lang:04x}{cp:04x}\\{name}"));
        let units = query(PCWSTR(key.as_ptr()), true)?;
        resource_text(&units)
    };
    if field("ProductName")? != product
        || !field("OriginalFilename")?.eq_ignore_ascii_case(filename_expected)
    {
        return None;
    }
    field("ProductVersion")
}

fn resource_text(units: &[u16]) -> Option<String> {
    let end = units.iter().position(|&u| u == 0)?;
    if end == 0 || units[end..].iter().any(|&u| u != 0) {
        return None;
    }
    String::from_utf16(&units[..end]).ok()
}

#[test]
fn windows_resource_padding() {
    let decode = |text: &str| resource_text(&text.encode_utf16().collect::<Vec<_>>());
    for text in ["electron.exe\0", "electron.exe\0\0"] {
        assert_eq!(decode(text).as_deref(), Some("electron.exe"));
    }
    for text in ["", "\0", "electron.exe", "electron.exe\0extra\0"] {
        assert_eq!(decode(text), None);
    }
    assert_eq!(resource_text(&[0xd800, 0]), None);
}
