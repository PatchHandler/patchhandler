// Display only. Never use inventory strings or feed fields as file paths.
use std::{
    io::{Cursor, Read},
    path::Path,
};

fn regular(path: &Path, directory: bool) -> bool {
    let Ok(meta) = path.symlink_metadata() else {
        return false;
    };
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & 0x400 != 0 {
            return false;
        }
    }
    if directory {
        meta.is_dir()
    } else {
        meta.is_file()
    }
}

fn directories(path: &Path) -> bool {
    path.is_absolute()
        && path
            .ancestors()
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .all(|p| regular(p, true))
}

fn read(path: &Path, limit: u64) -> Option<Vec<u8>> {
    if !directories(path.parent()?) || !regular(path, false) {
        return None;
    }
    let file = std::fs::File::open(path).ok()?;
    if file.metadata().ok()?.len() > limit {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes).ok()?;
    (bytes.len() as u64 <= limit).then_some(bytes)
}

fn png(bytes: &[u8]) -> Option<Vec<u8>> {
    if bytes.len() > 256 * 1024 {
        return None;
    }
    let mut reader = image::ImageReader::with_format(Cursor::new(bytes), image::ImageFormat::Png);
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(640);
    limits.max_image_height = Some(640);
    limits.max_alloc = Some(8 * 1024 * 1024);
    reader.limits(limits);
    let decoded = reader.decode().ok()?;
    if decoded.width() != decoded.height() || decoded.width() < 32 {
        return None;
    }
    // Windows tile assets include transparent margins. Preserve the aspect
    // ratio of non-square artwork by centering it on a square canvas.
    let mut out = Cursor::new(Vec::new());
    trim(decoded.to_rgba8())?
        .thumbnail(96, 96)
        .write_to(&mut out, image::ImageFormat::Png)
        .ok()?;
    Some(out.into_inner())
}

fn trim(source: image::RgbaImage) -> Option<image::DynamicImage> {
    let (mut left, mut top) = source.dimensions();
    let (mut right, mut bottom) = (0, 0);
    for (x, y, pixel) in source.enumerate_pixels() {
        if pixel[3] == 0 {
            continue;
        }
        left = left.min(x);
        top = top.min(y);
        right = right.max(x + 1);
        bottom = bottom.max(y + 1);
    }
    let width = right.checked_sub(left)?;
    let height = bottom.checked_sub(top)?;
    let side = width.max(height);
    let mut square = image::RgbaImage::new(side, side);
    let crop = image::imageops::crop_imm(&source, left, top, width, height);
    image::imageops::replace(
        &mut square,
        &*crop,
        ((side - width) / 2).into(),
        ((side - height) / 2).into(),
    );
    Some(image::DynamicImage::ImageRgba8(square))
}

#[test]
fn local_browser_padding() {
    let mut tile = image::RgbaImage::new(64, 64);
    assert!(trim(tile.clone()).is_none());
    tile.put_pixel(12, 10, image::Rgba([10, 20, 30, 255]));
    tile.put_pixel(51, 29, image::Rgba([30, 20, 10, 1]));
    let result = trim(tile).unwrap().to_rgba8();
    assert_eq!(result.dimensions(), (40, 40));
    assert_eq!(result.get_pixel(0, 10)[3], 255);
    assert_eq!(result.get_pixel(39, 29)[3], 1);
    assert_eq!(result.get_pixel(0, 9)[3], 0);
}

#[cfg(any(windows, test))]
fn windows_logo(root: &Path) -> Option<Vec<u8>> {
    if !directories(root) {
        return None;
    }
    let mut versions = Vec::new();
    for (n, entry) in root.read_dir().ok()?.enumerate() {
        if n >= 128 {
            return None;
        }
        let entry = entry.ok()?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if name.split('.').count() == 4
            && let Some(v) = patchhandler::numeric(name)
        {
            versions.push((v, entry.path()));
        }
    }
    versions.sort_unstable();
    versions.into_iter().rev().take(3).find_map(|(_, dir)| {
        png(&read(
            &dir.join("VisualElements/SmallLogo.png"),
            256 * 1024,
        )?)
    })
}

#[cfg(any(target_os = "macos", test))]
fn icns(bytes: &[u8]) -> Option<Vec<u8>> {
    let size = |chunk: &[u8]| Some(u32::from_be_bytes(chunk.get(4..8)?.try_into().ok()?) as usize);
    if !bytes.starts_with(b"icns") || size(bytes)? != bytes.len() {
        return None;
    }
    let mut rest = &bytes[8..];
    for _ in 0..128 {
        let len = size(rest)?;
        let chunk = rest.get(..len)?;
        let payload = chunk.get(8..)?;
        if matches!(&chunk[..4], b"ic07" | b"ic08" | b"icp6" | b"ic12" | b"ic13")
            && let Some(icon) = png(payload)
        {
            return Some(icon);
        }
        rest = &rest[len..];
    }
    None
}

pub(super) fn load(id: &str) -> Option<Vec<u8>> {
    #[cfg(windows)]
    {
        let folder = match id {
            "Google.Chrome" => "Google/Chrome/Application",
            "Microsoft.Edge" => "Microsoft/Edge/Application",
            _ => return None,
        };
        ["ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"]
            .into_iter()
            .filter_map(std::env::var_os)
            .map(std::path::PathBuf::from)
            .filter(|p| {
                p.to_str()
                    .is_some_and(|s| s.as_bytes().get(1..3) == Some(b":\\"))
            })
            .find_map(|base| windows_logo(&base.join(folder)))
    }
    #[cfg(target_os = "macos")]
    {
        let file = match id {
            "Google.Chrome" => "/Applications/Google Chrome.app/Contents/Resources/app.icns",
            "Microsoft.Edge" => "/Applications/Microsoft Edge.app/Contents/Resources/app.icns",
            "Mozilla.Firefox" => "/Applications/Firefox.app/Contents/Resources/firefox.icns",
            _ => return None,
        };
        icns(&read(Path::new(file), 4 * 1024 * 1024)?)
    }
}

#[test]
fn local_browser_artwork() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let dir = root.join("1.2.3.4/VisualElements");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("SmallLogo.png");
    image::RgbaImage::from_pixel(128, 128, image::Rgba([1, 2, 3, 255]))
        .save(&path)
        .unwrap();
    let fixture = read(&path, 256 * 1024).unwrap();
    assert!(windows_logo(&root).is_some());
    assert!(read(&path, 1).is_none());
    let mut data = b"icns".to_vec();
    data.extend(((fixture.len() + 16) as u32).to_be_bytes());
    data.extend(b"ic07");
    data.extend(((fixture.len() + 8) as u32).to_be_bytes());
    data.extend(fixture);
    assert_eq!(icns(&data), windows_logo(&root));
    data[12..16].fill(0);
    assert!(icns(&data).is_none());
    image::RgbaImage::new(700, 700).save(&path).unwrap();
    assert!(windows_logo(&root).is_none());
    std::fs::write(path, b"broken").unwrap();
    assert!(windows_logo(&root).is_none());
}

#[test]
#[ignore = "manual check with installed browsers"]
fn installed_browser_icons() {
    for id in ["Google.Chrome", "Microsoft.Edge"] {
        assert!(load(id).is_some(), "{id}");
    }
}
