use super::{Path, Runtime, Runtimes, numeric};
fn record(root: &Path, source: &'static str, version: String, out: &mut Runtimes) {
    if version.split('.').count() != 3 || numeric(&version).is_none() {
        out.unreadable += 1;
        return;
    }
    if !out
        .instances
        .iter()
        .any(|item| item.family == "php" && item.location == root)
    {
        out.instances.push(Runtime {
            family: "php",
            tag: root
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned(),
            version: Some(version),
            architecture: None,
            scope: "machine",
            source,
            location: root.to_owned(),
            policy: "preserve",
        });
    }
}
#[cfg(windows)]
pub(super) fn windows(root: &Path, out: &mut Runtimes) {
    use std::os::windows::fs::MetadataExt;
    let exe = root.join("php.exe");
    if !root
        .symlink_metadata()
        .is_ok_and(|m| m.is_dir() && m.file_attributes() & 0x400 == 0)
        || !exe
            .symlink_metadata()
            .is_ok_and(|m| m.is_file() && m.file_attributes() & 0x400 == 0)
    {
        return;
    }
    if let Some(version) = super::windows_version::resource(&exe, "PHP", "php.exe") {
        record(root, "php-resource", version, out)
    } else {
        out.unreadable += 1;
    }
}

#[cfg(any(target_os = "macos", test))]
pub(super) fn brew(root: &Path, out: &mut Runtimes) {
    use std::io::Read;
    for formula in super::directories(root, out) {
        let Some(name) = formula.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        let series = name.strip_prefix("php@");
        if name != "php"
            && !series.is_some_and(|v| v.split('.').count() == 2 && numeric(v).is_some())
        {
            continue;
        }
        for dir in super::directories(&formula, out) {
            if !["bin", "include", "include/php", "include/php/main"]
                .iter()
                .all(|path| dir.join(path).symlink_metadata().is_ok_and(|m| m.is_dir()))
            {
                continue;
            }
            let header = dir.join("include/php/main/php_version.h");
            if !dir
                .join("bin/php")
                .symlink_metadata()
                .is_ok_and(|m| m.is_file())
                || !header.symlink_metadata().is_ok_and(|m| m.is_file())
            {
                continue;
            }
            let mut text = String::new();
            if !std::fs::File::open(header)
                .and_then(|f| f.take(65537).read_to_string(&mut text))
                .is_ok_and(|n| n <= 65536)
            {
                out.unreadable += 1;
                continue;
            }
            let mut versions = text
                .lines()
                .filter_map(|line| line.trim().strip_prefix("#define PHP_VERSION "));
            let value = versions
                .next()
                .and_then(|v| v.trim().strip_prefix('"')?.strip_suffix('"'));
            if let Some(version) = value
                && versions.next().is_none()
                && series.is_none_or(|s| version.starts_with(&format!("{s}.")))
            {
                record(&dir, "php-header", version.to_owned(), out);
            } else {
                out.unreadable += 1;
            }
        }
    }
}
#[test]
fn php_preserves_formula_series() -> std::io::Result<()> {
    use std::fs;
    let root = tempfile::tempdir()?;
    for (formula, v) in [
        ("php", "8.5.0"),
        ("php@8.4", "8.4.1"),
        ("php@8.3", "8.2.2"),
        ("php@8.1", "8.1.2-dev"),
        ("phpunit", "8.0.1"),
    ] {
        let dir = root.path().join(formula).join(v);
        fs::create_dir_all(dir.join("include/php/main"))?;
        fs::create_dir_all(dir.join("bin"))?;
        fs::write(dir.join("bin/php"), "fixture")?;
        fs::write(
            dir.join("include/php/main/php_version.h"),
            format!("#define PHP_VERSION \"{v}\"\n"),
        )?;
    }
    let mut out = Runtimes::default();
    brew(root.path(), &mut out);
    assert_eq!(out.instances.len(), 2);
    assert_eq!(out.unreadable, 2);
    assert!(
        out.instances
            .iter()
            .all(|r| r.family == "php" && r.policy == "preserve")
    );
    Ok(())
}
