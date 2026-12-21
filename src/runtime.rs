//! Side-by-side installations are independently addressable and protected by default.
use crate::numeric;
#[cfg(any(windows, target_os = "macos", test))]
mod conda;
#[cfg(any(windows, target_os = "macos", test))]
mod node;
#[cfg(any(windows, test))]
pub(crate) mod parallel;
#[cfg(any(windows, target_os = "macos", test))]
mod php;
#[cfg(windows)]
mod portable_python;
#[cfg(any(windows, target_os = "macos", test))]
mod pyenv;
mod rustup;
#[cfg(windows)]
pub(crate) mod windows_version;
pub(crate) mod winget;
use serde::Serialize;
use std::{
    io,
    path::{Path, PathBuf},
};
pub use winget::manual_toolchain;
#[derive(Serialize, Debug, PartialEq, Eq, Clone)]
pub struct Runtime {
    pub family: &'static str,
    pub version: Option<String>,
    pub architecture: Option<String>,
    pub source: &'static str,
    pub scope: &'static str,
    pub tag: String,
    pub location: PathBuf,
    pub policy: &'static str,
}
#[derive(Debug, PartialEq)]
pub enum Decision {
    Keep,
    SeparateInstall,
    ReviewPatch,
    Unknown,
}
pub(crate) fn sdk_band(version: &str) -> Option<(u32, u32, u32)> {
    let [major, minor, patch, _] = dotnet_version(version)?;
    (100..=999)
        .contains(&patch)
        .then_some((major, minor, patch / 100))
}

fn dotnet_version(version: &str) -> Option<[u32; 4]> {
    let (core, suffix) = version.split_once('-').unwrap_or((version, ""));
    if core != version
        && (suffix.is_empty()
            || suffix.len() > 96
            || !suffix.split('.').all(|part| {
                !part.is_empty() && part.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
            }))
    {
        return None;
    }
    if core.split('.').count() != 3 {
        return None;
    }
    numeric(core)
}

impl Runtime {
    /// A proposal never grants permission to replace an existing interpreter.
    pub fn proposal(&self, candidate: &str) -> Decision {
        if matches!(
            self.source,
            "conda-meta" | "pyenv-header" | "portable-python"
        ) {
            return Decision::Keep;
        }
        let Some(current) = self.version.as_deref() else {
            return Decision::Unknown;
        };
        if self.family == "dotnet-sdk" {
            return match (sdk_band(current), sdk_band(candidate)) {
                (Some(a), Some(b)) if a == b => Decision::Keep,
                (Some(_), Some(_)) => Decision::SeparateInstall,
                _ => Decision::Unknown,
            };
        }
        let (Some(a), Some(b)) = (numeric(current), numeric(candidate)) else {
            return Decision::Unknown;
        };
        if current.split('.').count() != 3 || candidate.split('.').count() != 3 {
            return Decision::Unknown;
        }
        if a == b {
            return Decision::Keep;
        }
        if self.family != "python" || a[..2] != b[..2] {
            return Decision::SeparateInstall;
        }
        if b < a {
            return Decision::Keep;
        }
        Decision::ReviewPatch
    }
}
#[derive(Serialize, Default)]
pub struct Runtimes {
    pub instances: Vec<Runtime>,
    pub unreadable: usize,
}
fn directories(root: &Path, out: &mut Runtimes) -> Vec<PathBuf> {
    let mut paths = vec![];
    match root.read_dir() {
        Ok(entries) => {
            for entry in entries {
                match entry {
                    Ok(e) => match e.file_type() {
                        Ok(t) if t.is_dir() => paths.push(e.path()),
                        Err(_) => out.unreadable += 1,
                        _ => {}
                    },
                    Err(_) => out.unreadable += 1,
                }
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => (),
        Err(_) => out.unreadable += 1,
    }
    paths
}
fn dotnet(root: &Path, scope: &'static str, out: &mut Runtimes) {
    use crate::inventory::folders::ordinary;
    let dir = |p: &Path| {
        p.symlink_metadata()
            .is_ok_and(|m| m.is_dir() && ordinary(&m))
    };
    if !root.is_absolute() || !dir(root) {
        return;
    }
    let shared = root.join("shared");
    if dir(&shared) {
        for (name, source, marker) in [
            (
                "Microsoft.NETCore.App",
                "dotnet-core",
                "System.Private.CoreLib.dll",
            ),
            (
                "Microsoft.AspNetCore.App",
                "dotnet-aspnet",
                "Microsoft.AspNetCore.dll",
            ),
            (
                "Microsoft.WindowsDesktop.App",
                "dotnet-desktop",
                "PresentationFramework.dll",
            ),
        ] {
            let base = shared.join(name);
            if !dir(&base) {
                continue;
            }
            for location in directories(&base, out) {
                if !dir(&location) {
                    continue;
                }
                let Some(version) = location
                    .file_name()
                    .and_then(|s| s.to_str())
                    .filter(|v| dotnet_version(v).is_some())
                else {
                    continue;
                };
                let file = |p: PathBuf| {
                    p.symlink_metadata()
                        .is_ok_and(|m| m.is_file() && ordinary(&m))
                };
                if !file(location.join(marker)) || !file(location.join(format!("{name}.deps.json")))
                {
                    continue;
                }
                out.instances.push(Runtime {
                    family: family(source).expect("known shared framework"),
                    version: Some(version.into()),
                    architecture: None,
                    source,
                    scope,
                    tag: format!("{name} {version}"),
                    location,
                    policy: "preserve",
                });
            }
        }
    }
    if !dir(&root.join("sdk")) {
        return;
    }
    for location in directories(&root.join("sdk"), out) {
        if !dir(&location) {
            continue;
        }
        match location.join("dotnet.dll").symlink_metadata() {
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Ok(meta) if meta.is_file() && ordinary(&meta) => (),
            _ => {
                out.unreadable += 1;
                continue;
            }
        }
        let Some(v) = location.file_name().and_then(|s| s.to_str()) else {
            out.unreadable += 1;
            continue;
        };
        if sdk_band(v).is_none() && numeric(v).is_none() {
            out.unreadable += 1;
            continue;
        }
        out.instances.push(Runtime {
            family: "dotnet-sdk",
            version: Some(v.into()),
            architecture: None,
            source: "sdk-directory",
            scope,
            tag: v.into(),
            location,
            policy: "preserve",
        });
    }
}
#[cfg(windows)]
fn python(out: &mut Runtimes) {
    use winreg::{RegKey, enums::*};
    for (root, scope) in [(HKEY_CURRENT_USER, "user"), (HKEY_LOCAL_MACHINE, "machine")] {
        for (flag, source) in [
            (KEY_WOW64_64KEY, "pep514-64"),
            (KEY_WOW64_32KEY, "pep514-32"),
        ] {
            let tags = match RegKey::predef(root)
                .open_subkey_with_flags(r"Software\Python\PythonCore", KEY_READ | flag)
            {
                Ok(t) => t,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(_) => {
                    out.unreadable += 1;
                    continue;
                }
            };
            for tag in tags.enum_keys() {
                let Ok(tag) = tag else {
                    out.unreadable += 1;
                    continue;
                };
                let Ok(entry) = tags.open_subkey_with_flags(&tag, KEY_READ | flag) else {
                    out.unreadable += 1;
                    continue;
                };
                let Ok(install) = entry.open_subkey_with_flags("InstallPath", KEY_READ | flag)
                else {
                    out.unreadable += 1;
                    continue;
                };
                let location = install
                    .get_value::<String, _>("ExecutablePath")
                    .map(PathBuf::from)
                    .or_else(|_| {
                        install
                            .get_value::<String, _>("")
                            .map(|p| PathBuf::from(p).join("python.exe"))
                    });
                let Ok(location) = location else {
                    out.unreadable += 1;
                    continue;
                };
                if !location.is_absolute() || location.starts_with(r"\\") || !location.is_file() {
                    out.unreadable += 1;
                    continue;
                }
                let version = entry
                    .get_value::<String, _>("Version")
                    .ok()
                    .filter(|v| !v.is_empty());
                let architecture = entry.get_value::<String, _>("SysArchitecture").ok();
                let item = Runtime {
                    family: "python",
                    version,
                    architecture,
                    source,
                    scope,
                    tag,
                    location,
                    policy: "preserve",
                };
                // HKCU Software can be shared between views. Collapse only identical observations.
                if !out.instances.iter().any(|r| {
                    r.scope == item.scope
                        && r.tag == item.tag
                        && r.location == item.location
                        && r.version == item.version
                        && r.architecture == item.architecture
                }) {
                    out.instances.push(item)
                }
            }
        }
    }
}
#[cfg(any(target_os = "macos", test))]
fn frameworks(root: &Path, scope: &'static str, out: &mut Runtimes) {
    for location in directories(root, out) {
        let Some(tag) = location.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if numeric(tag).is_none()
            || tag.split('.').count() != 2
            || conda::regular(&location.join("Python")).is_err()
        {
            continue;
        }
        let headers = location.join("Headers");
        let version = if matches!(conda::directory(&headers), Ok(true)) {
            pyenv::header_version(&headers.join("patchlevel.h")).ok()
        } else {
            let include = location.join("include");
            let folder = include.join(format!("python{tag}"));
            if matches!(conda::directory(&include), Ok(true))
                && matches!(conda::directory(&folder), Ok(true))
            {
                pyenv::header_version(&folder.join("patchlevel.h")).ok()
            } else {
                None
            }
        }
        .filter(|v| python_series(v).as_deref() == Some(tag));
        if version.is_none() {
            out.unreadable += 1;
        }
        out.instances.push(Runtime {
            family: "python",
            version,
            architecture: None,
            source: "python-framework",
            scope,
            tag: tag.into(),
            location,
            policy: "preserve",
        });
    }
}

pub(crate) fn snapshot_version(source: &str, v: &str) -> bool {
    if source == "rustup-toolchain" {
        rustup::version(v)
    } else {
        numeric(v).is_some()
    }
}
pub(crate) fn family(source: &str) -> Option<&'static str> {
    match source {
        "pep514-64" | "pep514-32" | "python-framework" | "portable-python" | "conda-meta"
        | "pyenv-header" => Some("python"),
        "dotnet-core" => Some("dotnet-runtime"),
        "dotnet-aspnet" => Some("aspnet-runtime"),
        "dotnet-desktop" => Some("windowsdesktop-runtime"),
        "sdk-directory" => Some("dotnet-sdk"),
        "java-release" => Some("java"),
        "rustup-toolchain" => Some("rust"),
        "php-resource" | "php-header" => Some("php"),
        "node-resource" | "node-header" => Some("nodejs"),
        _ => None,
    }
}
#[cfg(any(windows, target_os = "macos", test))]
fn java_release(text: &str) -> Option<(String, Option<String>)> {
    let field = |key: &str| {
        let mut values = text
            .lines()
            .filter_map(|line| line.trim().strip_prefix(key));
        let value = values.next()?.strip_prefix('"')?.strip_suffix('"')?;
        (values.next().is_none() && value.len() <= 80 && !value.is_empty()).then_some(value)
    };
    let version = field("JAVA_VERSION=")?;
    if !version.starts_with(|c: char| c.is_ascii_digit())
        || !version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))
    {
        return None;
    }
    let arch = match field("OS_ARCH=") {
        Some("x86_64" | "amd64") => Some("x64".into()),
        Some("aarch64" | "arm64") => Some("arm64".into()),
        Some("x86" | "i386" | "i686") => Some("x86".into()),
        _ => None,
    };
    Some((version.to_owned(), arch))
}
#[cfg(any(windows, test))]
fn windows_java(root: &Path, out: &mut Runtimes) {
    for vendor in [
        "Java",
        "Microsoft",
        "Eclipse Adoptium",
        "Amazon Corretto",
        "Zulu",
        "BellSoft",
        "AdoptOpenJDK",
        "Semeru",
        "IBM",
        "OpenLogic",
        "SapMachine",
        "ojdkbuild",
    ] {
        java(&root.join(vendor), "machine", false, out);
    }
}

#[cfg(any(windows, target_os = "macos", test))]
fn java(root: &Path, scope: &'static str, mac: bool, out: &mut Runtimes) {
    use std::io::Read;
    if root
        .symlink_metadata()
        .is_ok_and(|m| m.file_type().is_symlink())
    {
        return;
    }
    for dir in directories(root, out) {
        let location = if mac {
            dir.join("Contents/Home")
        } else {
            dir.clone()
        };
        let tag = dir
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        let release = location.join("release");
        let launcher = location.join(if mac { "bin/java" } else { "bin/java.exe" });
        let regular = |path: &Path| path.symlink_metadata().is_ok_and(|m| m.is_file());
        let folder = |path: &Path| path.symlink_metadata().is_ok_and(|m| m.is_dir());
        if (mac && !folder(&dir.join("Contents")))
            || !folder(&location)
            || !folder(&location.join("bin"))
            || !regular(&launcher)
            || !regular(&release)
        {
            continue;
        }
        let mut text = String::new();
        if !std::fs::File::open(release)
            .and_then(|f| f.take(65537).read_to_string(&mut text))
            .is_ok_and(|n| n <= 65536)
        {
            out.unreadable += 1;
            continue;
        }
        let Some((version, architecture)) = java_release(&text) else {
            out.unreadable += 1;
            continue;
        };
        out.instances.push(Runtime {
            family: "java",
            version: Some(version),
            architecture,
            source: "java-release",
            scope,
            tag,
            location,
            policy: "preserve",
        });
    }
}
pub fn scan() -> Runtimes {
    let mut out = Runtimes::default();
    #[cfg(windows)]
    {
        python(&mut out);
        if let Some(parent) = std::env::var_os("ProgramData") {
            conda::scan(Path::new(&parent), true, "machine", &mut out);
        }
        if let Some(drive) = std::env::var_os("SystemDrive") {
            let mut base = PathBuf::from(drive);
            base.push(std::path::MAIN_SEPARATOR_STR);
            if base.is_absolute() {
                for path in ["php", "xampp/php", "tools/php"] {
                    php::windows(&base.join(path), &mut out);
                }
            }
        }
        for key in ["ProgramFiles", "ProgramFiles(x86)"] {
            if let Some(dir) = std::env::var_os(key) {
                let dir = PathBuf::from(dir);
                node::windows(&dir.join("nodejs"), "machine", &mut out);
                let php = dir.join("PHP");
                php::windows(&php, &mut out);
                for path in directories(&php, &mut out) {
                    php::windows(&path, &mut out);
                }
                windows_java(&dir, &mut out);
                dotnet(&dir.join("dotnet"), "machine", &mut out)
            }
        }
    }
    #[cfg(target_os = "macos")]
    {
        node::unix(Path::new("/usr/local"), "machine", &mut out);
        for cellar in ["/opt/homebrew/Cellar", "/usr/local/Cellar"] {
            node::brew(Path::new(cellar), &mut out);
            php::brew(Path::new(cellar), &mut out);
        }
        java(
            Path::new("/Library/Java/JavaVirtualMachines"),
            "machine",
            true,
            &mut out,
        );
        frameworks(
            Path::new("/Library/Frameworks/Python.framework/Versions"),
            "machine",
            &mut out,
        );
        conda::scan(Path::new("/opt"), false, "machine", &mut out);
        dotnet(Path::new("/usr/local/share/dotnet"), "machine", &mut out);
        dotnet(
            Path::new("/usr/local/share/dotnet/x64"),
            "machine",
            &mut out,
        );
    }
    if let Some(home) = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" }) {
        let home = PathBuf::from(home);
        #[cfg(any(windows, target_os = "macos"))]
        {
            conda::scan(&home, cfg!(windows), "user", &mut out);
            pyenv::scan(&home, cfg!(windows), &mut out);
        }
        if cfg!(any(windows, target_os = "macos")) {
            let rustup = std::env::var_os("RUSTUP_HOME")
                .map(PathBuf::from)
                .unwrap_or_else(|| home.join(".rustup"));
            if rustup.is_absolute() {
                rustup::scan(&rustup.join("toolchains"), cfg!(windows), &mut out);
            }
        }
        #[cfg(windows)]
        node::fnm(&home, true, node::windows, &mut out);
        #[cfg(target_os = "macos")]
        node::fnm(&home, false, node::unix, &mut out);
        #[cfg(windows)]
        for root in [
            home.join("AppData/Roaming/nvm"),
            home.join("AppData/Local/nvm"),
            home.join("AppData/Local/Volta/tools/image/node"),
        ] {
            for dir in directories(&root, &mut out) {
                node::windows(&dir, "user", &mut out);
            }
        }
        #[cfg(target_os = "macos")]
        for root in [
            home.join(".nvm/versions/node"),
            home.join(".volta/tools/image/node"),
        ] {
            for dir in directories(&root, &mut out) {
                node::unix(&dir, "user", &mut out);
            }
        }
        #[cfg(target_os = "macos")]
        java(
            &home.join("Library/Java/JavaVirtualMachines"),
            "user",
            true,
            &mut out,
        );
        #[cfg(any(windows, target_os = "macos"))]
        java(
            &home.join(".jdks"),
            "user",
            cfg!(target_os = "macos"),
            &mut out,
        );
        #[cfg(target_os = "macos")]
        frameworks(
            &home.join("Library/Frameworks/Python.framework/Versions"),
            "user",
            &mut out,
        );
        dotnet(&home.join(".dotnet"), "user", &mut out);
    }
    #[cfg(any(windows, target_os = "macos"))]
    match crate::inventory::folders::configured() {
        Ok(roots) => {
            for root in roots {
                #[cfg(windows)]
                portable_python::inspect(&root, &mut out);
                #[cfg(target_os = "macos")]
                if crate::inventory::folders::accessible(&root) {
                    pyenv::portable(&root, &mut out);
                } else {
                    out.unreadable += 1;
                }
            }
        }
        Err(_) => out.unreadable += 1,
    }
    out.instances.sort_by(|a, b| {
        a.family
            .cmp(b.family)
            .then_with(|| a.location.cmp(&b.location))
    });
    out
}
#[test]
fn shared_frameworks_are_distinct_and_require_both_markers() -> io::Result<()> {
    use std::fs;
    let dir = tempfile::tempdir()?;
    for (name, dll) in [
        ("Microsoft.NETCore.App", "System.Private.CoreLib.dll"),
        ("Microsoft.AspNetCore.App", "Microsoft.AspNetCore.dll"),
        ("Microsoft.WindowsDesktop.App", "PresentationFramework.dll"),
        ("Unknown.App", "System.Private.CoreLib.dll"),
    ] {
        for v in [
            "8.0.1",
            "8.0.2",
            "9.0.0-rc.1",
            "8.0",
            "bad",
            "8.0.3",
            "8.0.4",
        ] {
            let p = dir.path().join("shared").join(name).join(v);
            fs::create_dir_all(&p)?;
            if v != "8.0.3" {
                fs::write(p.join(dll), "")?;
            }
            if v != "8.0.4" {
                fs::write(p.join(format!("{name}.deps.json")), "")?;
            }
        }
    }
    let mut out = Runtimes::default();
    dotnet(dir.path(), "user", &mut out);
    assert_eq!(out.instances.len(), 9);
    for kind in ["dotnet-runtime", "aspnet-runtime", "windowsdesktop-runtime"] {
        assert_eq!(
            out.instances
                .iter()
                .filter(|r| r.family == kind && r.policy == "preserve" && r.scope == "user")
                .count(),
            3
        );
    }
    Ok(())
}

#[test]
fn framework_headers_reject_ambiguous_or_oversized_versions() -> io::Result<()> {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().join("3.11");
    std::fs::create_dir_all(root.join("Headers"))?;
    std::fs::write(root.join("Python"), b"inert")?;
    for text in [
        "#define PY_VERSION \"3.11.1\"\n#define PY_VERSION \"3.11.2\"".to_owned(),
        "#define PY_VERSION \"3.12.1\"".into(),
        format!("#define PY_VERSION \"3.11.1\"\n{}", " ".repeat(65536)),
    ] {
        std::fs::write(root.join("Headers/patchlevel.h"), text)?;
        let mut out = Runtimes::default();
        frameworks(tmp.path(), "user", &mut out);
        assert_eq!(out.unreadable, 1);
        assert_eq!(out.instances.len(), 1);
        assert_eq!(out.instances[0].version, None);
    }
    Ok(())
}

#[test]
fn preserve_parallel_installations() -> io::Result<()> {
    use std::fs;
    let dir = tempfile::tempdir()?;
    let mut out = Runtimes::default();
    for (root, scope) in [("system", "machine"), ("profile", "user")] {
        let path = dir.path().join(root);
        for tag in ["3.10", "3.11", "3.12", "3.14"] {
            let p = path.join(tag);
            fs::create_dir_all(p.join("Headers"))?;
            fs::write(p.join("Python"), "fixture")?;
            fs::write(
                p.join("Headers/patchlevel.h"),
                format!("#define PY_VERSION \"{tag}.1\""),
            )?;
        }
        frameworks(&path, scope, &mut out);
    }
    assert_eq!(out.instances.len(), 8);
    let initial = out.instances.clone();
    let py = out.instances.iter().find(|r| r.tag == "3.11").unwrap();
    assert_eq!(py.proposal("3.11.2"), Decision::ReviewPatch);
    assert_eq!(py.proposal("3.11.0"), Decision::Keep);
    assert_eq!(py.proposal("3.12.0"), Decision::SeparateInstall);
    assert_eq!(py.proposal("4.0.0"), Decision::SeparateInstall);
    assert_eq!(py.proposal("3.11.2rc1"), Decision::Unknown);
    assert_eq!(out.instances, initial);
    for v in ["8.0.100", "8.0.200", "9.0.100", "11.0.100-preview.1.123"] {
        let p = dir.path().join("sdk").join(v);
        fs::create_dir_all(&p)?;
        fs::write(p.join("dotnet.dll"), "fixture")?;
    }
    dotnet(dir.path(), "machine", &mut out);
    assert_eq!(out.instances.len(), 12);
    let preview = out
        .instances
        .iter()
        .find(|r| r.tag == "11.0.100-preview.1.123")
        .unwrap();
    assert_eq!(preview.proposal("11.0.101"), Decision::Keep);
    assert_eq!(preview.proposal("11.0.200"), Decision::SeparateInstall);
    assert_eq!(preview.proposal("11.0.100-"), Decision::Unknown);
    assert_eq!(
        out.instances.last().unwrap().proposal("10.0.100"),
        Decision::SeparateInstall
    );
    Ok(())
}

#[test]
fn java_side_by_side_without_execution() -> io::Result<()> {
    use std::fs;
    for mac in [false, true] {
        let temp = tempfile::tempdir()?;
        for (tag, version) in [
            ("jdk17", "17.0.11"),
            ("copy", "17.0.11"),
            ("jdk21", "21.0.12.1"),
            ("legacy", "1.8.0_402"),
        ] {
            let base = temp.path().join(tag);
            let dir = if mac {
                base.join("Contents/Home")
            } else {
                base
            };
            fs::create_dir_all(dir.join("bin"))?;
            fs::write(
                dir.join(if mac { "bin/java" } else { "bin/java.exe" }),
                b"not executable",
            )?;
            fs::write(
                dir.join("release"),
                format!("JAVA_VERSION=\"{version}\"\nOS_ARCH=\"aarch64\"\n"),
            )?;
        }
        fs::create_dir(temp.path().join("jdk99"))?;
        let mut out = Runtimes::default();
        java(temp.path(), "user", mac, &mut out);
        assert_eq!(out.instances.len(), 4);
        assert_eq!(
            out.instances
                .iter()
                .filter(|r| r.version.as_deref() == Some("17.0.11"))
                .count(),
            2
        );
        for r in out.instances {
            assert_eq!(r.policy, "preserve");
            assert_eq!(r.family, "java");
            assert_eq!(r.architecture.as_deref(), Some("arm64"));
            assert_ne!(r.proposal("17.0.12"), Decision::ReviewPatch);
        }
    }
    assert!(java_release("JAVA_VERSION=\"17\"\nJAVA_VERSION=\"21\"").is_none());
    assert!(java_release("JAVA_VERSION=\"17;bad\"").is_none());
    assert_eq!(
        java_release("JAVA_VERSION=\"21\"\nOS_ARCH=\"other\"")
            .unwrap()
            .1,
        None
    );
    Ok(())
}

#[test]
fn windows_java_roots_require_release_and_launcher() -> io::Result<()> {
    use std::fs;
    let temp = tempfile::tempdir()?;
    for vendor in [
        "AdoptOpenJDK",
        "Semeru",
        "IBM",
        "OpenLogic",
        "SapMachine",
        "ojdkbuild",
        "Unrelated",
    ] {
        let dir = temp.path().join(vendor).join("jdk17");
        fs::create_dir_all(dir.join("bin"))?;
        fs::write(dir.join("bin/java.exe"), b"fixture")?;
        fs::write(dir.join("release"), r#"JAVA_VERSION="17.0.11""#)?;
        fs::create_dir_all(temp.path().join(vendor).join("unrelated"))?;
    }
    let mut out = Runtimes::default();
    windows_java(temp.path(), &mut out);
    assert_eq!(out.instances.len(), 6);
    assert!(
        out.instances
            .iter()
            .all(|v| v.policy == "preserve" && v.version.as_deref() == Some("17.0.11"))
    );
    Ok(())
}

/// Stable CPython patch releases only. A series is a display and comparison
/// key, never an authorization to replace an interpreter.
pub fn python_series(version: &str) -> Option<String> {
    let [major, minor, _, _] = numeric(version)?;
    (version.split('.').count() == 3 && major >= 2).then(|| format!("{major}.{minor}"))
}

#[cfg(any(windows, test))]
pub(crate) fn python_package_matches(id: &str, version: &str) -> bool {
    let Some(branch) = id.strip_prefix("Python.Python.") else {
        return false;
    };
    python_series(version).is_some_and(|s| s == branch || (branch == "2" && s.starts_with("2.")))
}
