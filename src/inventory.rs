#[cfg(any(target_os = "macos", test))]
mod app_paths;
mod commands;
pub mod folders;
#[cfg(any(target_os = "linux", test))]
mod linux;
#[cfg(target_os = "linux")]
pub(crate) use linux::native_apps;
pub mod receipts;
use serde::Serialize;
use std::io;

#[derive(Serialize, Debug)]
pub struct Instance {
    pub name: String,
    pub publisher: Option<String>,
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub staged_version: Option<String>,
    pub id: Option<&'static str>,
    pub scope: &'static str,
    pub source: &'static str,
    pub identity: String,
    pub location: Option<String>,
}
impl Instance {
    pub fn store_architecture(&self) -> Option<&'static str> {
        if self.source != "msix-store" {
            return None;
        }
        let mut parts = self.identity.rsplitn(5, '_');
        let publisher = parts.next()?;
        let _resource = parts.next()?;
        let arch = parts.next()?;
        let version = parts.next()?;
        if publisher.is_empty()
            || parts.next()?.is_empty()
            || self.version.as_deref() != Some(version)
        {
            return None;
        }
        match arch {
            "x64" => Some("x64"),
            "x86" => Some("x86"),
            "arm" => Some("ARM"),
            "arm64" => Some("ARM64"),
            "neutral" => Some("Neutral"),
            _ => None,
        }
    }
    pub fn runtime_family(&self) -> Option<&'static str> {
        crate::runtime::family(self.source)
    }
    pub fn protected_runtime(&self) -> bool {
        self.runtime_family().is_some()
    }
}
#[derive(Default, Serialize)]
pub struct Inventory {
    pub instances: Vec<Instance>,
    pub unreadable: usize,
}
#[cfg(any(windows, test))]
fn guid(key: &str) -> bool {
    let Some(s) = key.strip_prefix('{').and_then(|v| v.strip_suffix('}')) else {
        return false;
    };
    s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
}
#[cfg(any(windows, test))]
fn windows_id(name: &str, publisher: &str, key: &str) -> Option<&'static str> {
    match (name, publisher, key) {
        ("Microsoft Edge", "Microsoft Corporation", "Microsoft Edge") => Some("microsoft.edge"),
        ("Google Chrome", "Google LLC", "Google Chrome") => Some("google.chrome"),
        ("Discord", "Discord Inc.", "Discord") => Some("discord.discord"),
        ("OBS Studio", "OBS Project", "OBS Studio") => Some("obsproject.obsstudio"),
        (
            "Microsoft Visual Studio Code" | "Microsoft Visual Studio Code (User)",
            "Microsoft Corporation",
            k,
        ) if k.strip_suffix("_is1").is_some_and(guid) => Some("microsoft.visualstudiocode"),
        (n, "Blender Foundation", k)
            if n.strip_prefix("Blender ")
                .and_then(crate::numeric)
                .is_some()
                && guid(k) =>
        {
            Some("blenderfoundation.blender")
        }
        ("VLC media player", "VideoLAN", "VLC media player") => Some("videolan.vlc"),
        ("Obsidian", "Obsidian" | "Dynalist Inc." | "Dynalist Inc", "Obsidian") => {
            Some("obsidian.obsidian")
        }
        (n, "Mozilla", k)
            if n.starts_with("Mozilla Firefox (")
                && n.ends_with(')')
                && k.starts_with("Mozilla Firefox ")
                && ["x64", "x86", "aarch64"]
                    .iter()
                    .any(|arch| n.starts_with(&format!("Mozilla Firefox ({arch} ")))
                && !k.to_ascii_lowercase().contains("esr") =>
        {
            Some("mozilla.firefox")
        }
        _ => None,
    }
}
#[cfg(any(windows, test))]
mod chrome;
#[cfg(windows)]
mod store;

#[cfg(windows)]
pub(crate) fn native_apps() -> io::Result<Inventory> {
    use winreg::{RegKey, enums::*};
    let mut result = Inventory::default();
    for (root, scope) in [(HKEY_CURRENT_USER, "user"), (HKEY_LOCAL_MACHINE, "machine")] {
        let mut seen = std::collections::BTreeSet::new();
        for (flag, source) in [
            (KEY_WOW64_64KEY, "registry64"),
            (KEY_WOW64_32KEY, "registry32"),
        ] {
            let parent = match RegKey::predef(root).open_subkey_with_flags(
                r"Software\Microsoft\Windows\CurrentVersion\Uninstall",
                KEY_READ | flag,
            ) {
                Ok(p) => p,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(_) => {
                    result.unreadable += 1;
                    continue;
                }
            };
            for key in parent.enum_keys() {
                let Ok(key) = key else {
                    result.unreadable += 1;
                    continue;
                };
                let Ok(entry) = parent.open_subkey_with_flags(&key, KEY_READ | flag) else {
                    result.unreadable += 1;
                    continue;
                };
                let get = |field: &str| {
                    entry
                        .get_value::<String, _>(field)
                        .ok()
                        .filter(|v| !v.trim().is_empty())
                };
                let Some(name) = get("DisplayName") else {
                    continue;
                };
                let version = get("DisplayVersion");
                let location = get("InstallLocation");
                let publisher = get("Publisher");
                if scope == "user"
                    && !seen.insert((
                        key.clone(),
                        name.clone(),
                        version.clone(),
                        location.clone(),
                        publisher.clone(),
                    ))
                {
                    continue;
                }
                let id = windows_id(&name, publisher.as_deref().unwrap_or_default(), &key);
                let staged = if id == Some("google.chrome") {
                    chrome::detect(scope, location.as_deref(), version.as_deref())
                } else {
                    None
                };
                let (version, staged_version) = match staged {
                    Some((live, next)) => (Some(live), Some(next)),
                    None => (version, None),
                };
                result.instances.push(Instance {
                    staged_version,
                    name,
                    publisher,
                    version,
                    id,
                    scope,
                    source,
                    identity: key,
                    location,
                });
            }
        }
    }
    Ok(result)
}
#[cfg(any(target_os = "macos", test))]
fn mac_id(bundle: &str, release: bool) -> Option<&'static str> {
    match bundle {
        "org.mozilla.firefox" if release => Some("mozilla.firefox"),
        "com.bitwarden.desktop" => Some("bitwarden.bitwarden"),
        "org.audacityteam.audacity4" => Some("audacity.audacity"),
        "com.microsoft.edgemac" => Some("microsoft.edge"),
        "com.tinyspeck.slackmacgap" => Some("slacktechnologies.slack"),
        "com.brave.Browser" => Some("brave.brave"),
        "us.zoom.xos" => Some("zoom.zoom"),
        "fr.handbrake.HandBrake" => Some("handbrake.handbrake"),
        "com.google.Chrome" => Some("google.chrome"),
        "com.microsoft.VSCode" => Some("microsoft.visualstudiocode"),
        "com.hnc.Discord" => Some("discord.discord"),
        "com.obsproject.obs-studio" => Some("obsproject.obsstudio"),
        "org.blenderfoundation.blender" => Some("blenderfoundation.blender"),
        "org.videolan.vlc" => Some("videolan.vlc"),
        "md.obsidian" => Some("obsidian.obsidian"),
        _ => None,
    }
}
#[cfg(target_os = "macos")]
pub(crate) fn native_apps() -> io::Result<Inventory> {
    use std::path::PathBuf;
    let home = std::env::var_os("HOME").ok_or_else(|| io::Error::other("HOME missing"))?;
    let mut result = Inventory::default();
    for (root, scope) in [
        (PathBuf::from("/Applications"), "machine"),
        (PathBuf::from(home).join("Applications"), "user"),
    ] {
        for path in app_paths::collect(&root, &mut result.unreadable) {
            let contents = path.join("Contents");
            let plist = contents.join("Info.plist");
            let get = |field: &str| -> Option<String> {
                let out = crate::query::run(
                    std::process::Command::new("/usr/bin/plutil")
                        .args(["-extract", field, "raw", "-o", "-", "--"])
                        .arg(&plist),
                    std::time::Duration::from_secs(10),
                    4096,
                )
                .ok()?;
                if !out.status.success() {
                    return None;
                }
                let value = String::from_utf8(out.stdout).ok()?.trim().to_string();
                (!value.is_empty()).then_some(value)
            };
            let identity = get("CFBundleIdentifier").unwrap_or_default();
            if identity.is_empty() {
                result.unreadable += 1
            }
            let release = identity == "org.mozilla.firefox"
                && std::fs::read_to_string(
                    contents.join("Resources/defaults/pref/channel-prefs.js"),
                )
                .is_ok_and(|s| {
                    s.lines()
                        .any(|l| l.trim() == "pref(\"app.update.channel\", \"release\");")
                });
            let id = mac_id(&identity, release);
            result.instances.push(Instance {
                staged_version: None,
                name: get("CFBundleName").unwrap_or_else(|| {
                    path.file_name()
                        .unwrap_or_default()
                        .to_string_lossy()
                        .into_owned()
                }),
                publisher: None,
                version: get("CFBundleShortVersionString"),
                id,
                scope,
                source: "Info.plist",
                identity,
                location: Some(path.to_string_lossy().into_owned()),
            });
        }
    }
    Ok(result)
}
#[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
fn native_apps() -> io::Result<Inventory> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "inventory supports Windows, macOS and Linux",
    ))
}
#[test]
fn identity_constraints() {
    assert_eq!(
        windows_id("Microsoft Edge", "Microsoft Corporation", "Microsoft Edge"),
        Some("microsoft.edge")
    );
    for (name, publisher, key) in [
        (
            "Microsoft Edge WebView2 Runtime",
            "Microsoft Corporation",
            "Microsoft EdgeWebView",
        ),
        (
            "Microsoft Edge",
            "Microsoft Corporation",
            "Microsoft EdgeWebView",
        ),
        (
            "Microsoft Edge Beta",
            "Microsoft Corporation",
            "Microsoft Edge",
        ),
        ("Microsoft Edge", "Other", "Microsoft Edge"),
    ] {
        assert_eq!(windows_id(name, publisher, key), None);
    }
    for (bundle, id) in [
        ("com.microsoft.edgemac", "microsoft.edge"),
        ("com.tinyspeck.slackmacgap", "slacktechnologies.slack"),
        ("us.zoom.xos", "zoom.zoom"),
        ("com.brave.Browser", "brave.brave"),
        ("fr.handbrake.HandBrake", "handbrake.handbrake"),
    ] {
        assert_eq!(mac_id(bundle, false), Some(id));
        assert_eq!(mac_id(&format!("{bundle}.beta"), false), None);
    }
    assert_eq!(
        windows_id("Google Chrome Beta", "Google LLC", "Google Chrome"),
        None
    );
    assert_eq!(
        windows_id("Discord", "Discord Inc.", "Discord"),
        Some("discord.discord")
    );
    assert_eq!(
        windows_id(
            "Microsoft Visual Studio Code (User)",
            "Microsoft Corporation",
            "{00000000-0000-0000-0000-000000000001}_is1"
        ),
        Some("microsoft.visualstudiocode")
    );
    assert_eq!(mac_id("com.google.Chrome.beta", false), None);
    assert_eq!(
        mac_id("com.microsoft.VSCode", false),
        Some("microsoft.visualstudiocode")
    );
    assert_eq!(
        windows_id(
            "Mozilla Firefox (x64 en-US)",
            "Mozilla",
            "Mozilla Firefox 131.0 (x64 en-US)"
        ),
        Some("mozilla.firefox")
    );
    assert_eq!(
        windows_id(
            "Mozilla Firefox ESR (x64 en-US)",
            "Mozilla",
            "Mozilla Firefox ESR"
        ),
        None
    );
    assert_eq!(
        windows_id("VLC media player", "Unknown", "VLC media player"),
        None
    );
    assert_eq!(mac_id("org.mozilla.firefox", false), None);
    assert_eq!(mac_id("org.mozilla.firefox", true), Some("mozilla.firefox"));
    assert_eq!(mac_id("org.mozilla.firefoxbeta", true), None);
}
#[cfg(any(windows, target_os = "macos"))]
#[test]
fn native_read() {
    let result = scan().unwrap();
    assert!(result.instances.iter().all(|r| !r.name.is_empty()));
}

pub fn scan() -> io::Result<Inventory> {
    let mut inventory = native_apps()?;
    #[cfg(windows)]
    if store::append(&mut inventory).is_err() {
        inventory.unreadable += 1;
    }
    let runtimes = crate::runtime::scan();
    inventory.unreadable += runtimes.unreadable;
    for r in runtimes.instances {
        inventory.instances.push(Instance {
            staged_version: None,
            name: format!("{} ({})", r.family, r.tag),
            publisher: None,
            version: r.version,
            id: None,
            scope: r.scope,
            source: r.source,
            identity: r.tag,
            location: Some(r.location.to_string_lossy().into_owned()),
        });
    }
    folders::append(&mut inventory);
    commands::append(&mut inventory);
    Ok(inventory)
}
