use serde::{Deserialize, Serialize};
pub const PRODUCTS: [(&str, &str, &str, &str); 10] = [
    (
        "bitwarden.bitwarden",
        "Bitwarden.Bitwarden",
        "bitwarden",
        "Bitwarden",
    ),
    (
        "audacity.audacity",
        "Audacity.Audacity",
        "audacity",
        "Audacity",
    ),
    (
        "google.chrome",
        "Google.Chrome",
        "google-chrome",
        "Google Chrome",
    ),
    (
        "microsoft.visualstudiocode",
        "Microsoft.VisualStudioCode",
        "visual-studio-code",
        "Visual Studio Code",
    ),
    (
        "obsproject.obsstudio",
        "OBSProject.OBSStudio",
        "obs",
        "OBS Studio",
    ),
    ("discord.discord", "Discord.Discord", "discord", "Discord"),
    (
        "blenderfoundation.blender",
        "BlenderFoundation.Blender",
        "blender",
        "Blender",
    ),
    ("mozilla.firefox", "Mozilla.Firefox", "firefox", "Firefox"),
    (
        "obsidian.obsidian",
        "Obsidian.Obsidian",
        "obsidian",
        "Obsidian",
    ),
    ("videolan.vlc", "VideoLAN.VLC", "vlc", "VLC"),
];
pub type Product = (&'static str, &'static str, &'static str, &'static str);
/// Accepted identities only. Availability must come from the signed publication.
pub const EXPANSION: [Product; 5] = [
    (
        "microsoft.edge",
        "Microsoft.Edge",
        "microsoft-edge",
        "Microsoft Edge",
    ),
    ("brave.brave", "Brave.Brave", "brave-browser", "Brave"),
    (
        "slacktechnologies.slack",
        "SlackTechnologies.Slack",
        "slack",
        "Slack",
    ),
    ("zoom.zoom", "Zoom.Zoom", "zoom", "Zoom"),
    (
        "handbrake.handbrake",
        "HandBrake.HandBrake",
        "handbrake-app",
        "HandBrake",
    ),
];
pub fn known_products() -> impl Iterator<Item = Product> {
    PRODUCTS.into_iter().chain(EXPANSION)
}
pub fn numeric(s: &str) -> Option<[u32; 4]> {
    let mut a = [0; 4];
    if !(2..=4).contains(&s.split('.').count()) {
        return None;
    }
    for (i, p) in s.split('.').enumerate() {
        if !p.bytes().all(|b| b.is_ascii_digit()) || (p.starts_with('0') && p.len() > 1) {
            return None;
        }
        *a.get_mut(i)? = p.parse().ok()?;
    }
    Some(a)
}
pub fn source(alias: &str, v: &str) -> String {
    if let Some((publisher, app)) = alias.split_once('.') {
        format!(
            "https://raw.githubusercontent.com/microsoft/winget-pkgs/master/manifests/{}/{publisher}/{app}/{v}/{alias}.yaml",
            publisher
                .chars()
                .take(1)
                .collect::<String>()
                .to_ascii_lowercase()
        )
    } else {
        format!("https://formulae.brew.sh/api/cask/{alias}.json")
    }
}
#[derive(Serialize, Deserialize, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub schema: u8,
    pub id: String,
    pub name: String,
    pub platform: String,
    pub alias: String,
    pub version: String,
    pub channel: String,
    pub url: String,
    pub retrieved_unix: u64,
}
impl Record {
    pub fn valid(&self) -> bool {
        self.schema == 1
            && self.channel == "stable"
            && self.retrieved_unix > 0
            && numeric(&self.version).is_some()
            && known_products().any(|(id, w, m, n)| {
                self.id == id
                    && self.name == n
                    && matches!((self.platform.as_str(),self.alias.as_str()),("windows",x) if x==w)
                    || (self.id == id
                        && self.name == n
                        && self.platform == "macos"
                        && self.alias == m)
            })
            && self.url == source(&self.alias, &self.version)
    }
    pub fn path(&self) -> String {
        format!("indexes/{}/{}.json", self.platform, self.id)
    }
}
#[test]
fn versions() {
    assert!(numeric("1.10") > numeric("1.9.9"));
    assert_eq!(numeric("1.0"), numeric("1.0.0"));
    for v in ["1.2-beta", "1.02", "1..2", "1.2.3.4.5", "1.+2"] {
        assert!(numeric(v).is_none())
    }
}
#[test]
fn schema() {
    let mut r = Record {
        schema: 1,
        id: "mozilla.firefox".into(),
        name: "Firefox".into(),
        platform: "macos".into(),
        alias: "firefox".into(),
        version: "1.2".into(),
        channel: "stable".into(),
        url: source("firefox", "1.2"),
        retrieved_unix: 1,
    };
    assert!(r.valid());
    r.platform = "windows".into();
    assert!(!r.valid());
    r.platform = "macos".into();
    r.url.push('x');
    assert!(!r.valid());
}
/// Folder holding the bundled catalog, directories and licenses beside an executable.
///
/// Mac code signing treats every file in `Contents/MacOS` as code, so a Mac app keeps
/// its data in `Contents/Resources`. Other layouts keep data beside the executable.
pub fn bundled_data(exe: &std::path::Path) -> Option<std::path::PathBuf> {
    let dir = exe.parent()?;
    Some(
        if cfg!(target_os = "macos") && dir.file_name() == Some("MacOS".as_ref()) {
            dir.with_file_name("Resources")
        } else {
            dir.to_owned()
        },
    )
}
#[test]
fn bundled_data_uses_mac_resources() {
    use std::path::Path;
    let app = Path::new("/Applications/PatchHandler.app/Contents/MacOS/patchhandler");
    let expected = if cfg!(target_os = "macos") {
        "/Applications/PatchHandler.app/Contents/Resources"
    } else {
        "/Applications/PatchHandler.app/Contents/MacOS"
    };
    assert_eq!(bundled_data(app).unwrap(), Path::new(expected));
    let portable = Path::new("/opt/PatchHandler/patchhandler");
    assert_eq!(
        bundled_data(portable).unwrap(),
        Path::new("/opt/PatchHandler")
    );
    assert!(bundled_data(Path::new("")).is_none());
}
/// Explicitly release the lock even when another thread has just forked a subprocess.
pub struct ProfileLock(std::fs::File);
impl Drop for ProfileLock {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}
pub mod advisory;
pub mod automatic;
pub mod download;
pub mod exclusions;
#[cfg(any(target_os = "linux", test))]
pub mod flatpak;
pub mod installer;
pub mod inventory;
pub mod managers;
pub mod observations;
pub mod portable;
pub mod preferences;
pub mod publication;
#[cfg(any(windows, target_os = "macos", target_os = "linux", all(test, unix)))]
mod query;
pub mod report;
pub mod rollback;
pub mod runtime;
pub mod schedule;
pub mod startup;
pub mod updates;
