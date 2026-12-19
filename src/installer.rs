use crate::numeric;
use serde::{Deserialize, Serialize};
#[derive(Serialize, Deserialize, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Artifact {
    pub id: String,
    pub version: String,
    pub platform: String,
    pub architecture: String,
    pub format: String,
    pub url: String,
    pub checksum_source: String,
    pub sha256: String,
}
impl Artifact {
    pub fn expected(id: &str, v: &str, platform: &str, arch: &str) -> Option<Self> {
        numeric(v)?;
        let base = format!("https://archive.mozilla.org/pub/firefox/releases/{v}");
        let vlc = format!("https://download.videolan.org/pub/videolan/vlc/{v}");
        let url = match (id, platform, arch) {
            ("mozilla.firefox", "windows", "x64") => {
                format!("{base}/win64/en-US/Firefox%20Setup%20{v}.msi")
            }
            ("mozilla.firefox", "macos", "arm64" | "x64") => {
                format!("{base}/mac/en-US/Firefox%20{v}.dmg")
            }
            ("videolan.vlc", "windows", "x64") => format!("{vlc}/win64/vlc-{v}-win64.msi"),
            ("videolan.vlc", "macos", "arm64") => format!("{vlc}/macosx/vlc-{v}-arm64.dmg"),
            ("videolan.vlc", "macos", "x64") => format!("{vlc}/macosx/vlc-{v}-intel64.dmg"),
            _ => return None,
        };
        let checksum_source = if id == "mozilla.firefox" {
            format!("{base}/SHA256SUMS")
        } else {
            format!("{url}.sha256")
        };
        Some(Self {
            id: id.into(),
            version: v.into(),
            platform: platform.into(),
            architecture: arch.into(),
            format: if platform == "windows" { "msi" } else { "dmg" }.into(),
            url,
            checksum_source,
            sha256: String::new(),
        })
    }
    pub fn valid(&self) -> bool {
        if self.sha256.len() != 64
            || !self
                .sha256
                .bytes()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
            || self.sha256.bytes().all(|c| c == b'0')
        {
            return false;
        }
        let Some(mut expected) =
            Self::expected(&self.id, &self.version, &self.platform, &self.architecture)
        else {
            return false;
        };
        expected.sha256.clone_from(&self.sha256);
        self == &expected
    }
    pub fn path(&self) -> String {
        format!(
            "installers/{}/{}/{}.json",
            self.platform, self.architecture, self.id
        )
    }
    pub fn checksum_name(&self) -> Option<String> {
        Some(if self.id == "mozilla.firefox" {
            self.url
                .split_once(&format!("/{}/", self.version))?
                .1
                .replace("%20", " ")
        } else {
            self.url.rsplit('/').next()?.into()
        })
    }
}
#[test]
fn reject_untrusted_variants() {
    let mut a = Artifact::expected("videolan.vlc", "3.0.24", "macos", "arm64").unwrap();
    assert!(!a.valid());
    a.sha256 = "ab".repeat(32);
    assert!(a.valid());
    a.url.push_str("?redirect=bad");
    assert!(!a.valid());
    assert!(Artifact::expected("videolan.vlc", "3.0.24", "windows", "arm64").is_none());
    assert!(Artifact::expected("mozilla.firefox", "../bad", "windows", "x64").is_none());
}
