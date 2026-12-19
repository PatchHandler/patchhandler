use crate::numeric;
use serde::{Deserialize, Serialize};
#[derive(Clone, Serialize, Deserialize, Debug, PartialEq)]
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
    pub fn verify_stream(
        &self,
        mut input: impl std::io::Read,
        max_bytes: u64,
    ) -> std::io::Result<u64> {
        use std::io::{Error, ErrorKind};
        if !self.valid() {
            return Err(Error::new(ErrorKind::InvalidInput, "invalid artifact"));
        }
        let mut digest = ring::digest::Context::new(&ring::digest::SHA256);
        let mut total = 0u64;
        let mut buffer = [0u8; 32768];
        loop {
            let n = input.read(&mut buffer)?;
            if n == 0 {
                break;
            }
            if n as u64 > max_bytes - total {
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    "installer exceeds size limit",
                ));
            }
            total += n as u64;
            digest.update(&buffer[..n]);
        }
        let actual = digest
            .finish()
            .as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        if total == 0 || actual != self.sha256 {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "installer digest mismatch",
            ));
        }
        Ok(total)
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

#[test]
fn stream_integrity() {
    let mut a = Artifact::expected("videolan.vlc", "3.0.24", "windows", "x64").unwrap();
    a.sha256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad".into();
    assert_eq!(a.verify_stream(&b"abc"[..], 3).unwrap(), 3);
    assert!(a.verify_stream(&b"abc"[..], 2).is_err());
    assert!(a.verify_stream(&b"ab"[..], 3).is_err());
    assert!(a.verify_stream(&b"abd"[..], 3).is_err());
    assert!(a.verify_stream(std::io::empty(), 3).is_err());
}
