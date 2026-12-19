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
    pub fn code_source(platform: &str, arch: &str) -> Option<String> {
        let target = match (platform, arch) {
            ("windows", "x64") => "win32-x64-user",
            ("windows", "arm64") => "win32-arm64-user",
            ("macos", "x64") => "darwin",
            ("macos", "arm64") => "darwin-arm64",
            _ => return None,
        };
        Some(format!(
            "https://update.code.visualstudio.com/api/update/{target}/stable/{}",
            "0".repeat(40)
        ))
    }
    fn code(version: &str, platform: &str, arch: &str, commit: &str, hash: &str) -> Option<Self> {
        let checksum_source = Self::code_source(platform, arch)?;
        numeric(version)?;
        if commit.len() != 40
            || !commit
                .bytes()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
            || commit.bytes().all(|c| c == b'0')
        {
            return None;
        }
        let (file, format) = if platform == "windows" {
            (format!("VSCodeUserSetup-{arch}-{version}.exe"), "exe")
        } else {
            (
                if arch == "x64" {
                    "VSCode-darwin.zip"
                } else {
                    "VSCode-darwin-arm64.zip"
                }
                .into(),
                "zip",
            )
        };
        Some(Self {
            id: "microsoft.visualstudiocode".into(),
            version: version.into(),
            platform: platform.into(),
            architecture: arch.into(),
            format: format.into(),
            url: format!(
                "https://vscode.download.prss.microsoft.com/dbazure/download/stable/{commit}/{file}"
            ),
            checksum_source,
            sha256: hash.into(),
        })
    }
    pub fn code_update(version: &str, platform: &str, arch: &str, body: &str) -> Option<Self> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Update {
            name: String,
            product_version: String,
            version: String,
            url: String,
            sha256hash: String,
        }
        let data: Update = serde_json::from_str(body).ok()?;
        let item = Self::code(version, platform, arch, &data.version, &data.sha256hash)?;
        (data.name == version
            && data.product_version == version
            && data.url == item.url
            && item.valid())
        .then_some(item)
    }
    pub(crate) fn published_path(
        id: &str,
        version: &str,
        platform: &str,
        arch: &str,
        files: &std::collections::BTreeMap<String, String>,
    ) -> Option<String> {
        if id == "microsoft.visualstudiocode" {
            Self::code_source(platform, arch)?;
            let key = format!("installers/{platform}/{arch}/{id}.json");
            return files.contains_key(&key).then_some(key);
        }
        Self::expected(id, version, platform, arch).map(|a| a.path())
    }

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
        if self.id == "microsoft.visualstudiocode" {
            let Some(commit) = self.url.rsplit('/').nth(1) else {
                return false;
            };
            return Self::code(
                &self.version,
                &self.platform,
                &self.architecture,
                commit,
                &self.sha256,
            )
            .as_ref()
                == Some(self);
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

#[test]
fn code_updates_bind_publisher_build_and_scope() {
    for (platform, arch) in [
        ("windows", "x64"),
        ("windows", "arm64"),
        ("macos", "x64"),
        ("macos", "arm64"),
    ] {
        let version = "1.151.1";
        let commit = "a".repeat(40);
        let a = Artifact::code(version, platform, arch, &commit, &"b".repeat(64)).unwrap();
        let json = serde_json::json!({"name":version,"productVersion":version,"url":a.url,"version":commit,"sha256hash":a.sha256});
        let parse = |s: &str| Artifact::code_update(version, platform, arch, s);
        assert_eq!(parse(&json.to_string()), Some(a.clone()));
        let other_arch = if arch == "x64" { "arm64" } else { "x64" };
        assert!(Artifact::code_update(version, platform, other_arch, &json.to_string()).is_none());
        for (key, value) in [
            ("name", "1.0"),
            ("productVersion", "1.151.2"),
            ("version", &"c".repeat(40)),
            ("sha256hash", "invalid"),
            ("url", &a.url.replace("microsoft.com", "example.org")),
            ("url", &a.url.replace("stable", "insiders")),
        ] {
            let mut bad = json.clone();
            bad[key] = value.into();
            assert!(parse(&bad.to_string()).is_none());
        }
        let mut other = a.clone();
        other.checksum_source.push_str("?other");
        assert!(!other.valid());
        let mut files = std::collections::BTreeMap::new();
        assert!(Artifact::published_path(&a.id, version, platform, arch, &files).is_none());
        files.insert(a.path(), String::new());
        assert_eq!(
            Artifact::published_path(&a.id, version, platform, arch, &files),
            Some(a.path())
        );
    }
}
