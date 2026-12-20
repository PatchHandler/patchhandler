//! Signed, read-only Mac listings. Version labels are scoped to Homebrew platform tags.
use super::{BTreeMap, Deserialize, ED25519, PILOT, Path, Result, UnparsedPublicKey, hash, read};
use serde_json::{Value, json};
use std::collections::BTreeSet;
pub(super) mod refresh;
const DOMAIN: &[u8] = b"PatchHandler Homebrew directory v1\n";
type Platforms = BTreeMap<String, Option<String>>;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Directory {
    schema: u8,
    source: String,
    revision: String,
    source_sha256: String,
    license_sha256: String,
    counts: Value,
    pub casks: BTreeMap<String, (String, Platforms)>,
}
fn safe(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 240
        && s.trim() == s
        && !s
            .chars()
            .any(|c| c.is_control() || matches!(c,'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}'))
}
/// Construct a browsing destination from an exact signed token, never a feed URL.
pub fn listing_page(token: &str) -> Option<String> {
    (safe(token)
        && token.as_bytes()[0].is_ascii_alphanumeric()
        && token
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"+-._@".contains(&b)))
    .then(|| format!("https://formulae.brew.sh/cask/{token}"))
}

#[test]
fn cask_page_has_fixed_origin_and_one_segment() {
    for token in ["godot@3", "inkscape", "notepad++"] {
        assert_eq!(
            listing_page(token).unwrap(),
            format!("https://formulae.brew.sh/cask/{token}")
        );
    }
    for token in [
        "",
        "..",
        "/other",
        "a/b",
        "a%2fb",
        "a?query",
        "a#fragment",
        "a:443",
        "-option",
        "Bad",
    ] {
        assert!(listing_page(token).is_none());
    }
}

impl Directory {
    pub fn open(folder: &Path) -> Result<Self> {
        let root = folder.with_file_name("cask");
        Self::verify(
            &read(&root.join("directory.json"), 8 * 1024 * 1024)?,
            &read(&root.join("directory.sig"), 64)?,
            &read(&root.join("LICENSE.txt"), 8192)?,
            &PILOT,
        )
    }
    fn verify(bytes: &[u8], sig: &[u8], license: &[u8], key: &[u8]) -> Result<Self> {
        UnparsedPublicKey::new(&ED25519, key)
            .verify(&[DOMAIN, bytes].concat(), sig)
            .map_err(|_| "untrusted Mac directory")?;
        Self::parse(bytes, license)
    }
    fn parse(bytes: &[u8], license: &[u8]) -> Result<Self> {
        let d: Self = serde_json::from_slice(bytes)?;
        if d.schema != 1
            || d.source != "https://formulae.brew.sh/api/cask.json"
            || d.revision.len() != 40
            || d.source_sha256.len() != 64
            || !d
                .revision
                .bytes()
                .chain(d.source_sha256.bytes())
                .all(|b| b.is_ascii_hexdigit())
            || d.license_sha256 != hash(license)
            || license.is_empty()
            || !(1..=50000).contains(&d.casks.len())
        {
            return Err("invalid Mac directory".into());
        }
        let mut versions = 0;
        let mut unknown = 0;
        let mut arch = [0, 0];
        for (token, (name, tags)) in &d.casks {
            if !safe(token)
                || !token.as_bytes()[0].is_ascii_alphanumeric()
                || !token
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"+-._@".contains(&b))
                || !safe(name)
                || tags.is_empty()
            {
                return Err("invalid cask".into());
            }
            let mut distinct = BTreeSet::new();
            let mut seen = [false, false];
            for (tag, v) in tags {
                let os = tag.strip_prefix("arm64_").unwrap_or(tag);
                if !matches!(
                    os,
                    "golden_gate"
                        | "tahoe"
                        | "sequoia"
                        | "sonoma"
                        | "ventura"
                        | "monterey"
                        | "big_sur"
                ) {
                    return Err("invalid Mac platform".into());
                }
                if let Some(v) = v {
                    if !safe(v) || v.eq_ignore_ascii_case("latest") {
                        return Err("invalid cask version".into());
                    }
                    distinct.insert(v);
                    seen[usize::from(tag != os)] = true;
                }
            }
            for i in 0..2 {
                arch[i] += usize::from(seen[i]);
            }
            versions += distinct.len();
            unknown += usize::from(distinct.is_empty());
        }
        let excluded = d.counts["excluded"]
            .as_u64()
            .ok_or("missing excluded count")?;
        if d.counts
            != json!({"tokens":d.casks.len(),"versions":versions,"intel_versioned":arch[0],"arm_versioned":arch[1],"unknown_only":unknown,"excluded":excluded})
        {
            return Err("invalid Mac totals".into());
        }
        Ok(d)
    }
    pub fn summary(&self) -> Value {
        let mut v = self.counts.clone();
        v["commit"] = json!(self.revision);
        v
    }
    pub fn search(&self, q: &str, limit: usize) -> Vec<Value> {
        let q = q.trim().to_lowercase();
        let mut rows = self
            .casks
            .iter()
            .filter(|(id, (name, _))| id.contains(&q) || name.to_lowercase().contains(&q))
            .collect::<Vec<_>>();
        rows.sort_by_key(|(id, (name, _))| {
            !(id.eq_ignore_ascii_case(&q) || name.eq_ignore_ascii_case(&q))
        });
        rows.into_iter().take(limit).map(|(id,(name,_))|json!({"id":id,"name":name,"source":"homebrew","platform":"macos","listing_only":true})).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    #[test]
    fn signed_casks_preserve_variants() -> Result<()> {
        let license = b"fixture";
        let pair = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
        let mut v = json!({"schema":1,"source":"https://formulae.brew.sh/api/cask.json","revision":"d".repeat(40),"source_sha256":"a".repeat(64),"license_sha256":hash(license),"counts":{"tokens":1,"versions":1,"unknown_only":0,"intel_versioned":0,"arm_versioned":1,"excluded":0},"casks":{"demo@3":["Demo",{"sonoma":null,"arm64_sonoma":"3"}]}});
        let bytes = serde_json::to_vec(&v)?;
        let sig = pair.sign(&[DOMAIN, &bytes].concat());
        let key = pair.public_key().as_ref();
        let d = Directory::verify(&bytes, sig.as_ref(), license, key)?;
        assert_eq!(d.search("DEMO", 1)[0]["listing_only"], true);
        assert!(d.casks["demo@3"].1["sonoma"].is_none());
        assert!(Directory::verify(&bytes, sig.as_ref(), b"other", key).is_err());
        assert!(Directory::verify(&bytes, sig.as_ref(), license, &PILOT).is_err());
        v["counts"]["versions"] = json!(2);
        assert!(Directory::parse(&serde_json::to_vec(&v)?, license).is_err());
        Ok(())
    }
    #[test]
    #[ignore = "local structural review only"]
    fn cask_draft_shape() -> Result<()> {
        let root = std::path::PathBuf::from(std::env::var("PATCHHANDLER_CASK_DRAFT")?);
        let d = Directory::parse(
            &read(&root.join("directory.json"), 8388608)?,
            &read(&root.join("LICENSE.txt"), 8192)?,
        )?;
        println!("{}", d.summary());
        Ok(())
    }
}

#[cfg(any(target_os = "macos", test))]
pub mod updates;
