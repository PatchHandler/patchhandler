use crate::{PRODUCTS, Record, advisory::Feed};
fn security(id: &str, m: &Manifest) -> Option<&'static str> {
    const CODE: &str = "vulnerabilities/microsoft.visualstudiocode.json";
    const CHROME: &str = "vulnerabilities/google.chrome.json";
    match id {
        "mozilla.firefox" => Some("vulnerabilities/mozilla.firefox.json"),
        "microsoft.visualstudiocode" if m.files.contains_key(CODE) => Some(CODE),
        "google.chrome" if m.files.contains_key(CHROME) => Some(CHROME),
        _ => None,
    }
}
use ring::{
    digest::{SHA256, digest},
    signature::{ED25519, UnparsedPublicKey},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs,
    io::{Read, Write},
    path::Path,
};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const PILOT: [u8; 32] = [
    199, 68, 227, 186, 227, 252, 175, 33, 238, 19, 246, 245, 235, 169, 199, 62, 200, 127, 161, 14,
    90, 193, 175, 181, 116, 72, 30, 209, 218, 44, 232, 2,
];
pub(crate) fn hash(bytes: &[u8]) -> String {
    digest(&SHA256, bytes)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    schema: u8,
    sequence: u64,
    issued: u64,
    daily_update: Option<u64>,
    expires: u64,
    files: BTreeMap<String, String>,
}
pub mod release;
mod revision;
pub use revision::Revision;
impl Manifest {
    fn revision(&self) -> Result<Revision> {
        Revision::from_manifest(self.issued, self.sequence, self.daily_update)
    }
    fn products(&self) -> Result<Vec<&'static str>> {
        let mut ids: Vec<_> = PRODUCTS.map(|p| p.0).into();
        for (id, ..) in crate::EXPANSION {
            match (
                self.files.contains_key(&path("windows", id)?),
                self.files.contains_key(&path("macos", id)?),
            ) {
                (true, true) => ids.push(id),
                (false, false) => {}
                _ => return Err("incomplete platform pair".into()),
            }
        }
        Ok(ids)
    }
}
#[test]
fn optional_products_require_complete_pairs() -> Result<()> {
    let mut m: Manifest = serde_json::from_slice(include_bytes!("../catalog/publication.json"))?;
    for (id, ..) in crate::EXPANSION {
        let windows = path("windows", id)?;
        let mac = path("macos", id)?;
        m.files.remove(&windows);
        m.files.remove(&mac);
        assert!(!m.products()?.contains(&id));
        m.files.insert(windows, "fixture".into());
        assert!(m.products().is_err());
        m.files.insert(mac, "fixture".into());
        assert!(m.products()?.contains(&id));
    }
    Ok(())
}
#[derive(Serialize, Deserialize)]
struct Checkpoint {
    // Legacy caches use unprefixed filenames. Only a new revision rotates slots.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    alternate: bool,
    sequence: u64,
    hash: String,
}
impl Checkpoint {
    fn next(sequence: u64, hash: String, prior: Option<&Self>) -> Self {
        let alternate = prior.is_some_and(|p| p.alternate ^ (p.hash != hash));
        Self {
            sequence,
            hash,
            alternate,
        }
    }
    fn member(&self, name: &str) -> String {
        if self.alternate {
            format!("alternate-{name}")
        } else {
            name.into()
        }
    }
}
#[derive(Serialize, Deserialize)]
pub struct Bundle {
    manifest: Vec<u8>,
    signature: Vec<u8>,
    shard: Vec<u8>,
    advisories: Option<Vec<u8>>,
}
fn read(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    fs::File::open(path)?
        .take(limit + 1)
        .read_to_end(&mut data)?;
    if data.len() as u64 > limit {
        return Err("oversized metadata".into());
    }
    Ok(data)
}
fn path(platform: &str, id: &str) -> Result<String> {
    if !matches!(platform, "windows" | "macos") || !crate::known_products().any(|p| p.0 == id) {
        return Err("unknown product or platform".into());
    }
    Ok(format!("indexes/{platform}/{id}.json"))
}
pub mod plan;
mod remote;
pub mod snapshot;
pub mod winget;
pub use remote::{refresh, refresh_installed, refresh_inventory, refresh_many, refresh_selected};
impl Bundle {
    fn authenticate(bytes: &[u8], sig: &[u8]) -> Result<Manifest> {
        UnparsedPublicKey::new(&ED25519, PILOT)
            .verify(bytes, sig)
            .map_err(|_| "untrusted catalog signature")?;
        Ok(serde_json::from_slice(bytes)?)
    }
    pub fn local(folder: &Path, platform: &str, id: &str) -> Result<Self> {
        let name = path(platform, id)?;
        let manifest = read(&folder.join("publication.json"), 65536)?;
        let signature = read(&folder.join("publication.sig"), 64)?;
        let m = Self::authenticate(&manifest, &signature)?;
        Ok(Self {
            manifest,
            signature,
            shard: read(&folder.join(name), 8192)?,
            advisories: security(id, &m)
                .map(|key| read(&folder.join(key), 32768))
                .transpose()?,
        })
    }
    fn verify(
        &self,
        name: &str,
        now: u64,
        prior: Option<&Checkpoint>,
    ) -> Result<(Record, Checkpoint, Option<Feed>)> {
        self.verify_timed(name, now, prior)
            .map(|(record, point, feed, _)| (record, point, feed))
    }
    fn verify_timed(
        &self,
        name: &str,
        now: u64,
        prior: Option<&Checkpoint>,
    ) -> Result<(Record, Checkpoint, Option<Feed>, u64)> {
        let m = Self::authenticate(&self.manifest, &self.signature)?;
        m.revision()?;
        m.products()?;
        if m.schema != 1
            || m.sequence < 2
            || m.issued > now
            || m.expires <= now
            || m.expires - m.issued > 604800
            || m.files.is_empty()
            || m.files.len() > 512
        {
            return Err("invalid or expired publication".into());
        }
        let checkpoint = Checkpoint::next(m.sequence, hash(&self.manifest), prior);
        if prior.is_some_and(|p| {
            p.sequence > m.sequence || (p.sequence == m.sequence && p.hash != checkpoint.hash)
        }) {
            return Err("catalog replay or conflicting sequence".into());
        }
        if m.files.get(name) != Some(&hash(&self.shard)) {
            return Err("catalog digest mismatch".into());
        }
        let r: Record = serde_json::from_slice(&self.shard)?;
        if !r.valid() || r.path() != name || r.retrieved_unix > m.issued {
            return Err("invalid shard identity or timestamp".into());
        }
        let feed = if let Some(key) = security(&r.id, &m) {
            let data = self
                .advisories
                .as_ref()
                .ok_or("missing Firefox advisory data")?;
            if m.files.get(key) != Some(&hash(data)) {
                return Err("advisory digest mismatch".into());
            }
            let feed: Feed = serde_json::from_slice(data)?;
            if !feed.valid(m.issued) || feed.id != r.id || feed.channel != r.channel {
                return Err("invalid advisory shard".into());
            }
            Some(feed)
        } else {
            None
        };
        Ok((r, checkpoint, feed, m.expires))
    }
}
fn atomic(dir: &Path, name: &str, data: &[u8]) -> Result<()> {
    let path = dir.join(name);
    if read(&path, data.len() as u64).ok().as_deref() == Some(data) {
        return Ok(());
    }
    let mut f = tempfile::NamedTempFile::new_in(dir)?;
    f.write_all(data)?;
    f.as_file().sync_all()?;
    f.persist(path)?;
    Ok(())
}
pub fn lookup(
    folder: &Path,
    cache: &Path,
    platform: &str,
    id: &str,
    now: u64,
) -> Result<(Record, bool, Option<Feed>)> {
    lookup_timed(folder, cache, platform, id, now)
        .map(|(record, cached, feed, _)| (record, cached, feed))
}
pub(crate) fn lookup_timed(
    folder: &Path,
    cache: &Path,
    platform: &str,
    id: &str,
    now: u64,
) -> Result<(Record, bool, Option<Feed>, u64)> {
    let name = path(platform, id)?;
    fs::create_dir_all(cache)?;
    let lock = fs::File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(cache.join("lock"))?;
    lock.lock()?;
    let _guard = crate::ProfileLock(lock);
    let file = cache.join("checkpoint");
    let prior = if file.try_exists()? {
        Some(serde_json::from_slice(&read(&file, 512)?)?)
    } else {
        None
    };
    let cached = format!("{platform}-{id}.json");
    let candidate = Bundle::local(folder, platform, id).and_then(|b| {
        let (r, c, feed, expires) = b.verify_timed(&name, now, prior.as_ref())?;
        atomic(cache, &c.member(&cached), &serde_json::to_vec(&b)?)?;
        atomic(cache, "checkpoint", &serde_json::to_vec(&c)?)?;
        Ok((r, false, feed, expires))
    });
    match candidate {
        Ok(value) => Ok(value),
        Err(e) => {
            let Some(active) = prior.as_ref() else {
                return Err(e);
            };
            let cached = active.member(&cached);
            if !cache.join(&cached).try_exists()? {
                return Err(e);
            }
            let backup: Bundle = serde_json::from_slice(&read(&cache.join(cached), 480000)?)?;
            let (r, point, feed, expires) = backup.verify_timed(&name, now, prior.as_ref())?;
            if active.hash != point.hash || active.sequence != point.sequence {
                return Err("incomplete cache publication".into());
            }
            Ok((r, true, feed, expires))
        }
    }
}
#[derive(Serialize)]
pub struct AdvisoryDetails {
    pub id: String,
    pub advisory: crate::advisory::Advisory,
    pub description: Option<crate::advisory::Description>,
    pub cached: bool,
}

/// Product feeds cover both platforms. Recheck the signed shard and checkpoint
/// on every request, even when the caller already has a catalog directory.
pub fn advisory_details(
    folder: &Path,
    cache: &Path,
    cve: &str,
    now: u64,
) -> Result<AdvisoryDetails> {
    let Some((year, serial)) = cve.strip_prefix("CVE-").and_then(|v| v.split_once('-')) else {
        return Err("invalid CVE identifier".into());
    };
    if year.len() != 4
        || !(4..=55).contains(&serial.len())
        || !year
            .bytes()
            .chain(serial.bytes())
            .all(|b| b.is_ascii_digit())
    {
        return Err("invalid CVE identifier".into());
    }
    let platforms = if cfg!(target_os = "macos") {
        ["macos", "windows"]
    } else {
        ["windows", "macos"]
    };
    for id in [
        "google.chrome",
        "mozilla.firefox",
        "microsoft.visualstudiocode",
    ] {
        for platform in platforms {
            let Ok((_, cached, Some(feed))) = lookup(folder, cache, platform, id, now) else {
                continue;
            };
            if let Some(advisory) = feed.entries.into_iter().find(|entry| entry.cve == cve) {
                let description = advisory.description(id);
                return Ok(AdvisoryDetails {
                    id: id.into(),
                    advisory,
                    description,
                    cached,
                });
            }
            break;
        }
    }
    Err("No verified advisory available for that CVE. Coverage is partial.".into())
}

#[test]
fn advisory_from_current_cache_only() -> Result<()> {
    let folder = Path::new("catalog");
    let meta: Manifest = serde_json::from_slice(&fs::read(folder.join("publication.json"))?)?;
    for platform in ["windows", "macos"] {
        let temp = tempfile::tempdir()?;
        let cache = temp.path();
        let missing = cache.join("missing");
        let (_, _, feed) = lookup(folder, cache, platform, "google.chrome", meta.issued)?;
        let id = &feed.unwrap().entries[0].cve;
        let details = advisory_details(&missing, cache, id, meta.issued)?;
        assert!(details.cached);
        assert_eq!(details.advisory.cve, *id);
        assert_eq!(details.id, "google.chrome");
        assert!(advisory_details(&missing, cache, id, meta.expires).is_err());
        assert!(advisory_details(&missing, cache, "../fixture", meta.issued).is_err());
        let file = cache.join(format!("{platform}-google.chrome.json"));
        let mut b: Bundle = serde_json::from_slice(&fs::read(&file)?)?;
        b.advisories.as_mut().unwrap().push(32);
        fs::write(file, serde_json::to_vec(&b)?)?;
        assert!(advisory_details(&missing, cache, id, meta.issued).is_err());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cached_fallback() -> Result<()> {
        let folder = Path::new("catalog");
        let m: Manifest = serde_json::from_slice(&fs::read(folder.join("publication.json"))?)?;
        let temp = std::env::temp_dir().join(format!(
            "patchhandler-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_nanos()
        ));
        fs::create_dir(&temp)?;
        let missing = temp.join("absent");
        let get = |dir: &Path, now| lookup(dir, &temp, "windows", "mozilla.firefox", now);
        assert!(!get(folder, m.issued)?.1);
        assert!(!get(folder, m.issued)?.1);
        assert!(get(&missing, m.issued)?.1);
        for source in [folder, missing.as_path()] {
            assert_eq!(
                lookup_timed(source, &temp, "windows", "mozilla.firefox", m.expires - 1)?.3,
                m.expires
            );
        }
        assert!(get(&missing, m.expires).is_err());
        fs::write(temp.join("windows-mozilla.firefox.json"), "{}")?;
        assert!(get(&missing, m.issued).is_err());
        fs::remove_dir_all(temp)?;
        Ok(())
    }
    #[test]
    fn signed_catalog() -> Result<()> {
        for (id, ..) in PRODUCTS {
            for platform in ["windows", "macos"] {
                let mut b = Bundle::local(Path::new("catalog"), platform, id)?;
                let name = path(platform, id)?;
                let m: Manifest = serde_json::from_slice(&b.manifest)?;
                let (_, mut point, _) = b.verify(&name, m.issued, None)?;
                b.verify(&name, m.expires - 1, Some(&point))?;
                assert!(b.verify(&name, m.expires, None).is_err());
                assert!(b.verify(&name, m.issued - 1, None).is_err());
                point.hash.clear();
                assert!(b.verify(&name, m.issued, Some(&point)).is_err());
                point.sequence += 1;
                assert!(b.verify(&name, m.issued, Some(&point)).is_err());
                if let Some(data) = b.advisories.as_mut() {
                    data.push(32);
                    assert!(b.verify(&name, m.issued, None).is_err());
                    b.advisories.as_mut().unwrap().pop();
                }
                b.shard.push(32);
                assert!(b.verify(&name, m.issued, None).is_err());
                b.shard.pop();
                b.signature[0] ^= 1;
                assert!(b.verify(&name, m.issued, None).is_err());
                b.signature[0] ^= 1;
                b.manifest.push(32);
                assert!(b.verify(&name, m.issued, None).is_err());
            }
        }
        Ok(())
    }
}
pub mod cask;

pub mod catalog;

#[test]
fn icon_index_matches_packages() -> Result<()> {
    let rows: Vec<(String, String, String, u64, u64)> =
        serde_json::from_str(include_str!("../winget/packages.json"))?;
    let mut packages: std::collections::BTreeSet<_> = rows.into_iter().map(|r| r.0).collect();
    let mac: serde_json::Value = serde_json::from_str(include_str!("../cask/directory.json"))?;
    packages.extend(
        mac["casks"]
            .as_object()
            .unwrap()
            .keys()
            .map(|token| format!("macos:{token}")),
    );
    let mut used = std::collections::BTreeSet::new();
    for line in include_str!("../icons/index.tsv").lines() {
        let fields: Vec<_> = line.split('\t').collect();
        let [file, expected, aliases] = fields[..] else {
            panic!("invalid icon index")
        };
        assert_eq!(
            hash(&fs::read(
                Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("icons")
                    .join(file)
            )?),
            expected
        );
        for id in aliases.split(',') {
            assert!(
                packages.contains(id) && used.insert(id),
                "unknown or repeated icon ID {id}"
            );
        }
    }
    assert!(!used.is_empty());
    Ok(())
}
