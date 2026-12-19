//! Verify an entire local publication for offline indexing.
use super::{Bundle, Checkpoint, Result, atomic, hash, path, read};
use crate::{PRODUCTS, Record, advisory::Feed, installer::Artifact};
use std::{collections::BTreeSet, fs, path::Path};

#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct Release {
    pub id: String,
    pub version: String,
    pub date: String,
    pub source: String,
}
pub struct Snapshot {
    pub releases: Vec<Release>,
    pub sequence: u64,
    pub issued: u64,
    pub expires: u64,
    pub digest: String,
    pub records: Vec<Record>,
    pub advisories: Vec<Feed>,
    pub artifacts: Vec<Artifact>,
}
impl Snapshot {
    pub fn coverage(&self) -> String {
        let apps = self.records.iter().map(|r| &r.id).collect::<BTreeSet<_>>();
        let versions = self
            .records
            .iter()
            .map(|r| (&r.id, &r.version))
            .collect::<BTreeSet<_>>();
        let cves = self
            .advisories
            .iter()
            .flat_map(|feed| &feed.entries)
            .map(|a| &a.cve)
            .collect::<BTreeSet<_>>();
        format!(
            "{} apps | {} versions | {} vulnerabilities",
            apps.len(),
            versions.len(),
            cves.len()
        )
    }
}
pub fn verify_snapshot(folder: &Path, state: &Path, now: u64) -> Result<Snapshot> {
    fs::create_dir_all(state)?;
    let lock = fs::File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(state.join("lock"))?;
    lock.lock()?;
    let _guard = crate::ProfileLock(lock);
    let file = state.join("checkpoint");
    let prior: Option<Checkpoint> = if file.try_exists()? {
        Some(serde_json::from_slice(&read(&file, 512)?)?)
    } else {
        None
    };
    let manifest = read(&folder.join("publication.json"), 65536)?;
    let sig = read(&folder.join("publication.sig"), 64)?;
    let m = Bundle::authenticate(&manifest, &sig)?;
    let mut snapshot = Snapshot {
        releases: vec![],
        sequence: m.sequence,
        issued: m.issued,
        expires: m.expires,
        digest: hash(&manifest),
        records: vec![],
        advisories: vec![],
        artifacts: vec![],
    };
    let mut seen = BTreeSet::new();
    for (id, ..) in PRODUCTS {
        for platform in ["windows", "macos"] {
            let key = path(platform, id)?;
            let bundle = Bundle::local(folder, platform, id)?;
            if bundle.manifest != manifest {
                return Err("publication changed while indexing".into());
            }
            let (record, _, feed) = bundle.verify(&key, now, prior.as_ref())?;
            seen.insert(key);
            if let Some(feed) = feed
                && seen.insert(
                    super::security(&feed.id, &m)
                        .ok_or("unknown security feed")?
                        .into(),
                )
            {
                snapshot.advisories.push(feed)
            }
            for arch in ["x64", "arm64"] {
                let Some(key) =
                    Artifact::published_path(id, &record.version, platform, arch, &m.files)
                else {
                    continue;
                };

                let bytes = read(&folder.join(&key), 4096)?;
                if m.files.get(&key) != Some(&hash(&bytes)) {
                    return Err("installer integrity check failed".into());
                }
                let a: Artifact = serde_json::from_slice(&bytes)?;
                if !a.valid() || a.path() != key || a.version != record.version {
                    return Err("installer mismatch".into());
                }
                seen.insert(key);
                snapshot.artifacts.push(a);
            }
            snapshot.records.push(record);
        }
    }
    let key = "releases/windows.json";
    let bytes = read(&folder.join(key), 65536)?;
    if m.files.get(key) != Some(&hash(&bytes)) {
        return Err("release index digest mismatch".into());
    }
    let dates: Vec<Release> = serde_json::from_slice(&bytes)?;
    let mut keys = BTreeSet::new();
    for d in &dates {
        if !keys.insert(&d.id)
            || d.date.len() != 10
            || !d.date.bytes().enumerate().all(|(i, b)| {
                if i == 4 || i == 7 {
                    b == b'-'
                } else {
                    b.is_ascii_digit()
                }
            })
            || !snapshot.records.iter().any(|r| {
                r.platform == "windows"
                    && r.id == d.id
                    && r.version == d.version
                    && d.source == r.url.replace(".yaml", ".installer.yaml")
            })
        {
            return Err("invalid release date mapping".into());
        }
    }
    seen.insert(key.into());
    snapshot.releases = dates;
    if seen.len() != m.files.len() {
        return Err("unsupported additional catalog files".into());
    }
    let checkpoint = Checkpoint {
        sequence: m.sequence,
        hash: snapshot.digest.clone(),
    };
    atomic(state, "checkpoint", &serde_json::to_vec(&checkpoint)?)?;
    Ok(snapshot)
}
#[test]
fn index_whole_publication() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let catalog = Path::new("catalog");
    let meta: super::Manifest =
        serde_json::from_slice(&fs::read(catalog.join("publication.json"))?)?;
    let snapshot = verify_snapshot(catalog, dir.path(), meta.issued)?;
    assert!(include_str!("../../README.md").contains(&format!(
        "**Catalog {} | {}**",
        snapshot.sequence,
        snapshot.coverage()
    )));
    assert_eq!(snapshot.records.len(), PRODUCTS.len() * 2);
    assert_eq!(
        snapshot
            .artifacts
            .iter()
            .filter(|a| a.id != "microsoft.visualstudiocode")
            .count(),
        6
    );
    assert_eq!(
        snapshot.advisories.len(),
        meta.files
            .keys()
            .filter(|k| k.starts_with("vulnerabilities/"))
            .count()
    );
    assert!(verify_snapshot(catalog, dir.path(), meta.expires).is_err());
    let checkpoint = Checkpoint {
        sequence: snapshot.sequence + 1,
        hash: snapshot.digest,
    };
    atomic(dir.path(), "checkpoint", &serde_json::to_vec(&checkpoint)?)?;
    assert!(verify_snapshot(catalog, dir.path(), meta.issued).is_err());
    Ok(())
}
