//! Verify an entire local publication for offline indexing.
use super::{Bundle, Checkpoint, Result, atomic, hash, path, read};
use crate::{PRODUCTS, Record, advisory::Feed, installer::Artifact};
use std::{collections::BTreeSet, fs, path::Path};

pub struct Snapshot {
    pub sequence: u64,
    pub issued: u64,
    pub expires: u64,
    pub digest: String,
    pub records: Vec<Record>,
    pub advisories: Vec<Feed>,
    pub artifacts: Vec<Artifact>,
}
pub fn verify_snapshot(folder: &Path, state: &Path, now: u64) -> Result<Snapshot> {
    fs::create_dir_all(state)?;
    let lock = fs::File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(state.join("lock"))?;
    lock.lock()?;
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
                && seen.insert(super::SECURITY.into())
            {
                snapshot.advisories.push(feed)
            }
            for arch in ["x64", "arm64"] {
                let Some(expected) = Artifact::expected(id, &record.version, platform, arch) else {
                    continue;
                };
                let key = expected.path();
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
    assert_eq!(snapshot.records.len(), PRODUCTS.len() * 2);
    assert_eq!(snapshot.artifacts.len(), 6);
    assert_eq!(snapshot.advisories.len(), 1);
    assert!(verify_snapshot(catalog, dir.path(), meta.expires).is_err());
    let checkpoint = Checkpoint {
        sequence: snapshot.sequence + 1,
        hash: snapshot.digest,
    };
    atomic(dir.path(), "checkpoint", &serde_json::to_vec(&checkpoint)?)?;
    assert!(verify_snapshot(catalog, dir.path(), meta.issued).is_err());
    Ok(())
}
