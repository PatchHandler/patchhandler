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
    pub revision: super::Revision,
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
        count(
            self.sequence,
            self.revision,
            None,
            &self.records,
            &self.advisories,
        )
        .totals()
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Coverage {
    pub revision: super::Revision,
    pub sequence: u64,
    pub platform: Option<&'static str>,
    pub apps: usize,
    pub versions: usize,
    pub vulnerabilities: usize,
}
impl Coverage {
    pub fn summary(&self) -> serde_json::Value {
        serde_json::json!({"revision":self.revision.to_string(),"scope":self.platform.unwrap_or("all"),"apps":self.apps,"versions":self.versions,"vulnerabilities":self.vulnerabilities})
    }

    pub fn label(&self) -> String {
        let suffix = self
            .platform
            .map(|name| format!(" ({name})"))
            .unwrap_or_default();
        format!("Catalog {}{suffix}", self.revision)
    }
    pub fn totals(&self) -> String {
        format!(
            "{} apps | {} versions | {} vulnerabilities",
            self.apps, self.versions, self.vulnerabilities
        )
    }
}
fn count(
    sequence: u64,
    revision: super::Revision,
    platform: Option<&'static str>,
    records: &[Record],
    advisories: &[Feed],
) -> Coverage {
    let apps = records.iter().map(|r| &r.id).collect::<BTreeSet<_>>();
    let versions = records
        .iter()
        .map(|r| (&r.id, &r.version))
        .collect::<BTreeSet<_>>();
    let cves = advisories
        .iter()
        .flat_map(|feed| &feed.entries)
        .map(|a| &a.cve)
        .collect::<BTreeSet<_>>();
    Coverage {
        sequence,
        revision,
        platform,
        apps: apps.len(),
        versions: versions.len(),
        vulnerabilities: cves.len(),
    }
}

pub fn discover_coverage(folder: &Path, state: &Path, platform: &str, now: u64) -> Result<String> {
    let counts = catalog_counts(folder, state, platform, now)?;
    Ok(format!("{}   |   {}", counts.label(), counts.totals()))
}

/// The original identities are available offline. Expansion identities require
/// a current local signed listing. This never authorizes a version or action.
pub fn directory(folder: &Path, state: &Path, platform: &str, now: u64) -> Vec<crate::Product> {
    if !matches!(platform, "windows" | "macos") {
        return match verify_snapshot(folder, state, now) {
            Ok(snapshot) => crate::known_products()
                .filter(|p| snapshot.records.iter().any(|r| r.id == p.0))
                .collect(),
            Err(_) => PRODUCTS.to_vec(),
        };
    }
    let mut products = PRODUCTS.to_vec();
    products.extend(
        crate::EXPANSION
            .into_iter()
            .filter(|(id, ..)| super::lookup(folder, state, platform, id, now).is_ok()),
    );
    products
}

/// Reuse local data only when authenticated by one signed publication.
pub fn catalog_counts(folder: &Path, state: &Path, platform: &str, now: u64) -> Result<Coverage> {
    Ok(coverage_records(folder, state, platform, now)?.0)
}
pub fn combined_counts(
    folder: &Path,
    state: &Path,
    platform: &str,
    now: u64,
    windows: Option<&super::winget::Directory>,
    mac: Option<&super::cask::Directory>,
) -> Result<Coverage> {
    let (reviewed, records) = coverage_records(folder, state, platform, now)?;
    merge(reviewed, records, windows, mac)
}

/// The app, CLI and MCP use the same identity and version counting rules.
pub fn directory_summary(
    folder: &Path,
    state: &Path,
    platform: &str,
    now: u64,
) -> Result<serde_json::Value> {
    let (reviewed, records) = coverage_records(folder, state, platform, now)?;
    let windows = super::winget::Directory::current(folder, state).ok();
    let mac = super::cask::Directory::open(folder).ok();
    let mut summary = merge(reviewed, records, windows.as_ref(), mac.as_ref())?.summary();
    summary["reviewed"] = reviewed.summary();
    if let Some(d) = windows {
        summary["winget"] = d.summary();
    }
    if let Some(d) = mac {
        summary["homebrew"] = d.summary();
    }
    Ok(summary)
}

fn merge(
    mut totals: Coverage,
    records: Vec<Record>,
    windows: Option<&super::winget::Directory>,
    mac: Option<&super::cask::Directory>,
) -> Result<Coverage> {
    totals.apps = 0;
    totals.versions = 0;
    let mut keys: BTreeSet<(String, String)> =
        records.into_iter().map(|r| (r.id, r.version)).collect();
    let mut apps: BTreeSet<String> = keys.iter().map(|(id, _)| id.clone()).collect();
    if let Some(w) = windows {
        for p in &w.packages {
            if let Some((id, ..)) = crate::known_products().find(|x| x.1 == p.id) {
                apps.insert(id.into());
                for v in w.versions(&p.id)? {
                    keys.insert((id.into(), v));
                }
            } else {
                totals.apps += 1;
                totals.versions += p.count;
            }
        }
    }
    if let Some(m) = mac {
        for (token, (_, tags)) in &m.casks {
            let id = crate::known_products()
                .find(|x| x.2 == token)
                .map_or_else(|| format!("mac:{token}"), |p| p.0.to_owned());
            apps.insert(id.clone());
            for v in tags.values().flatten() {
                keys.insert((id.clone(), v.clone()));
            }
        }
    }
    totals.apps += apps.len();
    totals.versions += keys.len();
    Ok(totals)
}
fn coverage_records(
    folder: &Path,
    state: &Path,
    platform: &str,
    now: u64,
) -> Result<(Coverage, Vec<Record>)> {
    if let Ok(snapshot) = verify_snapshot(folder, state, now) {
        return Ok((
            count(
                snapshot.sequence,
                snapshot.revision,
                None,
                &snapshot.records,
                &snapshot.advisories,
            ),
            snapshot.records,
        ));
    }
    let (other, label) = match platform {
        "windows" => ("macos", "Windows"),
        "macos" => ("windows", "macOS"),
        _ => return Err("unsupported platform".into()),
    };
    let lock = fs::File::options().write(true).open(state.join("lock"))?;
    lock.lock()?;
    let _guard = crate::ProfileLock(lock);
    let point: Checkpoint = serde_json::from_slice(&read(&state.join("checkpoint"), 512)?)?;
    let cached = |os: &str, id: &str| -> Result<Bundle> {
        Ok(serde_json::from_slice(&read(
            &state.join(format!("{os}-{id}.json")),
            480000,
        )?)?)
    };
    let mut records = Vec::new();
    let mut opposite = Vec::new();
    let mut feeds = Vec::new();
    let first = cached(platform, PRODUCTS[0].0)?;
    let active = Bundle::authenticate(&first.manifest, &first.signature)?;
    for id in active.products()? {
        let mut bundle = cached(platform, id)?;
        let (row, verified, feed) = bundle.verify(&path(platform, id)?, now, Some(&point))?;
        if verified.hash != point.hash || verified.sequence != point.sequence {
            return Err("mixed cached catalog".into());
        }
        records.push(row);
        feeds.extend(feed);
        // A bundled or previously cached opposite-platform shard may still
        // match. Only reuse its bytes under the active signed manifest.
        let key = path(other, id)?;
        let mut reuse = |bytes: Vec<u8>| {
            bundle.shard = bytes;
            bundle.verify(&key, now, Some(&point)).ok().map(|v| v.0)
        };
        if let Some(record) = read(&folder.join(&key), 8192)
            .ok()
            .and_then(&mut reuse)
            .or_else(|| cached(other, id).ok().and_then(|b| reuse(b.shard)))
        {
            opposite.push(record)
        }
    }
    let scope = if opposite.len() == records.len() {
        records.extend(opposite);
        None
    } else {
        Some(label)
    };
    Ok((
        count(point.sequence, active.revision()?, scope, &records, &feeds),
        records,
    ))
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
        revision: m.revision()?,
        sequence: m.sequence,
        issued: m.issued,
        expires: m.expires,
        digest: hash(&manifest),
        records: vec![],
        advisories: vec![],
        artifacts: vec![],
    };
    let mut seen = BTreeSet::new();
    for id in m.products()? {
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
    let summary = directory_summary(catalog, dir.path(), "windows", meta.issued)?;
    let grouped = |n: &serde_json::Value| {
        let digits = n.as_u64().unwrap().to_string();
        let mut out = String::new();
        for (i, c) in digits.chars().enumerate() {
            if i > 0 && (digits.len() - i).is_multiple_of(3) {
                out.push(',');
            }
            out.push(c);
        }
        out
    };
    assert!(include_str!("../../README.md").contains(&format!(
        "**{} apps · {} versions · {} vulnerabilities**",
        grouped(&summary["apps"]),
        grouped(&summary["versions"]),
        grouped(&summary["vulnerabilities"])
    )));
    assert!(include_str!("../../README.md").contains(&format!(
        "**Catalog {} | {}**",
        snapshot.revision,
        snapshot.coverage()
    )));
    assert_eq!(snapshot.records.len(), meta.products()?.len() * 2);
    for os in ["windows", "macos", "offline-verifier"] {
        let ids: Vec<_> = directory(catalog, dir.path(), os, meta.issued)
            .into_iter()
            .map(|p| p.0)
            .collect();
        assert_eq!(ids, meta.products()?);
        assert_eq!(directory(catalog, dir.path(), os, meta.expires), PRODUCTS);
        let summary = catalog_counts(catalog, dir.path(), os, meta.issued)?.summary();
        assert_eq!(summary["revision"], snapshot.revision.to_string());
        assert_eq!(summary["apps"], ids.len());
        assert!(catalog_counts(catalog, dir.path(), os, meta.expires).is_err());
    }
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

#[test]
fn refreshed_coverage_requires_one_signed_revision() -> Result<()> {
    let catalog = Path::new("catalog");
    let temp = tempfile::tempdir()?;
    let cache = temp.path();
    let missing = cache.join("old-bundle");
    let meta: super::Manifest =
        serde_json::from_slice(&fs::read(catalog.join("publication.json"))?)?;
    let now = meta.issued;
    let full = discover_coverage(catalog, cache, "windows", now)?;
    assert!(discover_coverage(&missing, cache, "windows", now).is_err());
    for (os, label) in [("windows", "Windows"), ("macos", "macOS")] {
        for id in meta.products()? {
            super::lookup(catalog, cache, os, id, now)?;
        }
        let text = discover_coverage(&missing, cache, os, now)?;
        if os == "windows" {
            assert!(text.contains(&format!("({label})")));
            assert!(text.contains(&format!(
                "{} apps | {} versions",
                meta.products()?.len(),
                meta.products()?.len()
            )));
            assert_eq!(text.split('|').next_back(), full.split('|').next_back());
            // One locally matching shard must not inflate platform-only totals.
            let key = path("macos", PRODUCTS[0].0)?;
            fs::create_dir_all(missing.join("indexes/macos"))?;
            fs::copy(catalog.join(&key), missing.join(&key))?;
            assert_eq!(discover_coverage(&missing, cache, os, now)?, text);
            for id in meta.products()? {
                let key = path("macos", id)?;
                fs::copy(catalog.join(&key), missing.join(&key))?;
            }
            assert_eq!(discover_coverage(&missing, cache, os, now)?, full);
            fs::write(missing.join(&key), b"changed")?;
            assert_eq!(discover_coverage(&missing, cache, os, now)?, text);
        } else {
            assert_eq!(text, full);
        }
    }
    assert_eq!(discover_coverage(&missing, cache, "windows", now)?, full);
    let file = cache.join("windows-mozilla.firefox.json");
    let mut bundle: Bundle = serde_json::from_slice(&fs::read(&file)?)?;
    bundle.advisories = None;
    fs::write(file, serde_json::to_vec(&bundle)?)?;
    assert!(discover_coverage(&missing, cache, "windows", now).is_err());
    assert!(discover_coverage(&missing, cache, "macos", meta.expires).is_err());
    let wrong = Checkpoint {
        sequence: meta.sequence,
        hash: "0".repeat(64),
    };
    atomic(cache, "checkpoint", &serde_json::to_vec(&wrong)?)?;
    assert!(discover_coverage(&missing, cache, "macos", now).is_err());
    Ok(())
}
