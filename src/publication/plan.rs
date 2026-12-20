use super::{Bundle, Checkpoint, Result, atomic, hash, path, read};
use crate::installer::Artifact;
use serde::Serialize;
use std::{collections::BTreeSet, fs, path::Path};

#[derive(Serialize, Debug, Clone)]
pub struct Selection {
    pub id: String,
    pub name: String,
    pub version: String,
    pub artifact: Option<Artifact>,
    pub privileges: &'static str,
    pub interaction: &'static str,
    pub status: &'static str,
}
#[derive(Serialize, Debug, Clone)]
pub struct Plan {
    sequence: u64,
    publication: String,
    platform: String,
    architecture: String,
    created: u64,
    expires: u64,
    items: Vec<Selection>,
}
impl Plan {
    #[cfg(all(
        any(all(windows, target_arch = "x86_64"), target_os = "macos"),
        any(feature = "firefox-pilot", feature = "code-pilot")
    ))]
    pub(crate) fn deadline(&self) -> u64 {
        self.expires
    }
    pub fn items(&self) -> &[Selection] {
        &self.items
    }
    pub(crate) fn retain_for_verification(&mut self, eligible: impl FnMut(&Selection) -> bool) {
        self.items.retain(eligible);
    }
    pub fn fingerprint(&self) -> Result<String> {
        Ok(hash(&serde_json::to_vec(self)?))
    }
    pub fn confirm(self, reviewed: &str, now: u64) -> Result<Confirmed> {
        if now < self.created || now >= self.expires {
            return Err("approval expired".into());
        }
        if self.fingerprint()? != reviewed {
            return Err("plan changed since review".into());
        }
        if self.items.iter().any(|i| i.artifact.is_none()) {
            return Err("unsupported selection".into());
        }
        Ok(Confirmed(self))
    }
}
pub struct Confirmed(Plan);
impl Confirmed {
    pub(crate) fn ensure_current(&self, cache: &Path) -> Result<()> {
        let point: Checkpoint = serde_json::from_slice(&read(&cache.join("checkpoint"), 512)?)?;
        if point.sequence != self.0.sequence || point.hash != self.0.publication {
            return Err("catalog changed, review again".into());
        }
        Ok(())
    }
    pub(crate) fn expires(&self) -> u64 {
        self.0.expires
    }
    pub fn items(&self) -> &[Selection] {
        self.0.items()
    }
}
pub fn preview(
    folder: &Path,
    cache: &Path,
    platform: &str,
    arch: &str,
    ids: &[String],
    now: u64,
) -> Result<Plan> {
    if ids.is_empty() || ids.len() > 32 || !matches!(arch, "x64" | "arm64") {
        return Err("select 1 to 32 products and a supported architecture".into());
    }
    let mut seen = BTreeSet::new();
    fs::create_dir_all(cache)?;
    let lock = fs::File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(cache.join("lock"))?;
    lock.lock()?;
    let _guard = crate::ProfileLock(lock);
    let file = cache.join("checkpoint");
    let prior: Option<Checkpoint> = if file.try_exists()? {
        Some(serde_json::from_slice(&read(&file, 512)?)?)
    } else {
        None
    };
    let mut items = Vec::new();
    let mut checkpoint: Option<Checkpoint> = None;
    let mut expires = now.saturating_add(600);
    for id in ids {
        if !seen.insert(id) {
            return Err("duplicate product".into());
        }
        let name = path(platform, id)?;
        let local = Bundle::local(folder, platform, id).and_then(|b| {
            let (record, point, _) = b.verify(&name, now, prior.as_ref())?;
            Ok((b, record, point, false))
        });
        let (b, record, point, cached) = match local {
            Ok(value) => value,
            Err(error) => {
                let Some(checkpoint) = prior.as_ref() else {
                    return Err(error);
                };
                let b: Bundle = serde_json::from_slice(&read(
                    &cache.join(checkpoint.member(&format!("{platform}-{id}.json"))),
                    480000,
                )?)?;
                let (record, point, _) = b.verify(&name, now, Some(checkpoint))?;
                if point.hash != checkpoint.hash {
                    return Err("uncommitted catalog".into());
                }
                (b, record, point, true)
            }
        };
        if checkpoint.as_ref().is_some_and(|c| c.hash != point.hash) {
            return Err("mixed publications".into());
        }
        let manifest = Bundle::authenticate(&b.manifest, &b.signature)?;
        expires = expires.min(manifest.expires);
        let artifact_name = point.member(&format!("artifact-{platform}-{arch}-{id}.json"));
        checkpoint = Some(point);
        let artifact = if let Some(relative) =
            Artifact::published_path(id, &record.version, platform, arch, &manifest.files)
        {
            let file = if cached {
                cache.join(artifact_name)
            } else {
                folder.join(&relative)
            };
            let bytes = read(&file, 4096)?;
            if manifest.files.get(&relative) != Some(&hash(&bytes)) {
                return Err("installer metadata failed integrity check".into());
            }
            let actual: Artifact = serde_json::from_slice(&bytes)?;
            if !actual.valid() || actual.path() != relative || actual.version != record.version {
                return Err("unexpected installer identity".into());
            }
            Some(actual)
        } else {
            None
        };
        let (privileges, interaction, status) = match (&artifact, platform) {
            (None, _) => ("unknown", "unknown", "unsupported"),
            (Some(_), "windows") if id == "microsoft.visualstudiocode" => (
                "current user only",
                "Check the Microsoft signature and setup version. Installation is disabled.",
                "verify_only",
            ),
            (Some(_), _) if id == "microsoft.visualstudiocode" => (
                "architecture-specific app archive",
                "Verify the Microsoft app signature, version and architecture. Installation is disabled.",
                "verify_only",
            ),
            (Some(_), "windows") if id == "mozilla.firefox" => (
                "administrator for machine-wide install",
                "MSI wraps a silent installer. Defaults include shortcuts, maintenance service, optional extensions, default agent and removal of distribution files. Execution disabled.",
                "preview_only",
            ),
            (Some(_), "windows") => (
                "administrator for machine-wide install",
                "interactive MSI with Windows consent",
                "preview_only",
            ),
            _ => (
                "Applications folder write access, may require administrator",
                "interactive DMG, application copy",
                "preview_only",
            ),
        };
        items.push(Selection {
            id: id.clone(),
            name: record.name,
            version: record.version,
            artifact,
            privileges,
            interaction,
            status,
        });
    }
    let point = checkpoint.ok_or("empty selection")?;
    atomic(cache, "checkpoint", &serde_json::to_vec(&point)?)?;
    Ok(Plan {
        sequence: point.sequence,
        publication: point.hash,
        platform: platform.into(),
        architecture: arch.into(),
        created: now,
        expires,
        items,
    })
}
#[test]
fn approval_binds_selection() -> Result<()> {
    let folder = Path::new("catalog");
    let m: super::Manifest = serde_json::from_slice(&fs::read(folder.join("publication.json"))?)?;
    let now = m.issued;
    let temp = std::env::temp_dir().join(format!(
        "ph-plan-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos()
    ));
    fs::create_dir(&temp)?;
    let ids = ["mozilla.firefox".into(), "videolan.vlc".into()];
    let make = |os, arch, ids: &[String]| preview(folder, &temp, os, arch, ids, now);
    for arch in ["x64", "arm64"] {
        for (os, mode) in [("windows", "verify_only"), ("macos", "verify_only")] {
            let review = make(os, arch, &["microsoft.visualstudiocode".into()])?;
            assert_eq!(review.items()[0].status, mode);
            assert_eq!(
                review.items()[0].artifact.as_ref().unwrap().architecture,
                arch
            );
        }
    }
    let list = make("windows", "x64", &ids)?;
    let digest = list.fingerprint()?;
    assert!(
        make("windows", "x64", &ids[..1])?
            .confirm(&digest, now)
            .is_err()
    );
    assert!(
        make("windows", "x64", &ids)?
            .confirm(&digest, now + 600)
            .is_err()
    );
    assert!(make("macos", "arm64", &ids)?.confirm(&digest, now).is_err());
    let arm = make("macos", "arm64", &ids)?;
    assert!(
        make("macos", "x64", &ids)?
            .confirm(&arm.fingerprint()?, now)
            .is_err()
    );
    let unsupported = make("windows", "arm64", &ids)?;
    let key = unsupported.fingerprint()?;
    assert!(unsupported.confirm(&key, now).is_err());
    assert!(make("windows", "x64", &[ids[0].clone(), ids[0].clone()]).is_err());
    assert_eq!(list.confirm(&digest, now + 1)?.items().len(), 2);
    fs::remove_dir_all(temp)?;
    Ok(())
}
