use super::{Bundle, Checkpoint, Result, atomic, hash, path, read};
use crate::installer::Artifact;
use serde::Serialize;
use std::{collections::BTreeSet, fs, path::Path};

#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct Security {
    #[serde(skip)]
    pub(crate) fingerprint: String,
    pub affected: Vec<String>,
    verified: u64,
    pub fixed: usize,
    pub earlier: usize,
    pub unknown: Vec<String>,
}

impl Security {
    #[cfg(any(windows, target_os = "macos", test))]
    pub(crate) fn mapped(
        folder: &Path,
        cache: &Path,
        platform: &str,
        product: &str,
        version: &str,
        now: u64,
    ) -> Result<Option<Self>> {
        if !matches!(
            product,
            "mozilla.firefox" | "google.chrome" | "microsoft.visualstudiocode"
        ) {
            return Ok(None);
        }
        let (_, _, feed) = super::lookup(folder, cache, platform, product, now).map_err(
            |_| "Unable to verify security data. Refresh the catalog before continuing.",
        )?;
        feed.map(|f| Self::check(&f, platform, version)).transpose()
    }

    pub(crate) fn check(
        feed: &crate::advisory::Feed,
        platform: &str,
        version: &str,
    ) -> Result<Self> {
        use crate::advisory::ReleaseStatus::*;
        if crate::numeric(version).is_none() {
            return Err("Cannot compare the installer version with security advisories.".into());
        }
        let mut result = Self {
            fingerprint: crate::publication::hash(&serde_json::to_vec(feed)?),
            verified: feed.verified,
            affected: vec![],
            fixed: 0,
            earlier: 0,
            unknown: vec![],
        };

        for a in &feed.entries {
            match a.release_status(platform, version) {
                Some(Affected) => result.affected.push(a.cve.clone()),
                Some(Unknown) => result.unknown.push(a.cve.clone()),
                Some(Fixed) => result.fixed += 1,
                Some(Earlier) => result.earlier += 1,
                None => (),
            }
        }
        Ok(result)
    }
    pub fn notice(&self) -> String {
        if !self.affected.is_empty() {
            return format!(
                "Blocked. Published affected range for {}. Choose a newer release.\n\n",
                self.affected.join(", ")
            );
        }
        let unknown = if self.unknown.is_empty() {
            String::new()
        } else {
            format!(" Impact unverified for {}.", self.unknown.join(", "))
        };
        format!(
            "Partial security coverage. Fixes in this release: {}. Earlier fixes: {}.{unknown}\n\n",
            self.fixed, self.earlier
        )
    }
}

#[derive(Serialize, Debug, Clone)]
pub struct Selection {
    pub security: Option<Security>,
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
impl Selection {
    fn with_security(mut self, security: Option<Security>) -> Self {
        if security.as_ref().is_some_and(|s| !s.affected.is_empty()) {
            self.artifact = None;
            self.privileges = "none";
            self.interaction = "Published affected version. Choose a newer release.";
            self.status = "blocked_affected";
        }
        self.security = security;
        self
    }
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
    pub(crate) fn review_seconds(&self, now: u64) -> u64 {
        if now < self.created {
            0
        } else {
            self.expires.saturating_sub(now)
        }
    }
    pub fn confirm(self, reviewed: &str, now: u64) -> Result<Confirmed> {
        if self.review_seconds(now) == 0 {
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
    build(folder, cache, platform, arch, ids, now, false)
}

/// Only a mixed update review can retain an unavailable installer as a skip.
/// Registration, installation and explicit download plans remain strict.
pub(crate) fn update_preview(
    folder: &Path,
    cache: &Path,
    platform: &str,
    arch: &str,
    ids: &[String],
    now: u64,
) -> Result<Plan> {
    build(folder, cache, platform, arch, ids, now, ids.len() > 1)
}

fn build(
    folder: &Path,
    cache: &Path,
    platform: &str,
    arch: &str,
    ids: &[String],
    now: u64,
    isolate_missing: bool,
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
            let (record, point, feed) = b.verify(&name, now, prior.as_ref())?;
            Ok((b, record, point, feed, false))
        });
        let (b, record, point, feed, cached) = match local {
            Ok(value) => value,
            Err(error) => {
                let Some(checkpoint) = prior.as_ref() else {
                    return Err(error);
                };
                let b: Bundle = serde_json::from_slice(&read(
                    &cache.join(checkpoint.member(&format!("{platform}-{id}.json"))),
                    480000,
                )?)?;
                let (record, point, feed) = b.verify(&name, now, Some(checkpoint))?;
                if point.hash != checkpoint.hash {
                    return Err("uncommitted catalog".into());
                }
                (b, record, point, feed, true)
            }
        };
        if checkpoint.as_ref().is_some_and(|c| c.hash != point.hash) {
            return Err("mixed publications".into());
        }
        let manifest = Bundle::authenticate(&b.manifest, &b.signature)?;
        expires = expires.min(manifest.expires);
        let artifact_name = point.member(&format!("artifact-{platform}-{arch}-{id}.json"));
        checkpoint = Some(point);
        let mut missing = false;
        let artifact = if let Some(relative) =
            Artifact::published_path(id, &record.version, platform, arch, &manifest.files)
        {
            let file = if cached {
                cache.join(artifact_name)
            } else {
                folder.join(&relative)
            };
            match read(&file, 4096) {
                Ok(bytes) => {
                    if manifest.files.get(&relative) != Some(&hash(&bytes)) {
                        return Err("installer metadata failed integrity check".into());
                    }
                    let actual: Artifact = serde_json::from_slice(&bytes)?;
                    if !actual.valid()
                        || actual.path() != relative
                        || actual.version != record.version
                    {
                        return Err("unexpected installer identity".into());
                    }
                    Some(actual)
                }
                Err(e)
                    if isolate_missing
                        && e.downcast_ref::<std::io::Error>()
                            .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound) =>
                {
                    missing = true;
                    None
                }
                Err(e) => return Err(e),
            }
        } else {
            None
        };
        let security = feed
            .as_ref()
            .map(|f| Security::check(f, platform, &record.version))
            .transpose()?;
        let (privileges, interaction, status) = match (&artifact, platform) {
            (None, _) if missing => (
                "none",
                "Refresh the catalog and review again.",
                "missing_installer_metadata",
            ),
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
        items.push(
            Selection {
                security: None,
                id: id.clone(),
                name: record.name,
                version: record.version,
                artifact,
                privileges,
                interaction,
                status,
            }
            .with_security(security),
        );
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
fn missing_installer_isolated_only_in_update_batches() -> Result<()> {
    let source = Path::new("catalog");
    let manifest: super::Manifest =
        serde_json::from_slice(&fs::read(source.join("publication.json"))?)?;
    let ids = [
        "microsoft.visualstudiocode".into(),
        "mozilla.firefox".into(),
    ];
    for os in ["windows", "macos"] {
        let dir = tempfile::tempdir()?;
        let folder = dir.path();
        let cache = folder.join("cache");
        let omitted = format!("installers/{os}/x64/microsoft.visualstudiocode.json");
        for name in manifest
            .files
            .keys()
            .map(String::as_str)
            .chain(["publication.json", "publication.sig"])
        {
            if name == omitted {
                continue;
            }
            let path = folder.join(name);
            fs::create_dir_all(path.parent().unwrap())?;
            fs::copy(source.join(name), path)?;
        }
        let review = |selection: &[String]| {
            update_preview(folder, &cache, os, "x64", selection, manifest.issued)
        };
        assert!(preview(folder, &cache, os, "x64", &ids, manifest.issued).is_err());
        assert!(review(&ids[..1]).is_err());
        let batch = review(&ids)?;
        assert_eq!(batch.items()[0].status, "missing_installer_metadata");
        assert!(batch.items()[0].artifact.is_none());
        assert!(batch.items()[1].artifact.is_some());
        fs::write(folder.join(omitted), b"{}")?;
        assert!(review(&ids).unwrap_err().to_string().contains("integrity"));
    }
    Ok(())
}
#[test]
fn affected_direct_offers_cannot_be_confirmed() -> Result<()> {
    use crate::download::{Limits, Review, audit::Source};
    let folder = Path::new("catalog");
    let cache = tempfile::tempdir()?;
    let m: super::Manifest = serde_json::from_slice(&fs::read(folder.join("publication.json"))?)?;
    for os in ["windows", "macos"] {
        let mut plan = preview(
            folder,
            cache.path(),
            os,
            "x64",
            &[
                "mozilla.firefox".into(),
                "microsoft.visualstudiocode".into(),
            ],
            m.issued,
        )?;
        let feed: crate::advisory::Feed = serde_json::from_slice(&fs::read(
            folder.join("vulnerabilities/mozilla.firefox.json"),
        )?)?;
        let old = Security::check(&feed, os, "131.0.1")?;
        assert!(old.notice().contains("CVE-2024-9680"));
        assert!(plan.items[0].artifact.is_some());
        assert!(plan.items[0].security.as_ref().unwrap().affected.is_empty());
        plan.items[0] = plan.items[0].clone().with_security(Some(old));
        assert_eq!(plan.items[0].status, "blocked_affected");
        assert!(plan.items[0].artifact.is_none());
        let key = plan.fingerprint()?;
        assert!(plan.clone().confirm(&key, m.issued).is_err());
        let review = Review::batch(
            plan,
            Limits {
                workers: 1,
                bytes_per_second: 0,
            },
            false,
            Source::Cli,
        )?;
        assert_eq!(review.items().len(), 1);
        assert_eq!(review.items()[0].id, "microsoft.visualstudiocode");
        assert_eq!(review.skipped().len(), 1);
        assert!(review.skipped()[0].reason.contains("affected range"));
    }
    Ok(())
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
    assert_eq!(list.review_seconds(now - 1), 0);
    assert_eq!(list.review_seconds(now), 600);
    assert_eq!(list.review_seconds(now + 599), 1);
    assert_eq!(list.review_seconds(now + 600), 0);
    let mut early = make("windows", "x64", &ids)?;
    early.expires = now + 3;
    assert_eq!(early.review_seconds(now + 1), 2);
    assert_eq!(early.review_seconds(now + 3), 0);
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
