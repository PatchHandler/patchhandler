//! Offline release review. No extraction, execution, network or installation authority.
use super::{ED25519, Read, Result, UnparsedPublicKey, fs, read, revision::Revision};
use ring::digest::{Context, SHA256};
use serde::{Deserialize, Serialize};
use std::{
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

const DOMAIN: &[u8] = b"PatchHandler application release v1\n";
// Provision through a reviewed source change, independently of the catalog key.
const RELEASE_KEY: Option<[u8; 32]> = None;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    schema: u8,
    product: String,
    channel: String,
    version: String,
    platform: String,
    architecture: String,
    issued: u64,
    expires: u64,
    update: u64,
    size: u64,
    sha256: String,
}

#[derive(Serialize)]
pub struct Review {
    pub version: String,
    pub revision: String,
    pub sha256: String,
    pub size: u64,
    pub manifest_sha256: String,
    action: &'static str,
}

impl Review {
    pub fn staged_summary(&self) -> Option<String> {
        (self.action == "staged_verified").then(||format!(
            "PatchHandler {}   /   {}\n\nThe signed release information and saved archive matched at the time of this check.\n\n{} bytes\nSHA-256  {}\n\nNothing was installed. Installation requires a separate platform signature check and approval.",
            self.version,self.revision,self.size,self.sha256
        ))
    }
}

pub fn configured() -> bool {
    RELEASE_KEY.is_some_and(|key| key != super::PILOT)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Slot {
    Original,
    Recovery,
}
impl Slot {
    fn path(self, dir: &Path, r: &Review) -> std::path::PathBuf {
        let suffix = match self {
            Self::Original => "archive",
            Self::Recovery => "recovery",
        };
        dir.join(format!("{}.{suffix}", r.manifest_sha256))
    }
    fn verb(self) -> &'static str {
        match self {
            Self::Original => "STAGE",
            Self::Recovery => "RECOVER",
        }
    }
    fn notice(self) -> &'static str {
        match self {
            Self::Original => "Save a verified archive in your local PatchHandler profile.",
            Self::Recovery => {
                "The saved archive is damaged. Save a separate verified recovery copy and keep the original."
            }
        }
    }
}

fn plain(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & 0x400 != 0 {
            return false;
        }
    }
    !meta.file_type().is_symlink()
}

fn check_folder(path: &Path) -> Result<()> {
    let meta = path.symlink_metadata()?;
    if !meta.is_dir() || !plain(&meta) {
        return Err("Expected an unlinked release folder".into());
    }
    Ok(())
}

fn release_guard(cache: &Path, dir: &Path) -> Result<crate::ProfileLock> {
    fs::create_dir_all(cache)?;
    check_folder(cache)?;
    fs::create_dir_all(dir)?;
    check_folder(dir)?;
    regular_exists(&dir.join("activity.lock"))?;
    Ok(crate::schedule::guard(dir)?)
}

fn regular_exists(path: &Path) -> Result<bool> {
    match path.symlink_metadata() {
        Ok(meta) if meta.is_file() && plain(&meta) => Ok(true),
        Ok(_) => Err("Expected a regular archive file".into()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

fn save_slot(dir: &Path, r: &Review) -> Result<Slot> {
    check_folder(dir)?;
    let recovery = Slot::Recovery.path(dir, r);
    if regular_exists(&recovery)? {
        return Err(
            "A recovery copy already exists. Verify the saved update or review a newer release."
                .into(),
        );
    }
    let original = Slot::Original.path(dir, r);
    if regular_exists(&original)?
        && !matches_archive(
            fs::File::open(original)?,
            r.size,
            &r.sha256,
            std::io::sink(),
        )?
    {
        Ok(Slot::Recovery)
    } else {
        Ok(Slot::Original)
    }
}

/// Bind a desktop confirmation to the signed offer, source and profile.
pub struct ArchiveRequest {
    folder: std::path::PathBuf,
    cache: std::path::PathBuf,
    reviewed: Review,
    slot: Slot,
}
impl ArchiveRequest {
    pub fn prepare(folder: std::path::PathBuf, cache: std::path::PathBuf) -> Result<Self> {
        let reviewed = review(&folder, &cache)?;
        let slot = save_slot(&cache.join("application-releases"), &reviewed)?;
        Ok(Self {
            slot,
            folder,
            cache,
            reviewed,
        })
    }
    pub fn save_label(&self) -> &'static str {
        match self.slot {
            Slot::Original => "Save verified archive",
            Slot::Recovery => "Save recovery copy",
        }
    }
    pub fn summary(&self) -> String {
        let r = &self.reviewed;
        format!(
            "PatchHandler {}   /   {}\n\n{} bytes\nSHA-256  {}\n\n{} The running app and your settings will stay unchanged. Installation requires a separate platform signature check and approval.",
            r.version,
            r.revision,
            r.size,
            r.sha256,
            self.slot.notice()
        )
    }
    pub fn save(self, displayed: &str) -> Result<()> {
        let key = RELEASE_KEY.ok_or("No application release key")?;
        if key == super::PILOT {
            return Err("Catalog key cannot authorize application releases".into());
        }
        self.save_with(displayed, &key, || {
            Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
        })
    }
    fn save_with(
        self,
        displayed: &str,
        key: &[u8; 32],
        clock: impl Fn() -> Result<u64>,
    ) -> Result<()> {
        if self.summary() != displayed {
            return Err("Release review changed".into());
        }
        stage_verified(
            &self.reviewed,
            &self.folder,
            &self.cache,
            key,
            self.slot,
            clock,
        )
    }
}

pub fn review(folder: &Path, cache: &Path) -> Result<Review> {
    let key = RELEASE_KEY.ok_or("Application release trust is not configured in this build.")?;
    if key == super::PILOT {
        return Err("Catalog key cannot authorize application releases".into());
    }
    verify(
        folder,
        cache,
        &key,
        std::env::consts::OS,
        std::env::consts::ARCH,
        env!("CARGO_PKG_VERSION"),
        || Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs()),
    )
}

fn version(s: &str) -> Result<[u32; 4]> {
    crate::numeric(s)
        .filter(|_| s.split('.').count() == 3)
        .ok_or_else(|| "invalid stable version".into())
}

fn authenticate(key: &[u8; 32], sig: &[u8], raw: &[u8]) -> Result<Manifest> {
    UnparsedPublicKey::new(&ED25519, key)
        .verify(&[DOMAIN, raw].concat(), sig)
        .map_err(|_| "invalid application release signature")?;
    Ok(serde_json::from_slice(raw)?)
}

// Store the original signed offer so an expired checkpoint remains a verifiable floor.
fn remember(
    cache: &Path,
    key: &[u8; 32],
    m: &Manifest,
    sig: &[u8],
    raw: &[u8],
    clock: impl Fn() -> Result<u64>,
) -> Result<()> {
    let dir = cache.join("application-releases");
    let _guard = release_guard(cache, &dir)?;
    let name = format!("stable-{}-{}", m.platform, m.architecture);
    let path = dir.join(&name);
    let candidate = [sig, raw].concat();
    match path.symlink_metadata() {
        Ok(meta) if meta.is_file() && plain(&meta) => {
            let bytes = read(&path, 4160)?;
            let (signature, body) = bytes
                .split_at_checked(64)
                .ok_or("truncated release checkpoint")?;
            let prior = authenticate(key, signature, body)?;
            let order = |item: &Manifest| (item.issued / 86400, item.update);
            if prior.schema != m.schema
                || prior.product != m.product
                || prior.channel != m.channel
                || prior.platform != m.platform
                || prior.architecture != m.architecture
                || m.issued < prior.issued
                || order(m) < order(&prior)
                || (order(m) == order(&prior) && body != raw)
                || version(&m.version)? < version(&prior.version)?
                || (m.version == prior.version && m.sha256 != prior.sha256)
            {
                return Err("application release rollback or conflicting offer".into());
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
        _ => return Err("invalid application release checkpoint".into()),
    }
    // Hashing a large archive and waiting for the profile lock can outlast the offer.
    if !(m.issued..m.expires).contains(&clock()?) {
        return Err("Release outside its validity window after verification".into());
    }
    super::atomic(&dir, &name, &candidate)
}

fn verify(
    folder: &Path,
    cache: &Path,
    key: &[u8; 32],
    os: &str,
    arch: &str,
    current: &str,
    clock: impl Fn() -> Result<u64>,
) -> Result<Review> {
    check_folder(folder)?;
    let file = |name: &str| -> Result<_> {
        let path = folder.join(name);
        if !regular_exists(&path)? {
            return Err("expected regular release file".into());
        }
        Ok(path)
    };
    let raw = read(&file("release.json")?, 4096)?;
    let sig = read(&file("release.sig")?, 64)?;
    let m = authenticate(key, &sig, &raw)?;
    let review = eligible(&m, &raw, os, arch, current, clock()?)?;
    let path = file(archive_name(os)?)?;
    stream(fs::File::open(path)?, &m, std::io::sink())?;
    remember(cache, key, &m, &sig, &raw, clock)?;
    Ok(review)
}

fn eligible(
    m: &Manifest,
    raw: &[u8],
    os: &str,
    arch: &str,
    current: &str,
    now: u64,
) -> Result<Review> {
    if m.schema != 1
        || m.product != "PatchHandler"
        || m.channel != "stable"
        || m.platform != os
        || m.architecture != arch
        || !matches!(arch, "x86_64" | "aarch64")
        || version(&m.version)? <= version(current)?
        || m.issued > now
        || m.expires <= now
        || m.expires - m.issued > 7 * 86400
        || !(1..=512 * 1024 * 1024).contains(&m.size)
        || m.sha256.len() != 64
        || !m
            .sha256
            .bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
    {
        return Err("ineligible application release".into());
    }
    let revision = Revision::from_manifest(m.issued, m.update, Some(m.update))?.to_string();
    Ok(Review {
        version: m.version.clone(),
        revision,
        sha256: m.sha256.clone(),
        size: m.size,
        manifest_sha256: super::hash(raw),
        action: "review_only",
    })
}

/// Reauthenticate the latest staged offer without opening the original folder.
pub fn verify_staged(cache: &Path) -> Result<Review> {
    let key = RELEASE_KEY.ok_or("Application release trust is not configured in this build.")?;
    staged_review(
        cache,
        &key,
        std::env::consts::OS,
        std::env::consts::ARCH,
        env!("CARGO_PKG_VERSION"),
        || Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs()),
    )
}

fn staged_review(
    cache: &Path,
    key: &[u8; 32],
    os: &str,
    arch: &str,
    current: &str,
    clock: impl Fn() -> Result<u64>,
) -> Result<Review> {
    if key == &super::PILOT {
        return Err("Catalog key cannot authorize application releases".into());
    }
    archive_name(os)?;
    let dir = cache.join("application-releases");
    let _guard = release_guard(cache, &dir)?;
    let path = dir.join(format!("stable-{os}-{arch}"));
    let checkpoint = || -> Result<Vec<u8>> {
        if !regular_exists(&path)? {
            return Err("Invalid release checkpoint".into());
        }
        read(&path, 4160)
    };
    let bytes = checkpoint()?;
    let (signature, raw) = bytes
        .split_at_checked(64)
        .ok_or("Truncated release checkpoint")?;
    let m = authenticate(key, signature, raw)?;
    let mut review = eligible(&m, raw, os, arch, current, clock()?)?;
    let recovery = Slot::Recovery.path(&dir, &review);
    let archive = if regular_exists(&recovery)? {
        recovery
    } else {
        Slot::Original.path(&dir, &review)
    };
    if !regular_exists(&archive)? {
        return Err("Expected regular staged archive".into());
    }
    stream(fs::File::open(archive)?, &m, std::io::sink())?;
    if bytes != checkpoint()? || !(m.issued..m.expires).contains(&clock()?) {
        return Err("Release expired or superseded".into());
    }
    review.action = "staged_verified";
    Ok(review)
}

fn archive_name(os: &str) -> Result<&'static str> {
    match os {
        "windows" => Ok("PatchHandler.zip"),
        "macos" => Ok("PatchHandler.tar.gz"),
        _ => Err("unsupported platform".into()),
    }
}

fn stream(input: fs::File, m: &Manifest, output: impl std::io::Write) -> Result<()> {
    if !matches_archive(input, m.size, &m.sha256, output)? {
        return Err("release size or digest mismatch".into());
    }
    Ok(())
}
fn matches_archive(
    input: fs::File,
    size: u64,
    sha: &str,
    mut output: impl std::io::Write,
) -> Result<bool> {
    if input.metadata()?.len() != size {
        return Ok(false);
    }
    let mut input = input.take(size + 1);
    let mut digest = Context::new(&SHA256);
    let mut buffer = vec![0; 65536];
    let mut total = 0;
    loop {
        let n = input.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        digest.update(&buffer[..n]);
        output.write_all(&buffer[..n])?;
        total += n as u64;
    }
    let actual: String = digest
        .finish()
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    Ok(total == size && actual == sha)
}

pub fn interactive_stage(folder: &Path, cache: &Path) -> Result<()> {
    use std::io::{self, IsTerminal};
    if !io::stdin().is_terminal() || !io::stderr().is_terminal() {
        return Err("Interactive terminal required".into());
    }
    let review = review(folder, cache)?;
    let token = &review.manifest_sha256[..12];
    let slot = save_slot(&cache.join("application-releases"), &review)?;
    eprintln!(
        "Stage PatchHandler {} ({}) · {} bytes\nSHA-256 {}\n{} No extraction, installation or restart.\nType {} {token} to save or press Enter to cancel.",
        review.version,
        review.revision,
        review.size,
        review.sha256,
        slot.notice(),
        slot.verb()
    );
    let mut answer = String::new();
    io::stdin().read_line(&mut answer)?;
    let key = RELEASE_KEY.ok_or("No application release key")?;
    stage(&review, folder, cache, &key, &answer, || {
        Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
    })?;
    println!("Archive staged. Native signature and installation approval still required.");
    Ok(())
}

fn stage(
    review: &Review,
    folder: &Path,
    cache: &Path,
    key: &[u8; 32],
    answer: &str,
    clock: impl Fn() -> Result<u64>,
) -> Result<()> {
    let slot = save_slot(&cache.join("application-releases"), review)?;
    let phrase = format!("{} {}", slot.verb(), &review.manifest_sha256[..12]);
    if answer
        .strip_suffix("\r\n")
        .or_else(|| answer.strip_suffix('\n'))
        != Some(&phrase)
    {
        return Err("Staging cancelled".into());
    }
    stage_verified(review, folder, cache, key, slot, clock)
}

fn stage_verified(
    review: &Review,
    folder: &Path,
    cache: &Path,
    key: &[u8; 32],
    slot: Slot,
    clock: impl Fn() -> Result<u64>,
) -> Result<()> {
    let dir = cache.join("application-releases");
    let _guard = release_guard(cache, &dir)?;
    check_folder(folder)?;
    let regular = |path: &Path| -> Result<fs::File> {
        if !regular_exists(path)? {
            return Err("Expected regular release file".into());
        }
        Ok(fs::File::open(path)?)
    };
    let metadata = |path: &Path, limit: u64| -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        regular(path)?.take(limit + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > limit {
            return Err("Oversized release metadata".into());
        }
        Ok(bytes)
    };
    let raw = metadata(&folder.join("release.json"), 4096)?;
    let sig = metadata(&folder.join("release.sig"), 64)?;
    let m = authenticate(key, &sig, &raw)?;
    if super::hash(&raw) != review.manifest_sha256
        || m.sha256 != review.sha256
        || m.size != review.size
    {
        return Err("Release changed since approval".into());
    }
    let checkpoint = dir.join(format!("stable-{}-{}", m.platform, m.architecture));
    let current = || -> Result<()> {
        let now = clock()?;
        if now < m.issued
            || now >= m.expires
            || metadata(&checkpoint, 4160)? != [sig.as_slice(), raw.as_slice()].concat()
        {
            return Err("Release expired or superseded".into());
        }
        Ok(())
    };
    current()?;
    if regular_exists(&Slot::Recovery.path(&dir, review))?
        || (slot == Slot::Recovery && save_slot(&dir, review)? != slot)
    {
        return Err("Saved archive changed. Review again.".into());
    }
    let dest = slot.path(&dir, review);
    if slot == Slot::Original && regular_exists(&dest)? {
        stream(regular(&dest)?, &m, std::io::sink())?;
        return current();
    }
    let mut temp = tempfile::NamedTempFile::new_in(&dir)?;
    stream(
        regular(&folder.join(archive_name(&m.platform)?))?,
        &m,
        &mut temp,
    )?;
    temp.as_file().sync_all()?;
    current()?;
    temp.persist_noclobber(dest)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use serde_json::{Value, json};

    #[test]
    fn release_guard_rejects_wrong_file_types() -> Result<()> {
        let cache = tempfile::tempdir()?;
        let dir = cache.path().join("application-releases");
        fs::create_dir(&dir)?;
        fs::create_dir(dir.join("activity.lock"))?;
        assert!(release_guard(cache.path(), &dir).is_err());
        let file = cache.path().join("archive");
        fs::write(&file, b"data")?;
        assert!(check_folder(&file).is_err());
        assert!(regular_exists(&dir).is_err());
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn release_guard_rejects_windows_junction() -> Result<()> {
        let cache = tempfile::tempdir()?;
        let other = tempfile::tempdir()?;
        let dir = cache.path().join("application-releases");
        let shell = std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap())
            .join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
        let status = std::process::Command::new(shell)
            .args(["-NoProfile", "-NonInteractive", "-Command",
                "New-Item -ItemType Junction -Path $env:PH_LINK -Target $env:PH_TARGET -ErrorAction Stop | Out-Null"])
            .env("PH_LINK",&dir)
            .env("PH_TARGET",other.path())
            .status()?;
        assert!(status.success());
        assert!(check_folder(&dir).is_err());
        assert!(release_guard(cache.path(), &dir).is_err());
        assert!(!other.path().join("activity.lock").exists());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn release_guard_rejects_redirected_writes() -> Result<()> {
        use std::os::unix::fs::symlink;
        let cache = tempfile::tempdir()?;
        let other = tempfile::tempdir()?;
        let dir = cache.path().join("application-releases");
        symlink(other.path(), &dir)?;
        assert!(check_folder(&dir).is_err());
        assert!(release_guard(cache.path(), &dir).is_err());
        assert!(!other.path().join("activity.lock").exists());
        let real = cache.path().join("real");
        fs::create_dir(&real)?;
        let target = other.path().join("target");
        symlink(&target, real.join("activity.lock"))?;
        assert!(release_guard(cache.path(), &real).is_err());
        assert!(!target.exists());
        Ok(())
    }

    #[test]
    #[ignore = "scripts/bundle.py provides a disposable native package"]
    fn native_bundle_review() -> Result<()> {
        let fixture = std::path::PathBuf::from(
            std::env::var_os("PATCHHANDLER_TEST_RELEASE")
                .ok_or("missing disposable release fixture")?,
        );
        let raw = read(&fixture.join("release.json"), 4096)?;
        let ephemeral = Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new()).unwrap();
        let pair = Ed25519KeyPair::from_pkcs8(ephemeral.as_ref()).unwrap();
        let key = pair.public_key().as_ref().try_into().unwrap();
        let sig = pair.sign(&[DOMAIN, &raw].concat());
        use std::io::Write;
        fs::File::create_new(fixture.join("release.sig"))?.write_all(sig.as_ref())?;
        let cache = tempfile::tempdir()?;
        let review = verify(
            &fixture,
            cache.path(),
            &key,
            std::env::consts::OS,
            std::env::consts::ARCH,
            "0.0.0",
            || Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs()),
        )?;
        assert_eq!(review.version, env!("CARGO_PKG_VERSION"));
        assert_eq!(review.action, "review_only");
        stage(
            &review,
            &fixture,
            cache.path(),
            &key,
            &format!("STAGE {}\n", &review.manifest_sha256[..12]),
            || Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs()),
        )?;
        assert!(
            cache
                .path()
                .join("application-releases")
                .join(format!("{}.archive", review.manifest_sha256))
                .is_file()
        );
        let staged = staged_review(
            cache.path(),
            &key,
            std::env::consts::OS,
            std::env::consts::ARCH,
            "0.0.0",
            || Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs()),
        )?;
        assert_eq!(staged.manifest_sha256, review.manifest_sha256);
        assert_eq!(staged.sha256, review.sha256);
        fs::File::create_new(fixture.join("reviewed"))?.write_all(review.sha256.as_bytes())?;
        Ok(())
    }

    #[test]
    fn signed_archive_review() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path();
        let ephemeral = Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new()).unwrap();
        let pair = Ed25519KeyPair::from_pkcs8(ephemeral.as_ref()).unwrap();
        let key = pair.public_key().as_ref().try_into().unwrap();
        let now = 1797711475;
        let bytes = vec![3u8; 65539];
        let write = |data: &Value, domain: &[u8]| -> Result<()> {
            let raw = serde_json::to_vec(data)?;
            let sig = pair.sign(&[domain, &raw].concat());
            fs::write(root.join("release.json"), raw)?;
            fs::write(root.join("release.sig"), sig.as_ref())?;
            Ok(())
        };
        for (os, arch, name) in [
            ("windows", "x86_64", "PatchHandler.zip"),
            ("macos", "aarch64", "PatchHandler.tar.gz"),
        ] {
            let state = tmp.path().join("profile");
            let check = || verify(root, &state, &key, os, arch, "0.1.0", || Ok(now));
            let original = json!({"schema":1,"product":"PatchHandler","channel":"stable","platform":os,
        "architecture":arch,"version":"0.2.0","issued":now,"expires":now+3600,"update":2,
        "size":bytes.len(),"sha256":super::super::hash(&bytes)});
            let path = root.join(name);
            fs::write(&path, &bytes)?;
            write(&original, DOMAIN)?;
            let result = check()?;
            assert_eq!(result.action, "review_only");
            assert_eq!(result.revision, "2026.12.19.2");
            let answer = format!("STAGE {}\n", &result.manifest_sha256[..12]);
            let copy = |answer: &str, t| stage(&result, root, &state, &key, answer, || Ok(t));
            let staged = state
                .join("application-releases")
                .join(format!("{}.archive", result.manifest_sha256));
            assert!(copy("STAGE invalid\n", now).is_err());
            assert!(copy(&answer, now + 3600).is_err());
            fs::write(&path, vec![8; bytes.len()])?;
            assert!(copy(&answer, now).is_err());
            assert!(!staged.exists());
            fs::write(&path, &bytes)?;
            let ticks = std::cell::Cell::new(now);
            assert!(
                stage(&result, root, &state, &key, &answer, || Ok(
                    ticks.replace(now + 3600)
                ))
                .is_err()
            );
            assert!(!staged.exists());
            let desktop = || -> Result<ArchiveRequest> {
                Ok(ArchiveRequest {
                    slot: save_slot(&state.join("application-releases"), &result)?,
                    folder: root.into(),
                    cache: state.clone(),
                    reviewed: check()?,
                })
            };
            let summary = desktop()?.summary();
            assert!(summary.contains(&result.sha256));
            assert!(
                desktop()?
                    .save_with("different review", &key, || Ok(now))
                    .is_err()
            );
            assert!(
                desktop()?
                    .save_with(&summary, &key, || Ok(now + 3600))
                    .is_err()
            );
            assert!(!staged.exists());
            desktop()?.save_with(&summary, &key, || Ok(now))?;
            assert_eq!(fs::read(&staged)?, bytes);
            let recheck = || staged_review(&state, &key, os, arch, "0.1.0", || Ok(now));
            assert!(result.staged_summary().is_none());
            let verified = recheck()?;
            assert_eq!(verified.action, "staged_verified");
            let report = verified.staged_summary().unwrap();
            for value in [&result.sha256, &result.version, &result.revision] {
                assert!(report.contains(value));
            }
            assert!(report.contains("Nothing was installed"));
            assert!(!report.contains(&root.display().to_string()));
            assert!(staged_review(&state, &key, os, arch, "0.2.0", || Ok(now)).is_err());
            ticks.set(now);
            assert!(
                staged_review(&state, &key, os, arch, "0.1.0", || Ok(
                    ticks.replace(now + 3600)
                ))
                .is_err()
            );
            fs::write(&staged, vec![4; bytes.len()])?;
            assert!(recheck().is_err());
            let request = desktop()?;
            assert_eq!(request.save_label(), "Save recovery copy");
            let recovery_summary = request.summary();
            assert!(recovery_summary.contains("keep the original"));
            assert!(request.save_with(&summary, &key, || Ok(now)).is_err());
            desktop()?.save_with(&recovery_summary, &key, || Ok(now))?;
            let recovered = Slot::Recovery.path(&state.join("application-releases"), &result);
            assert_eq!(fs::read(&recovered)?, bytes);
            assert_eq!(fs::read(&staged)?, vec![4; bytes.len()]);
            recheck()?;
            fs::write(&recovered, b"invalid")?;
            assert!(recheck().is_err());
            assert!(desktop().is_err());
            fs::remove_file(&recovered)?;
            fs::remove_file(&staged)?;
            assert!(recheck().is_err());
            copy(&answer, now)?;
            copy(&answer, now)?;
            assert_eq!(fs::read(&staged)?, bytes);
            fs::write(&staged, b"damaged")?;
            assert!(copy(&answer, now).is_err());
            let recover = answer.replace("STAGE ", "RECOVER ");
            assert!(copy(&recover, now + 3600).is_err());
            fs::write(&path, b"changed")?;
            assert!(copy(&recover, now).is_err());
            assert!(!recovered.exists());
            fs::write(&path, &bytes)?;
            copy(&recover, now)?;
            recheck()?;
            assert!(copy(&recover, now).is_err());
            assert_eq!(fs::read(&recovered)?, bytes);
            fs::remove_file(&recovered)?;
            assert_eq!(fs::read(&staged)?, b"damaged");
            fs::remove_file(&staged)?;
            assert!(
                verify(
                    root,
                    &state,
                    &super::super::PILOT,
                    os,
                    arch,
                    "0.1.0",
                    || Ok(now)
                )
                .is_err()
            );
            fs::write(&path, vec![4; bytes.len()])?;
            assert!(check().is_err());
            fs::write(&path, b"short")?;
            assert!(check().is_err());
            fs::write(&path, &bytes)?;
            write(&original, b"catalog")?;
            assert!(check().is_err());
            write(&original, DOMAIN)?;
            fs::write(root.join("release.json"), b"{}")?;
            assert!(check().is_err());
            for (field, value) in [
                ("schema", json!(2)),
                ("channel", json!("beta")),
                ("product", json!("other")),
                ("platform", json!("elsewhere")),
                ("architecture", json!("arm")),
                ("version", json!("0.1.0")),
                ("version", json!("0.0.9")),
                ("version", json!("0.2.1-beta")),
                ("issued", json!(now + 1)),
                ("expires", json!(now)),
                ("expires", json!(now + 604801)),
                ("update", json!(0)),
                ("size", json!(536870913)),
                ("sha256", json!("bad")),
                ("command", json!("unused")),
            ] {
                let mut altered = original.clone();
                altered[field] = value;
                write(&altered, DOMAIN)?;
                assert!(check().is_err(), "{field}");
            }
            write(&original, DOMAIN)?;
            check()?;
            let mut next = original.clone();
            next["version"] = json!("0.3.0");
            write(&next, DOMAIN)?;
            assert!(check().is_err(), "conflicting revision");
            next["update"] = json!(3);
            write(&next, DOMAIN)?;
            fs::write(&path, b"incomplete")?;
            assert!(check().is_err());
            fs::write(&path, &bytes)?;
            for finish in [now + 3600, now - 1] {
                let first = std::cell::Cell::new(true);
                let failure = verify(root, &state, &key, os, arch, "0.1.0", || {
                    Ok(if first.replace(false) { now } else { finish })
                })
                .err()
                .expect("offer became invalid during hashing");
                assert!(failure.to_string().contains("after verification"));
            }
            write(&original, DOMAIN)?;
            check()?; // Failed archive did not advance the checkpoint.
            copy(&answer, now)?;
            recheck()?;
            write(&next, DOMAIN)?;
            check()?;
            assert!(
                recheck().is_err(),
                "identical bytes do not stage a new offer"
            );
            fs::remove_file(&staged)?;
            write(&original, DOMAIN)?;
            assert!(copy(&answer, now).is_err(), "superseded approval");
            assert!(!staged.exists());
            assert!(check().is_err(), "rollback");
            let mut older = original.clone();
            older["update"] = json!(4);
            write(&older, DOMAIN)?;
            assert!(check().is_err(), "version downgrade under newer revision");
            let mut swapped = next.clone();
            swapped["update"] = json!(4);
            swapped["sha256"] = json!(super::super::hash(&vec![9; bytes.len()]));
            fs::write(&path, vec![9; bytes.len()])?;
            write(&swapped, DOMAIN)?;
            assert!(check().is_err(), "same version with changed archive");
            fs::write(&path, &bytes)?;
            write(&next, DOMAIN)?;
            check()?;
            let tomorrow = now + 86400;
            let later = || verify(root, &state, &key, os, arch, "0.1.0", || Ok(tomorrow));
            assert!(later().is_err(), "expired offer");
            let mut renewed = next.clone();
            renewed["update"] = json!(1);
            renewed["issued"] = json!(tomorrow);
            renewed["expires"] = json!(tomorrow + 3600);
            renewed["version"] = json!("0.2.0");
            write(&renewed, DOMAIN)?;
            assert!(
                later().is_err(),
                "expired checkpoint still protects against rollback"
            );
            renewed["version"] = json!("0.3.0");
            write(&renewed, DOMAIN)?;
            assert_eq!(later()?.revision, "2026.12.20.1");
            write(&next, DOMAIN)?;
            assert!(check().is_err(), "clock rollback");
            write(&renewed, DOMAIN)?;
            let checkpoint = state
                .join("application-releases")
                .join(format!("stable-{os}-{arch}"));
            fs::write(checkpoint, b"damaged")?;
            assert!(later().is_err());
        }
        Ok(())
    }
}
