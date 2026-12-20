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
    sha256: String,
    action: &'static str,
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
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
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
fn remember(cache: &Path, key: &[u8; 32], m: &Manifest, sig: &[u8], raw: &[u8]) -> Result<()> {
    let dir = cache.join("application-releases");
    fs::create_dir_all(&dir)?;
    let _guard = crate::schedule::guard(&dir)?;
    let name = format!("stable-{}-{}", m.platform, m.architecture);
    let path = dir.join(&name);
    let candidate = [sig, raw].concat();
    match path.symlink_metadata() {
        Ok(meta) if meta.is_file() => {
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
    super::atomic(&dir, &name, &candidate)
}

fn verify(
    folder: &Path,
    cache: &Path,
    key: &[u8; 32],
    os: &str,
    arch: &str,
    current: &str,
    now: u64,
) -> Result<Review> {
    let file = |name: &str| -> Result<_> {
        let path = folder.join(name);
        if !path.symlink_metadata()?.is_file() {
            return Err("expected regular release file".into());
        }
        Ok(path)
    };
    let raw = read(&file("release.json")?, 4096)?;
    let sig = read(&file("release.sig")?, 64)?;
    let m = authenticate(key, &sig, &raw)?;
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
    let path = file(match os {
        "windows" => "PatchHandler.zip",
        "macos" => "PatchHandler.tar.gz",
        _ => return Err("unsupported platform".into()),
    })?;
    let input = fs::File::open(path)?;
    if input.metadata()?.len() != m.size {
        return Err("release size mismatch".into());
    }
    let mut input = input.take(m.size + 1);
    let mut digest = Context::new(&SHA256);
    let mut buffer = vec![0; 65536];
    let mut total = 0;
    loop {
        let n = input.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        digest.update(&buffer[..n]);
        total += n as u64;
    }
    let actual: String = digest
        .finish()
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    if total != m.size || actual != m.sha256 {
        return Err("release digest mismatch".into());
    }
    remember(cache, key, &m, &sig, &raw)?;
    Ok(Review {
        version: m.version,
        revision,
        sha256: actual,
        action: "review_only",
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use serde_json::{Value, json};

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
            SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
        )?;
        assert_eq!(review.version, env!("CARGO_PKG_VERSION"));
        assert_eq!(review.action, "review_only");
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
            let check = || verify(root, &state, &key, os, arch, "0.1.0", now);
            let original = json!({"schema":1,"product":"PatchHandler","channel":"stable","platform":os,
        "architecture":arch,"version":"0.2.0","issued":now,"expires":now+3600,"update":2,
        "size":bytes.len(),"sha256":super::super::hash(&bytes)});
            let path = root.join(name);
            fs::write(&path, &bytes)?;
            write(&original, DOMAIN)?;
            let result = check()?;
            assert_eq!(result.action, "review_only");
            assert_eq!(result.revision, "2026.12.19.2");
            assert!(verify(root, &state, &super::super::PILOT, os, arch, "0.1.0", now).is_err());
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
            write(&original, DOMAIN)?;
            check()?; // Failed archive did not advance the checkpoint.
            write(&next, DOMAIN)?;
            check()?;
            write(&original, DOMAIN)?;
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
            let later = || verify(root, &state, &key, os, arch, "0.1.0", tomorrow);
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
