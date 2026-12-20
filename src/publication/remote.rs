use super::{Bundle, Checkpoint, Result, atomic, hash, path, read, security};
use crate::Record;
use std::{
    fs,
    path::Path,
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};
pub(super) const HEAD: &str = "https://api.github.com/repos/PatchHandler/patchhandler/commits/main";
pub(super) fn get(url: &str, limit: usize) -> Result<Vec<u8>> {
    #[cfg(windows)]
    let curl = std::path::PathBuf::from(std::env::var_os("SystemRoot").ok_or("no system root")?)
        .join("System32/curl.exe");
    #[cfg(not(windows))]
    let curl = "/usr/bin/curl";
    let mut cmd = Command::new(curl);
    cmd.args([
        "-q",
        "-fs",
        "--proto",
        "=https",
        "--max-time",
        "15",
        "--max-filesize",
        &limit.to_string(),
        "-A",
        "PatchHandler/0.1",
        "-w",
        "%{stderr}%{response_code}",
    ]);
    if url == HEAD {
        cmd.args(["-H", "Accept: application/vnd.github.sha"]);
    }
    cmd.arg(url);
    bounded_fetch(
        limit,
        || {
            let out = cmd.output()?;
            Ok((out.status.code(), out.stderr, out.stdout))
        },
        std::thread::sleep,
    )
}

type Attempt = (Option<i32>, Vec<u8>, Vec<u8>);

fn bounded_fetch(
    limit: usize,
    mut attempt: impl FnMut() -> Result<Attempt>,
    delay: impl FnOnce(std::time::Duration),
) -> Result<Vec<u8>> {
    // curl exit codes: https://curl.se/docs/manpage.html#EXIT-CODES
    // Only retry transport failures. Never combine bytes across attempts.
    let (code, status, body) = attempt()?;
    let retry = body.len() <= limit
        && matches!(
            (code, status.as_slice()),
            (Some(6 | 7 | 28 | 56), b"000") | (Some(18 | 28 | 56), b"200")
        );
    let (code, status, body) = if retry {
        drop(body);
        delay(std::time::Duration::from_secs(2));
        attempt()?
    } else {
        (code, status, body)
    };
    if code != Some(0) || status != b"200" || body.len() > limit {
        return Err("failed to fetch bounded catalog response".into());
    }
    Ok(body)
}

#[test]
fn transient_catalog_fetch() -> Result<()> {
    for (code, status) in [
        (6, "000"),
        (7, "000"),
        (28, "000"),
        (18, "200"),
        (56, "200"),
    ] {
        let mut calls = 0;
        let mut waits = 0;
        let bytes = bounded_fetch(
            4,
            || {
                calls += 1;
                if calls == 1 {
                    Ok((Some(code), status.as_bytes().to_vec(), vec![9]))
                } else {
                    Ok((Some(0), b"200".to_vec(), vec![1, 2, 3]))
                }
            },
            |duration| {
                assert_eq!(duration.as_secs(), 2);
                waits += 1;
            },
        )?;
        assert_eq!(bytes, [1, 2, 3]);
        assert_eq!((calls, waits), (2, 1));
    }
    let mut calls = 0;
    assert!(
        bounded_fetch(
            4,
            || {
                calls += 1;
                Ok((Some(28), b"000".to_vec(), vec![]))
            },
            |_| {}
        )
        .is_err()
    );
    assert_eq!(calls, 2);
    for (code, status, size) in [
        (60, "000", 0),
        (22, "429", 0),
        (22, "503", 0),
        (0, "302", 0),
        (0, "200", 5),
        (18, "200", 5),
        (56, "403", 0),
        (0, "000", 0),
    ] {
        assert!(
            bounded_fetch(
                4,
                || Ok((Some(code), status.as_bytes().to_vec(), vec![0; size])),
                |_| panic!("unexpected retry")
            )
            .is_err()
        );
    }
    Ok(())
}

pub fn refresh(cache: &Path, platform: &str, id: &str) -> Result<Record> {
    let mut records = refresh_many(cache, platform, &[id])?;
    records.pop().ok_or_else(|| "missing catalog result".into())
}
pub fn refresh_many(cache: &Path, platform: &str, ids: &[&str]) -> Result<Vec<Record>> {
    batch(cache, platform, ids, get, || {
        Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
    })
}
pub fn refresh_inventory(cache: &Path, platform: &str, ids: &[&str]) -> Result<Vec<Record>> {
    batch_inner(cache, platform, ids, true, get, || {
        Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
    })
}
pub(super) fn batch(
    cache: &Path,
    platform: &str,
    ids: &[&str],
    fetch: impl FnMut(&str, usize) -> Result<Vec<u8>>,
    clock: impl Fn() -> Result<u64>,
) -> Result<Vec<Record>> {
    batch_inner(cache, platform, ids, false, fetch, clock)
}
fn batch_inner(
    cache: &Path,
    platform: &str,
    ids: &[&str],
    inventory: bool,
    mut fetch: impl FnMut(&str, usize) -> Result<Vec<u8>>,
    clock: impl Fn() -> Result<u64>,
) -> Result<Vec<Record>> {
    let ids = ids
        .iter()
        .copied()
        .collect::<std::collections::BTreeSet<_>>();
    if ids.is_empty() {
        return Ok(vec![]);
    }
    for id in &ids {
        path(platform, id)?;
    }
    let head = fetch(HEAD, 64)?;
    let sha = std::str::from_utf8(&head)?.trim();
    if sha.len() != 40 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid commit reference".into());
    }
    let prefix =
        format!("https://raw.githubusercontent.com/PatchHandler/patchhandler/{sha}/catalog/");
    let manifest = fetch(&format!("{prefix}publication.json"), 65536)?;
    let signature = fetch(&format!("{prefix}publication.sig"), 64)?;
    let verified = Bundle::authenticate(&manifest, &signature)?;
    let published = verified.products()?;
    let ids = if inventory {
        ids.into_iter()
            .filter(|id| published.contains(id))
            .collect()
    } else if ids
        == crate::known_products()
            .map(|p| p.0)
            .collect::<std::collections::BTreeSet<_>>()
    {
        published.into_iter().collect()
    } else {
        ids
    };
    let now = clock()?;
    if verified.issued > now || verified.expires <= now {
        return Err("invalid publication time".into());
    }
    let mut part = |key: &str, limit: usize, prior: Option<Vec<u8>>| -> Result<Vec<u8>> {
        let expected = verified.files.get(key).ok_or("missing shard")?;
        if let Some(bytes) = prior.filter(|b| b.len() <= limit && hash(b) == *expected) {
            return Ok(bytes);
        }
        let bytes = fetch(&format!("{prefix}{key}"), limit)?;
        if bytes.len() > limit || hash(&bytes) != *expected {
            return Err("invalid catalog response".into());
        }
        Ok(bytes)
    };
    // This unlocked hint only saves network requests. Every reused byte must
    // match the new signed manifest, and the final write rechecks the floor.
    let hint = read(&cache.join("checkpoint"), 512)
        .ok()
        .and_then(|b| serde_json::from_slice::<Checkpoint>(&b).ok());
    let existing = |file: &str| {
        cache.join(
            hint.as_ref()
                .map_or_else(|| file.to_owned(), |p| p.member(file)),
        )
    };
    let mut staged = vec![];
    let mut installers = vec![];
    for id in ids {
        let name = path(platform, id)?;
        let cached = format!("{platform}-{id}.json");
        let old = read(&existing(&cached), 480000)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Bundle>(&bytes).ok());
        let (old_shard, old_feed) = old
            .map(|b| (Some(b.shard), b.advisories))
            .unwrap_or_default();
        let shard = part(&name, 8192, old_shard)?;
        let advisories = if let Some(key) = security(id, &verified) {
            Some(part(key, 32768, old_feed)?)
        } else {
            None
        };
        let record: Record = serde_json::from_slice(&shard)?;
        if !record.valid() || record.path() != name {
            return Err("unexpected index record".into());
        }
        for arch in ["x64", "arm64"] {
            if let Some(key) = crate::installer::Artifact::published_path(
                id,
                &record.version,
                platform,
                arch,
                &verified.files,
            ) {
                let file = format!("artifact-{platform}-{arch}-{id}.json");
                let bytes = part(&key, 4096, read(&existing(&file), 4096).ok())?;
                let actual: crate::installer::Artifact = serde_json::from_slice(&bytes)?;
                if !actual.valid() || actual.path() != key || actual.version != record.version {
                    return Err("unexpected installer metadata".into());
                }
                installers.push((file, bytes));
            }
        }
        staged.push((
            name,
            cached,
            Bundle {
                manifest: manifest.clone(),
                signature: signature.clone(),
                shard,
                advisories,
            },
        ));
    }
    // Re-read the high-water mark after network I/O. A concurrent refresh may have advanced it.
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
    let now = clock()?;
    let mut records = vec![];
    let mut point = None;
    for (name, _, bundle) in &staged {
        let (record, checkpoint, _) = bundle.verify(name, now, prior.as_ref())?;
        records.push(record);
        point = Some(checkpoint);
    }
    let checkpoint = point.ok_or("empty catalog response")?;
    for (file, bytes) in installers {
        atomic(cache, &checkpoint.member(&file), &bytes)?;
    }
    for (_, cached, bundle) in staged {
        let data = serde_json::to_vec(&bundle)?;
        atomic(cache, &checkpoint.member(&cached), &data)?;
    }
    atomic(cache, "checkpoint", &serde_json::to_vec(&checkpoint)?)?;
    Ok(records)
}
#[test]
fn immutable_fetch() -> Result<()> {
    let root = Path::new("catalog");
    let cache = tempfile::tempdir()?;
    let dir = cache.path();
    let manifest: super::Manifest =
        serde_json::from_slice(&fs::read(root.join("publication.json"))?)?;
    let sha = "a".repeat(40);
    let calls = std::cell::RefCell::new(Vec::new());
    let fetch = |url: &str, _: usize| -> Result<Vec<u8>> {
        calls.borrow_mut().push(url.to_string());
        if url == HEAD {
            return Ok(sha.as_bytes().to_vec());
        }
        let name = url
            .strip_prefix(&format!(
                "https://raw.githubusercontent.com/PatchHandler/patchhandler/{sha}/catalog/"
            ))
            .unwrap();
        Ok(fs::read(root.join(name))?)
    };
    let ids = ["mozilla.firefox", "videolan.vlc", "mozilla.firefox"];
    let now = || Ok(manifest.issued);
    let rows = batch(dir, "windows", &ids, fetch, now)?;
    assert_eq!(rows.len(), 2);
    assert_eq!(calls.borrow().len(), 8);
    let missing = dir.join("missing");
    let selected = ["mozilla.firefox".to_string()];
    let preview =
        || super::plan::preview(&missing, dir, "windows", "x64", &selected, manifest.issued);
    assert!(preview()?.items()[0].artifact.is_some());
    calls.borrow_mut().clear();
    batch(dir, "windows", &ids, fetch, now)?;
    assert_eq!(calls.borrow().len(), 3);
    fs::write(dir.join("artifact-windows-x64-mozilla.firefox.json"), b"{}")?;
    assert!(preview().is_err());
    batch(dir, "windows", &ids, fetch, now)?;
    preview()?;
    assert!(
        super::lookup(
            &dir.join("missing"),
            dir,
            "windows",
            ids[0],
            manifest.issued
        )?
        .2
        .is_some()
    );
    calls.borrow_mut().clear();
    batch(dir, "macos", &[], fetch, now)?;
    assert!(batch(dir, "macos", &["../escape"], fetch, now).is_err());
    assert!(calls.borrow().is_empty());
    assert!(batch(dir, "macos", &ids, |_, _| Ok(b"../main".to_vec()), now).is_err());
    let corrupt = |url: &str, n| {
        if url.ends_with("videolan.vlc.json") {
            Ok(b"{}".to_vec())
        } else {
            fetch(url, n)
        }
    };
    assert!(batch(dir, "macos", &ids, corrupt, now).is_err());
    assert!(!dir.join("macos-mozilla.firefox.json").exists());
    assert!(batch(dir, "macos", &ids, fetch, || Ok(manifest.expires)).is_err());
    assert!(!dir.join("macos-mozilla.firefox.json").exists());
    batch(dir, "macos", &ids, fetch, now)?;
    assert!(super::lookup(&dir.join("missing"), dir, "macos", ids[1], manifest.issued)?.1);
    for arch in ["x64", "arm64"] {
        let plan = super::plan::preview(&missing, dir, "macos", arch, &selected, manifest.issued)?;
        assert_eq!(
            plan.items()[0].artifact.as_ref().unwrap().architecture,
            arch
        );
    }
    let all: Vec<_> = crate::known_products().map(|p| p.0).collect();
    let published = manifest.products()?;
    let full = batch(dir, "windows", &all, fetch, now)?;
    for (id, ..) in crate::EXPANSION {
        let mixed = ["mozilla.firefox", id];
        let found = batch_inner(dir, "windows", &mixed, true, fetch, now)?;
        assert_eq!(found.len(), 1 + usize::from(published.contains(&id)));
        if !published.contains(&id) {
            assert!(batch(dir, "windows", &mixed, fetch, now).is_err());
        }
    }
    assert_eq!(full.len(), published.len());
    assert!(full.iter().all(|r| published.contains(&r.id.as_str())));
    for id in all.iter().filter(|id| !published.contains(id)) {
        assert!(batch(dir, "windows", &[id], fetch, now).is_err());
    }
    fs::remove_file(dir.join("checkpoint"))?;
    assert!(preview().is_err());
    Ok(())
}

#[test]
fn interrupted_slot_rotation_preserves_active_files() -> Result<()> {
    let root = Path::new("catalog");
    let meta: super::Manifest = serde_json::from_slice(&fs::read(root.join("publication.json"))?)?;
    let clock = || Ok(meta.issued);
    let sha = "b".repeat(40);
    let fetch = |url: &str, _: usize| -> Result<Vec<u8>> {
        if url == HEAD {
            return Ok(sha.as_bytes().to_vec());
        }
        Ok(fs::read(root.join(url.split_once("/catalog/").unwrap().1))?)
    };
    let ids = ["mozilla.firefox", "videolan.vlc"];
    for alternate in [false, true] {
        let tmp = tempfile::tempdir()?;
        let dir = tmp.path();
        let prior = Checkpoint {
            sequence: meta.sequence - 1,
            hash: "a".repeat(64),
            alternate,
        };
        let original = serde_json::to_vec(&prior)?;
        if !alternate {
            assert!(!String::from_utf8_lossy(&original).contains("alternate"));
        }
        fs::write(dir.join("checkpoint"), &original)?;
        let destination = Checkpoint::next(meta.sequence, "b".repeat(64), Some(&prior));
        let bundle = "windows-mozilla.firefox.json";
        let artifact = "artifact-windows-x64-mozilla.firefox.json";
        for name in [bundle, artifact] {
            fs::write(dir.join(prior.member(name)), b"prior bytes")?;
        }
        // Force a late write failure after the first bundle and installer.
        let blocked = dir.join(destination.member("windows-videolan.vlc.json"));
        fs::create_dir(&blocked)?;
        assert!(batch(dir, "windows", &ids, &fetch, clock).is_err());
        assert_eq!(fs::read(dir.join("checkpoint"))?, original);
        for name in [bundle, artifact] {
            assert!(dir.join(destination.member(name)).is_file());
            assert_eq!(fs::read(dir.join(prior.member(name)))?, b"prior bytes");
        }
        fs::remove_dir(blocked)?;
        batch(dir, "windows", &ids, &fetch, clock)?;
        let missing = dir.join("offline");
        let (_, cached, feed) = super::lookup(&missing, dir, "windows", ids[0], meta.issued)?;
        assert!(cached && feed.is_some());
        let plan = super::plan::preview(
            &missing,
            dir,
            "windows",
            "x64",
            &[ids[0].to_owned()],
            meta.issued,
        )?;
        assert!(plan.items()[0].artifact.is_some());
        let no_parts = |url: &str, n: usize| -> Result<Vec<u8>> {
            assert!(
                url == HEAD
                    || url.ends_with("publication.json")
                    || url.ends_with("publication.sig")
            );
            fetch(url, n)
        };
        batch(dir, "windows", &ids, no_parts, clock)?;
        let active: Checkpoint = serde_json::from_slice(&fs::read(dir.join("checkpoint"))?)?;
        assert_ne!(active.alternate, alternate);
        assert_eq!(active.sequence, meta.sequence);
        assert!(super::lookup(&missing, dir, "windows", ids[0], meta.expires).is_err());
    }
    Ok(())
}
