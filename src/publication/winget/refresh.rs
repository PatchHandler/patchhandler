use super::super::{atomic, remote};
use super::{
    DOMAIN, Directory, ED25519, Index, PILOT, Path, Result, UnparsedPublicKey, hash, member, read,
};
use std::fs;

fn baseline(folder: &Path) -> String {
    read(&folder.with_file_name("winget").join("index.json"), 16384)
        .map(|v| hash(&v))
        .unwrap_or_default()
}
fn active(root: &Path, folder: &Path) -> Option<bool> {
    let (slot, base): (bool, String) =
        serde_json::from_slice(&read(&root.join("active"), 128).ok()?).ok()?;
    (base == baseline(folder)).then_some(slot)
}
fn slot_dir(root: &Path, slot: bool) -> std::path::PathBuf {
    root.join(if slot { "b" } else { "a" })
}

impl Directory {
    pub fn current(folder: &Path, cache: &Path) -> Result<Self> {
        let root = cache.join("windows-directory");
        if let Some(slot) = active(&root, folder) {
            let path = slot_dir(&root, slot);
            if let Ok(sig) = read(&path.join("index.sig"), 64)
                && let Ok(d) = Self::verified(path, &sig, &PILOT)
            {
                return Ok(d);
            }
        }
        Self::open(folder)
    }
    pub fn refresh(folder: &Path, cache: &Path) -> Result<Self> {
        sync(folder, cache, &PILOT, remote::get)
    }
}
pub(in crate::publication) fn sync(
    folder: &Path,
    cache: &Path,
    key: &[u8],
    mut get: impl FnMut(&str, usize) -> Result<Vec<u8>>,
) -> Result<Directory> {
    let root = cache.join("windows-directory");
    let _writer = crate::schedule::guard(&root)?;
    let old = active(&root, folder);
    let bundled = folder.with_file_name("winget");
    let source = old
        .map(|s| slot_dir(&root, s))
        .unwrap_or_else(|| bundled.clone());
    let head = get(remote::HEAD, 64)?;
    let sha = std::str::from_utf8(&head)?.trim();
    if sha.len() != 40 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid commit reference".into());
    }
    let base = format!("https://raw.githubusercontent.com/PatchHandler/patchhandler/{sha}/winget/");
    let sig = get(&format!("{base}index.sig"), 64)?;
    if sig.len() != 64 {
        return Err("invalid WinGet signature length".into());
    }
    // The slot must also remain usable by offline readers after this check.
    if read(&source.join("index.sig"), 64).ok().as_ref() == Some(&sig)
        && let Ok(d) = Directory::verified(source.clone(), &sig, key)
        && d.verify_all().is_ok()
    {
        return Ok(d);
    }
    let bytes = get(&format!("{base}index.json"), 16384)?;
    UnparsedPublicKey::new(&ED25519, key)
        .verify(&[DOMAIN, &bytes].concat(), &sig)
        .map_err(|_| "untrusted WinGet refresh")?;
    let index: Index = serde_json::from_slice(&bytes)?;
    let next = !old.unwrap_or(true);
    let path = slot_dir(&root, next);
    fs::create_dir_all(&path)?;
    let mut copy = |name: &str, limit: usize| -> Result<()> {
        let data = member(&source, &index, name, limit as u64)
            .or_else(|_| member(&bundled, &index, name, limit as u64))
            .or_else(|_| get(&format!("{base}{name}"), limit))?;
        if index.files.get(name) != Some(&hash(&data)) {
            return Err("invalid WinGet download".into());
        }
        atomic(&path, name, &data)
    };
    copy("LICENSE.txt", 8192)?;
    copy("packages.json", 8 * 1024 * 1024)?;
    for i in 0..64 {
        copy(&format!("versions-{i:02}.json"), 1024 * 1024)?;
    }
    atomic(&path, "index.json", &bytes)?;
    atomic(&path, "index.sig", &sig)?;
    let d = Directory::verified(path, &sig, key)?;
    d.verify_all()?;
    atomic(
        &root,
        "active",
        &serde_json::to_vec(&(next, baseline(folder)))?,
    )?;
    Ok(d)
}

#[test]
fn refresh_keeps_verified_slot_and_uses_pinned_urls() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let folder = tmp.path().join("catalog");
    let cache = tmp.path().join("cache");
    let root = cache.join("windows-directory");
    let sha = "a".repeat(40);
    let base = format!("https://raw.githubusercontent.com/PatchHandler/patchhandler/{sha}/winget/");
    let fetch = |url: &str, limit: usize| -> Result<Vec<u8>> {
        if url == remote::HEAD {
            return Ok(sha.as_bytes().to_vec());
        }
        read(
            &Path::new("winget").join(url.strip_prefix(&base).unwrap()),
            limit as u64,
        )
    };
    for bad in ["index.sig", "packages.json", "versions-63.json"] {
        assert!(
            sync(&folder, &cache, &PILOT, |url, n| {
                let mut bytes = fetch(url, n)?;
                if url.ends_with(bad) {
                    bytes[0] ^= 1;
                }
                Ok(bytes)
            })
            .is_err()
        );
        assert!(Directory::current(&folder, &cache).is_err());
    }
    let d = sync(&folder, &cache, &PILOT, fetch)?;
    let mut calls = vec![];
    sync(&folder, &cache, &PILOT, |url, n| {
        calls.push(url.to_owned());
        fetch(url, n)
    })?;
    assert_eq!(calls, [remote::HEAD.to_owned(), format!("{base}index.sig")]);
    assert!(
        sync(&folder, &cache, &PILOT, |url, n| {
            if url.ends_with("index.sig") {
                return Err("offline".into());
            }
            fetch(url, n)
        })
        .is_err()
    );
    Directory::current(&folder, &cache)?.verify_all()?;
    fs::write(d.root.join("versions-12.json"), b"bad")?;
    calls.clear();
    let repaired = sync(&folder, &cache, &PILOT, |url, n| {
        calls.push(url.to_owned());
        fetch(url, n)
    })?;
    assert_eq!(
        calls,
        [
            remote::HEAD.to_owned(),
            format!("{base}index.sig"),
            format!("{base}index.json"),
            format!("{base}versions-12.json")
        ]
    );
    assert_ne!(repaired.root, d.root);
    assert_eq!(active(&root, &folder), Some(true));
    Directory::current(&folder, &cache)?.verify_all()?;
    assert!(
        sync(&folder, &cache, &PILOT, |url, _| {
            assert_eq!(url, remote::HEAD);
            Ok(b"../main".to_vec())
        })
        .is_err()
    );
    Ok(())
}
