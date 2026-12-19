//! A single atomic cache file holds the signed bytes and their required notice.
use super::super::{atomic, remote};
use super::{Directory, PILOT, Path, Result, hash, read};
const MAX: usize = 8 * 1024 * 1024;
const FILE: &str = "snapshot";
fn baseline(folder: &Path) -> String {
    hash(&read(&folder.with_file_name("cask").join("directory.sig"), 64).unwrap_or_default())
}

fn cached(folder: &Path, root: &Path, expected: Option<&[u8]>) -> Result<Directory> {
    let data = read(&root.join(FILE), (MAX + 8192 + 130) as u64)?;
    if data.len() < 130 || data[..64] != *baseline(folder).as_bytes() {
        return Err("Mac bundle changed".into());
    }
    let sig = &data[64..128];
    let len = u16::from_be_bytes([data[128], data[129]]) as usize;
    if len > 8192
        || data.len() < 130 + len
        || data.len() - 130 - len > MAX
        || expected.is_some_and(|v| v != sig)
    {
        return Err("Mac cache mismatch".into());
    }
    Directory::verify(&data[130 + len..], sig, &data[130..130 + len], &PILOT)
}
impl Directory {
    pub fn current(folder: &Path, cache: &Path) -> Result<Self> {
        cached(folder, &cache.join("mac-directory"), None).or_else(|_| Self::open(folder))
    }
    pub fn refresh(folder: &Path, cache: &Path) -> Result<Self> {
        sync(folder, cache, remote::get)
    }
}
pub(in crate::publication) fn sync(
    folder: &Path,
    cache: &Path,
    mut get: impl FnMut(&str, usize) -> Result<Vec<u8>>,
) -> Result<Directory> {
    let root = cache.join("mac-directory");
    let _writer = crate::schedule::guard(&root)?;
    let head = get(remote::HEAD, 64)?;
    let sha = std::str::from_utf8(&head)?.trim();
    if sha.len() != 40 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid commit reference".into());
    }
    let base = format!("https://raw.githubusercontent.com/PatchHandler/patchhandler/{sha}/cask/");
    let sig = get(&format!("{base}directory.sig"), 64)?;
    if sig.len() != 64 {
        return Err("invalid Mac signature length".into());
    }
    if let Ok(d) = cached(folder, &root, Some(&sig)) {
        return Ok(d);
    }
    let bundle = folder.with_file_name("cask");
    let data = if read(&bundle.join("directory.sig"), 64).ok().as_ref() == Some(&sig)
        && let Ok(d) = Directory::open(folder)
    {
        if !root.join(FILE).try_exists()? {
            return Ok(d);
        }
        read(&bundle.join("directory.json"), MAX as u64)?
    } else {
        get(&format!("{base}directory.json"), MAX)?
    };
    let license = get(&format!("{base}LICENSE.txt"), 8192)?;
    if data.len() > MAX || license.len() > 8192 {
        return Err("oversized Mac directory".into());
    }
    let d = Directory::verify(&data, &sig, &license, &PILOT)?;
    let size = (license.len() as u16).to_be_bytes();
    let bytes = [baseline(folder).as_bytes(), &sig, &size, &license, &data].concat();
    atomic(&root, FILE, &bytes)?;
    Ok(d)
}

#[test]
fn mac_refresh_keeps_last_verified_snapshot() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let folder = tmp.path().join("catalog");
    let cache = tmp.path().join("cache");
    let sha = "a".repeat(40);
    let base = format!("https://raw.githubusercontent.com/PatchHandler/patchhandler/{sha}/cask/");
    let fetch = |url: &str, limit: usize| -> Result<Vec<u8>> {
        if url == remote::HEAD {
            return Ok(sha.as_bytes().to_vec());
        }
        read(
            &Path::new("cask").join(url.strip_prefix(&base).unwrap()),
            limit as u64,
        )
    };
    let first = sync(&folder, &cache, fetch)?.summary();
    let calls = std::cell::Cell::new(0);
    sync(&folder, &cache, |u, n| {
        calls.set(calls.get() + 1);
        fetch(u, n)
    })?;
    assert_eq!(calls.get(), 2);
    let path = cache.join("mac-directory").join(FILE);
    let before = std::fs::read(&path)?;
    for bad in ["directory.json", "directory.sig", "LICENSE.txt"] {
        let cold = tmp.path().join(bad);
        assert!(
            sync(&folder, &cold, |u, n| {
                let mut data = fetch(u, n)?;
                if u.ends_with(bad) {
                    data[0] ^= 1;
                }
                Ok(data)
            })
            .is_err()
        );
        assert!(Directory::current(&folder, &cold).is_err());
    }
    assert!(
        sync(&folder, &cache, |u, n| {
            if u.ends_with(".sig") {
                return Ok(vec![0; 64]);
            }
            if u.ends_with(".json") {
                return Err("interrupted".into());
            }
            fetch(u, n)
        })
        .is_err()
    );
    assert_eq!(std::fs::read(&path)?, before);
    assert_eq!(Directory::current(&folder, &cache)?.summary(), first);
    std::fs::write(&path, b"truncated")?;
    assert!(Directory::current(&folder, &cache).is_err());
    assert_eq!(sync(&folder, &cache, fetch)?.summary(), first);
    assert_eq!(
        Directory::current(Path::new("catalog"), &cache)?.summary(),
        first
    );
    Ok(())
}
