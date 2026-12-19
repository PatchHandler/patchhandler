use super::{Bundle, Checkpoint, Result, SECURITY, atomic, hash, path, read};
use crate::Record;
use std::{
    fs,
    path::Path,
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};
const HEAD: &str = "https://api.github.com/repos/PatchHandler/patchhandler/commits/main";
fn get(url: &str, limit: usize) -> Result<Vec<u8>> {
    #[cfg(windows)]
    let curl = std::path::PathBuf::from(std::env::var_os("SystemRoot").ok_or("no system root")?)
        .join("System32/curl.exe");
    #[cfg(not(windows))]
    let curl = "/usr/bin/curl";
    let mut cmd = Command::new(curl);
    cmd.args([
        "-q",
        "-fsS",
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
    let out = cmd.arg(url).output()?;
    if !out.status.success() || out.stderr != b"200" || out.stdout.len() > limit {
        return Err("failed to fetch bounded catalog response".into());
    }
    Ok(out.stdout)
}
fn load(
    platform: &str,
    id: &str,
    old: Option<&Bundle>,
    mut fetch: impl FnMut(&str, usize) -> Result<Vec<u8>>,
) -> Result<Bundle> {
    let name = path(platform, id)?;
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
    let mut part = |key: &str, limit, prior: Option<&Vec<u8>>| -> Result<Vec<u8>> {
        let expected = verified.files.get(key).ok_or("missing shard")?;
        if let Some(bytes) = prior.filter(|b| hash(b) == *expected) {
            return Ok(bytes.clone());
        }
        fetch(&format!("{prefix}{key}"), limit)
    };
    let shard = part(&name, 8192, old.map(|o| &o.shard))?;
    let advisories = if id == "mozilla.firefox" {
        Some(part(
            SECURITY,
            32768,
            old.and_then(|o| o.advisories.as_ref()),
        )?)
    } else {
        None
    };
    Ok(Bundle {
        manifest,
        signature,
        shard,
        advisories,
    })
}
pub fn refresh(cache: &Path, platform: &str, id: &str) -> Result<Record> {
    let name = path(platform, id)?;
    let cached = format!("{platform}-{id}.json");
    let old = read(&cache.join(&cached), 480000)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok());
    let bundle = load(platform, id, old.as_ref(), get)?;
    fs::create_dir_all(cache)?;
    let lock = fs::File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(cache.join("lock"))?;
    lock.lock()?;
    let file = cache.join("checkpoint");
    let prior: Option<Checkpoint> = if file.try_exists()? {
        Some(serde_json::from_slice(&read(&file, 512)?)?)
    } else {
        None
    };
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let (record, checkpoint, _) = bundle.verify(&name, now, prior.as_ref())?;
    atomic(cache, "checkpoint", &serde_json::to_vec(&checkpoint)?)?;
    atomic(cache, &cached, &serde_json::to_vec(&bundle)?)?;
    Ok(record)
}
#[test]
fn immutable_fetch() -> Result<()> {
    let id = "mozilla.firefox";
    let sha = "a".repeat(40);
    let mut calls = Vec::new();
    let mut fetch = |url: &str, _| -> Result<Vec<u8>> {
        calls.push(url.to_string());
        if url == HEAD {
            return Ok(sha.as_bytes().to_vec());
        }
        let name = url
            .strip_prefix(&format!(
                "https://raw.githubusercontent.com/PatchHandler/patchhandler/{sha}/catalog/"
            ))
            .unwrap();
        Ok(fs::read(Path::new("catalog").join(name))?)
    };
    let b = load("windows", id, None, &mut fetch)?;
    let cached = load("windows", id, Some(&b), &mut fetch)?;
    let m: super::Manifest = serde_json::from_slice(&cached.manifest)?;
    cached.verify(&path("windows", id)?, m.issued, None)?;
    assert_eq!(calls.len(), 8);
    assert!(load("windows", id, None, |_, _| Ok(b"../main".to_vec())).is_err());
    assert!(load("windows", "../abc", None, |_, _| panic!()).is_err());
    Ok(())
}
