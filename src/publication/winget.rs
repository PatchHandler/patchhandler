//! Read-only WinGet metadata. These IDs never enter an approval or execution plan.
use super::{PILOT, Result, hash, read};
use ring::{
    digest::{SHA256, digest},
    signature::{ED25519, UnparsedPublicKey},
};
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};
mod matches;
pub(super) mod refresh;
pub mod results;
const DOMAIN: &[u8] = b"PatchHandler WinGet directory v1\n";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Index {
    schema: u8,
    source: String,
    commit: String,
    packages: usize,
    versions: usize,
    named: usize,
    files: BTreeMap<String, String>,
}
pub struct Listing {
    pub id: String,
    pub name: String,
    pub publisher: String,
    pub count: usize,
    shard: usize,
}
pub struct Directory {
    root: PathBuf,
    index: Index,
    pub packages: Vec<Listing>,
}
fn safe(s: &str, max: usize) -> bool {
    !s.is_empty()
        && s.len() <= max
        && s.trim() == s
        && !s
            .chars()
            .any(|c| c.is_control() || matches!(c,'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}'))
}
fn shard(id: &str) -> usize {
    digest(&SHA256, id.as_bytes()).as_ref()[0] as usize % 64
}
fn member(root: &Path, index: &Index, key: &str, limit: u64) -> Result<Vec<u8>> {
    let bytes = read(&root.join(key), limit)?;
    if index.files.get(key) != Some(&hash(&bytes)) {
        return Err("WinGet directory digest mismatch".into());
    }
    Ok(bytes)
}
impl Directory {
    pub fn summary(&self) -> serde_json::Value {
        serde_json::json!({"packages":self.packages.len(),"versions":self.version_count(),"commit":self.revision()})
    }
    pub fn search(&self, query: &str, limit: usize) -> Vec<serde_json::Value> {
        let needle = query.to_lowercase();
        let mut matches = self
            .packages
            .iter()
            .filter(|p| {
                [&p.id, &p.name, &p.publisher]
                    .iter()
                    .any(|v| v.to_lowercase().contains(&needle))
            })
            .collect::<Vec<_>>();
        matches.sort_by_key(|p| {
            !(p.id.eq_ignore_ascii_case(query) || p.name.eq_ignore_ascii_case(query))
        });
        matches.into_iter().take(limit).map(|p|serde_json::json!({"id":p.id,"name":p.name,"publisher":p.publisher,"versions":p.count,"source":"winget","platform":"windows","listing_only":true})).collect()
    }
    pub fn open(catalog: &Path) -> Result<Self> {
        let root = catalog.with_file_name("winget");
        let sig = read(&root.join("index.sig"), 64)?;
        Self::verified(root, &sig, &PILOT)
    }
    fn verified(root: PathBuf, sig: &[u8], key: &[u8]) -> Result<Self> {
        let bytes = read(&root.join("index.json"), 16384)?;
        UnparsedPublicKey::new(&ED25519, key)
            .verify(&[DOMAIN, &bytes].concat(), sig)
            .map_err(|_| "untrusted WinGet directory")?;
        Self::parse(root, &bytes)
    }
    fn parse(root: PathBuf, bytes: &[u8]) -> Result<Self> {
        let index: Index = serde_json::from_slice(bytes)?;
        if index.schema != 1
            || index.source != "microsoft/winget-pkgs"
            || index.commit.len() != 40
            || !index.commit.bytes().all(|b| b.is_ascii_hexdigit())
            || !(1..=100_000).contains(&index.packages)
            || index.named > index.packages
            || index.files.len() != 66
            || !(0..64).all(|i| index.files.contains_key(&format!("versions-{i:02}.json")))
        {
            return Err("invalid WinGet index".into());
        }
        member(&root, &index, "LICENSE.txt", 8192)?;
        let rows: Vec<(String, String, String, usize, usize)> =
            serde_json::from_slice(&member(&root, &index, "packages.json", 8 * 1024 * 1024)?)?;
        let mut ids = BTreeSet::new();
        let mut packages = Vec::with_capacity(rows.len());
        let mut total = 0usize;
        for (id, name, publisher, count, part) in rows {
            if !safe(&id, 160)
                || id.contains(['/', '\\'])
                || !safe(&name, 200)
                || (!publisher.is_empty() && !safe(&publisher, 200))
                || !(1..=10000).contains(&count)
                || shard(&id) != part
                || !ids.insert(id.to_lowercase())
            {
                return Err("invalid WinGet listing".into());
            }
            total += count;
            packages.push(Listing {
                id,
                name,
                publisher,
                count,
                shard: part,
            });
        }
        if packages.len() != index.packages || total != index.versions {
            return Err("WinGet totals mismatch".into());
        }
        Ok(Self {
            root,
            index,
            packages,
        })
    }
    pub fn revision(&self) -> &str {
        &self.index.commit
    }
    pub fn version_count(&self) -> usize {
        self.index.versions
    }
    pub(super) fn part(&self, part: usize) -> Result<BTreeMap<String, Vec<String>>> {
        let bytes = member(
            &self.root,
            &self.index,
            &format!("versions-{part:02}.json"),
            1024 * 1024,
        )?;
        let rows: Vec<(String, Vec<String>)> = serde_json::from_slice(&bytes)?;
        let mut versions = BTreeMap::new();
        for (id, list) in rows {
            if shard(&id) != part
                || list
                    .iter()
                    .any(|v| !safe(v, 128) || v.contains(['/', '\\']))
                || list.windows(2).any(|v| v[0] >= v[1])
                || versions.insert(id, list).is_some()
            {
                return Err("invalid WinGet versions".into());
            }
        }
        let mut count = 0;
        for p in self.packages.iter().filter(|p| p.shard == part) {
            if versions.get(&p.id).map(Vec::len) != Some(p.count) {
                return Err("WinGet version count mismatch".into());
            }
            count += 1;
        }
        if count != versions.len() {
            return Err("unlisted WinGet package".into());
        }
        Ok(versions)
    }
    pub fn versions(&self, id: &str) -> Result<Vec<String>> {
        let p = self
            .packages
            .iter()
            .find(|p| p.id.eq_ignore_ascii_case(id))
            .ok_or("unknown WinGet package")?;
        self.part(p.shard)?
            .remove(&p.id)
            .ok_or_else(|| "missing WinGet versions".into())
    }
    pub fn verify_all(&self) -> Result<()> {
        for i in 0..64 {
            self.part(i)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use std::fs;
    #[test]
    fn winget_directory_rejects_tampering() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        let id = "Python.Python.3.12";
        let n = shard(id);
        let mut files = BTreeMap::new();
        let mut put = |name: &str, bytes: Vec<u8>| -> Result<()> {
            fs::write(root.join(name), &bytes)?;
            files.insert(name.to_string(), hash(&bytes));
            Ok(())
        };
        put("LICENSE.txt", b"test".to_vec())?;
        put(
            "packages.json",
            serde_json::to_vec(&[(id, "Python 3.12", "PSF", 2, n)])?,
        )?;
        for i in 0..64 {
            put(
                &format!("versions-{i:02}.json"),
                if i == n {
                    serde_json::to_vec(&[(id, ["3.12.0", "3.12.1"])])?
                } else {
                    b"[]".to_vec()
                },
            )?;
        }
        let manifest = serde_json::to_vec(
            &serde_json::json!({"schema":1,"source":"microsoft/winget-pkgs","commit":"a".repeat(40),"named":1,"packages":1,"versions":2,"files":files}),
        )?;
        fs::write(root.join("index.json"), &manifest)?;
        let key = Ed25519KeyPair::from_seed_unchecked(&[1; 32]).unwrap();
        let sig = key.sign(&[DOMAIN, &manifest].concat());
        let load = || Directory::verified(root.to_owned(), sig.as_ref(), key.public_key().as_ref());
        assert!(Directory::verified(root.to_owned(), sig.as_ref(), &PILOT).is_err());
        let d = load()?;
        d.verify_all()?;
        assert_eq!(d.histories()?[id], d.versions(id)?);
        assert_eq!(d.search("python 3.12", 1)[0]["listing_only"], true);
        assert_eq!(d.versions(id)?, ["3.12.0", "3.12.1"]);
        assert!(d.versions("Python.Python.3.11").is_err());
        let item = |version: &str| crate::inventory::Instance {
            name: "python 3.12".into(),
            publisher: Some("PSF".into()),
            version: Some(version.into()),
            staged_version: None,
            id: None,
            scope: "user",
            source: "registry64",
            identity: "fixture".into(),
            location: None,
        };
        let mut items = [
            item("3.12.0"),
            item("3.12.1"),
            item("3.11.0"),
            item("3.12.0"),
            item("3.12.0"),
            item("3.12.0"),
        ];
        items[3].publisher = Some("other".into());
        items[4].source = "Info.plist";
        items[5].id = Some("reviewed");
        assert_eq!(d.local_matches(&items)?, BTreeMap::from([(0, 0), (1, 0)]));
        let mut ambiguous = load()?;
        ambiguous.packages.push(Listing {
            id: "Other.Python".into(),
            name: "Python 3.12".into(),
            publisher: "PSF".into(),
            count: 2,
            shard: n,
        });
        assert!(ambiguous.local_matches(&items)?.is_empty());
        fs::write(root.join(format!("versions-{n:02}.json")), b"[]")?;
        assert!(d.versions(id).is_err());
        assert!(d.histories().is_err());
        assert!(d.local_matches(&items).is_err());
        fs::write(root.join("packages.json"), b"[]")?;
        assert!(load().is_err());
        Ok(())
    }
    #[test]
    #[ignore = "operator pre-signing structural check against a private draft"]
    fn winget_draft_shape() -> Result<()> {
        let root = PathBuf::from(std::env::var_os("PATCHHANDLER_WINGET_DRAFT").unwrap());
        let bytes = read(&root.join("index.json"), 16384)?;
        let d = Directory::parse(root, &bytes)?;
        d.verify_all()?;
        println!(
            "{} packages | {} versions | {}",
            d.packages.len(),
            d.version_count(),
            d.revision()
        );
        Ok(())
    }
}

#[cfg(windows)]
pub mod handoff;

#[cfg(any(windows, test))]
pub mod updates;
