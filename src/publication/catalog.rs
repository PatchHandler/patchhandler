//! PatchHandler identity is independent of install eligibility.
//! Only reviewed aliases can connect two different distribution systems.
use super::{Result, winget};
use std::collections::BTreeMap;

#[derive(Clone, Copy)]
pub enum Source {
    WinGet,
    Homebrew,
}
impl Source {
    pub fn identity(self, alias: &str) -> String {
        if let Some(p) = crate::known_products().find(|p| match self {
            Self::WinGet => p.1 == alias,
            Self::Homebrew => p.2 == alias,
        }) {
            return p.0.to_owned();
        }
        let namespace = match self {
            Self::WinGet => "windows",
            Self::Homebrew => "macos",
        };
        format!("{namespace}:{}", alias.to_lowercase())
    }
}

/// Display order only. Callers supply a lowercase query and use stable sorting.
pub fn search_rank(query: &str, id: &str, name: &str) -> (u8, std::cmp::Reverse<[u32; 2]>) {
    use std::cmp::Reverse;
    let plain = |tier| (tier, Reverse([0, 0]));
    if query.is_empty() {
        return plain(0);
    }
    let name = name.to_lowercase();
    let key = id.to_lowercase();
    if key == query || name == query {
        return plain(0);
    }
    if name.split_whitespace().next_back() == Some(query) {
        return plain(2);
    }
    if name.starts_with(query) || key.starts_with(query) {
        if query.starts_with("python")
            && let Some(branch) = id.strip_prefix("Python.Python.")
        {
            let version = if branch == "2" {
                Some([2, 0, 0, 0])
            } else {
                crate::numeric(branch).filter(|_| branch.split('.').count() == 2)
            };
            if let Some([major, minor, ..]) = version {
                return (1, Reverse([major, minor]));
            }
        }
        return plain(3);
    }
    if name.contains(query) || key.contains(query) {
        plain(4)
    } else {
        plain(5)
    }
}

fn result_rank(query: &str, row: &serde_json::Value) -> (u8, std::cmp::Reverse<[u32; 2]>) {
    let name = row["name"].as_str().unwrap_or_default();
    let mut rank = search_rank(query, row["id"].as_str().unwrap_or_default(), name);
    if let Some(listings) = row["listings"].as_array() {
        for item in listings {
            if let Some(alias) = item["id"].as_str() {
                rank = rank.min(search_rank(query, alias, name));
            }
        }
    }
    rank
}

/// Keep reviewed identities distinct from directory-only matches.
#[derive(serde::Serialize)]
pub struct Search {
    pub matches: Vec<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub winget_listings: Option<Vec<serde_json::Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub homebrew_listings: Option<Vec<serde_json::Value>>,
}

impl Search {
    pub fn combined(self, query: &str) -> Vec<serde_json::Value> {
        let term = query.trim().to_lowercase();
        let mut rows = self.matches;
        rows.extend(self.homebrew_listings.unwrap_or_default());
        rows.extend(self.winget_listings.unwrap_or_default());
        if !term.is_empty() {
            rows.sort_by_cached_key(|r| result_rank(&term, r));
        }
        rows
    }
}

pub fn search(
    folder: &std::path::Path,
    cache: &std::path::Path,
    products: &[crate::Product],
    query: &str,
    limit: usize,
) -> Search {
    use serde_json::json;
    let windows = winget::Directory::current(folder, cache).ok();
    let mac = super::cask::Directory::current(folder, cache).ok();
    let query = query.trim().to_lowercase();
    let mut matches = Vec::new();
    for &(id, win, token, name) in products {
        let package = windows
            .as_ref()
            .and_then(|d| d.packages.iter().find(|p| p.id == win));
        let cask = mac.as_ref().and_then(|d| d.casks.get(token));
        let contains = |v: &str| v.to_lowercase().contains(&query);
        if ![id, win, token, name].into_iter().any(contains)
            && !package.is_some_and(|p| contains(&p.name) || contains(&p.publisher))
            && !cask.is_some_and(|(label, _)| contains(label))
        {
            continue;
        }
        let mut listings = Vec::new();
        if let Some(p) = package {
            listings.push(
                json!({"platform":"windows","id":p.id,"publisher":p.publisher,"versions":p.count}),
            );
        }
        if cask.is_some() {
            listings.push(json!({"platform":"macos","id":token}));
        }
        matches.push(json!({"id":id,"name":name,"listings":listings}));
    }
    matches.sort_by_cached_key(|r| result_rank(&query, r));
    // Reserve room for every possible reviewed alias before removing duplicates.
    let fetch = limit.saturating_add(products.len());
    let winget_listings = windows.map(|d| {
        d.search(&query, fetch)
            .into_iter()
            .filter(|row| !products.iter().any(|p| row["id"] == p.1))
            .take(limit)
            .collect()
    });
    let homebrew_listings = mac.map(|d| {
        d.search(&query, fetch)
            .into_iter()
            .filter(|row| !products.iter().any(|p| row["id"] == p.2))
            .take(limit)
            .collect()
    });
    Search {
        matches,
        winget_listings,
        homebrew_listings,
    }
}

impl winget::Directory {
    /// Verify and decode every history shard once before bulk import.
    pub fn histories(&self) -> Result<BTreeMap<String, Vec<String>>> {
        let mut all = BTreeMap::new();
        for shard in 0..64 {
            for (id, versions) in self.part(shard)? {
                if all.insert(id, versions).is_some() {
                    return Err("duplicate Windows package".into());
                }
            }
        }
        if all.len() != self.packages.len()
            || all.values().map(Vec::len).sum::<usize>() != self.version_count()
        {
            return Err("incomplete Windows histories".into());
        }
        Ok(all)
    }
}
#[test]
fn aliases_are_explicit() {
    for (id, w, m, _) in crate::known_products() {
        assert_eq!(Source::WinGet.identity(w), id);
        assert_eq!(Source::Homebrew.identity(m), id);
    }
    assert_ne!(
        Source::WinGet.identity("Example"),
        Source::Homebrew.identity("example")
    );
    assert_ne!(
        Source::WinGet.identity("Python.Python.3.12"),
        Source::WinGet.identity("Python.Python.3.13")
    );
    assert_ne!(
        Source::WinGet.identity("Mozilla.Firefox.ESR"),
        Source::Homebrew.identity("firefox")
    );
}

/// Scheduled refreshes never fetch the other platform's directory.
pub(crate) fn refresh_background(
    folder: &std::path::Path,
    cache: &std::path::Path,
    ids: &[&str],
    packages: bool,
) -> Result<()> {
    background_with(
        folder,
        cache,
        std::env::consts::OS,
        ids,
        packages,
        super::remote::get,
        || {
            Ok(std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_secs())
        },
    )
}

fn background_with(
    folder: &std::path::Path,
    cache: &std::path::Path,
    platform: &str,
    ids: &[&str],
    packages: bool,
    fetch: impl Fn(&str, usize) -> Result<Vec<u8>>,
    clock: impl Fn() -> Result<u64>,
) -> Result<()> {
    use super::remote;
    if ids.is_empty() && !packages {
        return Ok(());
    }
    let head = fetch(remote::HEAD, 64)?;
    let get = |url: &str, n: usize| {
        if url == remote::HEAD {
            Ok(head.clone())
        } else {
            fetch(url, n)
        }
    };
    remote::batch_inner(cache, platform, ids, true, Some(folder), get, clock)?;
    if packages {
        match platform {
            "windows" => {
                winget::refresh::sync(folder, cache, &super::PILOT, get)?;
            }
            "macos" => {
                super::cask::refresh::sync(folder, cache, get)?;
            }
            _ => return Err("Unsupported package directory".into()),
        }
    }
    Ok(())
}

#[test]
fn scheduled_refresh_pins_requested_platform_and_reuses_verified_bytes() -> Result<()> {
    use std::{cell::RefCell, fs, path::Path};
    let folder = Path::new("catalog");
    let manifest: super::Manifest =
        serde_json::from_slice(&fs::read(folder.join("publication.json"))?)?;
    let sha = "b".repeat(40);
    let prefix = format!("https://raw.githubusercontent.com/PatchHandler/patchhandler/{sha}/");
    for (platform, sig) in [
        ("windows", "winget/index.sig"),
        ("macos", "cask/directory.sig"),
    ] {
        for mapped in [false, true] {
            for enabled in [false, true] {
                let tmp = tempfile::tempdir()?;
                let paths = RefCell::new(Vec::new());
                let ids: &[&str] = if mapped { &["mozilla.firefox"] } else { &[] };
                background_with(
                    folder,
                    tmp.path(),
                    platform,
                    ids,
                    enabled,
                    |url, _| {
                        if url == super::remote::HEAD {
                            paths.borrow_mut().push("head".to_owned());
                            return Ok(sha.as_bytes().to_vec());
                        }
                        let path = url.strip_prefix(&prefix).unwrap();
                        paths.borrow_mut().push(path.to_owned());
                        Ok(fs::read(path)?)
                    },
                    || Ok(manifest.issued),
                )?;
                let mut expected = Vec::new();
                if mapped || enabled {
                    expected.push("head");
                }
                if mapped {
                    expected.extend(["catalog/publication.json", "catalog/publication.sig"]);
                }
                if enabled {
                    expected.push(sig);
                }
                assert_eq!(paths.into_inner(), expected);
            }
        }
        let tmp = tempfile::tempdir()?;
        assert!(
            background_with(
                folder,
                tmp.path(),
                platform,
                &[],
                true,
                |url, _| {
                    if url == super::remote::HEAD {
                        return Ok(sha.as_bytes().to_vec());
                    }
                    if url.ends_with(sig) {
                        return Ok(vec![0; 64]);
                    }
                    Ok(fs::read(url.strip_prefix(&prefix).unwrap())?)
                },
                || Ok(manifest.issued)
            )
            .is_err()
        );
    }
    Ok(())
}

/// Pin a manual refresh to one Git revision. Each component retains its own fallback.
pub fn refresh(
    folder: &std::path::Path,
    cache: &std::path::Path,
    platform: &str,
    ids: &[&str],
) -> Result<()> {
    refresh_status(folder, cache, platform, ids).map_err(Into::into)
}

/// Report only fixed messages. Transport errors may contain private paths.
pub fn refresh_status(
    folder: &std::path::Path,
    cache: &std::path::Path,
    platform: &str,
    ids: &[&str],
) -> std::result::Result<(), &'static str> {
    refresh_with(folder, cache, platform, ids, super::remote::get, || {
        Ok(std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs())
    })
}

fn refresh_with(
    folder: &std::path::Path,
    cache: &std::path::Path,
    platform: &str,
    ids: &[&str],
    fetch: impl Fn(&str, usize) -> Result<Vec<u8>>,
    clock: impl Fn() -> Result<u64>,
) -> std::result::Result<(), &'static str> {
    use super::remote;
    const OFFLINE: &str = "Could not refresh. Using saved data.";
    let head = fetch(remote::HEAD, 64).map_err(|_| OFFLINE)?;
    let get = |url: &str, n: usize| {
        if url == remote::HEAD {
            Ok(head.clone())
        } else {
            fetch(url, n)
        }
    };
    let records = remote::selected(folder, cache, platform, ids, get, clock);
    let windows = winget::refresh::sync(folder, cache, &super::PILOT, get);
    let mac = super::cask::refresh::sync(folder, cache, get);
    match (records.is_ok(), windows.is_ok(), mac.is_ok()) {
        (true, true, true) => Ok(()),
        (true, false, true) => Err("Windows listings could not refresh."),
        (true, true, false) => Err("Mac listings could not refresh."),
        (true, false, false) => Err("Windows and Mac listings could not refresh."),
        (false, true, true) => Err("App versions and advisories could not refresh."),
        (false, true, false) => Err("App versions, advisories and Mac listings could not refresh."),
        (false, false, true) => {
            Err("App versions, advisories and Windows listings could not refresh.")
        }
        (false, false, false) => Err(OFFLINE),
    }
}

#[test]
fn manual_refresh_isolates_directory_failures() -> Result<()> {
    use super::remote;
    use std::{cell::Cell, fs, path::Path};
    let folder = Path::new("catalog");
    let manifest: super::Manifest =
        serde_json::from_slice(&fs::read(folder.join("publication.json"))?)?;
    for (os, failed, expected) in [
        ("windows", "cask/", "Mac listings"),
        ("macos", "winget/", "Windows listings"),
    ] {
        let tmp = tempfile::tempdir()?;
        let head = Cell::new(0);
        let sha = "b".repeat(40);
        let prefix = format!("https://raw.githubusercontent.com/PatchHandler/patchhandler/{sha}/");
        let result = refresh_with(
            folder,
            tmp.path(),
            os,
            &["mozilla.firefox"],
            |url, _| {
                if url == remote::HEAD {
                    head.set(head.get() + 1);
                    return Ok(sha.as_bytes().to_vec());
                }
                let path = url.strip_prefix(&prefix).unwrap();
                if path.starts_with(failed) {
                    return Err("private error".into());
                }
                assert!(
                    matches!(
                        path,
                        "catalog/publication.json"
                            | "catalog/publication.sig"
                            | "winget/index.sig"
                            | "cask/directory.sig"
                    ),
                    "{path}"
                );
                Ok(fs::read(path)?)
            },
            || Ok(manifest.issued),
        );
        assert_eq!(
            result.unwrap_err(),
            format!("{expected} could not refresh.")
        );
        assert_eq!(head.get(), 1);
        // Remove the bundled fallback from the lookup to prove the refreshed
        // product and its advisory feed survived the separate directory error.
        let missing = tmp.path().join("no-bundle");
        let (_, cached, feed) =
            super::lookup(&missing, tmp.path(), os, "mozilla.firefox", manifest.issued)?;
        assert!(cached && feed.is_some());
    }
    Ok(())
}
