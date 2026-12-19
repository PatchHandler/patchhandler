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

/// Pin a manual refresh to one Git revision. Each component retains its own fallback.
pub fn refresh(
    folder: &std::path::Path,
    cache: &std::path::Path,
    platform: &str,
    ids: &[&str],
) -> Result<()> {
    use super::remote;
    let head = remote::get(remote::HEAD, 64)?;
    let get = |url: &str, n: usize| {
        if url == remote::HEAD {
            Ok(head.clone())
        } else {
            remote::get(url, n)
        }
    };
    let records = remote::batch(cache, platform, ids, get, || {
        Ok(std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs())
    });
    let windows = winget::refresh::sync(folder, cache, &super::PILOT, get);
    let mac = super::cask::refresh::sync(folder, cache, get);
    records?;
    windows?;
    mac?;
    Ok(())
}
