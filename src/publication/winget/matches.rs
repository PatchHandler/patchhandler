//! Local evidence only. Preserve individual registry entries and never assign product IDs.
use super::{BTreeMap, Directory, Listing, Result};
use crate::inventory::Instance;

fn key(name: &str, publisher: &str) -> (String, String) {
    (name.to_ascii_lowercase(), publisher.to_ascii_lowercase())
}

fn candidates(packages: &[Listing], items: &[Instance]) -> BTreeMap<usize, Vec<(usize, usize)>> {
    let mut lookup = BTreeMap::new();
    for (i, p) in packages.iter().enumerate() {
        if !p.publisher.trim().is_empty() && !p.name.trim().is_empty() {
            lookup
                .entry(key(&p.name, &p.publisher))
                .and_modify(|v| *v = None)
                .or_insert(Some(i));
        }
    }
    let mut groups: BTreeMap<usize, Vec<_>> = BTreeMap::new();
    for (i, item) in items.iter().enumerate() {
        if item.id.is_some()
            || !matches!(item.source, "registry32" | "registry64")
            || item.version.as_deref().is_none_or(|v| v.trim().is_empty())
        {
            continue;
        }
        if let Some(publisher) = &item.publisher
            && let Some(&Some(p)) = lookup.get(&key(&item.name, publisher))
        {
            groups.entry(packages[p].shard).or_default().push((i, p));
        }
    }
    groups
}

impl Directory {
    /// Map inventory positions to possible listing positions, never update targets.
    pub fn local_matches(&self, items: &[Instance]) -> Result<BTreeMap<usize, usize>> {
        let mut result = BTreeMap::new();
        for (shard, group) in candidates(&self.packages, items) {
            let versions = self.part(shard)?;
            for (i, p) in group {
                if let Some(v) = &items[i].version
                    && versions[&self.packages[p].id].contains(v)
                {
                    result.insert(i, p);
                }
            }
        }
        Ok(result)
    }
}
