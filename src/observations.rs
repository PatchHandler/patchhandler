//! Opt-in local inventory observations. Never use them as evidence to execute an action.
use crate::{
    inventory::{Instance, Inventory},
    known_products,
    runtime::snapshot_version,
};
use ring::{
    hmac,
    rand::{SecureRandom, SystemRandom},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs,
    io::{Read, Write},
    path::Path,
};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const LIMIT: u64 = 2 * 1024 * 1024;
const FILE: &str = "observations.json";

#[derive(Serialize, Deserialize, Debug, PartialEq, Eq, Clone)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub product: String,
    pub scope: String,
    pub source: String,
    pub version: Option<String>,
}
impl Entry {
    pub fn confidence(&self) -> &'static str {
        if crate::runtime::family(&self.source).is_some() {
            "protected runtime"
        } else {
            "mapped registration"
        }
    }
    fn valid(&self) -> bool {
        matches!(self.scope.as_str(), "machine" | "user")
            && self
                .version
                .as_deref()
                .is_none_or(|v| snapshot_version(&self.source, v))
            && match self.source.as_str() {
                "registry64" | "registry32" | "Info.plist" => {
                    known_products().any(|p| p.0 == self.product)
                }
                source => crate::runtime::family(source) == Some(self.product.as_str()),
            }
    }
}
#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(deny_unknown_fields)]
pub struct Change {
    pub at: u64,
    pub before: Option<Entry>,
    pub after: Option<Entry>,
}
impl Change {
    pub fn description(&self) -> String {
        let label = |e: &Entry| {
            format!(
                "{} {} ({}, {})",
                e.product,
                e.version.as_deref().unwrap_or("unknown"),
                e.scope,
                e.source
            )
        };
        match (&self.before, &self.after) {
            (None, Some(e)) => format!("Newly observed {}", label(e)),
            (Some(e), None) => format!("No longer observed {}", label(e)),
            (Some(old), Some(new)) => format!("{} -> {}", label(old), label(new)),
            _ => "Invalid observation".into(),
        }
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Store {
    schema: u8,
    enabled: bool,
    salt: [u8; 32],
    baseline: Option<u64>,
    incomplete: Option<u64>,
    items: BTreeMap<String, Entry>,
    changes: Vec<Change>,
}
#[derive(Serialize)]
pub struct View {
    pub enabled: bool,
    pub baseline: Option<u64>,
    pub incomplete: Option<u64>,
    pub items: Vec<Entry>,
    pub changes: Vec<Change>,
}
impl Store {
    fn load(dir: &Path) -> Result<Self> {
        let path = dir.join(FILE);
        if !path.try_exists()? {
            return Ok(Self {
                schema: 1,
                enabled: false,
                salt: [0; 32],
                baseline: None,
                incomplete: None,
                items: BTreeMap::new(),
                changes: vec![],
            });
        }
        let mut buf = vec![];
        fs::File::open(path)?
            .take(LIMIT + 1)
            .read_to_end(&mut buf)?;
        if buf.len() as u64 > LIMIT {
            return Err("oversized observations".into());
        }
        let data: Self = serde_json::from_slice(&buf)?;
        if data.schema != 1
            || data.salt == [0; 32]
            || data.changes.len() > 200
            || data.items.len() > 4096
            || data.items.iter().any(|(k, v)| {
                k.len() != 64 || !k.bytes().all(|c| c.is_ascii_hexdigit()) || !v.valid()
            })
            || data
                .changes
                .iter()
                .any(|e| e.before == e.after || e.before.iter().chain(&e.after).any(|v| !v.valid()))
        {
            return Err("invalid observations".into());
        }
        Ok(data)
    }
    fn save(&self, dir: &Path) -> Result<()> {
        let bytes = serde_json::to_vec(self)?;
        if bytes.len() as u64 > LIMIT {
            return Err("oversized observations".into());
        }
        let mut temp = tempfile::NamedTempFile::new_in(dir)?;
        temp.write_all(&bytes)?;
        temp.as_file().sync_all()?;
        temp.persist(dir.join(FILE))?;
        Ok(())
    }
    fn key(&self, i: &Instance) -> String {
        let key = hmac::Key::new(hmac::HMAC_SHA256, &self.salt);
        let mut ctx = hmac::Context::with_key(&key);
        for s in [
            i.scope,
            i.source,
            &i.identity,
            i.location.as_deref().unwrap_or_default(),
        ] {
            ctx.update(&(s.len() as u64).to_le_bytes());
            ctx.update(s.as_bytes());
        }
        ctx.sign()
            .as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }
    fn capture(&mut self, inventory: &Inventory, at: u64) {
        let mut items = BTreeMap::new();
        if inventory.unreadable != 0 {
            self.incomplete = Some(at);
            return;
        }
        for i in &inventory.instances {
            let product = match i.id {
                Some(id) => id,
                None => match crate::runtime::family(i.source) {
                    Some(family) => family,
                    None => continue,
                },
            };
            let entry = Entry {
                product: product.into(),
                scope: i.scope.into(),
                source: i.source.into(),
                version: i.version.clone().filter(|v| snapshot_version(i.source, v)),
            };
            if !entry.valid() || items.len() >= 4096 || items.insert(self.key(i), entry).is_some() {
                self.incomplete = Some(at);
                return;
            }
        }
        if self.baseline.is_some() {
            for (key, old) in &self.items {
                let new = items.get(key);
                if Some(old) != new {
                    self.changes.push(Change {
                        at,
                        before: Some(old.clone()),
                        after: new.cloned(),
                    });
                }
            }
            for (key, new) in &items {
                if !self.items.contains_key(key) {
                    self.changes.push(Change {
                        at,
                        before: None,
                        after: Some(new.clone()),
                    });
                }
            }
            self.changes.drain(..self.changes.len().saturating_sub(200));
        }
        self.items = items;
        self.baseline = Some(at);
        self.incomplete = None;
    }
}

pub fn view(dir: &Path) -> Result<View> {
    let data = Store::load(dir)?;
    Ok(View {
        enabled: data.enabled,
        baseline: data.baseline,
        incomplete: data.incomplete,
        items: data.items.into_values().collect(),
        changes: data.changes,
    })
}
pub fn configure(dir: &Path, enabled: bool) -> Result<()> {
    let _guard = crate::schedule::guard(dir)?;
    let mut s = Store::load(dir)?;
    if s.enabled == enabled {
        return Ok(());
    }
    if s.salt == [0; 32] {
        SystemRandom::new()
            .fill(&mut s.salt)
            .map_err(|_| "random source unavailable")?;
    }
    s.enabled = enabled;
    s.save(dir)
}
// Called under the profile activity lock, only for persisted scans.
pub(crate) fn observe(dir: &Path, inventory: &Inventory, at: u64) -> Result<()> {
    let mut s = Store::load(dir)?;
    if s.enabled {
        s.capture(inventory, at);
        s.save(dir)?
    }
    Ok(())
}

#[test]
fn separate_instances_and_incomplete_scans() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let p = dir.path();
    let item = |v: &str| Instance {
        staged_version: None,
        name: "private name".into(),
        publisher: None,
        id: None,
        identity: format!("personal tag {v}"),
        version: Some(v.into()),
        source: "pep514-64",
        location: Some(format!("private path {v}")),
        scope: "user",
    };
    let mut inv = Inventory {
        instances: vec![item("3.11.2"), item("3.13.1")],
        unreadable: 0,
    };
    observe(p, &inv, 1)?;
    assert!(!p.join(FILE).exists());
    configure(p, true)?;
    observe(p, &inv, 2)?;
    assert_eq!(view(p)?.items.len(), 2);
    assert!(view(p)?.changes.is_empty());
    inv.instances.reverse();
    observe(p, &inv, 3)?;
    assert!(view(p)?.changes.is_empty());
    inv.instances[0].version = Some("3.13.2".into());
    observe(p, &inv, 4)?;
    assert_eq!(view(p)?.changes.len(), 1);
    inv.instances.pop();
    inv.unreadable = 1;
    observe(p, &inv, 5)?;
    let v = view(p)?;
    assert_eq!(v.incomplete, Some(5));
    assert_eq!(v.items.len(), 2);
    inv.unreadable = 0;
    observe(p, &inv, 6)?;
    let v = view(p)?;
    assert_eq!(v.changes.len(), 2);
    assert!(v.changes[1].after.is_none());
    let raw = fs::read_to_string(p.join(FILE))?;
    assert!(!raw.contains("private") && !raw.contains("personal"));
    assert!(!serde_json::to_string(&v)?.contains("salt"));
    configure(p, false)?;
    observe(p, &inv, 7)?;
    assert_eq!(view(p)?.baseline, Some(6));
    Ok(())
}

#[test]
fn java_is_never_recorded_as_python() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let p = dir.path();
    configure(p, true)?;
    let inv = Inventory {
        instances: ["a", "b"]
            .into_iter()
            .map(|root| Instance {
                staged_version: None,
                name: "Java".into(),
                publisher: None,
                id: None,
                identity: "JDK".into(),
                version: Some("21.0.12.1".into()),
                source: "java-release",
                location: Some(root.into()),
                scope: "machine",
            })
            .collect(),
        unreadable: 0,
    };
    observe(p, &inv, 10)?;
    let snapshot = view(p)?;
    assert_eq!(snapshot.items.len(), 2);
    assert!(
        snapshot
            .items
            .iter()
            .all(|item| item.product == "java" && item.confidence() == "protected runtime")
    );
    Ok(())
}
