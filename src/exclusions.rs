//! Local notification preferences. Advisory results are independent.
use crate::{known_products, numeric};
use serde::{Deserialize, Serialize};
use std::{fs, io::Write, path::Path};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Match {
    All,
    Major,
    Minor,
    Version,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub id: String,
    pub kind: Match,
    pub target: Option<String>,
}
/// Reviewed aliases share app policy. Other directory names are exact and platform-specific.
pub fn listing_id(platform: &str, token: &str) -> String {
    known_products()
        .find(|p| match platform {
            "windows" => p.1 == token,
            "macos" => p.2 == token,
            _ => false,
        })
        .map(|p| p.0.to_owned())
        .unwrap_or_else(|| format!("{platform}:{token}"))
}

/// A reviewed Mac product tracks the release independently of the receipt build.
pub fn mac_release(label: &str) -> Option<(&str, bool)> {
    match label.split_once(',') {
        None => Some((label, false)),
        Some((core, build))
            if !build.is_empty()
                && build.len() <= 48
                && build
                    .split('.')
                    .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit())) =>
        {
            Some((core, true))
        }
        _ => None,
    }
}

fn exact_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 128
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".,_+-".contains(&b))
}

impl Rule {
    pub fn new(id: &str, kind: &str, target: Option<&str>) -> Result<Self> {
        let kind = match kind {
            "all" => Match::All,
            "major" => Match::Major,
            "minor" => Match::Minor,
            "version" => Match::Version,
            _ => return Err("expected all, major, minor or version".into()),
        };
        let canonical = crate::portable::listing(id)
            .map(|(os, key)| listing_id(os, key))
            .unwrap_or_else(|| id.into());
        let target =
            if id.starts_with("macos:") && !canonical.contains(':') && kind == Match::Version {
                target.and_then(|label| mac_release(label).map(|(release, _)| release))
            } else {
                target
            };
        let rule = Self {
            id: canonical,
            kind,
            target: target.map(str::to_owned),
        };
        if !rule.valid() {
            return Err("invalid package or target version".into());
        }
        Ok(rule)
    }
    fn valid(&self) -> bool {
        if let Some((platform, key)) = crate::portable::listing(&self.id) {
            return listing_id(platform, key) == self.id
                && match self.kind {
                    Match::All => self.target.is_none(),
                    Match::Version => self.target.as_deref().is_some_and(exact_label),
                    _ => false,
                };
        }
        known_products().any(|p| p.0 == self.id)
            && match self.kind {
                Match::All => self.target.is_none(),
                _ => self.target.as_deref().and_then(numeric).is_some(),
            }
    }
    pub fn description(&self) -> String {
        let v = self.target.as_deref().unwrap_or_default();
        let parts = numeric(v).unwrap_or_default();
        match self.kind {
            Match::All => "All versions".into(),
            Match::Major => format!("{}.*", parts[0]),
            Match::Minor => format!("{}.{}.*", parts[0], parts[1]),
            Match::Version => format!("Version {v}"),
        }
    }
    pub fn equivalent(&self, other: &Self) -> bool {
        self.kind == other.kind
            && self.matches(&other.id, other.target.as_deref().unwrap_or_default())
    }
    fn matches(&self, id: &str, v: &str) -> bool {
        if self.id != id {
            return false;
        }
        if self.kind == Match::All {
            return true;
        }
        if self.id.contains(':') {
            return self.target.as_deref() == Some(v);
        }
        let (Some(target), Some(candidate)) =
            (self.target.as_deref().and_then(numeric), numeric(v))
        else {
            return false;
        };
        match self.kind {
            Match::All => true,
            Match::Major => target[0] == candidate[0],
            Match::Minor => target[..2] == candidate[..2],
            Match::Version => target == candidate,
        }
    }
}
#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    Cli,
    Desktop,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Change {
    pub event: u64,
    pub timestamp: u64,
    pub source: Source,
    pub removed: bool,
    pub rule: Rule,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    schema: u8,
    pub rules: Vec<Rule>,
    #[serde(default)]
    pub changes: Vec<Change>,
}
#[derive(Serialize)]
pub struct Explanation<'a> {
    pub id: &'a str,
    pub candidate: &'a str,
    pub excluded: bool,
    pub matching_rules: Vec<&'a Rule>,
    pub recent_matching_changes: Vec<&'a Change>,
}
impl Policy {
    pub fn load(dir: &Path) -> Result<Self> {
        let p = dir.join("exclusions.json");
        if !p.try_exists()? {
            return Ok(Self {
                schema: 2,
                rules: vec![],
                changes: vec![],
            });
        }
        if p.metadata()?.len() > 131072 {
            return Err("oversized exclusions".into());
        }
        let mut policy: Self = serde_json::from_slice(&fs::read(p)?)?;
        if policy.schema == 1 && policy.changes.is_empty() && policy.rules.len() <= 256 {
            policy.schema = 2;
            let mut unique: Vec<Rule> = vec![];
            for r in policy.rules {
                if !r.valid() {
                    return Err("invalid legacy exclusion".into());
                }
                if !unique.iter().any(|x| x.equivalent(&r)) {
                    unique.push(r)
                }
            }
            policy.rules = unique;
        }
        if policy.schema != 2
            || policy.rules.len() > 256
            || !policy.rules.iter().all(Rule::valid)
            || policy.changes.len() > 100
            || policy
                .changes
                .iter()
                .any(|c| c.event == 0 || !c.rule.valid())
            || policy.changes.windows(2).any(|w| w[0].event >= w[1].event)
            || policy
                .rules
                .iter()
                .enumerate()
                .any(|(i, r)| policy.rules[..i].iter().any(|x| x.equivalent(r)))
        {
            return Err("invalid exclusions".into());
        }
        Ok(policy)
    }
    /// Only active rules decide the outcome. Historical changes may be truncated.
    pub fn explain<'a>(&'a self, id: &'a str, candidate: &'a str) -> Result<Explanation<'a>> {
        if !(Rule {
            id: id.into(),
            kind: Match::Version,
            target: Some(candidate.into()),
        })
        .valid()
        {
            return Err("Invalid app or candidate version".into());
        }
        let matching_rules: Vec<_> = self
            .rules
            .iter()
            .filter(|r| r.matches(id, candidate))
            .collect();
        Ok(Explanation {
            id,
            candidate,
            excluded: !matching_rules.is_empty(),
            matching_rules,
            recent_matching_changes: self
                .changes
                .iter()
                .rev()
                .filter(|c| c.rule.matches(id, candidate))
                .collect(),
        })
    }
    pub fn excluded(&self, id: &str, candidate: &str) -> bool {
        self.rules.iter().any(|r| r.matches(id, candidate))
    }
    pub fn edit(dir: &Path, rule: Rule, remove: bool) -> Result<Self> {
        Self::change(dir, rule, remove, Source::Cli)
    }
    pub fn change(dir: &Path, rule: Rule, remove: bool, source: Source) -> Result<Self> {
        if !rule.valid() {
            return Err("invalid exclusion".into());
        }
        fs::create_dir_all(dir)?;
        let lock = fs::File::options()
            .write(true)
            .create(true)
            .truncate(false)
            .open(dir.join("exclusions.lock"))?;
        lock.try_lock().map_err(|_| "exclusion settings busy")?;
        let _guard = crate::ProfileLock(lock);
        let mut policy = Self::load(dir)?;
        let existing = policy.rules.iter().position(|r| r.equivalent(&rule));
        let changed = match (existing, remove) {
            (Some(i), true) => policy.rules.remove(i),
            (None, false) => {
                if policy.rules.len() >= 256 {
                    return Err("exclusion limit reached".into());
                }
                policy.rules.push(rule.clone());
                rule
            }
            _ => return Ok(policy),
        };
        let event = policy
            .changes
            .last()
            .map_or(0, |c| c.event)
            .checked_add(1)
            .ok_or("history counter exhausted")?;
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs();
        policy.changes.push(Change {
            event,
            timestamp,
            source,
            removed: remove,
            rule: changed,
        });
        if policy.changes.len() > 100 {
            policy.changes.remove(0);
        }

        let mut output = tempfile::NamedTempFile::new_in(dir)?;
        let bytes = serde_json::to_vec(&policy)?;
        if bytes.len() > 131072 {
            return Err("oversized exclusions".into());
        }
        output.write_all(&bytes)?;
        output.as_file().sync_all()?;
        output.persist(dir.join("exclusions.json"))?;
        Ok(policy)
    }
}
#[test]
fn boundaries() -> Result<()> {
    let id = "mozilla.firefox";
    for (kind, results) in [
        ("all", [true, true, true, true]),
        ("major", [true, true, true, false]),
        ("minor", [true, true, false, false]),
        ("version", [true, false, false, false]),
    ] {
        let r = Rule::new(id, kind, (kind != "all").then_some("162.0.1"))?;
        for (v, expected) in ["162.0.1.0", "162.0.2", "162.1", "163.0"]
            .into_iter()
            .zip(results)
        {
            assert_eq!(r.matches(id, v), expected);
            assert!(!r.matches("videolan.vlc", v))
        }
    }
    assert!(Rule::new(id, "major", Some("beta")).is_err());
    assert!(Rule::new("python", "all", None).is_err());
    Ok(())
}
#[test]
fn roundtrip() -> Result<()> {
    let dir = tempfile::tempdir()?;
    for remove in [false, false, true] {
        let policy = Policy::edit(
            dir.path(),
            Rule::new("mozilla.firefox", "all", None)?,
            remove,
        )?;
        assert_eq!(policy.rules.len(), usize::from(!remove));
    }
    fs::write(dir.path().join("exclusions.json"), "{}")?;
    assert!(Policy::load(dir.path()).is_err());
    Ok(())
}

#[test]
fn exact_listing_rules() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let id = "windows:Python.Python.3.11";
    let branch = Rule::new(id, "all", None)?;
    let build = Rule::new("macos:inkscape", "version", Some("1.2,34"))?;
    for rule in [branch.clone(), build.clone(), build.clone()] {
        Policy::edit(dir.path(), rule, false)?;
    }
    let p = Policy::load(dir.path())?;
    assert_eq!(p.changes.len(), 2);
    assert!(p.excluded(id, "3.11.5"));
    assert!(!p.excluded("windows:Python.Python.3.14", "3.14.0"));
    assert!(p.excluded("macos:inkscape", "1.2,34"));
    assert!(!p.excluded("macos:inkscape", "1.2,35"));
    assert_eq!(
        Rule::new("windows:Mozilla.Firefox", "all", None)?.id,
        "mozilla.firefox"
    );
    for kind in ["major", "minor"] {
        assert!(Rule::new(id, kind, Some("3.11")).is_err());
    }
    assert!(Rule::new("windows:../foo", "all", None).is_err());
    Policy::edit(dir.path(), branch, true)?;
    assert!(!Policy::load(dir.path())?.excluded(id, "3.11.5"));
    Ok(())
}

#[test]
fn migrate_and_preserve_effective_rules() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("exclusions.json");
    let old = r#"{"schema":1,"rules":[{"id":"mozilla.firefox","kind":"major","target":"162.0.1"},{"id":"mozilla.firefox","kind":"major","target":"162.1.0"}]}"#;
    fs::write(&path, old)?;
    let loaded = Policy::load(dir.path())?;
    assert_eq!(loaded.rules.len(), 1);
    assert!(loaded.excluded("mozilla.firefox", "162.9"));
    assert!(loaded.changes.is_empty());
    assert_eq!(fs::read_to_string(&path)?, old);
    let rule = Rule::new("mozilla.firefox", "major", Some("162.8"))?;
    let changed = Policy::change(dir.path(), rule.clone(), true, Source::Desktop)?;
    assert!(changed.rules.is_empty());
    assert_eq!(changed.changes[0].source, Source::Desktop);
    assert_eq!(changed.changes[0].rule.description(), "162.*");
    assert!(changed.changes[0].removed);
    Policy::edit(dir.path(), rule.clone(), true)?;
    Policy::edit(dir.path(), rule, false)?;
    let saved = Policy::load(dir.path())?;
    assert_eq!(saved.changes.len(), 2);
    assert_eq!(saved.changes[1].event, 2);
    assert_eq!(saved.changes[1].source, Source::Cli);
    assert!(!saved.changes[1].removed);
    Ok(())
}

#[test]
fn retention_and_invalid_history() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("exclusions.json");
    let rule = Rule::new("videolan.vlc", "all", None)?;
    let mut p = Policy::load(dir.path())?;
    for event in 1..=100 {
        p.changes.push(Change {
            event,
            timestamp: event,
            source: Source::Cli,
            removed: event % 2 == 0,
            rule: rule.clone(),
        });
    }
    fs::write(&path, serde_json::to_vec(&p)?)?;
    let mut changed = Policy::edit(dir.path(), rule.clone(), false)?;
    assert_eq!(changed.changes.len(), 100);
    assert_eq!(changed.changes[0].event, 2);
    assert_eq!(changed.changes.last().unwrap().event, 101);
    changed.changes[1].event = 2;
    let invalid = serde_json::to_vec(&changed)?;
    fs::write(&path, &invalid)?;
    assert!(Policy::edit(dir.path(), rule, true).is_err());
    assert_eq!(fs::read(&path)?, invalid);
    Ok(())
}
