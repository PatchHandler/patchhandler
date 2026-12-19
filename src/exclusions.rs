//! Local notification preferences. Advisory results are independent.
use crate::{PRODUCTS, numeric};
use serde::{Deserialize, Serialize};
use std::{fs, io::Write, path::Path};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Match {
    All,
    Major,
    Minor,
    Version,
}
#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub id: String,
    pub kind: Match,
    pub target: Option<String>,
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
        let rule = Self {
            id: id.into(),
            kind,
            target: target.map(str::to_owned),
        };
        if !rule.valid() {
            return Err("invalid package or target version".into());
        }
        Ok(rule)
    }
    fn valid(&self) -> bool {
        PRODUCTS.iter().any(|p| p.0 == self.id)
            && match self.kind {
                Match::All => self.target.is_none(),
                _ => self.target.as_deref().and_then(numeric).is_some(),
            }
    }
    fn matches(&self, id: &str, v: &str) -> bool {
        if self.id != id {
            return false;
        }
        if self.kind == Match::All {
            return true;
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
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    schema: u8,
    pub rules: Vec<Rule>,
}
impl Policy {
    pub fn load(dir: &Path) -> Result<Self> {
        let p = dir.join("exclusions.json");
        if !p.try_exists()? {
            return Ok(Self {
                schema: 1,
                rules: vec![],
            });
        }
        if p.metadata()?.len() > 65536 {
            return Err("oversized exclusions".into());
        }
        let policy: Self = serde_json::from_slice(&fs::read(p)?)?;
        if policy.schema != 1 || policy.rules.len() > 256 || !policy.rules.iter().all(Rule::valid) {
            return Err("invalid exclusions".into());
        }
        Ok(policy)
    }
    pub fn excluded(&self, id: &str, candidate: &str) -> bool {
        self.rules.iter().any(|r| r.matches(id, candidate))
    }
    pub fn edit(dir: &Path, rule: Rule, remove: bool) -> Result<Self> {
        if !rule.valid() {
            return Err("invalid exclusion".into());
        }
        fs::create_dir_all(dir)?;
        let lock = fs::File::options()
            .write(true)
            .create(true)
            .truncate(false)
            .open(dir.join("exclusions.lock"))?;
        lock.lock()?;
        let mut policy = Self::load(dir)?;
        if remove {
            policy.rules.retain(|r| r != &rule)
        } else if !policy.rules.contains(&rule) {
            if policy.rules.len() >= 256 {
                return Err("exclusion limit reached".into());
            }
            policy.rules.push(rule)
        }
        let mut output = tempfile::NamedTempFile::new_in(dir)?;
        output.write_all(&serde_json::to_vec_pretty(&policy)?)?;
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
