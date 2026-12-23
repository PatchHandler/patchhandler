//! Opt-in automatic updates. Off by default. The saved choice is the approval: each scheduled
//! check may update, silently and one at a time, only the apps listed here (or every app that
//! supports in-app updates when `all` is on). Every other install check still applies.
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, fs, io::Write, path::Path};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

const FILE: &str = "automatic-updates.json";
const MAX_APPS: usize = 256;
const MAX_BYTES: u64 = 32 * 1024;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    schema: u8,
    /// Every app that supports in-app updates on this platform.
    #[serde(default)]
    pub all: bool,
    #[serde(default)]
    pub apps: BTreeSet<String>,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            schema: 1,
            all: false,
            apps: BTreeSet::new(),
        }
    }
}

fn valid_id(id: &str) -> bool {
    (1..=128).contains(&id.len())
        && !id.starts_with('-')
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+'))
}

impl Policy {
    pub fn load(cache: &Path) -> Result<Self> {
        let path = cache.join(FILE);
        let meta = match path.symlink_metadata() {
            Ok(meta) => meta,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self::default());
            }
            Err(e) => return Err(e.into()),
        };
        if !meta.is_file() || meta.len() > MAX_BYTES {
            return Err("Automatic update settings are unreadable.".into());
        }
        let policy: Self = serde_json::from_slice(&fs::read(path)?)?;
        if policy.schema != 1
            || policy.apps.len() > MAX_APPS
            || !policy.apps.iter().all(|id| valid_id(id))
        {
            return Err("Automatic update settings are invalid.".into());
        }
        Ok(policy)
    }

    pub fn is_empty(&self) -> bool {
        !self.all && self.apps.is_empty()
    }

    /// `supported` is the platform's in-app update allowlist; nothing else is ever automatic.
    pub fn covers(&self, id: &str, supported: impl Fn(&str) -> bool) -> bool {
        supported(id) && (self.all || self.apps.iter().any(|app| app.eq_ignore_ascii_case(id)))
    }

    pub fn set_app(&mut self, id: &str, on: bool) -> Result<()> {
        if !valid_id(id) {
            return Err("Expected a package ID.".into());
        }
        if on {
            if self.apps.len() >= MAX_APPS {
                return Err("Too many automatic apps.".into());
            }
            self.apps.insert(id.to_owned());
        } else {
            self.apps.retain(|app| !app.eq_ignore_ascii_case(id));
        }
        Ok(())
    }

    pub fn save(&self, cache: &Path) -> Result<()> {
        fs::create_dir_all(cache)?;
        let bytes = serde_json::to_vec_pretty(self)?;
        let mut output = tempfile::NamedTempFile::new_in(cache)?;
        output.write_all(&bytes)?;
        output.as_file().sync_all()?;
        output.persist(cache.join(FILE))?;
        Ok(())
    }

    pub fn summary(&self) -> String {
        match (self.all, self.apps.is_empty()) {
            (false, true) => {
                "Automatic updates are off. Every update waits for your review.".into()
            }
            (true, _) => {
                "Automatic updates are on for every app that supports in-app updates.".into()
            }
            (false, false) => format!(
                "Automatic updates are on for: {}.",
                self.apps.iter().cloned().collect::<Vec<_>>().join(", ")
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn off_by_default_and_only_supported_apps_qualify() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut policy = Policy::load(dir.path())?;
        assert!(policy.is_empty());
        assert_eq!(policy, Policy::default());
        Policy::default().save(dir.path())?;
        assert_eq!(Policy::load(dir.path())?, Policy::default());
        let supported = |id: &str| id == "7zip.7zip" || id == "Git.Git";
        assert!(!policy.covers("7zip.7zip", supported));
        policy.set_app("7zip.7zip", true)?;
        policy.set_app("Python.Python.3.12", true)?;
        policy.save(dir.path())?;
        let policy = Policy::load(dir.path())?;
        assert!(policy.covers("7zip.7zip", supported));
        assert!(!policy.covers("Git.Git", supported));
        // Listed but outside the allowlist: never automatic.
        assert!(!policy.covers("Python.Python.3.12", supported));
        let all = Policy {
            all: true,
            ..policy
        };
        assert!(all.covers("Git.Git", supported));
        assert!(!all.covers("Other.App", supported));
        Ok(())
    }

    #[test]
    fn rejects_invalid_or_oversized_settings() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut policy = Policy::load(dir.path())?;
        for bad in ["", "-x", "a b", "a;b", &"a".repeat(129)] {
            assert!(policy.set_app(bad, true).is_err(), "{bad}");
        }
        policy.set_app("7zip.7zip", true)?;
        policy.set_app("7zip.7zip", false)?;
        assert!(policy.is_empty());
        let path = dir.path().join(FILE);
        for text in [
            r#"{"schema":2,"apps":[]}"#,
            r#"{"schema":1,"apps":["a b"]}"#,
            r#"{"schema":1,"apps":[],"extra":1}"#,
        ] {
            fs::write(&path, text)?;
            assert!(Policy::load(dir.path()).is_err(), "{text}");
        }
        fs::write(&path, vec![b' '; MAX_BYTES as usize + 1])?;
        assert!(Policy::load(dir.path()).is_err());
        Ok(())
    }
}
