use crate::download::Limits;
use serde::{Deserialize, Serialize};
use std::{
    fs::File,
    io::{self, Read, Write},
    path::Path,
};

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Preferences {
    schema: u8,
    pub light: bool,
    pub workers: usize,
    pub rate_mib: u8,
    #[serde(default)]
    pub update_alerts: bool,
    #[serde(default)]
    pub security_alerts: bool,
    #[serde(default)]
    pub quiet_nights: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub plugged_in_only: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unmetered_only: bool,
}

impl Default for Preferences {
    fn default() -> Self {
        Self {
            schema: 1,
            light: false,
            workers: 2,
            rate_mib: 0,
            update_alerts: false,
            security_alerts: false,
            quiet_nights: false,
            plugged_in_only: false,
            unmetered_only: false,
        }
    }
}

#[derive(Clone, Copy)]
pub enum Change {
    UpdateAlerts,
    SecurityAlerts,
    QuietNights,
    PluggedInOnly,
    UnmeteredOnly,
    Theme,
    Workers,
    Speed,
}

impl Preferences {
    pub fn load(dir: &Path) -> io::Result<Self> {
        let path = dir.join("preferences.json");
        if !path.try_exists()? {
            return Ok(Self::default());
        }
        if !path.symlink_metadata()?.is_file() {
            return Err(io::Error::other("invalid preferences file"));
        }
        let mut bytes = Vec::new();
        File::open(path)?.take(1025).read_to_end(&mut bytes)?;
        if bytes.len() > 1024 {
            return Err(io::Error::other("preferences too large"));
        }
        let value: Self = serde_json::from_slice(&bytes)?;
        if value.schema != 1
            || !matches!(value.workers, 1 | 2 | 4)
            || !matches!(value.rate_mib, 0 | 1 | 5 | 10)
        {
            return Err(io::Error::other("unsupported preferences"));
        }
        Ok(value)
    }

    pub fn limits(self) -> Limits {
        Limits {
            workers: self.workers,
            bytes_per_second: u64::from(self.rate_mib) * 1048576,
        }
    }

    pub fn changed(mut self, change: Change) -> Self {
        match change {
            Change::UpdateAlerts => self.update_alerts = !self.update_alerts,
            Change::SecurityAlerts => self.security_alerts = !self.security_alerts,
            Change::UnmeteredOnly => self.unmetered_only = !self.unmetered_only,
            Change::PluggedInOnly => self.plugged_in_only = !self.plugged_in_only,
            Change::QuietNights => self.quiet_nights = !self.quiet_nights,
            Change::Theme => self.light = !self.light,
            Change::Workers => {
                self.workers = match self.workers {
                    1 => 2,
                    2 => 4,
                    _ => 1,
                }
            }
            Change::Speed => {
                self.rate_mib = match self.rate_mib {
                    0 => 1,
                    1 => 5,
                    5 => 10,
                    _ => 0,
                }
            }
        }
        self
    }

    pub fn update(dir: &Path, change: Change) -> io::Result<Self> {
        std::fs::create_dir_all(dir)?;
        let lock = File::options()
            .create(true)
            .truncate(false)
            .write(true)
            .open(dir.join("preferences.lock"))?;
        lock.try_lock()
            .map_err(|_| io::Error::other("preferences busy"))?;
        let _guard = crate::ProfileLock(lock);
        let next = Self::load(dir)?.changed(change);
        let mut file = tempfile::NamedTempFile::new_in(dir)?;
        file.write_all(&serde_json::to_vec(&next)?)?;
        file.as_file().sync_all()?;
        file.persist(dir.join("preferences.json"))?;
        Ok(next)
    }
}

#[test]
fn preferences_survive_restart_and_preserve_unrelated_changes() -> io::Result<()> {
    let temp = tempfile::tempdir()?;
    let dir = temp.path();
    assert_eq!(Preferences::load(dir)?, Preferences::default());
    assert!(!dir.join("preferences.json").exists());
    Preferences::update(dir, Change::Theme)?;
    Preferences::update(dir, Change::Workers)?;
    for expected in [1, 5, 10, 0] {
        Preferences::update(dir, Change::Speed)?;
        let prefs = Preferences::load(dir)?;
        assert!(prefs.light);
        assert_eq!(prefs.limits().workers, 4);
        assert_eq!(prefs.limits().bytes_per_second, expected * 1048576);
    }
    let lock = File::open(dir.join("preferences.lock"))?;
    lock.lock()?;
    assert!(Preferences::update(dir, Change::Theme).is_err());
    assert!(Preferences::load(dir)?.light);
    Ok(())
}

#[test]
fn unsupported_preferences_are_preserved() -> io::Result<()> {
    let temp = tempfile::tempdir()?;
    let path = temp.path().join("preferences.json");
    let valid = serde_json::to_string(&Preferences::default())?;
    for bad in [
        valid.replace("schema\":1", "schema\":2"),
        valid.replace("workers\":2", "workers\":8"),
        valid.replace("rate_mib\":0", "rate_mib\":3"),
        format!("{valid}{}", " ".repeat(1024)),
        "{".into(),
        valid.replace('}', ",\"install\":true}"),
    ] {
        std::fs::write(&path, &bad)?;
        assert!(Preferences::update(temp.path(), Change::Theme).is_err());
        assert_eq!(std::fs::read_to_string(&path)?, bad);
    }
    Ok(())
}
