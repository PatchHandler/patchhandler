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
    // Preserve schema 1 files for older clients. Desktop always uses the dark palette.
    #[serde(default)]
    light: bool,
    pub workers: usize,
    pub rate_mib: u8,
    #[serde(default)]
    pub update_alerts: bool,
    #[serde(default)]
    pub security_alerts: bool,
    #[serde(default)]
    pub quiet_nights: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    quiet_hours: Option<[u8; 2]>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub plugged_in_only: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unmetered_only: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub more_apps: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub daily_more_apps: bool,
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
            quiet_hours: None,
            plugged_in_only: false,
            unmetered_only: false,
            more_apps: false,
            daily_more_apps: false,
        }
    }
}

#[derive(Clone, Copy)]
pub enum Change {
    MoreApps,
    DailyMoreApps,
    UpdateAlerts,
    SecurityAlerts,
    QuietNights,
    QuietStart,
    QuietEnd,
    PluggedInOnly,
    UnmeteredOnly,
    Workers,
    Speed,
}

impl Preferences {
    pub fn quiet_hours(self) -> [u8; 2] {
        self.quiet_hours.unwrap_or([22, 8])
    }
    pub fn quiet_at(self, hour: u8) -> bool {
        let [start, end] = self.quiet_hours();
        self.quiet_nights
            && if start < end {
                (start..end).contains(&hour)
            } else {
                hour >= start || hour < end
            }
    }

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
        let [start, end] = value.quiet_hours();
        if start >= 24
            || end >= 24
            || start == end
            || value.schema != 1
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
            Change::DailyMoreApps => self.daily_more_apps = !self.daily_more_apps,
            Change::MoreApps => self.more_apps = !self.more_apps,
            Change::UpdateAlerts => self.update_alerts = !self.update_alerts,
            Change::SecurityAlerts => self.security_alerts = !self.security_alerts,
            Change::UnmeteredOnly => self.unmetered_only = !self.unmetered_only,
            Change::PluggedInOnly => self.plugged_in_only = !self.plugged_in_only,
            Change::QuietNights => self.quiet_nights = !self.quiet_nights,
            Change::QuietStart | Change::QuietEnd => {
                let mut hours = self.quiet_hours();
                let index = usize::from(matches!(change, Change::QuietEnd));
                loop {
                    hours[index] = (hours[index] + 1) % 24;
                    if hours[0] != hours[1] {
                        break;
                    }
                }
                self.quiet_hours = (hours != [22, 8]).then_some(hours);
            }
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
    let legacy = Preferences {
        light: true,
        security_alerts: true,
        ..Preferences::default()
    };
    std::fs::write(dir.join("preferences.json"), serde_json::to_vec(&legacy)?)?;
    assert_eq!(Preferences::load(dir)?, legacy);
    Preferences::update(dir, Change::Workers)?;
    for expected in [1, 5, 10, 0] {
        Preferences::update(dir, Change::Speed)?;
        let prefs = Preferences::load(dir)?;
        assert!(prefs.light && prefs.security_alerts);
        assert_eq!(prefs.limits().workers, 4);
        assert_eq!(prefs.limits().bytes_per_second, expected * 1048576);
    }
    let lock = File::open(dir.join("preferences.lock"))?;
    lock.lock()?;
    assert!(Preferences::update(dir, Change::Workers).is_err());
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
        assert!(Preferences::update(temp.path(), Change::Workers).is_err());
        assert_eq!(std::fs::read_to_string(&path)?, bad);
    }
    Ok(())
}

#[test]
fn more_apps_requires_explicit_opt_in() -> io::Result<()> {
    let temp = tempfile::tempdir()?;
    let dir = temp.path();
    assert!(!Preferences::load(dir)?.more_apps);
    Preferences::update(dir, Change::MoreApps)?;
    assert!(Preferences::load(dir)?.more_apps);
    Preferences::update(dir, Change::MoreApps)?;
    assert!(!std::fs::read_to_string(dir.join("preferences.json"))?.contains("more_apps"));
    Ok(())
}

#[test]
fn custom_quiet_hours() -> io::Result<()> {
    let temp = tempfile::tempdir()?;
    let dir = temp.path();
    assert!(!Preferences::default().quiet_at(23));
    Preferences::update(dir, Change::QuietNights)?;
    for _ in 0..2 {
        Preferences::update(dir, Change::QuietStart)?;
    }
    Preferences::update(dir, Change::QuietEnd)?;
    let prefs = Preferences::load(dir)?;
    assert_eq!(prefs.quiet_hours(), [0, 9]);
    assert!(prefs.quiet_at(0) && prefs.quiet_at(8));
    assert!(!prefs.quiet_at(9) && !prefs.quiet_at(23));
    let mut p = prefs;
    for _ in 0..9 {
        p = p.changed(Change::QuietStart);
    }
    assert_eq!(p.quiet_hours(), [10, 9]);
    assert!(p.quiet_at(23) && p.quiet_at(0) && !p.quiet_at(9));
    assert_eq!(p.changed(Change::QuietEnd).quiet_hours(), [10, 11]);
    let path = dir.join("preferences.json");
    for invalid in [[1, 1], [24, 8], [0, 25]] {
        let mut bad = prefs;
        bad.quiet_hours = Some(invalid);
        std::fs::write(&path, serde_json::to_vec(&bad)?)?;
        assert!(Preferences::load(dir).is_err());
    }
    Ok(())
}
