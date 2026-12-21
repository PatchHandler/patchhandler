use super::Background;
use crate::{ProfileLock, preferences::Preferences, report::Report};
use std::{collections::BTreeMap, path::Path};

#[derive(Default)]
pub struct Additional {
    restored_at: Option<u64>,
    targets: BTreeMap<String, String>,
    failed: bool,
    #[cfg(windows)]
    pub packages: Option<crate::publication::winget::updates::Report>,
    #[cfg(target_os = "macos")]
    pub packages: Option<crate::publication::cask::updates::Report>,
}

impl Additional {
    pub fn restored_window(&self) -> Option<(u64, u64)> {
        self.restored_at.map(|at| (at, at.saturating_add(86400)))
    }

    pub fn failed(&self) -> bool {
        self.failed
    }
    pub fn targets(&self) -> impl Iterator<Item = (&str, &str)> {
        self.targets.iter().map(|(id, v)| (id.as_str(), v.as_str()))
    }

    pub fn daily(
        mode: Background,
        folder: &Path,
        cache: &Path,
        _activity: &ProfileLock,
        report: &Report,
    ) -> Self {
        if !matches!(mode, Background::Refreshed | Background::PackagesOnly)
            || !Preferences::load(cache).is_ok_and(|p| p.daily_more_apps)
        {
            return Self::default();
        }
        Self::read(folder, cache, report).unwrap_or_else(|_| Self {
            failed: true,
            ..Default::default()
        })
    }

    #[cfg(any(windows, target_os = "macos", test))]
    pub(super) fn insert(&mut self, report: &Report, id: String, target: &str) {
        if report
            .inventory
            .instances
            .iter()
            .zip(&report.assessments)
            .any(|(app, a)| {
                app.id == Some(id.as_str())
                    && (app.staged_version.is_some()
                        || !a.blocked_by.is_empty()
                        || matches!(
                            a.status,
                            "newer_version_listed"
                                | "blocked_affected"
                                | "update_excluded"
                                | "catalog_unavailable"
                                | "policy_unavailable"
                        ))
            })
        {
            return;
        }
        self.targets.entry(id).or_insert_with(|| target.into());
    }

    #[cfg(windows)]
    fn read(folder: &Path, cache: &Path, report: &Report) -> super::Result<Self> {
        use crate::publication::winget::handoff;
        let (packages, failed) = handoff::daily_locked(folder, cache)?;
        let mut results = Self {
            failed,
            ..Self::default()
        };
        for item in &packages.items {
            if handoff::update_supported(&item.id) {
                results.insert(
                    report,
                    crate::exclusions::listing_id("windows", &item.id),
                    &item.available,
                );
            }
        }
        results.packages = Some(packages);
        Ok(results)
    }

    #[cfg(target_os = "macos")]
    fn read(folder: &Path, cache: &Path, report: &Report) -> super::Result<Self> {
        let packages = crate::publication::cask::updates::updates_locked(folder, cache)?;
        let mut results = Self::default();
        for item in &packages.items {
            let id = crate::exclusions::listing_id("macos", &item.token);
            if item.checked_bundle() && !item.protected_runtime() && !id.starts_with("macos:") {
                let target = crate::exclusions::mac_release(&item.available)
                    .map_or(item.available.as_str(), |(v, _)| v);
                results.insert(report, id, target);
            }
        }
        results.packages = Some(packages);
        Ok(results)
    }

    #[cfg(not(any(windows, target_os = "macos")))]
    fn read(_: &Path, _: &Path, _: &Report) -> super::Result<Self> {
        Err("Unsupported platform".into())
    }
}

#[test]
fn daily_checks_require_separate_consent_and_online_policy() -> super::Result<()> {
    use crate::preferences::Change;
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    let activity = super::guard(dir)?;
    let mut report = Report {
        inventory: crate::inventory::Inventory {
            instances: vec![],
            unreadable: 0,
        },
        assessments: vec![],
        additional: Default::default(),
    };
    Preferences::update(dir, Change::MoreApps)?;
    let folder = dir.join("catalog");
    let refresh = |desktop| {
        Background::refresh_for(dir, &report.inventory, desktop, |ids, packages| {
            assert!(ids.is_empty() && packages);
            Ok(())
        })
    };
    assert_eq!(
        Background::refresh(&folder, dir, &report.inventory),
        Background::NoMatches
    );
    let mode = refresh(Some(false));
    assert_eq!(mode, Background::PackagesOnly);
    let check = |mode| Additional::daily(mode, &folder, dir, &activity, &report);
    assert!(!check(mode).failed());
    assert!(!check(Background::Refreshed).failed());
    Preferences::update(dir, Change::MoreApps)?;
    Preferences::update(dir, Change::DailyMoreApps)?;
    assert_eq!(
        Background::desktop_refresh(&folder, dir, &report.inventory, false),
        Background::NoMatches
    );
    assert_eq!(refresh(Some(true)), Background::PackagesOnly);
    assert_eq!(
        Background::refresh_for(dir, &report.inventory, None, |_, _| Err(
            "bad signature".into()
        )),
        Background::Failed
    );
    let mode = refresh(None);
    assert_eq!(mode, Background::PackagesOnly);
    for mode in [
        Background::Offline,
        Background::NoMatches,
        Background::Failed,
        Background::Deferred(super::power::Deferral::Battery),
    ] {
        assert!(!check(mode).failed());
    }
    // Missing signed directory fails before any manager process can run.
    assert!(check(Background::Refreshed).failed());
    report.additional = check(mode);
    assert!(report.additional.failed());
    let (event, _, _) = mode.finish(dir, 91, &report)?;
    assert_eq!(event.operation, "scheduled-no-matches");
    assert!(matches!(
        super::BackgroundCheck::latest(Some(&crate::report::history(dir)?)),
        super::BackgroundCheck::Recorded { partial: true, .. }
    ));
    assert_eq!(event.unavailable, 1);
    Ok(())
}

#[cfg(any(windows, target_os = "macos", test))]
const FILE: &str = "daily-suggestions.json";

#[cfg(any(windows, target_os = "macos", test))]
impl Additional {
    pub(super) fn save(&self, cache: &Path, event: &crate::report::Event) -> super::Result<()> {
        use std::io::Write;
        if !Preferences::load(cache)?.daily_more_apps {
            return Ok(());
        }
        let bytes = serde_json::to_vec(&(event.timestamp, &self.targets))?;
        if bytes.len() > 16384 {
            return Err("Too many suggestions".into());
        }
        let mut f = tempfile::NamedTempFile::new_in(cache)?;
        f.write_all(&bytes)?;
        f.as_file().sync_all()?;
        f.persist(cache.join(FILE))?;
        Ok(())
    }

    fn recent(
        cache: &Path,
        events: &[crate::report::Event],
        now: u64,
    ) -> super::Result<(u64, BTreeMap<String, String>)> {
        use std::io::Read;
        let event = events
            .iter()
            .rev()
            .find(|e| e.operation.starts_with("scheduled-"))
            .ok_or("No recent check")?;
        if !matches!(
            event.operation.as_str(),
            "scheduled-refreshed" | "scheduled-no-matches"
        ) || event.unavailable != 0
            || event.unreadable != 0
            || !now
                .checked_sub(event.timestamp)
                .is_some_and(|age| age < 86400)
            || !Preferences::load(cache)?.daily_more_apps
        {
            return Err("No current check".into());
        }
        let path = cache.join(FILE);
        if !path.symlink_metadata()?.is_file() {
            return Err("Invalid suggestions".into());
        }
        let mut bytes = Vec::new();
        std::fs::File::open(path)?
            .take(16385)
            .read_to_end(&mut bytes)?;
        if bytes.len() > 16384 {
            return Err("Oversized suggestions".into());
        }
        let (at, targets): (u64, BTreeMap<String, String>) = serde_json::from_slice(&bytes)?;
        if at != event.timestamp || targets.len() > event.updates.unwrap_or(0) || targets.len() > 64
        {
            return Err("Unmatched suggestions".into());
        }
        Ok((at, targets))
    }

    /// For offline display only. Never reconstruct a manager offer or approval.
    #[cfg(any(windows, target_os = "macos"))]
    pub fn restore(
        folder: &Path,
        cache: &Path,
        events: &[crate::report::Event],
        now: u64,
        report: &Report,
        _guard: &ProfileLock,
    ) -> super::Result<Self> {
        let (at, targets) = Self::recent(cache, events, now)?;
        if targets.is_empty() {
            return Ok(Self::default());
        }
        #[cfg(windows)]
        {
            use crate::publication::winget::{Directory, handoff, results};
            let directory = Directory::current(folder, cache)?;
            let policy = crate::exclusions::Policy::load(cache)?;
            let history = results::history(cache)?;
            let mut output = Self::default();
            for (key, version) in targets {
                let Some(id) = key.strip_prefix("windows:") else {
                    continue;
                };
                if handoff::update_supported(id)
                    && crate::numeric(&version).is_some()
                    && directory.packages.iter().any(|p| p.id == id)
                    && !policy.excluded(&key, &version)
                    && !history
                        .iter()
                        .any(|e| e.id.eq_ignore_ascii_case(id) && e.at >= at)
                    && directory.versions(id)?.contains(&version)
                {
                    output.insert(report, key, &version);
                }
            }
            output.restored_at = Some(at);
            Ok(output)
        }
        #[cfg(target_os = "macos")]
        {
            // Mac receipts can be checked without contacting a package manager.
            let mut output = Self::read(folder, cache, report)?;
            output.restored_at = Some(at);
            output.targets.retain(|id, v| targets.get(id) == Some(v));
            Ok(output)
        }
    }
}

#[test]
fn saved_targets_require_matching_recent_complete_opted_in_check() -> super::Result<()> {
    let tmp = tempfile::tempdir()?;
    let cache = tmp.path();
    let mut event: crate::report::Event = serde_json::from_value(serde_json::json!({
        "schema":1,"operation":"scheduled-refreshed","timestamp":100,"instances":2,"mapped":0,
        "unreadable":0,"unavailable":0,"affected":0,"updates":1
    }))?;
    let mut extra = Additional::default();
    extra.targets.insert("windows:Git.Git".into(), "2.0".into());
    extra.save(cache, &event)?;
    assert!(!cache.join(FILE).exists());
    Preferences::update(cache, crate::preferences::Change::DailyMoreApps)?;
    extra.save(cache, &event)?;
    let load = |event: &crate::report::Event, now| {
        Additional::recent(cache, std::slice::from_ref(event), now)
    };
    assert_eq!(load(&event, 101)?.1, extra.targets);
    assert!(load(&event, 99).is_err());
    assert!(load(&event, 86500).is_err());
    event.timestamp = 101;
    assert!(load(&event, 102).is_err());
    event.timestamp = 100;
    event.unavailable = 1;
    assert!(load(&event, 101).is_err());
    event.unavailable = 0;
    Preferences::update(cache, crate::preferences::Change::DailyMoreApps)?;
    assert!(load(&event, 101).is_err());
    Ok(())
}

#[cfg(windows)]
#[test]
fn saved_windows_targets_recheck_history_and_policy() -> super::Result<()> {
    use crate::exclusions::{Policy, Rule};
    let tmp = tempfile::tempdir()?;
    let cache = tmp.path();
    let guard = super::guard(cache)?;
    let folder = Path::new("catalog");
    let versions = crate::publication::winget::Directory::open(folder)?.versions("Git.Git")?;
    let target = versions
        .into_iter()
        .find(|s| crate::numeric(s).is_some())
        .unwrap();
    let event: crate::report::Event = serde_json::from_value(serde_json::json!({
        "schema":1,"operation":"scheduled-refreshed","timestamp":100,"instances":2,"mapped":0,
        "unreadable":0,"unavailable":0,"affected":0,"updates":3
    }))?;
    let report = Report {
        inventory: crate::inventory::Inventory {
            instances: vec![],
            unreadable: 0,
        },
        assessments: vec![],
        additional: Default::default(),
    };
    Preferences::update(cache, crate::preferences::Change::DailyMoreApps)?;
    let key = "windows:Git.Git";
    let mut extra = Additional::default();
    extra.targets.insert(key.into(), target.clone());
    extra
        .targets
        .insert("windows:Python.Python.3.14".into(), "3.14.0".into());
    extra
        .targets
        .insert("windows:GitHub.cli".into(), "999999.999999".into());
    extra.save(cache, &event)?;
    let load = || {
        Additional::restore(
            folder,
            cache,
            std::slice::from_ref(&event),
            101,
            &report,
            &guard,
        )
    };
    assert_eq!(
        load()?.targets().collect::<Vec<_>>(),
        [(key, target.as_str())]
    );
    Policy::edit(cache, Rule::new(key, "all", None)?, false)?;
    assert!(load()?.targets.is_empty());
    Policy::edit(cache, Rule::new(key, "all", None)?, true)?;
    assert_eq!(load()?.targets.len(), 1);
    let receipt = serde_json::json!({"at":100,"id":"Git.Git","version":target,"sha256":"a".repeat(64),"state":"approved"});
    std::fs::write(cache.join("manager-actions.jsonl"), format!("{receipt}\n"))?;
    assert!(load()?.targets.is_empty());
    Ok(())
}
