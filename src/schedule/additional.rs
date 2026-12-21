use super::Background;
use crate::{ProfileLock, preferences::Preferences, report::Report};
use std::{collections::BTreeMap, path::Path};

#[derive(Default)]
pub struct Additional {
    targets: BTreeMap<String, String>,
    failed: bool,
    #[cfg(windows)]
    pub packages: Option<crate::publication::winget::updates::Report>,
    #[cfg(target_os = "macos")]
    pub packages: Option<crate::publication::cask::updates::Report>,
}

impl Additional {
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
