//! Local, count-only notifications after a scheduled scan. Caller holds the activity lock.
use crate::{preferences::Preferences, report::Report};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Write},
    path::Path,
};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Sent {
    at: u64,
    digest: String,
}

#[derive(Default, Serialize)]
struct Findings {
    updates: BTreeSet<(String, String)>,
    security: BTreeSet<(String, String)>,
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    kev: BTreeSet<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    installations: Option<usize>,
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    multiple: BTreeSet<(String, String, usize)>,
}
impl Findings {
    fn collect(report: &Report, prefs: Preferences) -> Self {
        let mut output = Self::default();
        if prefs.update_alerts {
            output.updates = report
                .available_updates()
                .into_iter()
                .map(|(id, v)| (id.into(), v.into()))
                .collect();
        }
        // Count distinct local copies without adding locations or registration
        // identifiers to the serialized findings used for repeat suppression.
        let mut affected = BTreeSet::new();
        let mut copies = BTreeMap::new();
        for (app, assessment) in report.inventory.instances.iter().zip(&report.assessments) {
            let Some(id) = app.id else { continue };
            if prefs.security_alerts {
                let location = app.location.as_deref().filter(|s| !s.is_empty());
                let registration =
                    location
                        .is_none()
                        .then_some((app.scope, app.source, app.identity.as_str()));
                let key = (id, location, registration);
                for f in &assessment.findings {
                    if f.status == "affected" {
                        affected.insert(key);
                        copies
                            .entry((id, f.cve.as_str()))
                            .or_insert_with(BTreeSet::new)
                            .insert(key);
                        if f.kev_added.is_some() {
                            output.kev.insert(f.cve.clone());
                        }
                    }
                }
            }
        }
        output.installations = (affected.len() > 1).then_some(affected.len());
        for ((id, cve), instances) in copies {
            output.security.insert((id.into(), cve.into()));
            if instances.len() > 1 {
                output
                    .multiple
                    .insert((id.into(), cve.into(), instances.len()));
            }
        }
        output
    }
    fn message(&self) -> Option<String> {
        let mut parts = Vec::new();
        if !self.security.is_empty() {
            let n = self
                .security
                .iter()
                .map(|(_, c)| c)
                .collect::<BTreeSet<_>>()
                .len();
            let mut label = format!(
                "{n} {}{}",
                if n == 1 {
                    "vulnerability"
                } else {
                    "vulnerabilities"
                },
                if self.kev.is_empty() {
                    String::new()
                } else {
                    format!(" ({} in CISA KEV)", self.kev.len())
                }
            );
            if let Some(count) = self.installations {
                label.push_str(&format!(" across {count} installations"));
            }
            parts.push(label);
        }
        if !self.updates.is_empty() {
            let n = self.updates.len();
            parts.push(format!("{n} {}", if n == 1 { "update" } else { "updates" }));
        }
        (!parts.is_empty()).then(|| {
            let suffix = if self.installations.is_some() {
                ""
            } else {
                " found"
            };
            format!(
                "{}{suffix}. Open PatchHandler to review.",
                parts.join(" and ")
            )
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Disabled,
    NoMatches,
    QuietHours,
    Repeat,
    Requested,
    Unavailable,
}
impl Outcome {
    pub fn label(self) -> &'static str {
        match self {
            Self::Disabled => "Notifications off",
            Self::NoMatches => "No matching alerts",
            Self::QuietHours => "Quiet hours",
            Self::Repeat => "Repeat alert suppressed",
            Self::Requested => "Notification requested",
            Self::Unavailable => "Notification status unavailable",
        }
    }
}

/// Explicit local preview. No inventory, automatic alert preferences or receipts.
pub fn test_notification() -> io::Result<()> {
    show("Test notification. PatchHandler settings are unchanged.")
}

pub fn notify(dir: &Path, report: &Report, now: u64) -> io::Result<Outcome> {
    let prefs = Preferences::load(dir)?;
    if !prefs.update_alerts && !prefs.security_alerts {
        return Ok(Outcome::Disabled);
    }
    let findings = Findings::collect(report, prefs);
    if findings.message().is_none() {
        return Ok(Outcome::NoMatches);
    }
    let hour = prefs.quiet_nights.then(local_hour).transpose()?;
    deliver(
        dir,
        &findings,
        now,
        hour.is_some_and(|h| prefs.quiet_at(h)),
        show,
    )
}

fn deliver(
    dir: &Path,
    findings: &Findings,
    now: u64,
    quiet: bool,
    send: impl FnOnce(&str) -> io::Result<()>,
) -> io::Result<Outcome> {
    if quiet {
        return Ok(Outcome::QuietHours);
    }
    let Some(message) = findings.message() else {
        return Ok(Outcome::NoMatches);
    };
    let digest = crate::publication::hash(&serde_json::to_vec(findings)?);
    let path = dir.join("last-alert.json");
    if path.try_exists()? {
        let meta = path.symlink_metadata()?;
        if !meta.is_file() || meta.len() > 256 {
            return Err(io::Error::other("invalid alert history"));
        }
        let prior: Sent = serde_json::from_slice(&std::fs::read(&path)?)?;
        if prior.digest == digest
            && now
                .checked_sub(prior.at)
                .is_some_and(|elapsed| elapsed < 86400)
        {
            return Ok(Outcome::Repeat);
        }
    }
    send(&message)?;
    let mut temp = tempfile::NamedTempFile::new_in(dir)?;
    temp.write_all(&serde_json::to_vec(&Sent { digest, at: now })?)?;
    temp.as_file().sync_all()?;
    temp.persist(path)?;
    Ok(Outcome::Requested)
}

#[cfg(windows)]
fn local_hour() -> io::Result<u8> {
    // SAFETY: GetLocalTime takes no arguments and returns a value owned by the caller.
    Ok(unsafe { windows::Win32::System::SystemInformation::GetLocalTime() }.wHour as u8)
}
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn local_hour() -> io::Result<u8> {
    let out = std::process::Command::new(if cfg!(target_os = "macos") {
        "/bin/date"
    } else {
        "/usr/bin/date"
    })
    .env_remove("TZ")
    .arg("+%H")
    .output()?;
    if !out.status.success() {
        return Err(io::Error::other("local time unavailable"));
    }
    String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse::<u8>()
        .map_err(io::Error::other)
}
#[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
fn local_hour() -> io::Result<u8> {
    Err(io::Error::other("unsupported platform"))
}

#[cfg(any(windows, target_os = "macos", target_os = "linux"))]
fn show(message: &str) -> io::Result<()> {
    use std::process::Command;
    #[cfg(windows)]
    let output = {
        use std::os::windows::process::CommandExt;
        let root = std::env::var_os("SystemRoot")
            .ok_or_else(|| io::Error::other("missing Windows folder"))?;
        let desktop = std::env::current_exe()?.with_file_name("patchhandler-desktop.exe");
        Command::new(Path::new(&root).join("System32/WindowsPowerShell/v1.0/powershell.exe"))
            .creation_flags(0x08000000)
            .env("PH_MESSAGE", message)
            .env("PH_ICON", desktop)
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                include_str!("alert.ps1"),
            ])
            .output()?
    };
    #[cfg(target_os = "macos")]
    let output = Command::new("/usr/bin/osascript")
        .args([
            "-e",
            "on run argv",
            "-e",
            r#"display notification (item 1 of argv) with title "PatchHandler""#,
            "-e",
            "end run",
            message,
        ])
        .output()?;
    // libnotify's notify-send; the message is one argument after `--`, never shell text.
    #[cfg(target_os = "linux")]
    let output = Command::new("/usr/bin/notify-send")
        .args(["--app-name=PatchHandler", "--", "PatchHandler", message])
        .output()?;
    if !output.status.success() {
        return Err(io::Error::other("notification request failed"));
    }
    Ok(())
}
#[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
fn show(_: &str) -> io::Result<()> {
    Err(io::Error::other("unsupported platform"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        inventory::{Instance, Inventory},
        preferences::Change,
        report::{Assessment, Notice},
    };
    #[test]
    fn opt_in_counts_and_independent_exclusions() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        std::fs::write(
            dir.path().join("preferences.json"),
            br#"{"schema":1,"workers":2,"light":true,"rate_mib":0}"#,
        )?;
        let mut report = Report {
            inventory: Inventory {
                instances: (0..3)
                    .map(|_| Instance {
                        staged_version: None,
                        id: Some("mozilla.firefox"),
                        name: "private application".into(),
                        scope: "user",
                        source: "registry64",
                        version: Some("1".into()),
                        location: None,
                        publisher: None,
                        identity: "private".into(),
                    })
                    .collect(),
                unreadable: 0,
            },
            additional: Default::default(),
            assessments: [
                "update_excluded",
                "newer_version_listed",
                "newer_version_listed",
            ]
            .into_iter()
            .map(|status| Assessment {
                blocked_by: vec![],
                status,
                latest: Some("2".into()),
                coverage: "partial",
                observed: None,
                cached: true,
                findings: vec![Notice {
                    status: if status == "update_excluded" {
                        "affected"
                    } else {
                        "unknown"
                    },
                    cve: "CVE-2026-1234".into(),
                    severity: "high".into(),
                    fixed: None,
                    evidence: String::new(),
                    kev_added: None,
                    details: Default::default(),
                }],
            })
            .collect(),
        };
        let both = Preferences::default()
            .changed(Change::SecurityAlerts)
            .changed(Change::UpdateAlerts);
        for assessment in &mut report.assessments[1..] {
            assessment.status = "blocked_affected";
        }
        let blocked = Findings::collect(&report, both);
        assert!(blocked.updates.is_empty());
        assert_eq!(blocked.security.len(), 1);
        let mut extra = crate::schedule::Additional::default();
        extra.insert(&report, "mozilla.firefox".into(), "3");
        assert_eq!(extra.targets().count(), 0);
        extra.insert(&report, "windows:Git.Git".into(), "2");
        extra.insert(&report, "windows:Git.Git".into(), "2");
        report.additional = extra;
        assert_eq!(Findings::collect(&report, both).updates.len(), 1);
        assert!(
            Findings::collect(&report, Preferences::default())
                .updates
                .is_empty()
        );
        let saved = crate::report::record(dir.path(), "scheduled-refreshed", 89, &report).unwrap();
        assert_eq!(saved.updates, Some(1));
        assert!(!serde_json::to_string(&saved)?.contains("Git.Git"));
        assert!(!serde_json::to_string(&report)?.contains("Git.Git"));
        report.additional = Default::default();
        let event = crate::report::record(dir.path(), "scheduled-check", 90, &report).unwrap();
        assert_eq!(event.updates, Some(0));
        assert_eq!(event.affected, 1);
        for assessment in &mut report.assessments[1..] {
            assessment.status = "newer_version_listed";
        }
        assert_eq!(report.available_updates().len(), 1);
        for app in &mut report.inventory.instances {
            app.staged_version = Some("2".into());
        }
        assert!(Findings::collect(&report, both).updates.is_empty());
        for app in &mut report.inventory.instances {
            app.staged_version = None;
        }
        let current = || {
            Ok::<_, io::Error>(Findings::collect(&report, Preferences::load(dir.path())?).message())
        };
        assert_eq!(current()?, None);
        assert_eq!(notify(dir.path(), &report, 99)?, Outcome::Disabled);
        Preferences::update(dir.path(), Change::SecurityAlerts)?;
        assert_eq!(
            current()?.unwrap(),
            "1 vulnerability found. Open PatchHandler to review."
        );
        Preferences::update(dir.path(), Change::UpdateAlerts)?;
        assert_eq!(
            current()?.unwrap(),
            "1 vulnerability and 1 update found. Open PatchHandler to review."
        );
        Preferences::update(dir.path(), Change::SecurityAlerts)?;
        assert_eq!(
            current()?.unwrap(),
            "1 update found. Open PatchHandler to review."
        );
        let prefs = Preferences::default().changed(Change::SecurityAlerts);
        let original = Findings::collect(&report, prefs);
        assert_eq!(
            deliver(dir.path(), &original, 100, false, |_| Ok(()))?,
            Outcome::Requested
        );
        report.assessments[1].findings[0].kev_added = Some("2026-01-02".into());
        assert_eq!(
            deliver(
                dir.path(),
                &Findings::collect(&report, prefs),
                101,
                false,
                |_| panic!()
            )?,
            Outcome::Repeat
        );
        report.assessments[0].findings[0].kev_added = Some("2026-01-02".into());
        report.assessments[1].findings[0].status = "affected";
        let elevated = Findings::collect(&report, prefs);
        assert_eq!(
            deliver(dir.path(), &elevated, 102, true, |_| panic!())?,
            Outcome::QuietHours
        );
        assert_eq!(
            deliver(dir.path(), &elevated, 103, false, |msg| {
                assert_eq!(
                    msg,
                    "1 vulnerability (1 in CISA KEV) found. Open PatchHandler to review."
                );
                Ok(())
            })?,
            Outcome::Requested
        );
        assert_eq!(
            deliver(dir.path(), &elevated, 104, false, |_| panic!())?,
            Outcome::Repeat
        );
        // Two registrations for one path count once. Moving one to a
        // different path changes the exposure even with the same CVE.
        for app in &mut report.inventory.instances {
            app.location = Some("private-path-one".into());
        }
        report.inventory.instances[1].identity = "private-alias".into();
        let duplicate = Findings::collect(&report, prefs);
        assert_eq!(
            deliver(dir.path(), &duplicate, 105, false, |_| panic!())?,
            Outcome::Repeat
        );
        report.inventory.instances[1].location = Some("private-path-two".into());
        let additional = Findings::collect(&report, prefs);
        assert_eq!(additional.security.len(), 1);
        assert!(!serde_json::to_string(&additional)?.contains("private"));
        assert_eq!(
            deliver(dir.path(), &additional, 106, false, |message| {
                assert_eq!(
                    message,
                    "1 vulnerability (1 in CISA KEV) across 2 installations. Open PatchHandler to review."
                );
                Ok(())
            })?,
            Outcome::Requested
        );
        report.inventory.instances.reverse();
        report.assessments.reverse();
        let reordered = Findings::collect(&report, prefs);
        assert_eq!(
            deliver(dir.path(), &reordered, 107, false, |_| panic!())?,
            Outcome::Repeat
        );
        assert_eq!(
            Findings::collect(&report, Preferences::default()).message(),
            None
        );
        Ok(())
    }
    #[test]
    fn quiet_hours_and_repeat_suppression() -> io::Result<()> {
        let temp = tempfile::tempdir()?;
        let dir = temp.path();
        let mut f = Findings::default();
        f.updates.insert(("private-app".into(), "1".into()));
        let prefs = Preferences::default().changed(Change::QuietNights);
        for h in [22, 23, 0, 7] {
            assert_eq!(
                deliver(dir, &f, 100, prefs.quiet_at(h), |_| panic!())?,
                Outcome::QuietHours
            );
        }
        assert!(
            deliver(dir, &f, 101, prefs.quiet_at(8), |_| Err(io::Error::other(
                "unavailable"
            )))
            .is_err()
        );
        assert!(!dir.join("last-alert.json").exists());
        assert_eq!(
            deliver(dir, &f, 102, prefs.quiet_at(8), |_| Ok(()))?,
            Outcome::Requested
        );
        let saved = std::fs::read_to_string(dir.join("last-alert.json"))?;
        assert!(!saved.contains("private-app"));
        assert_eq!(
            deliver(dir, &f, 102 + 86399, false, |_| panic!())?,
            Outcome::Repeat
        );
        let mut count = 0;
        deliver(dir, &f, 102 + 86400, prefs.quiet_at(21), |_| {
            count += 1;
            Ok(())
        })?;
        f.security
            .insert(("private-app".into(), "CVE-2026-1234".into()));
        deliver(dir, &f, 102 + 86401, false, |_| {
            count += 1;
            Ok(())
        })?;
        assert_eq!(count, 2);
        assert_eq!(deliver(dir, &f, 99, false, |_| Ok(()))?, Outcome::Requested);
        assert_eq!(
            deliver(dir, &Findings::default(), 100, false, |_| panic!())?,
            Outcome::NoMatches
        );
        Ok(())
    }
}
