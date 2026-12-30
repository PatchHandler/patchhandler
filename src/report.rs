use crate::{advisory::Finding, inventory::Inventory, numeric, publication};
use serde::{Deserialize, Serialize};
use std::{fs, io::Write, path::Path};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
#[derive(Serialize, Debug)]
pub struct Assessment {
    pub status: &'static str,
    pub latest: Option<String>,
    pub coverage: &'static str,
    /// CVEs affecting the proposed release, distinct from installed findings.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub blocked_by: Vec<String>,
    pub findings: Vec<Notice>,
    pub cached: bool,
    pub observed: Option<u64>,
}
#[derive(Serialize, Debug)]
pub struct Notice {
    pub cve: String,
    pub status: &'static str,
    pub severity: String,
    pub fixed: Option<String>,
    pub evidence: String,
    pub kev_added: Option<String>,
    pub details: Evidence,
}
#[derive(Default, Serialize, Debug)]
pub struct Evidence {
    #[serde(skip)]
    pub links: Option<crate::advisory::SourceLinks>,
    pub remediation: Remediation,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub staged_version: Option<String>,
    pub description: Option<crate::advisory::Description>,
    pub published: String,
    pub updated: String,
    pub verified: u64,
    pub score: f64,
    pub vector: String,
    pub cvss_source: String,
    pub reporter: String,
    pub discovery: String,
    pub reference: String,
    pub affected: Vec<crate::advisory::Interval>,
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Remediation {
    #[default]
    CheckPublisher,
    NoFixListed,
    ListedUpdate,
    Excluded,
    PolicyUnavailable,
    ListedVersionInsufficient,
    BlockedRelease,
    StagedFix,
    StagedBelowFix,
    StagedAffected,
    StagedUnknown,
}
impl Remediation {
    fn staged(advisory: &crate::advisory::Advisory, version: &str) -> Self {
        use crate::advisory::ReleaseStatus::*;
        match advisory.release_status("windows", version) {
            Some(Affected) => Self::StagedAffected,
            Some(Fixed | Earlier) => Self::StagedFix,
            _ if advisory
                .fixed
                .as_deref()
                .and_then(numeric)
                .is_some_and(|fix| numeric(version).is_some_and(|v| v < fix)) =>
            {
                Self::StagedBelowFix
            }
            _ => Self::StagedUnknown,
        }
    }
    fn for_release(
        advisory: &crate::advisory::Advisory,
        platform: &str,
        channel: &str,
        assessment: &Assessment,
    ) -> Self {
        if !assessment.blocked_by.is_empty() {
            return Self::BlockedRelease;
        }
        let Some(fixed) = advisory.fixed.as_deref() else {
            return Self::NoFixListed;
        };
        let Some(latest) = assessment.latest.as_deref() else {
            return Self::CheckPublisher;
        };
        let (Some(fix), Some(candidate)) = (numeric(fixed), numeric(latest)) else {
            return Self::CheckPublisher;
        };
        if candidate < fix {
            return Self::ListedVersionInsufficient;
        }
        match advisory.assess(platform, channel, latest) {
            Finding::Affected => return Self::ListedVersionInsufficient,
            Finding::OutsideRange => {}
            _ => return Self::CheckPublisher,
        }
        match assessment.status {
            "newer_version_listed" => Self::ListedUpdate,
            "update_excluded" => Self::Excluded,
            "policy_unavailable" => Self::PolicyUnavailable,
            _ => Self::CheckPublisher,
        }
    }
    pub fn guidance(self) -> &'static str {
        match self {
            Self::StagedFix => {
                "The pending Chrome build includes this fix. Save work, relaunch Chrome and scan again to confirm the installed version."
            }
            Self::StagedBelowFix => {
                "The pending Chrome build is older than this fix. Check Help > About Google Chrome for a newer release."
            }
            Self::StagedAffected => {
                "The pending Chrome build also matches this affected range. Check Google for a newer release."
            }
            Self::StagedUnknown => {
                "This fix could not be verified for the pending Chrome build. Check the publisher advisory."
            }
            Self::ListedUpdate => {
                "The listed update includes this fix. Check the app's updater for availability."
            }
            Self::Excluded => {
                "Your exclusion covers the update containing this fix. Review the exclusion before updating."
            }
            Self::PolicyUnavailable => {
                "The listed update includes this fix. Check your exclusion settings before updating."
            }
            Self::BlockedRelease => {
                "The listed release has a known vulnerability. Check the publisher for a newer release."
            }
            Self::ListedVersionInsufficient => {
                "The catalog version does not cover this fix. Check the publisher for a newer release."
            }
            Self::NoFixListed => {
                "No fixed version listed. Check the publisher advisory for workarounds."
            }
            Self::CheckPublisher => {
                "Check the publisher advisory for a fix that applies to your version."
            }
        }
    }
}
type Priority<'a> = (
    bool,
    bool,
    u8,
    bool,
    std::cmp::Reverse<u8>,
    std::cmp::Reverse<&'a str>,
    &'a str,
);
impl Notice {
    pub fn priority(&self) -> Priority<'_> {
        let severity = match self.severity.as_str() {
            "critical" => 0,
            "high" => 1,
            "moderate" => 2,
            "low" => 3,
            _ => 4,
        };
        (
            self.status != "affected",
            self.kev_added.is_none(),
            severity,
            self.fixed.is_none(),
            std::cmp::Reverse((self.details.score * 10.).round() as u8),
            std::cmp::Reverse(&self.details.published),
            &self.cve,
        )
    }
}
impl Assessment {
    fn check_target(&mut self, feed: &crate::advisory::Feed, platform: &str) {
        let Some(version) = self.latest.as_deref() else {
            return;
        };
        if !matches!(
            self.status,
            "newer_version_listed" | "update_excluded" | "policy_unavailable"
        ) {
            return;
        }
        self.blocked_by = feed
            .entries
            .iter()
            .filter(|a| a.assess(platform, &feed.channel, version) == Finding::Affected)
            .map(|a| a.cve.clone())
            .collect();
        if !self.blocked_by.is_empty() && self.status == "newer_version_listed" {
            self.status = "blocked_affected";
        }
    }
    fn unknown(status: &'static str) -> Self {
        Self {
            status,
            latest: None,
            coverage: "unknown",
            blocked_by: vec![],
            findings: vec![],
            cached: false,
            observed: None,
        }
    }
}
pub fn assess(
    folder: &Path,
    cache: &Path,
    platform: &str,
    id: &str,
    installed: &str,
    now: u64,
) -> Result<Assessment> {
    assess_copy(folder, cache, platform, id, installed, None, now).map(|(a, _)| a)
}

fn assess_copy(
    folder: &Path,
    cache: &Path,
    platform: &str,
    id: &str,
    installed: &str,
    staged: Option<&str>,
    now: u64,
) -> Result<(Assessment, Option<u64>)> {
    let Some(v) = numeric(installed) else {
        return Ok((Assessment::unknown("unsupported_version"), None));
    };
    let staged = staged.filter(|s| {
        platform == "windows"
            && id == "google.chrome"
            && installed.split('.').count() == 4
            && s.split('.').count() == 4
            && numeric(s).is_some_and(|next| next > v)
    });
    let (r, cached, feed, expires) = publication::lookup_timed(folder, cache, platform, id, now)?;
    let status = match v.cmp(&numeric(&r.version).ok_or("invalid record")?) {
        std::cmp::Ordering::Less => "newer_version_listed",
        std::cmp::Ordering::Greater => "ahead_of_catalog",
        std::cmp::Ordering::Equal => "matches_catalog",
    };
    let mut out = Assessment {
        status,
        latest: Some(r.version),
        coverage: "unknown",
        blocked_by: vec![],
        findings: vec![],
        cached,
        observed: Some(r.retrieved_unix),
    };
    if status == "newer_version_listed" {
        out.status = match crate::exclusions::Policy::load(cache) {
            Ok(policy) if policy.excluded(id, out.latest.as_deref().unwrap_or_default()) => {
                "update_excluded"
            }
            Err(_) => "policy_unavailable",
            _ => status,
        };
    }
    if let Some(feed) = feed {
        out.check_target(&feed, platform);
        out.coverage = "partial";
        for a in feed.entries {
            let status = match a.assess(platform, &r.channel, installed) {
                Finding::Affected => "affected",
                Finding::Unknown => "unverified",
                _ => continue,
            };
            let remediation = match staged {
                Some(version) => Remediation::staged(&a, version),
                None => Remediation::for_release(&a, platform, &r.channel, &out),
            };
            let description = a.description(id);
            let links = a.source_links(id);
            out.findings.push(Notice {
                cve: a.cve,
                status,
                severity: a.severity,
                fixed: a.fixed,
                evidence: a.vendor_advisory,
                kev_added: a.kev_added,
                details: Evidence {
                    links,
                    remediation,
                    staged_version: staged.map(str::to_owned),
                    description,
                    published: a.published,
                    updated: a.updated,
                    verified: feed.verified,
                    score: a.score,
                    vector: a.vector,
                    cvss_source: a.cvss_source,
                    reporter: a.reporter,
                    discovery: a.discovery,
                    reference: a.evidence,
                    affected: a.affected,
                },
            });
        }
    }
    out.findings.sort_by(|a, b| a.priority().cmp(&b.priority()));
    Ok((out, Some(expires)))
}
#[derive(Serialize)]
pub struct Report {
    pub inventory: Inventory,
    pub assessments: Vec<Assessment>,
    #[serde(skip)]
    pub additional: crate::schedule::Additional,
}
#[derive(Default, Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdvisorySummary {
    pub installations: usize,
    pub with_advisories: usize,
    pub confirmed_cves: usize,
    pub confirmed_kev_cves: usize,
    pub unverified_only_cves: usize,
}
impl AdvisorySummary {
    pub fn label(&self) -> String {
        format!(
            "{} confirmed CVEs{}  /  {} unverified only  /  Advisory data for {} of {} installations",
            self.confirmed_cves,
            if self.confirmed_kev_cves > 0 {
                format!(" ({} in CISA KEV)", self.confirmed_kev_cves)
            } else {
                String::new()
            },
            self.unverified_only_cves,
            self.with_advisories,
            self.installations
        )
    }
}
impl Report {
    /// One line for the text check when apps could not be compared, so an expired or damaged
    /// catalog is not mistaken for a clean result.
    pub fn unchecked_note(&self) -> Option<String> {
        let n = self
            .assessments
            .iter()
            .filter(|a| a.status == "catalog_unavailable")
            .count();
        (n > 0).then(|| {
            format!(
                "{n} {} not checked: the signed catalog could not be verified. It may have expired or failed to download. Latest versions and security facts stay unknown until a current catalog is available.",
                if n == 1 { "app" } else { "apps" }
            )
        })
    }
    pub fn available_updates(&self) -> std::collections::BTreeSet<(&str, &str)> {
        self.inventory
            .instances
            .iter()
            .zip(&self.assessments)
            .filter_map(|(item, a)| {
                if a.status != "newer_version_listed"
                    || item.staged_version.is_some()
                    || !a.blocked_by.is_empty()
                {
                    return None;
                }
                Some((item.id?, a.latest.as_deref()?))
            })
            .chain(self.additional.targets())
            .collect()
    }
    pub fn advisory_summary(&self) -> AdvisorySummary {
        let mut confirmed = std::collections::BTreeSet::new();
        let mut kev = std::collections::BTreeSet::new();
        let mut uncertain = std::collections::BTreeSet::new();
        let mut with_advisories = 0;
        for (item, assessment) in self.inventory.instances.iter().zip(&self.assessments) {
            if item.id.is_none() {
                continue;
            }
            if assessment.coverage == "partial" {
                with_advisories += 1;
            }
            for finding in &assessment.findings {
                match finding.status {
                    "affected" => {
                        confirmed.insert(&finding.cve);
                        if finding.kev_added.is_some() {
                            kev.insert(&finding.cve);
                        }
                    }
                    "unverified" => {
                        uncertain.insert(&finding.cve);
                    }
                    _ => (),
                }
            }
        }
        AdvisorySummary {
            installations: self.inventory.instances.len(),
            with_advisories,
            confirmed_cves: confirmed.len(),
            confirmed_kev_cves: kev.len(),
            unverified_only_cves: uncertain.difference(&confirmed).count(),
        }
    }
}
pub fn check(
    inventory: Inventory,
    folder: &Path,
    cache: &Path,
    platform: &str,
    now: u64,
) -> Report {
    check_with_expiry(inventory, folder, cache, platform, now).0
}
/// Earliest signed deadline among the records actually used, including cache fallback.
pub fn check_with_expiry(
    inventory: Inventory,
    folder: &Path,
    cache: &Path,
    platform: &str,
    now: u64,
) -> (Report, Option<u64>) {
    let mut earliest: Option<u64> = None;
    let assessments = inventory
        .instances
        .iter()
        .map(|item| match (item.id, item.version.as_deref()) {
            (Some(id), Some(v)) => assess_copy(
                folder,
                cache,
                platform,
                id,
                v,
                item.staged_version.as_deref(),
                now,
            )
            .map(|(assessment, expires)| {
                if let Some(end) = expires {
                    earliest = Some(earliest.map_or(end, |old| old.min(end)));
                }
                assessment
            })
            .unwrap_or_else(|_| Assessment::unknown("catalog_unavailable")),
            (None, _) if item.source == "msix-store" => Assessment::unknown("store_managed"),
            (None, _) if item.protected_runtime() => Assessment::unknown("preserve_side_by_side"),
            (None, _) => Assessment::unknown("unmapped"),
            _ => Assessment::unknown("version_missing"),
        })
        .collect();
    (
        Report {
            inventory,
            assessments,
            additional: Default::default(),
        },
        earliest,
    )
}
#[derive(Serialize, Deserialize, PartialEq, Eq)]
pub struct Event {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub advisory_summary: Option<AdvisorySummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_deferred: Option<crate::schedule::power::Deferral>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notification: Option<crate::schedule::alerts::Outcome>,
    pub schema: u8,
    pub timestamp: u64,
    pub operation: String,
    pub instances: usize,
    pub mapped: usize,
    pub unreadable: usize,
    pub unavailable: usize,
    pub affected: usize,
    #[serde(default)]
    pub updates: Option<usize>,
}
pub fn history(dir: &Path) -> Result<Vec<Event>> {
    let path = dir.join("history.json");
    if !path.try_exists()? {
        return Ok(vec![]);
    }
    if path.metadata()?.len() > 262144 {
        return Err("oversized history".into());
    }
    let events: Vec<Event> = serde_json::from_slice(&fs::read(path)?)?;
    if events.iter().any(|e| {
        e.schema != 1
            || e.advisory_summary.is_some_and(|s| {
                e.operation == "scan"
                    || s.installations != e.instances
                    || s.with_advisories > e.mapped
                    || s.confirmed_kev_cves > s.confirmed_cves
            })
            || (e.refresh_deferred.is_some() && e.operation != "scheduled-refresh-deferred")
            || !matches!(
                e.operation.as_str(),
                "scan"
                    | "check"
                    | "vulnerabilities"
                    | "scheduled-check"
                    | "scheduled-no-matches"
                    | "scheduled-refresh-deferred"
                    | "scheduled-refreshed"
                    | "scheduled-refresh-failed"
            )
    }) {
        return Err("unsupported audit schema".into());
    }
    Ok(events)
}
fn save_events(dir: &Path, events: &[Event]) -> Result<()> {
    let mut file = tempfile::NamedTempFile::new_in(dir)?;
    file.write_all(&serde_json::to_vec(
        &events[events.len().saturating_sub(100)..],
    )?)?;
    file.as_file().sync_all()?;
    file.persist(dir.join("history.json"))?;
    Ok(())
}

/// The scan is durable before requesting a native alert. Attach the outcome
/// only to that same event while the scheduled caller still holds activity.lock.
pub fn record_notification(
    dir: &Path,
    saved: &Event,
    outcome: crate::schedule::alerts::Outcome,
) -> Result<()> {
    let lock = fs::File::options()
        .write(true)
        .open(dir.join("history.lock"))?;
    lock.lock()?;
    let _guard = crate::ProfileLock(lock);
    let mut events = history(dir)?;
    let last = events.last_mut().ok_or("empty scan history")?;
    if last != saved || !last.operation.starts_with("scheduled-") || last.notification.is_some() {
        return Err("scheduled history changed".into());
    }
    last.notification = Some(outcome);
    save_events(dir, &events)
}

pub fn record(dir: &Path, operation: &str, now: u64, report: &Report) -> Result<Event> {
    record_event(dir, operation, now, report, None)
}
pub fn record_deferred(
    dir: &Path,
    now: u64,
    report: &Report,
    reason: crate::schedule::power::Deferral,
) -> Result<Event> {
    record_event(dir, "scheduled-refresh-deferred", now, report, Some(reason))
}
fn record_event(
    dir: &Path,
    operation: &str,
    now: u64,
    report: &Report,
    refresh_deferred: Option<crate::schedule::power::Deferral>,
) -> Result<Event> {
    fs::create_dir_all(dir)?;
    let lock = fs::File::options()
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.join("history.lock"))?;
    lock.lock()?;
    let _guard = crate::ProfileLock(lock);
    let mut events = history(dir)?;
    events.push(Event {
        advisory_summary: (operation != "scan").then(|| report.advisory_summary()),
        refresh_deferred,
        notification: None,
        schema: 1,
        timestamp: now,
        operation: operation.into(),
        instances: report.inventory.instances.len(),
        mapped: report
            .inventory
            .instances
            .iter()
            .filter(|i| i.id.is_some())
            .count(),
        unreadable: report.inventory.unreadable,
        unavailable: report
            .assessments
            .iter()
            .filter(|a| matches!(a.status, "catalog_unavailable" | "policy_unavailable"))
            .count()
            + usize::from(report.additional.failed()),
        updates: (operation != "scan").then(|| report.available_updates().len()),
        affected: report
            .assessments
            .iter()
            .zip(&report.inventory.instances)
            .filter(|(a, item)| {
                item.id.is_some() && a.findings.iter().any(|f| f.status == "affected")
            })
            .count(),
    });
    save_events(dir, &events)?;
    crate::updates::results::reconcile(dir, &report.inventory, now)?;
    crate::observations::observe(dir, &report.inventory, now)?;
    events.pop().ok_or_else(|| "missing history entry".into())
}

#[test]
fn affected_target_does_not_create_installed_findings() {
    let mut feed: crate::advisory::Feed = serde_json::from_str(include_str!(
        "../catalog/vulnerabilities/google.chrome.json"
    ))
    .unwrap();
    let issue = &mut feed.entries[0];
    issue.platforms = vec!["windows".into()];
    issue.affected = vec![crate::advisory::Interval {
        start: Some("159.0.8154.110".into()),
        include_start: true,
        end: Some("159.0.8154.112".into()),
        include_end: false,
    }];
    let check = |status, platform: &str, version: &str| {
        let mut out = Assessment::unknown(status);
        out.latest = Some(version.into());
        out.check_target(&feed, platform);
        out
    };
    let listed = "newer_version_listed";
    let blocked = check(listed, "windows", "159.0.8154.110");
    assert_eq!(blocked.status, "blocked_affected");
    assert_eq!(blocked.blocked_by, [feed.entries[0].cve.clone()]);
    assert!(blocked.findings.is_empty());
    assert_eq!(
        Remediation::for_release(&feed.entries[1], "windows", "stable", &blocked),
        Remediation::BlockedRelease
    );
    assert_eq!(check(listed, "macos", "159.0.8154.110").status, listed);
    assert_eq!(check(listed, "windows", "159.0.8154.112").status, listed);
    for status in ["update_excluded", "policy_unavailable"] {
        let assessment = check(status, "windows", "159.0.8154.110");
        assert_eq!(assessment.status, status);
        assert!(!assessment.blocked_by.is_empty());
    }
    assert!(
        check("matches_catalog", "windows", "159.0.8154.110")
            .blocked_by
            .is_empty()
    );
}

#[test]
fn remediation_requires_a_suitable_release_and_policy() {
    use Remediation::*;
    let mut feed: crate::advisory::Feed = serde_json::from_str(include_str!(
        "../catalog/vulnerabilities/google.chrome.json"
    ))
    .unwrap();
    let a = &mut feed.entries[0];
    let check = |a: &crate::advisory::Advisory, version: &str, status: &'static str| {
        let mut assessment = Assessment::unknown(status);
        assessment.latest = Some(version.into());
        Remediation::for_release(a, "windows", "stable", &assessment)
    };
    let listed = "newer_version_listed";
    let fixed = "159.0.8154.112";
    assert_eq!(
        check(a, "159.0.8154.111", listed),
        ListedVersionInsufficient
    );
    assert_eq!(check(a, fixed, listed), ListedUpdate);
    assert_eq!(check(a, fixed, "update_excluded"), Excluded);
    assert_eq!(check(a, fixed, "policy_unavailable"), PolicyUnavailable);
    assert_eq!(check(a, fixed, "ahead_of_catalog"), CheckPublisher);
    assert_eq!(check(a, "159.0.8154.113-beta", listed), CheckPublisher);
    a.affected.push(crate::advisory::Interval {
        start: Some("160.0".into()),
        include_start: true,
        end: Some("161.0".into()),
        include_end: false,
    });
    assert_eq!(Remediation::staged(a, "160.0.0.0"), StagedAffected);
    assert_eq!(check(a, "160.0", listed), ListedVersionInsufficient);
    assert_eq!(check(a, "161.0", listed), ListedUpdate);
    a.fixed = None;
    assert_eq!(Remediation::staged(a, "161.0.0.0"), StagedUnknown);
    assert_eq!(check(a, "161.0", listed), NoFixListed);
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn an_unverified_catalog_is_named_in_the_check() {
        let report = |statuses: &[&'static str]| Report {
            inventory: Default::default(),
            additional: Default::default(),
            assessments: statuses.iter().map(|s| Assessment::unknown(s)).collect(),
        };
        assert_eq!(
            report(&["unmapped", "store_managed"]).unchecked_note(),
            None
        );
        let one = report(&["unmapped", "catalog_unavailable"])
            .unchecked_note()
            .unwrap();
        assert!(one.starts_with("1 app not checked: the signed catalog could not be verified."));
        assert!(one.contains("expired"));
        let two = report(&["catalog_unavailable", "catalog_unavailable"]).unchecked_note();
        assert!(two.unwrap().starts_with("2 apps not checked"));
    }
}
