use crate::{advisory::Finding, inventory::Inventory, numeric, publication};
use serde::{Deserialize, Serialize};
use std::{fs, io::Write, path::Path};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
#[derive(Serialize, Debug)]
pub struct Assessment {
    pub status: &'static str,
    pub latest: Option<String>,
    pub coverage: &'static str,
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
    fn unknown(status: &'static str) -> Self {
        Self {
            status,
            latest: None,
            coverage: "unknown",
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
    let Some(v) = numeric(installed) else {
        return Ok(Assessment::unknown("unsupported_version"));
    };
    let (r, cached, feed) = publication::lookup(folder, cache, platform, id, now)?;
    let status = match v.cmp(&numeric(&r.version).ok_or("invalid record")?) {
        std::cmp::Ordering::Less => "newer_version_listed",
        std::cmp::Ordering::Greater => "ahead_of_catalog",
        std::cmp::Ordering::Equal => "matches_catalog",
    };
    let mut out = Assessment {
        status,
        latest: Some(r.version),
        coverage: "unknown",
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
        out.coverage = "partial";
        for a in feed.entries {
            let status = match a.assess(platform, &r.channel, installed) {
                Finding::Affected => "affected",
                Finding::Unknown => "unverified",
                _ => continue,
            };
            let description = a.description(id);
            out.findings.push(Notice {
                cve: a.cve,
                status,
                severity: a.severity,
                fixed: a.fixed,
                evidence: a.vendor_advisory,
                kev_added: a.kev_added,
                details: Evidence {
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
    Ok(out)
}
#[derive(Serialize)]
pub struct Report {
    pub inventory: Inventory,
    pub assessments: Vec<Assessment>,
}
pub fn check(
    inventory: Inventory,
    folder: &Path,
    cache: &Path,
    platform: &str,
    now: u64,
) -> Report {
    let assessments = inventory
        .instances
        .iter()
        .map(|item| match (item.id, item.version.as_deref()) {
            (Some(id), Some(v)) => assess(folder, cache, platform, id, v, now)
                .unwrap_or_else(|_| Assessment::unknown("catalog_unavailable")),
            (None, _) if item.source == "msix-store" => Assessment::unknown("store_managed"),
            (None, _) if item.protected_runtime() => Assessment::unknown("preserve_side_by_side"),
            (None, _) => Assessment::unknown("unmapped"),
            _ => Assessment::unknown("version_missing"),
        })
        .collect();
    Report {
        inventory,
        assessments,
    }
}
#[derive(Serialize, Deserialize)]
pub struct Event {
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
pub fn record(dir: &Path, operation: &str, now: u64, report: &Report) -> Result<()> {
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
            .filter(|a| a.status == "catalog_unavailable")
            .count(),
        updates: (operation != "scan").then(|| {
            report
                .assessments
                .iter()
                .filter(|a| a.status == "newer_version_listed")
                .count()
        }),
        affected: report
            .assessments
            .iter()
            .filter(|a| a.findings.iter().any(|f| f.status == "affected"))
            .count(),
    });
    let tmp = dir.join(format!("history-{}.tmp", std::process::id()));
    let mut file = fs::File::create_new(&tmp)?;
    file.write_all(&serde_json::to_vec(
        &events[events.len().saturating_sub(100)..],
    )?)?;
    file.sync_all()?;
    drop(file);
    fs::rename(tmp, dir.join("history.json"))?;
    crate::updates::results::reconcile(dir, &report.inventory, now)?;
    crate::observations::observe(dir, &report.inventory, now)?;
    Ok(())
}
