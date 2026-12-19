use patchhandler::{PRODUCTS, inventory, publication, report};
use std::{
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};
pub const TABS: [&str; 6] = [
    "Installed",
    "Updates",
    "Vulnerabilities",
    "Discover",
    "History",
    "Settings",
];
#[derive(Clone, Debug)]
pub struct Row {
    pub name: String,
    pub meta: String,
    pub status: String,
    pub detail: String,
    pub id: Option<&'static str>,
    pub alert: bool,
    pub target: Option<String>,
}
impl Row {
    fn new(name: &str, meta: String, status: &str, detail: String) -> Self {
        Self {
            name: name.into(),
            meta,
            status: status.into(),
            detail,
            id: None,
            alert: false,
            target: None,
        }
    }
    pub fn matches(&self, query: &str) -> bool {
        query.is_empty()
            || [&self.name, &self.meta, &self.status]
                .iter()
                .any(|s| s.to_lowercase().contains(query))
    }
}
#[derive(Default)]
pub struct Data {
    pub badge: crate::badge::Badge,
    pub snapshots: Option<bool>,
    pub exclusions: Option<Vec<patchhandler::exclusions::Rule>>,
    pub sections: [Vec<Row>; 6],
    pub summary: String,
}
pub fn cache() -> Result<PathBuf, String> {
    std::env::var_os("LOCALAPPDATA")
        .or_else(|| std::env::var_os("HOME"))
        .map(|p| PathBuf::from(p).join(".patchhandler/pilot-v1"))
        .ok_or_else(|| "Local profile unavailable".into())
}
pub fn catalog() -> PathBuf {
    let next = std::env::current_exe()
        .ok()
        .and_then(|e| e.parent().map(|p| p.join("catalog")));
    next.filter(|p| p.is_dir()).unwrap_or_else(|| {
        std::env::current_exe()
            .ok()
            .and_then(|exe| exe.ancestors().nth(4).map(|root| root.join("catalog")))
            .unwrap_or_else(|| PathBuf::from("catalog"))
    })
}
pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
fn label(status: &str) -> &str {
    match status {
        "preserve_side_by_side" => "Protected runtime",
        "newer_version_listed" => "Update listed",
        "matches_catalog" => "Matches catalog",
        "update_excluded" => "Excluded",
        "unmapped" => "Not mapped",
        "version_missing" => "Version unknown",
        "policy_unavailable" => "Policy unavailable",
        "ahead_of_catalog" => "Ahead of catalog",
        "catalog_unavailable" => "Catalog unavailable",
        _ => "Unverified",
    }
}
pub fn sync_catalog() -> String {
    let Ok(dir) = cache() else {
        return "Profile unavailable".into();
    };
    let ids = PRODUCTS.map(|(id, ..)| id);
    match publication::refresh_many(&dir, std::env::consts::OS, &ids) {
        Ok(records) => format!("GitHub verified {} apps", records.len()),
        Err(_) => "GitHub refresh failed. Checking local data".into(),
    }
}
pub fn scan(demo: bool) -> Result<Data, String> {
    let cache = cache()?;
    let _activity = if demo {
        None
    } else {
        Some(patchhandler::schedule::guard(&cache).map_err(|e| e.to_string())?)
    };
    let folder = catalog();
    let time = now();
    let os = std::env::consts::OS;
    let inventory = if demo {
        let instances = [
            ("Mozilla Firefox", "131.0.1", Some("mozilla.firefox")),
            ("VLC", "3.0.24", Some("videolan.vlc")),
            (
                "Visual Studio Code",
                "1.150.0",
                Some("microsoft.visualstudiocode"),
            ),
            ("Python 3.11", "3.11.9", None),
            ("Python 3.14", "3.14.5", None),
        ]
        .into_iter()
        .map(|(name, v, id)| inventory::Instance {
            name: name.into(),
            publisher: None,
            id,
            scope: "user",
            location: None,
            identity: name.into(),
            source: if id.is_some() {
                "demo"
            } else {
                "python-framework"
            },
            version: Some(v.into()),
        })
        .collect();
        inventory::Inventory {
            instances,
            unreadable: 0,
        }
    } else {
        inventory::scan().map_err(|_| "Inventory unavailable")?
    };
    let report = report::check(inventory, &folder, &cache, os, time);
    let mut data = Data {
        badge: crate::badge::Badge::from_report(&report),
        ..Default::default()
    };
    let mut mapped = 0;
    let mut checked = 0;
    for (item, a) in report.inventory.instances.iter().zip(&report.assessments) {
        let v = item.version.as_deref().unwrap_or("unknown");
        if item.id.is_some() {
            mapped += 1
        }
        if a.coverage == "partial" {
            checked += 1
        }
        let mut row = Row::new(
            &item.name,
            format!("{}   /   {}   /   {}", v, item.scope, item.source),
            label(a.status),
            format!(
                "Publisher: {}\nInstalled: {}    Catalog: {}\nLocation: {}\nIdentity: {}\nAdvisory coverage: {}",
                item.publisher.as_deref().unwrap_or("unknown"),
                v,
                a.latest.as_deref().unwrap_or("unknown"),
                item.location.as_deref().unwrap_or("not recorded"),
                item.identity,
                a.coverage
            ),
        );
        row.id = item.id;
        if matches!(a.status, "newer_version_listed" | "update_excluded") {
            let mut update = row.clone();
            update.target = a.latest.clone();
            update.meta = format!(
                "{}  →  {}    /    {}",
                v,
                a.latest.as_deref().unwrap_or("?"),
                item.scope
            );
            data.sections[1].push(update);
        }
        for f in &a.findings {
            let mut notice = Row::new(
                &f.cve,
                format!("{} {}    /    {}", item.name, v, f.severity),
                if f.status == "affected" {
                    "Affected"
                } else {
                    "Unverified"
                },
                format!(
                    "Fixed in: {}\n{}\n{}",
                    f.fixed.as_deref().unwrap_or("unknown"),
                    f.evidence,
                    if f.kev_added.is_some() {
                        "Listed by CISA as exploited"
                    } else {
                        "Exploitation unknown"
                    }
                ),
            );
            notice.alert = f.status == "affected";
            data.sections[2].push(notice);
        }
        data.sections[0].push(row)
    }
    data.sections[0].sort_by_cached_key(|r| {
        (
            r.id.is_none(),
            r.status != "Protected runtime",
            r.name.to_lowercase(),
        )
    });
    data.sections[2].sort_by_key(|r| !r.alert);
    for (id, _, _, name) in PRODUCTS {
        let mut row = match publication::lookup(&folder, &cache, os, id, time) {
            Ok((record, cached, _)) => Row::new(
                name,
                format!("{}    /    {}    /    stable", record.version, os),
                if cached {
                    "Verified cache"
                } else {
                    "Catalog verified"
                },
                format!(
                    "{}\n{}\nSelect supported apps to preview an installation plan.",
                    id, record.url
                ),
            ),
            Err(_) => Row::new(
                name,
                id.into(),
                "Unavailable",
                "No current verified entry.".into(),
            ),
        };
        if row.status != "Unavailable" {
            row.id = Some(id)
        }
        data.sections[3].push(row)
    }
    data.sections[3].sort_by_key(|r| (r.id.is_none(), r.name.clone()));
    let saved = demo || report::record(&cache, "check", time, &report).is_ok();
    if !demo {
        if let Ok(v) = patchhandler::observations::view(&cache) {
            data.snapshots = Some(v.enabled);
            if let Some(at) = v.incomplete {
                data.sections[4].push(Row::new(
                    "Incomplete inventory",
                    "Previous baseline retained".into(),
                    "Unknown",
                    format!("UTC epoch {at}"),
                ));
            }
            for change in v.changes.iter().rev() {
                data.sections[4].push(Row::new(&change.description(),"Inventory observation".into(),&format!("{} min ago",time.saturating_sub(change.at)/60),format!("{}\nUTC epoch {}\nA registration change alone does not verify installation or removal.",change.description(),change.at)));
            }
        }
        if let Ok(policy) = patchhandler::exclusions::Policy::load(&cache) {
            for change in policy.changes.iter().rev() {
                let action = if change.removed {
                    "Removed exclusion"
                } else {
                    "Excluded"
                };
                let name = format!("{} {}", action, change.rule.id);
                data.sections[4].push(Row::new(&name,change.rule.description(),&format!("{} min ago",time.saturating_sub(change.timestamp)/60),
 format!("Change #{} by {:?}\n{}\n{}\nUTC epoch {}\nSecurity advisories remain visible.",change.event,change.source,name,change.rule.description(),change.timestamp)));
            }
            data.exclusions = Some(policy.rules);
        }
        refresh_receipts(&mut data, time);
    }
    if !demo && let Ok(events) = report::history(&cache) {
        for e in events.into_iter().rev() {
            data.sections[4].push(Row::new(
                &format!("{}  ·  {} entries", e.operation, e.instances),
                format!(
                    "{} mapped    /    {} affected    /    {} unreadable",
                    e.mapped, e.affected, e.unreadable
                ),
                &format!("{} min ago", time.saturating_sub(e.timestamp) / 60),
                format!(
                    "UTC epoch {}\n{} catalog lookups unavailable\n{} updates listed",
                    e.timestamp,
                    e.unavailable,
                    e.updates
                        .map(|n| n.to_string())
                        .unwrap_or_else(|| "Unknown".into())
                ),
            ));
        }
    }
    data.summary = format!(
        "{} entries   ·   {} mapped   ·   {} with advisory coverage   ·   {} unreadable{}",
        data.sections[0].len(),
        mapped,
        checked,
        report.inventory.unreadable,
        if saved {
            ""
        } else {
            "   ·   History write failed"
        }
    );
    Ok(data)
}
#[test]
fn unknown_is_not_current() {
    assert_ne!(label("unmapped"), label("matches_catalog"));
    assert_eq!(label("preserve_side_by_side"), "Protected runtime");
}

pub fn refresh_receipts(data: &mut Data, time: u64) {
    let Ok(cache) = cache() else { return };
    data.sections[4]
        .retain(|r| !r.name.starts_with("Verify ") && r.name != "Verification history unavailable");
    let mut rest = std::mem::take(&mut data.sections[4]);
    match patchhandler::download::audit::history(&cache) {
        Ok(receipts) => {
            for e in receipts.into_iter().rev() {
                let title = format!("Verify {} {}", e.artifact.id, e.artifact.version);
                let age = format!("{} min ago", time.saturating_sub(e.timestamp) / 60);
                let detail = format!(
                    "{:?} verification #{}\n{}\n{} {}\n{}\nSHA-256 {}\nPlan {}\nNo installation requested.",
                    e.source,
                    e.event,
                    e.summary(),
                    e.artifact.platform,
                    e.artifact.architecture,
                    e.artifact.url,
                    e.artifact.sha256,
                    e.plan
                );
                data.sections[4].push(Row::new(&title, e.summary(), &age, detail));
            }
        }
        Err(_) => data.sections[4].push(Row::new(
            "Verification history unavailable",
            String::new(),
            "Error",
            "Could not read the local verification log.".into(),
        )),
    }
    data.sections[4].append(&mut rest);
}
pub fn verification_summary(results: &[patchhandler::download::Outcome]) -> String {
    let passed = results.iter().filter(|r| r.result.is_ok()).count();
    let mut text = format!("{passed} of {} verified. No apps installed.", results.len());
    for outcome in results {
        let state = match outcome.result {
            Ok(bytes) => format!("Verified ({bytes} bytes)"),
            Err(e) => format!("Failed: {e:?}"),
        };
        text.push_str(&format!(
            "\n\n{} {}    /    {state}",
            outcome.id, outcome.version
        ));
    }
    text
}

#[test]
fn mixed_verification_results() {
    use patchhandler::download::{Failure, Outcome};
    let result = verification_summary(&[
        Outcome {
            id: "first".into(),
            version: "2.0".into(),
            result: Err(Failure::DigestMismatch),
        },
        Outcome {
            id: "second".into(),
            version: "3.0".into(),
            result: Ok(100),
        },
    ]);
    assert!(result.starts_with("1 of 2 verified. No apps installed."));
    assert!(result.contains("DigestMismatch") && result.contains("100 bytes"));
}
