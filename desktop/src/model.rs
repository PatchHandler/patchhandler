use crate::icons::Listing;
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
pub struct AdvisoryDetails {
    pub text: String,
    pub links: Option<patchhandler::advisory::SourceLinks>,
}
#[derive(Clone, Debug)]
pub struct Row {
    pub name: String,
    pub meta: String,
    pub status: String,
    pub detail: String,
    pub evidence: Option<AdvisoryDetails>,
    pub id: Option<&'static str>,
    pub alert: bool,
    pub available: bool,
    pub retry: Option<Retry>,
    pub recovery: Option<&'static str>,
    pub target: Option<String>,
    pub manager_receipt: Option<String>,
    pub direct_receipt: Option<std::sync::Arc<patchhandler::updates::results::Receipt>>,
    pub installed: bool,
    pub winget_index: Option<usize>,
    #[cfg(windows)]
    pub update_package: Option<String>,
    // Only rows retained from an explicit additional check. This grants no approval.
    pub additional_id: Option<String>,
    pub update_artwork: Option<Listing<String>>,
    pub cask_token: Option<String>,
    pub sdk_id: Option<String>,
    pub python_id: Option<String>,
    keywords: Option<String>,
}
impl Row {
    pub(crate) fn new(name: &str, meta: String, status: &str, detail: String) -> Self {
        Self {
            name: name.into(),
            meta,
            status: status.into(),
            detail,
            evidence: None,
            id: None,
            alert: false,
            available: false,
            retry: None,
            recovery: None,
            target: None,
            manager_receipt: None,
            direct_receipt: None,
            installed: false,
            winget_index: None,
            #[cfg(windows)]
            update_package: None,
            additional_id: None,
            update_artwork: None,
            cask_token: None,
            sdk_id: None,
            python_id: None,
            keywords: None,
        }
    }
    fn mark_installed(&mut self) {
        self.installed = true;
        self.status = "Installed".into();
        self.detail = "Already installed. Check Installed for version details.".into();
    }
    pub fn detail_target(&self) -> Option<(String, String)> {
        let version = self.target.clone()?;
        let id = if let Some(id) = self.id {
            id.to_owned()
        } else {
            match self.update_artwork.as_ref()? {
                Listing::WinGet(token) => patchhandler::exclusions::listing_id("windows", token),
                Listing::Cask(token) => patchhandler::exclusions::listing_id("macos", token),
            }
        };
        Some((id, version))
    }
    pub fn matches(&self, query: &str) -> bool {
        if let Some(text) = &self.keywords {
            return text.contains(query);
        }
        query.is_empty()
            || [&self.name, &self.meta, &self.status]
                .iter()
                .any(|s| s.to_lowercase().contains(query))
    }
}
#[derive(Default)]
pub struct Data {
    pub background: BackgroundCheck,
    pub folders: Option<Vec<PathBuf>>,
    pub badge: crate::badge::Badge,
    pub restored_window: Option<(u64, u64)>,
    pub badge_window: Option<(u64, u64)>,
    pub snapshots: Option<bool>,
    pub exclusions: Option<Vec<patchhandler::exclusions::Rule>>,
    pub sections: [Vec<Row>; 6],
    pub summary: String,
    pub scan_details: Option<String>,
    pub scan_problems: usize,
    pub advisories: report::AdvisorySummary,
    pub coverage: Option<publication::snapshot::Coverage>,
    pub winget: Option<publication::winget::Directory>,
}
fn inventory_coverage(inventory: &inventory::Inventory, demo: bool) -> String {
    let scope = if demo {
        "Sample inventory only. No installed software was scanned."
    } else if cfg!(target_os = "macos") {
        "Applications: /Applications and ~/Applications, including up to four subfolder levels, 256 folders and 4096 entries per root. App bundles are not searched for nested helpers. Symbolic links are skipped. Runtime locations, known command names on PATH and explicitly added search folders are checked separately. This is not a whole-disk search."
    } else {
        "Applications: machine and current-user uninstall registrations in both registry views, plus current-user Microsoft Store packages. Runtime locations, known command names on PATH and explicitly added search folders are checked separately. Other-user registrations and arbitrary disk locations are outside this scan."
    };
    let result = if inventory.unreadable == 0 {
        "No read or traversal problems were reported in the checked locations. This does not prove every installed app was found.".into()
    } else {
        format!(
            "Partial scan: {} read or coverage problems. Some locations could not be checked or exceeded scan limits. Results may omit apps. Fresh installation requires a complete scan; existing results remain available for review.",
            inventory.unreadable
        )
    };
    format!(
        "Scan coverage\n\n{result}\n\n{scope}\n\n{} observed installations. Unknown identities and versions stay unknown. Discovery does not verify publisher trust. No software was changed.",
        inventory.instances.len()
    )
}

#[test]
fn scan_coverage_distinguishes_partial_results_without_exposing_paths() {
    let mut inventory = inventory::Inventory::default();
    let complete = inventory_coverage(&inventory, false);
    assert!(complete.contains("does not prove every installed app"));
    inventory.unreadable = 2;
    inventory.instances.push(inventory::Instance {
        name: "private name".into(),
        publisher: None,
        version: None,
        staged_version: None,
        id: None,
        scope: "user",
        source: "fixture",
        identity: "private identity".into(),
        location: Some("/private/example/app".into()),
    });
    let partial = inventory_coverage(&inventory, false);
    assert!(partial.contains("Partial scan: 2"));
    assert!(partial.contains("Fresh installation requires a complete scan"));
    assert!(!partial.contains("private"));
    assert!(!partial.contains("No read or traversal problems"));
    assert!(inventory_coverage(&inventory, true).contains("Sample inventory only"));
}
impl Data {
    pub fn update_count(&self) -> usize {
        self.sections[1]
            .iter()
            .filter_map(|r| {
                r.additional_id
                    .as_deref()
                    .or_else(|| r.id.filter(|_| r.available))
            })
            .collect::<std::collections::BTreeSet<_>>()
            .len()
    }

    pub fn tray_badge(&self) -> crate::badge::Badge {
        use crate::badge::Badge;
        if matches!(self.badge, Badge::Attention { security: true, .. })
            || !self.sections[1]
                .iter()
                .any(|row| row.additional_id.is_some())
        {
            return self.badge;
        }
        Badge::Attention {
            count: self.update_count(),
            security: false,
        }
    }

    pub fn clear_restored_suggestions(&mut self) -> bool {
        if self.restored_window.take().is_none() {
            return false;
        }
        self.sections[1].retain(|row| row.additional_id.is_none());
        true
    }

    pub fn check_badge_time(&mut self, now: u64) -> Option<u64> {
        let restored = if let Some((start, end)) = self.restored_window {
            if (start..end).contains(&now) {
                Some((end - now).min(60))
            } else {
                self.clear_restored_suggestions();
                None
            }
        } else {
            None
        };
        self.check_catalog_badge_time(now)
            .into_iter()
            .chain(restored)
            .min()
    }

    fn check_catalog_badge_time(&mut self, now: u64) -> Option<u64> {
        use crate::badge::Badge;
        if !matches!(
            self.badge,
            Badge::Current | Badge::Partial { covered: 1.., .. }
        ) {
            return None;
        }
        if let Some((start, end)) = self.badge_window
            && (start..end).contains(&now)
        {
            return Some((end - now).min(60));
        }
        self.badge = crate::badge::Badge::Unknown;
        self.summary = "Catalog time is no longer valid. Check for updates again.".into();
        None
    }
    pub fn listing_details(&self, detail: String, index: Option<usize>) -> String {
        let Some(d) = &self.winget else { return detail };
        let Some(p) = index.and_then(|i| d.packages.get(i)) else {
            return detail;
        };
        match d.versions(&p.id) {
            Ok(versions) => format!(
                "{detail}\n\nWindows · {} versions\n{}",
                p.count,
                versions.join("    ")
            ),
            Err(_) => format!("{detail}\n\nVersion history could not be verified."),
        }
    }
    pub fn visible_rows<'a>(
        &'a self,
        tab: usize,
        overlay: Option<&'a [Row]>,
        query: &str,
    ) -> Vec<&'a Row> {
        let discover = tab == 3 && overlay.is_none();
        let term = if discover { query.trim() } else { query };
        let mut rows: Vec<_> = overlay
            .unwrap_or(&self.sections[tab])
            .iter()
            .filter(|r| r.matches(term))
            .collect();
        if discover && !term.is_empty() {
            rows.sort_by_cached_key(|row| {
                let rank = |id: &str| publication::catalog::search_rank(term, id, &row.name);
                let mut best = rank(row.id.or(row.cask_token.as_deref()).unwrap_or_default());
                if let Some(index) = row.winget_index
                    && let Some(package) = self.winget.as_ref().and_then(|d| d.packages.get(index))
                {
                    best = best.min(publication::catalog::search_rank(
                        term,
                        &package.id,
                        &package.name,
                    ));
                }
                if let Some(id) = row.id
                    && let Some(product) = patchhandler::known_products().find(|p| p.0 == id)
                {
                    best = best.min(rank(product.2)).min(rank(product.1));
                }
                best
            });
        }
        rows
    }

    fn add_winget(&mut self, d: publication::winget::Directory) {
        let rows = &mut self.sections[3];
        for (i, p) in d.packages.iter().enumerate() {
            if let Some(known) = patchhandler::known_products().find(|product| product.1 == p.id)
                && let Some(row) = rows.iter_mut().find(|row| row.id == Some(known.0))
            {
                row.winget_index = Some(i);
                row.keywords = Some(
                    format!(
                        "{} {} {} {} {} {}",
                        row.name,
                        row.meta,
                        p.id,
                        p.name,
                        p.publisher,
                        row.keywords.as_deref().unwrap_or_default()
                    )
                    .to_lowercase(),
                );
                continue;
            }
            let mut row = Row::new(
                &p.name,
                format!("{}    /    {}", p.id, p.publisher),
                "Windows",
                String::from("Windows app · Vulnerability coverage unknown."),
            );
            if patchhandler::runtime::manual_toolchain(&p.id) {
                row.status = "Protected toolchain".into();
                row.detail =
                    "Use the publisher's setup tool to preserve existing versions and defaults."
                        .into();
            }
            row.winget_index = Some(i);
            row.keywords = Some(format!("{} {}", row.name, row.meta).to_lowercase());
            rows.push(row);
        }
        self.winget = Some(d);
    }
}
pub fn cache() -> Result<PathBuf, String> {
    std::env::var_os("LOCALAPPDATA")
        .or_else(|| std::env::var_os("HOME"))
        .map(|p| PathBuf::from(p).join(".patchhandler/pilot-v1"))
        .ok_or_else(|| "Local profile unavailable".into())
}
pub fn catalog() -> PathBuf {
    if let Some(root) = crate::HOST_CATALOG.get() {
        return root.clone();
    }
    let next = std::env::current_exe()
        .ok()
        .and_then(|e| patchhandler::bundled_data(&e).map(|p| p.join("catalog")));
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
/// Why a supported app shows "Check unavailable": the signed catalog was expired, missing or
/// failed verification, so no version or security facts are shown for it.
const CATALOG_UNAVAILABLE: &str = "\n\nNot checked. The signed catalog could not be verified: it may have expired or failed to download. The latest version and security facts for this app stay unknown until a current catalog is available.";
fn unchecked_note(count: usize) -> String {
    match count {
        0 => String::new(),
        n => format!("   /   {n} not checked: catalog unavailable"),
    }
}
fn label(status: &str) -> &str {
    match status {
        "preserve_side_by_side" => "Protected runtime",
        "newer_version_listed" => "Update available",
        "matches_catalog" => "Up to date",
        "update_excluded" => "Excluded",
        "blocked_affected" => "Update blocked",
        "store_managed" => "Microsoft Store",
        "unmapped" => "Not supported",
        "version_missing" => "Version unknown",
        "policy_unavailable" => "Policy unavailable",
        "ahead_of_catalog" => "Newer version installed",
        "catalog_unavailable" => "Check unavailable",
        _ => "Unverified",
    }
}
fn previous_version(change: &patchhandler::observations::Change) -> Option<(&'static str, String)> {
    let before = change.before.as_ref()?;
    let after = change.after.as_ref()?;
    if before.product != after.product
        || before.scope != after.scope
        || before.source != after.source
    {
        return None;
    }
    let (id, ..) = patchhandler::known_products().find(|p| p.0 == before.product)?;
    let previous = before.version.as_deref()?;
    let current = after.version.as_deref()?;
    (patchhandler::numeric(previous)? < patchhandler::numeric(current)?)
        .then(|| (id, previous.to_owned()))
}

fn observation_row(change: &patchhandler::observations::Change, time: u64) -> Row {
    let mut row = Row::new(
        &change.description(),
        "Inventory observation".into(),
        &format!("{} min ago", time.saturating_sub(change.at) / 60),
        "An inventory change alone cannot confirm installation or removal.".into(),
    );
    if let Some((id, version)) = previous_version(change)
        && let Some(after) = &change.after
    {
        row.name = product_name(id).to_owned();
        row.meta = format!(
            "{}  \u{2192}  {}",
            version,
            after.version.as_deref().unwrap_or_default()
        );
        row.detail = format!(
            "Observed version change    /    {}\nThe previous version may no longer be available. Checking rollback makes no changes.",
            if after.scope == "machine" {
                "All users"
            } else {
                "Current user"
            }
        );
        row.id = Some(id);
        row.target = Some(version);
    }
    row
}

fn environment_display(value: &str) -> String {
    value.chars().map(|c| {
        if c.is_control() || matches!(c, '\u{061c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}') {
            '�'
        } else {
            c
        }
    }).collect()
}

fn conda_label(location: &str) -> String {
    let mut parts = location.rsplit(|c| c == '/' || (c == '\\' && !location.starts_with('/')));
    if parts.next() != Some("python.exe") && parts.next() != Some("bin") {
        return "Conda".into();
    }
    let Some(name) = parts.next().filter(|s| !s.trim().is_empty()) else {
        return "Conda".into();
    };
    if parts.next() == Some("envs") {
        format!("Conda · {name} · {}", parts.next().unwrap_or("envs"))
    } else {
        format!("Conda · {name} (base)")
    }
}

fn runtime_row(item: &inventory::Instance) -> Option<Row> {
    let family = item.runtime_family()?;
    let version = item.version.as_deref().unwrap_or("Unknown version");
    let scope = match item.scope {
        "machine" => "All users",
        "user" => "Current user",
        _ => "Scope unknown",
    };
    let label = match family {
        "python" => "Python",
        "java" => "Java",
        "nodejs" => "Node.js",
        "php" => "PHP",
        "rust" => "Rust",
        "dotnet-sdk" => ".NET SDK",
        "dotnet-runtime" => ".NET Runtime",
        "aspnet-runtime" => "ASP.NET Core Runtime",
        "windowsdesktop-runtime" => ".NET Windows Desktop Runtime",
        _ => return None,
    };
    let location = item.location.as_deref().unwrap_or("Location unavailable");
    let mut row = Row::new(
        &format!("{label} {version}"),
        scope.into(),
        "Protected runtime",
        format!(
            "{label} {version}\n{scope}\n{location}\n\nInstallation tag    {}\nThis copy is kept separately. Installing another series does not select this copy for replacement.",
            item.identity
        ),
    );
    if family == "rust" {
        row.meta = format!("{scope}    /    {}", item.identity);
    }
    if item.source == "portable-python" {
        row.meta = "Portable Python".into();
        row.detail = format!(
            "{label} {version}\n{}\n\nThis portable interpreter stays separate. Manage updates in its own folder.",
            environment_display(location)
        );
    }
    if item.source == "pyenv-header" {
        row.meta = format!("pyenv · {scope}");
        row.detail = format!(
            "{label} {version}\n{}\n{}\n\nManage this interpreter in pyenv. PatchHandler keeps each version separate.",
            row.meta,
            environment_display(location)
        );
    }
    if item.source == "conda-meta" {
        let path = environment_display(location);
        row.meta = conda_label(&path);
        row.detail = format!(
            "{label} {version}\n{}\n{scope}\n{path}\n\nManage this interpreter in Conda. PatchHandler keeps each environment separate.",
            row.meta
        );
    }
    row.sdk_id = patchhandler::portable::sdk_id(item);
    if family == "python"
        && let Some(branch) = patchhandler::runtime::python_series(version)
    {
        row.python_id = patchhandler::portable::python_id(item);
        row.update_artwork = Some(Listing::WinGet(format!("Python.Python.{branch}")));
    }
    row.keywords = Some(
        format!(
            "{} {scope} {} {} {} {location}",
            row.name, row.status, item.identity, row.meta
        )
        .to_lowercase(),
    );
    Some(row)
}

fn notice_row(f: &report::Notice, name: &str, version: &str, time: u64) -> Row {
    let affected = f.status == "affected";
    let d = &f.details;
    let reason = if affected {
        "This installed version matches a published affected range."
    } else {
        if d.affected.is_empty() && f.fixed.is_some() {
            "The publisher lists a fix but the affected version range is unclear. This finding is unverified."
        } else {
            "The available evidence does not confirm whether your version is affected."
        }
    };
    let fix = match &f.fixed {
        Some(v) => format!("Fixed in {v}. {}", d.remediation.guidance()),
        None => d.remediation.guidance().to_owned(),
    };
    let fix = match &d.staged_version {
        Some(version) => format!("Pending Chrome version {version}.\n{fix}"),
        None => fix,
    };
    let exploited = f
        .kev_added
        .as_ref()
        .map(|date| {
            format!("CISA added this CVE to its Known Exploited Vulnerabilities catalog on {date}.")
        })
        .unwrap_or_else(|| "Exploitation status unknown.".into());
    let discovery = match d.discovery.as_str() {
        "ai_assisted" => "AI-assisted discovery",
        _ => "Discovery method unknown",
    };
    let (title, summary) = match &d.description {
        Some(description) => (
            format!("{}   /   {}", f.cve, description.title),
            format!("{}\n\n", description.summary),
        ),
        None => (f.cve.clone(), String::new()),
    };
    use report::Remediation::*;
    let status = if !affected {
        "Unverified"
    } else {
        match d.remediation {
            StagedFix => "Fix staged",
            StagedAffected | StagedBelowFix => "Newer fix needed",
            StagedUnknown => "Check publisher",
            ListedUpdate => "Fix available",
            BlockedRelease => "Update blocked",
            NoFixListed => "No fix listed",
            Excluded => "Fix excluded",
            PolicyUnavailable => "Check settings",
            ListedVersionInsufficient | CheckPublisher => "Check publisher",
        }
    };
    let mut row = Row::new(
        &title,
        format!(
            "{name} {version}    /    {}    /    CVSS {:.1}{}",
            f.severity,
            d.score,
            if f.kev_added.is_some() {
                "    /    CISA KEV"
            } else {
                ""
            }
        ),
        status,
        format!("{summary}{reason}\n\n{fix}\n\n{exploited}"),
    );
    let ranges = if d.affected.is_empty() {
        "No affected range confirmed.".to_owned()
    } else {
        d.affected
            .iter()
            .map(|range| {
                let mut bounds = vec![];
                if let Some(v) = &range.start {
                    bounds.push(format!(
                        "{} {v}",
                        if range.include_start { "From" } else { "After" }
                    ));
                }
                if let Some(v) = &range.end {
                    bounds.push(format!(
                        "{} {v}",
                        if range.include_end {
                            "Through"
                        } else {
                            "Before"
                        }
                    ));
                }
                if bounds.is_empty() {
                    "All versions".to_string()
                } else {
                    bounds.join(" / ")
                }
            })
            .collect::<Vec<_>>()
            .join("\n")
    };
    let age = match time.saturating_sub(d.verified) / 3600 {
        0 => "less than an hour ago".into(),
        1 => "one hour ago".into(),
        h => format!("{h} hours ago"),
    };
    row.evidence = Some(AdvisoryDetails {
        links: d.links.clone(),
        text: format!(
            "Affected versions\n{ranges}\n\nPublished {}    Updated {}\nEvidence checked {age}\nReported by {}\n{discovery}\n\n{}    {}\n\nPublisher advisory\n{}\n\nCVE record\n{}",
            d.published.get(..10).unwrap_or("unknown"),
            d.updated.get(..10).unwrap_or("unknown"),
            d.reporter,
            d.cvss_source,
            d.vector,
            f.evidence,
            d.reference
        ),
    });
    row.alert = affected;
    row
}
fn release_security(
    feed: Option<&patchhandler::advisory::Feed>,
    platform: &str,
    version: &str,
) -> String {
    use patchhandler::advisory::ReleaseStatus::*;
    let mut rows = Vec::new();
    if let Some(feed) = feed.filter(|f| f.channel == "stable") {
        for item in &feed.entries {
            let Some(status) = item.release_status(platform, version) else {
                continue;
            };
            let title = item
                .description(&feed.id)
                .map(|d| format!("  /  {}", d.title))
                .unwrap_or_default();
            let kev = if item.kev_added.is_some() {
                "  /  CISA KEV"
            } else {
                ""
            };
            let fix = item
                .fixed
                .as_deref()
                .map(|v| format!("  /  Fix {v}"))
                .unwrap_or_default();
            rows.push((
                status,
                item.kev_added.is_none(),
                std::cmp::Reverse((item.score * 10.) as u32),
                format!("{}{}  /  {}{kev}{fix}", item.cve, title, item.severity),
            ));
        }
    }
    if rows.is_empty() {
        return "Security coverage unavailable for this release.".into();
    }
    rows.sort();
    let mut text = format!("Security for {version} ({platform})  /  Partial coverage");
    let mut group = None;
    for (status, _, _, line) in rows {
        if group != Some(status) {
            let label = match status {
                Affected => "Published affected range includes this version",
                Unknown => "Impact unverified",
                Fixed => "Fixed in this release",
                Earlier => "Fixed in earlier releases",
            };
            text.push_str(&format!("\n\n{label}"));
            group = Some(status);
        }
        text.push_str(&format!("\n{line}"));
    }
    text
}

use patchhandler::schedule::BackgroundCheck;

fn scheduled_notice(operation: Option<&str>, incomplete: bool, more: bool) -> Option<&'static str> {
    match operation {
        Some("scheduled-refreshed" | "scheduled-check" | "scheduled-no-matches") => {
            if incomplete {
                Some("Scheduled check incomplete. See History.")
            } else if more {
                Some("Scheduled check found more updates. Use Check more apps in Updates.")
            } else {
                None
            }
        }
        Some("scheduled-refresh-failed") => Some("Scheduled refresh failed. Using saved data."),
        Some("scheduled-refresh-deferred") => Some("Scheduled refresh deferred. Using saved data."),
        _ => Some("Scheduled result unavailable. Using saved data."),
    }
}

#[test]
fn scheduled_notice_requires_a_known_check_result() {
    for operation in [
        "scheduled-check",
        "scheduled-refreshed",
        "scheduled-no-matches",
    ] {
        assert!(scheduled_notice(Some(operation), false, false).is_none());
    }
    assert!(
        scheduled_notice(Some("scheduled-no-matches"), true, false)
            .unwrap()
            .contains("incomplete")
    );
    assert!(
        scheduled_notice(Some("scheduled-refreshed"), false, true)
            .unwrap()
            .contains("more updates")
    );
    for operation in [
        Some("scheduled-refresh-failed"),
        Some("scheduled-refresh-deferred"),
        Some("check"),
        None,
    ] {
        assert!(scheduled_notice(operation, false, false).is_some());
    }
}

use patchhandler::schedule::daily;

pub type ActiveSchedule = (daily::Time, daily::Options);

fn scheduled_refresh(
    expected: ActiveSchedule,
    registered: Option<ActiveSchedule>,
) -> Result<bool, String> {
    if registered != Some(expected) {
        return Err("Schedule changed. Refresh Settings and try again.".into());
    }
    Ok(expected.1.refresh)
}

#[test]
fn run_now_requires_unchanged_native_schedule() {
    let time = daily::Time { hour: 9, minute: 0 };
    for refresh in [true, false] {
        let options = daily::Options {
            refresh,
            ..Default::default()
        };
        let expected = (time, options);
        assert_eq!(scheduled_refresh(expected, Some(expected)), Ok(refresh));
        assert!(scheduled_refresh(expected, None).is_err());
        assert!(
            scheduled_refresh(
                expected,
                Some((
                    time,
                    daily::Options {
                        refresh: !refresh,
                        ..options
                    }
                ))
            )
            .is_err()
        );
        assert!(
            scheduled_refresh(expected, Some((daily::Time { hour: 10, ..time }, options))).is_err()
        );
    }
}

pub fn scan(
    demo: bool,
    record: bool,
    sync: Option<bool>,
    schedule: Option<ActiveSchedule>,
) -> Result<Data, String> {
    let cache = cache()?;
    let (_activity, _scheduled, run_online) = if let Some(expected) = schedule {
        if demo || !record || sync.is_some() {
            return Err("Invalid scheduled check.".into());
        }
        let locks = patchhandler::schedule::scheduled_guard(&cache).map_err(|e| e.to_string())?;
        let refresh = scheduled_refresh(
            expected,
            daily::apply_options(daily::Action::Status, expected.1)?,
        )?;
        (None, Some(locks), Some(refresh))
    } else if demo {
        (None, None, None)
    } else {
        (
            Some(patchhandler::schedule::guard(&cache).map_err(|e| e.to_string())?),
            None,
            (record && sync == Some(false)).then_some(true),
        )
    };
    let folder = catalog();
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
            staged_version: None,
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
    use patchhandler::schedule::Background;
    let background = match run_online {
        Some(false) => Some(Background::Offline),
        Some(true) => Some(Background::desktop_refresh(
            &folder,
            &cache,
            &inventory,
            _scheduled.is_some(),
        )),
        None => None,
    };
    let status = if !demo && sync == Some(true) {
        let ids: Vec<_> = patchhandler::known_products().map(|p| p.0).collect();
        publication::catalog::refresh_status(&folder, &cache, os, &ids).err()
    } else {
        match background {
            Some(Background::Deferred(reason)) => Some(reason.label()),
            Some(Background::Failed) => Some("Could not refresh. Using saved data."),
            _ => None,
        }
    };
    let time = now();
    let (mut report, expires) = report::check_with_expiry(inventory, &folder, &cache, os, time);
    if let (Some(mode), Some((activity, _))) = (background, &_scheduled) {
        report.additional =
            patchhandler::schedule::Additional::daily(mode, &folder, &cache, activity, &report);
    }
    let directory = publication::winget::Directory::current(&folder, &cache).ok();
    let mac = publication::cask::Directory::current(&folder, &cache).ok();
    let mut data = Data {
        background: Default::default(),
        scan_details: Some(inventory_coverage(&report.inventory, demo)),
        scan_problems: report.inventory.unreadable,
        advisories: report.advisory_summary(),
        folders: saved_folders(&cache, demo),
        coverage: publication::snapshot::combined_counts(
            &folder,
            &cache,
            os,
            time,
            directory.as_ref(),
            mac.as_ref(),
        )
        .ok(),
        badge: crate::badge::Badge::from_report(&report),
        badge_window: expires.map(|end| (time, end)),
        ..Default::default()
    };
    let mut mapped = 0;
    let mut store = 0;
    let mut unchecked = 0;
    let mut notices = Vec::new();

    let hints = directory
        .as_ref()
        .and_then(|d| d.local_matches(&report.inventory.instances).ok())
        .unwrap_or_default();
    for (index, (item, a)) in report
        .inventory
        .instances
        .iter()
        .zip(&report.assessments)
        .enumerate()
    {
        let v = item.version.as_deref().unwrap_or("unknown");
        if item.id.is_some() && a.latest.is_some() {
            mapped += 1
        }

        if a.status == "preserve_side_by_side"
            && let Some(runtime) = runtime_row(item)
        {
            data.sections[0].push(runtime);
            continue;
        }
        let mut row = Row::new(
            &item.name,
            format!("Version {v}"),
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
        if let Some(observed) = a.observed {
            let source = if a.cached {
                "Verified cache"
            } else {
                "Verified catalog"
            };
            row.detail.push_str(&format!(
                "\n{source}    /    Version observed {} min ago",
                time.saturating_sub(observed) / 60
            ));
        }
        if let Some(&p) = hints.get(&index)
            && let Some(d) = &directory
        {
            row.winget_index = Some(p);
            row.detail
                .push_str(&format!("\nPossible match: {}", d.packages[p].id));
        }
        if item.source == "path-command" {
            row.status = "CLI tool".into();
            row.detail = format!(
                "{}\nVersion {v}\n{}\n\nFound on PATH. Updates unavailable.",
                item.identity,
                item.location.as_deref().unwrap_or_default()
            );
        }
        if item.source == "portable-folder" {
            row.status = "Portable".into();
            row.detail = format!(
                "Version {v}\n{}\n\nDetected in a selected folder. Updates unavailable.",
                item.location.as_deref().unwrap_or_default()
            );
        }
        if item.source == "msix-store" {
            store += 1;
            if let Some(arch) = item.store_architecture() {
                row.meta = format!("Package {v}    /    {arch}");
            }
            row.detail = format!(
                "Update this app through Microsoft Store > Library. PatchHandler does not compare Store package versions with direct downloads.\n\nPublisher: {}\nPackage version: {v}\nPackage identity: {}\nLocation: {}",
                item.publisher.as_deref().unwrap_or("unknown"),
                item.identity,
                item.location.as_deref().unwrap_or("not recorded")
            );
        }
        if let Some(staged) = &item.staged_version {
            row.detail.push_str(&format!("\n\nChrome has staged {staged}. The main executable still reports {v}. Open Help > About Google Chrome to finish updating, then check again. The running browser version is unknown."));
            row.status = "Update staged".into();
        }
        row.id = item.id;
        if a.status == "catalog_unavailable" {
            unchecked += 1;
            row.detail.push_str(CATALOG_UNAVAILABLE);
        }
        if !a.blocked_by.is_empty() {
            row.detail.push_str(&format!("\n\nCatalog release blocked by {}. Check the publisher for a newer release. These CVEs refer to the listed version. See Vulnerabilities for the installed copy.",a.blocked_by.join(", ")));
        }
        if matches!(
            a.status,
            "newer_version_listed" | "update_excluded" | "blocked_affected"
        ) {
            data.sections[1].push(update_row(&row, a, v, item.staged_version.as_deref()));
        }
        for f in &a.findings {
            notices.push((f, notice_row(f, &item.name, v, time)));
        }
        data.sections[0].push(row)
    }
    if !demo {
        mark_open_updates(&mut data.sections[1], patchhandler::updates::open_products);
    }
    data.sections[0].sort_by_cached_key(|r| {
        (
            r.id.is_none(),
            r.status != "Protected runtime",
            r.name.to_lowercase(),
        )
    });
    notices.sort_by(|(a, _), (b, _)| a.priority().cmp(&b.priority()));
    data.sections[2] = notices.into_iter().map(|(_, row)| row).collect();
    for (id, _, _, name) in patchhandler::known_products() {
        let mut security = None;
        let mut row = match publication::lookup(&folder, &cache, os, id, time) {
            Ok((record, _, feed)) => {
                security = Some(release_security(feed.as_ref(), os, &record.version));
                Row::new(
                    name,
                    format!("{}    /    {}    /    stable", record.version, os),
                    "Verified",
                    format!(
                        "{}\n{}\nSelect supported apps to preview an installation plan.",
                        id, record.url
                    ),
                )
            }
            Err(_) if !PRODUCTS.iter().any(|p| p.0 == id) => continue,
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
        if cfg!(windows)
            && report
                .inventory
                .instances
                .iter()
                .any(|item| item.id == Some(id))
        {
            row.mark_installed();
        }
        if let Some(summary) = security {
            row.detail.push_str(&format!("\n\n{summary}"));
            row.keywords =
                Some(format!("{} {} {} {summary}", row.name, row.meta, row.status).to_lowercase());
        }
        data.sections[3].push(row)
    }
    if let Some(directory) = directory {
        data.add_winget(directory);
        if cfg!(windows) && !hints.is_empty() {
            let possible: std::collections::BTreeSet<_> = hints.values().copied().collect();
            for row in &mut data.sections[3] {
                if !row.installed
                    && row
                        .winget_index
                        .is_some_and(|index| possible.contains(&index))
                {
                    row.status = "Possible match".into();
                    row.detail.push_str("\nAn installed app has matching metadata. Windows will check its package ID before installation.");
                }
            }
        }
    }
    if let Some(mac) = mac {
        #[cfg(target_os = "macos")]
        let local_tag = publication::cask::updates::local_tag().ok();
        #[cfg(not(target_os = "macos"))]
        let local_tag: Option<String> = None;
        for (token, (name, tags)) in mac.casks {
            let local_version = local_tag
                .as_ref()
                .and_then(|tag| tags.get(tag))
                .and_then(Clone::clone);
            let mut groups = std::collections::BTreeMap::<String, Vec<String>>::new();
            for (tag, v) in tags {
                let label = if let Some(os) = tag.strip_prefix("arm64_") {
                    format!("Apple silicon {}", os.replace('_', " "))
                } else {
                    format!("Intel {}", tag.replace('_', " "))
                };
                groups
                    .entry(v.unwrap_or_else(|| "Unknown".into()))
                    .or_default()
                    .push(label);
            }
            let mut detail = format!("Homebrew · {token}");
            if cfg!(target_os = "macos") {
                detail.push_str(&format!(
                    "\nThis Mac · {}\n",
                    local_version
                        .as_deref()
                        .unwrap_or("No matching version listed")
                ));
            }
            for (version, systems) in groups {
                detail.push_str(&format!("\n{version} · {}", systems.join(", ")));
            }
            if let Some(product) = patchhandler::known_products().find(|p| p.2 == token)
                && let Some(row) = data.sections[3]
                    .iter_mut()
                    .find(|r| r.id == Some(product.0))
            {
                row.detail.push_str(&format!("\n\n{detail}"));
                let mut keys = row.keywords.take().unwrap_or_else(|| {
                    format!("{} {} {}", row.name, row.meta, row.status).to_lowercase()
                });
                keys.push_str(&format!(" {token} {}", name.to_lowercase()));
                row.keywords = Some(keys);
            } else {
                let meta =
                    local_version.map_or_else(|| token.clone(), |v| format!("{token} · {v}"));
                let mut row = Row::new(&name, meta, "macOS", detail);
                row.cask_token = Some(token);
                data.sections[3].push(row);
            }
        }
    }
    data.sections[3].sort_by_cached_key(|r| (r.id.is_none(), r.name.to_lowercase()));
    let saved = match background {
        Some(mode) => mode
            .finish(&cache, time, &report)
            .is_ok_and(|(_, _, saved)| saved),
        None => demo || !record || report::record(&cache, "check", time, &report).is_ok(),
    };
    if !demo {
        match publication::winget::results::history(&cache) {
            Ok(events) => {
                let mut seen = std::collections::BTreeSet::new();
                for e in events.into_iter().rev() {
                    let mut row = Row::new(
                        &e.id,
                        format!(
                            "{} · {} min ago",
                            e.version_label(),
                            time.saturating_sub(e.at) / 60
                        ),
                        e.state.label(),
                        format!(
                            "{} {}\n{}{}\nReviewed SHA-256 {}",
                            e.id,
                            e.version_label(),
                            e.description(),
                            e.state
                                .guidance()
                                .map(|text| format!("\n{text}"))
                                .unwrap_or_default(),
                            e.sha256
                        ),
                    );
                    if cfg!(windows)
                        && seen.insert(e.id.to_ascii_lowercase())
                        && e.state.can_recheck()
                    {
                        row.manager_receipt = e.fingerprint().ok();
                    }
                    data.sections[4].push(row);
                }
            }
            Err(_) => data.sections[4].push(Row::new(
                "Windows installations",
                String::new(),
                "Unavailable",
                "Local results could not be read.".into(),
            )),
        }
        match patchhandler::updates::results::history(&cache) {
            Ok(rows) => {
                let mut seen = std::collections::BTreeSet::new();
                for row in rows.iter().rev() {
                    let mut details = row.description();
                    let latest = seen.insert(&row.artifact.id);
                    if latest && row.state == patchhandler::updates::results::State::Unknown {
                        details.push_str("\n\n");
                        details.push_str(&row.observe(&report.inventory).description());
                    }
                    let mut receipt = Row::new(
                        &row.artifact.id,
                        match row.restart_report() {
                            Some(restart) => {
                                format!("{} · {}", row.artifact.version, restart.label())
                            }
                            None => format!("Installer for {}", row.artifact.version),
                        },
                        row.state.label(),
                        details,
                    );
                    if latest && row.artifact.platform == os {
                        receipt.direct_receipt = Some(std::sync::Arc::new(row.clone()));
                    }
                    if row.state == patchhandler::updates::results::State::Verified
                        && row.artifact.platform == os
                        && patchhandler::numeric(&row.artifact.version).is_some()
                        && let Some((id, ..)) =
                            patchhandler::known_products().find(|p| p.0 == row.artifact.id)
                    {
                        receipt.id = Some(id);
                        receipt.target = Some(row.artifact.version.clone());
                    }
                    if row.state == patchhandler::updates::results::State::Failed
                        && row.artifact.platform == os
                    {
                        receipt.recovery = publisher_page(&row.artifact.id);
                    }
                    data.sections[4].push(receipt);
                }
            }
            Err(_) => data.sections[4].push(Row::new(
                "Installation history",
                "Could not read local results".into(),
                "Unavailable",
                "Installation results could not be verified.".into(),
            )),
        }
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
                data.sections[4].push(observation_row(change, time));
            }
        }
        if let Ok(policy) = patchhandler::exclusions::Policy::load(&cache) {
            for row in &mut data.sections[1] {
                explain_exclusion(row, &policy);
            }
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
    let events = (!demo).then(|| report::history(&cache).ok()).flatten();
    data.background = BackgroundCheck::latest(events.as_deref());
    #[cfg(any(windows, target_os = "macos"))]
    if sync.is_none()
        && report.inventory.unreadable == 0
        && let (Some(guard), Some(history)) = (_activity.as_ref(), events.as_deref())
        && let Ok(saved) = patchhandler::schedule::Additional::restore(
            &folder, &cache, history, time, &report, guard,
        )
    {
        data.restored_window = saved.restored_window();
        #[cfg(windows)]
        if let Some(directory) = &data.winget {
            let mut rows = Vec::new();
            for (key, version) in saved.targets() {
                let Some(id) = key.strip_prefix("windows:") else {
                    continue;
                };
                let Some(package) = directory.packages.iter().find(|p| p.id == id) else {
                    continue;
                };
                let mut row = Row::new(
                    &package.name,
                    format!("Scheduled check    {version}"),
                    "Possible update",
                    format!(
                        "{id}\nLast scheduled target    {version}\n\nReview checks the installed version and current offer again before confirmation."
                    ),
                );
                row.additional_id = Some(key.to_owned());
                row.target = Some(version.to_owned());
                row.keywords = Some(format!("{} {} {}", package.name, id, version).to_lowercase());
                row.update_package = Some(id.to_owned());
                row.update_artwork = Some(Listing::WinGet(id.to_owned()));
                rows.push(row);
            }
            rows.sort_by_cached_key(|r| r.name.to_lowercase());
            AdditionalUpdates {
                hidden_since_check: 0,
                skipped: None,
                rows,
                summary: String::new(),
            }
            .sync_review_rows(&mut data.sections[1]);
        }
        #[cfg(target_os = "macos")]
        {
            let mut saved = saved;
            if let Some(packages) = saved.packages.take()
                && let Ok(mut extra) = package_rows(packages)
            {
                extra.rows.retain(|row| {
                    saved.targets().any(|(id, v)| {
                        row.additional_id.as_deref() == Some(id) && row.target.as_deref() == Some(v)
                    })
                });
                extra.sync_review_rows(&mut data.sections[1]);
            }
        }
    }
    // A scheduled signal triggers a local rescan. Keep the refresh outcome
    // from the scheduler without performing a second network request.
    let status = if !demo && !record {
        let latest = events.as_ref().and_then(|rows| rows.last());
        scheduled_notice(
            latest.map(|event| event.operation.as_str()),
            latest.is_some_and(|e| e.unavailable > 0 || e.unreadable > 0),
            latest
                .and_then(|e| e.updates)
                .is_some_and(|n| n > data.update_count()),
        )
    } else {
        status
    };
    if let Some(events) = events {
        for e in events.into_iter().rev() {
            data.sections[4].push(Row::new(
                &format!("{}  ·  {} entries", match e.operation.as_str(){
                    "scan"=>"Software scan",
                    "check"=>"Update check",
                    "vulnerabilities"=>"Security check",
                    "scheduled-check"=>"Scheduled local check",
                    "scheduled-no-matches"=>"Scheduled check · No primary matches",
                    "scheduled-refresh-deferred"=>"Scheduled check · Refresh skipped",
                    "scheduled-refreshed"=>"Scheduled check · Catalog refreshed",
                    "scheduled-refresh-failed"=>"Scheduled check · Refresh failed",
                    other=>other,
                }, e.instances),
                format!(
                    "{} mapped    /    {} affected installations    /    {} unreadable",
                    e.mapped, e.affected, e.unreadable
                ),
                &format!("{} min ago", time.saturating_sub(e.timestamp) / 60),
                format!(
                    "{}UTC epoch {}\n{} catalog or exclusion checks unavailable\n{} updates listed{}{}",
                    e.refresh_deferred.map(|r|format!("{}\n",r.label())).unwrap_or_default(),
                    e.timestamp,
                    e.unavailable,
                    e.updates
                        .map(|n| n.to_string())
                        .unwrap_or_else(|| "Unknown".into()),
                    e.advisory_summary.map(|s|format!("\n{}",s.label())).unwrap_or_default(),
                    e.notification
                        .map(|n| format!("\n{}", n.label()))
                        .unwrap_or_default()
                ),
            ));
        }
    }
    let unreadable = report.inventory.unreadable;
    data.summary = format!(
        "{} installed   /   {} supported{}{}{}{}",
        data.sections[0].len(),
        mapped,
        unchecked_note(unchecked),
        if store == 0 {
            String::new()
        } else {
            format!("   /   {store} Store")
        },
        if unreadable == 0 {
            String::new()
        } else {
            format!("  /  {unreadable} unreadable or skipped")
        },
        if saved {
            ""
        } else {
            "   ·   History write failed"
        }
    );
    if let Some(message) = status {
        data.badge = data.badge.incomplete_refresh();
        data.summary = format!("{message}   |   {}", data.summary);
    }
    #[cfg(any(windows, target_os = "macos"))]
    if report.additional.failed() && report.additional.packages.is_some() {
        data.badge = data.badge.incomplete_refresh();
        data.summary.push_str(" | Installation recheck incomplete");
    }
    #[cfg(any(windows, target_os = "macos"))]
    if report.additional.failed() && report.additional.packages.is_none() {
        data.badge = data.badge.incomplete_refresh();
        data.summary.push_str(" | Could not check more apps");
    } else if report.additional.packages.is_some()
        || (allow_extra_check(demo, sync, background, status.is_none())
            && patchhandler::preferences::Preferences::load(&cache).is_ok_and(|p| p.more_apps))
    {
        let result = if let Some(packages) = report.additional.packages.take() {
            package_rows(packages).map(|mut extra| {
                extra.rows.retain(|row| {
                    row.additional_id
                        .as_deref()
                        .is_some_and(|id| report.additional.targets().any(|(key, _)| key == id))
                });
                extra
            })
        } else {
            drop((_activity, _scheduled));
            additional_updates()
        };
        match result {
            Ok(extra) => extra.sync_review_rows(&mut data.sections[1]),
            Err(_) => {
                data.badge = data.badge.incomplete_refresh();
                data.summary.push_str(" | Could not check more apps");
            }
        }
    }
    Ok(data)
}

#[cfg(any(windows, target_os = "macos", test))]
fn allow_extra_check(
    demo: bool,
    sync: Option<bool>,
    background: Option<patchhandler::schedule::Background>,
    success: bool,
) -> bool {
    !demo
        && success
        && (sync == Some(true)
            || matches!(
                background,
                Some(
                    patchhandler::schedule::Background::Refreshed
                        | patchhandler::schedule::Background::PackagesOnly
                )
            ))
}

#[test]
fn extra_checks_follow_successful_online_desktop_refreshes_only() {
    use patchhandler::schedule::Background::*;
    assert!(allow_extra_check(false, Some(true), None, true));
    assert!(allow_extra_check(false, None, Some(Refreshed), true));
    assert!(allow_extra_check(false, None, Some(PackagesOnly), true));
    assert!(!allow_extra_check(false, None, Some(NoMatches), true));
    assert!(allow_extra_check(false, Some(false), Some(Refreshed), true));
    assert!(!allow_extra_check(false, None, None, true));
    assert!(!allow_extra_check(false, None, Some(Offline), true));
    assert!(!allow_extra_check(false, Some(false), Some(Failed), false));
    assert!(!allow_extra_check(false, Some(true), None, false));
    assert!(!allow_extra_check(true, Some(true), None, true));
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
                let title = format!(
                    "Verify {} {}",
                    product_name(&e.artifact.id),
                    e.artifact.version
                );
                let age = format!("{} min ago", time.saturating_sub(e.timestamp) / 60);
                let detail = format!(
                    "{:?} verification #{}\n{} {}\n{}\nSHA-256 {}\nPlan {}\nNo installation requested.",
                    e.source,
                    e.event,
                    e.artifact.platform,
                    e.artifact.architecture,
                    e.artifact.url,
                    e.artifact.sha256,
                    e.plan
                );
                let mut row = Row::new(&title, e.summary(), &age, detail);
                if let patchhandler::download::audit::State::Failed(reason) = e.state
                    && e.publisher
                    && e.artifact.platform == std::env::consts::OS
                {
                    row.recovery = publisher_page(&e.artifact.id);
                    row.retry = retry_id(&e.artifact.id, reason).map(|id| Retry::new(id, e.source));
                }
                data.sections[4].push(row);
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
/// The saved portable folders. None in the demo and when the list cannot be read, which Settings
/// reports as "Folder list unavailable"; a missing file is an empty list.
fn saved_folders(cache: &std::path::Path, demo: bool) -> Option<Vec<PathBuf>> {
    (!demo)
        .then(|| inventory::folders::load(cache).ok())
        .flatten()
}
#[test]
fn damaged_folder_lists_are_unavailable_not_empty() -> std::io::Result<()> {
    let tmp = tempfile::tempdir()?;
    assert_eq!(saved_folders(tmp.path(), false), Some(Vec::new()));
    assert_eq!(saved_folders(tmp.path(), true), None);
    for damaged in [&b"{not json"[..], b""] {
        std::fs::write(tmp.path().join("search-folders.json"), damaged)?;
        assert_eq!(saved_folders(tmp.path(), false), None);
        assert_eq!(
            std::fs::read(tmp.path().join("search-folders.json"))?,
            damaged
        );
    }
    Ok(())
}
/// Literal product pages only. Never open a feed or receipt URL for recovery.
pub fn publisher_page(id: &str) -> Option<&'static str> {
    Some(match id {
        "bitwarden.bitwarden" => "https://bitwarden.com/",
        "audacity.audacity" => "https://www.audacityteam.org/",
        "google.chrome" => "https://www.google.com/chrome/",
        "microsoft.visualstudiocode" => "https://code.visualstudio.com/",
        "obsproject.obsstudio" => "https://obsproject.com/",
        "discord.discord" => "https://discord.com/",
        "blenderfoundation.blender" => "https://www.blender.org/",
        "mozilla.firefox" => "https://www.firefox.com/",
        "obsidian.obsidian" => "https://obsidian.md/",
        "videolan.vlc" => "https://www.videolan.org/vlc/",
        "microsoft.edge" => "https://www.microsoft.com/edge",
        "brave.brave" => "https://brave.com/",
        "slacktechnologies.slack" => "https://slack.com/",
        "zoom.zoom" => "https://www.zoom.com/",
        "handbrake.handbrake" => "https://handbrake.fr/",
        _ => return None,
    })
}
#[test]
fn publisher_pages_require_exact_reviewed_ids() {
    for (id, ..) in patchhandler::known_products() {
        let page = publisher_page(id).unwrap();
        assert!(page.starts_with("https://") && !page.contains(['?', '#', '@']));
        assert_eq!(publisher_page(&format!("{id}/other")), None);
    }
    assert_eq!(publisher_page("Mozilla.Firefox"), None);
    assert_eq!(publisher_page("https://example.com"), None);
    assert_eq!(publisher_page(""), None);
}

fn product_name(id: &str) -> &str {
    patchhandler::known_products()
        .find(|p| p.0 == id)
        .map_or(id, |p| p.3)
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Retry {
    Update(&'static str),
    Skipped(&'static str),
    Download(&'static str),
}
impl Retry {
    pub fn new(id: &'static str, source: patchhandler::download::audit::Source) -> Self {
        match source {
            patchhandler::download::audit::Source::DesktopUpdates => Self::Update(id),
            _ => Self::Download(id),
        }
    }
}
/// Session-only IDs. No offers, approvals or executable arguments are retained.
#[cfg(windows)]
pub(crate) struct WindowsGroups {
    ids: Vec<String>,
    page: usize,
}
#[cfg(windows)]
impl WindowsGroups {
    const SIZE: usize = publication::winget::handoff::Batch::LIMIT;
    pub fn new(ids: Vec<String>) -> Option<Self> {
        (!ids.is_empty() && ids.len() <= 256).then_some(Self { ids, page: 0 })
    }
    pub fn count(&self) -> usize {
        self.ids.len().div_ceil(Self::SIZE)
    }
    pub fn current(&self) -> &[String] {
        let start = self.page * Self::SIZE;
        &self.ids[start..self.ids.len().min(start + Self::SIZE)]
    }
    pub fn text(&self) -> String {
        format!(
            "Windows group {} of {}\n\n{}\n\nReview checks these apps again. Each group requires separate confirmation. No other group will start automatically.",
            self.page + 1,
            self.count(),
            self.current().join("\n")
        )
    }
    pub fn selection(&self, visible: &str) -> Option<Vec<String>> {
        (self.text() == visible).then(|| self.current().to_vec())
    }
    pub fn can_move(&self, forward: bool) -> bool {
        if forward {
            self.page + 1 < self.count()
        } else {
            self.page > 0
        }
    }
    pub fn move_page(&mut self, forward: bool, visible: &str) -> Option<String> {
        if !self.can_move(forward) || self.text() != visible {
            return None;
        }
        if forward {
            self.page += 1
        } else {
            self.page -= 1
        }
        Some(self.text())
    }
}

/// Clipboard data is never an approval. Each review rechecks the selected IDs.
pub(crate) struct ImportedList {
    #[cfg(windows)]
    pub windows: Vec<String>,
    pub text: String,
    pub ids: Vec<String>,
}
impl ImportedList {
    pub fn preview(
        review: &patchhandler::portable::Review,
        installed: &[Row],
        discover: &[Row],
    ) -> Self {
        let items = review.plan.as_ref().map(|p| p.items()).unwrap_or_default();
        let mut result = Self::from_items(items, &review.unsupported, installed, discover);
        for mapping in &review.mappings {
            result.text.push_str(&format!("\n{}", mapping.label()));
        }
        for key in &review.other_platform {
            result
                .text
                .push_str(&format!("\n{key}  |  Different platform"));
        }
        for key in &review.excluded_listings {
            result
                .text
                .push_str(&format!("\n{key}  |  Excluded on this computer"));
        }
        for key in &review.listings {
            if let Some(id) = patchhandler::portable::listing_product(key)
                && (installed.iter().any(|r| r.id == Some(id))
                    || discover.iter().any(|r| r.installed && r.id == Some(id)))
            {
                result
                    .text
                    .push_str(&format!("\n{key}  |  Already installed"));
                continue;
            }
            #[cfg(windows)]
            if let Some(id) = key.strip_prefix("windows:") {
                result.windows.push(id.to_owned());
                result
                    .text
                    .push_str(&format!("\n{id}  |  Separate Windows review"));
                continue;
            }
            result.text.push_str(&format!("\n{key}  |  Manual setup"));
        }
        #[cfg(windows)]
        if result.windows.len() > publication::winget::handoff::Batch::LIMIT {
            result
                .text
                .push_str("\nChoose a Windows group to review up to five apps at a time.");
        }
        for label in &review.manual_sdk_bands {
            let key = format!("dotnet.sdk.{label}");
            let status = if installed.iter().any(|r| r.sdk_id.as_deref() == Some(&key)) {
                "Band detected. Keep existing copies."
            } else {
                "Not detected. Check manually before adding this band."
            };
            result
                .text
                .push_str(&format!("\n.NET SDK {label}  |  {status}"));
        }
        for branch in &review.manual_python_series {
            let key = format!("python.series.{branch}");
            let present = installed
                .iter()
                .any(|r| r.python_id.as_deref() == Some(&key));
            let status = if present {
                "Series detected. Keep existing copies."
            } else {
                "Not detected. Check manually before adding this series."
            };
            result
                .text
                .push_str(&format!("\nPython {branch}  |  {status}"));
        }
        result
    }
    fn from_items(
        items: &[patchhandler::publication::plan::Selection],
        unsupported: &[String],
        installed: &[Row],
        discover: &[Row],
    ) -> Self {
        let mut ids = Vec::new();
        let mut text = String::from(
            "Imported apps\nReview checks this computer before any download. Your Discover selection stays separate.\n",
        );
        for item in items {
            let matches = |r: &Row| r.id == Some(item.id.as_str());
            let status = if installed.iter().any(matches)
                || discover.iter().any(|r| matches(r) && r.installed)
            {
                "Already installed"
            } else if !discover.iter().any(matches) {
                "Unavailable for this computer"
            } else if let Some(reason) = patchhandler::download::desktop_skip_reason(item) {
                reason
            } else {
                ids.push(item.id.clone());
                "Ready for review"
            };
            text.push_str(&format!(
                "\n{} {}  |  {status}\n{}",
                item.name, item.version, item.id
            ));
        }
        for id in unsupported {
            text.push_str(&format!("\n{id}  |  Unknown app"));
        }
        Self {
            text,
            ids,
            #[cfg(windows)]
            windows: vec![],
        }
    }
}
#[cfg(any(windows, target_os = "macos"))]
#[test]
fn import_review_filters_by_identity_installation_and_artifact() {
    use patchhandler::{installer::Artifact, publication::plan::Selection};
    let id = "mozilla.firefox";
    let mut row = Row::new("Firefox", String::new(), "Verified", String::new());
    row.id = Some(id);
    let mut artifact = Artifact::expected(id, "162.0", std::env::consts::OS, "x64").unwrap();
    artifact.sha256 = "ab".repeat(32);
    let mut items = [Selection {
        security: None,
        id: id.into(),
        name: "Firefox".into(),
        version: "162.0".into(),
        artifact: Some(artifact),
        privileges: "",
        interaction: "",
        status: "preview_only",
    }];
    let rows = std::slice::from_ref(&row);
    let preview = ImportedList::from_items(&items, &["other.firefox".into()], &[], rows);
    assert_eq!(preview.ids, [id]);
    assert!(preview.text.contains("other.firefox  |  Unknown app"));
    assert!(
        ImportedList::from_items(&items, &[], rows, rows)
            .ids
            .is_empty()
    );
    assert!(
        ImportedList::from_items(&items, &[], &[], &[])
            .ids
            .is_empty()
    );
    items[0].artifact = None;
    assert!(
        ImportedList::from_items(&items, &[], &[], rows)
            .ids
            .is_empty()
    );
}
/// Local to this process. Only product IDs survive deferral.
#[derive(Default)]
pub struct DeferredReviews {
    groups: std::collections::BTreeMap<usize, std::collections::BTreeSet<&'static str>>,
}
impl DeferredReviews {
    pub fn retain_available(
        &mut self,
        rows: &[Row],
        selected: &std::collections::BTreeSet<&'static str>,
    ) {
        self.groups.entry(1).or_default().extend(
            rows.iter()
                .filter(|r| r.available)
                .filter_map(|r| r.id)
                .filter(|id| selected.contains(id)),
        );
    }
    pub fn save_remaining<'a>(
        &mut self,
        selected: &str,
        ready: impl Iterator<Item = &'a str>,
        retry: &[Retry],
    ) {
        self.save(retry);
        let group = self.groups.entry(1).or_default();
        group.extend(ready.filter_map(|id| {
            patchhandler::known_products()
                .find(|p| p.0 == id)
                .map(|p| p.0)
        }));
        group.remove(selected);
    }
    pub fn save(&mut self, retry: &[Retry]) -> Option<usize> {
        let (tab, ids) = retry_selection(retry)?;
        self.groups.entry(tab).or_default().extend(ids);
        Some(tab)
    }
    pub fn count(&self, tab: usize) -> usize {
        self.groups.get(&tab).map_or(0, |ids| ids.len())
    }
    pub fn take(&mut self, tab: usize) -> Vec<Retry> {
        self.groups
            .remove(&tab)
            .unwrap_or_default()
            .into_iter()
            .map(if tab == 1 {
                Retry::Update
            } else {
                Retry::Download
            })
            .collect()
    }
}
#[test]
fn changed_selection_defers_only_remaining_available_updates() {
    let mut ready = Row::new("Firefox", String::new(), "", String::new());
    ready.id = Some("mozilla.firefox");
    ready.available = true;
    let mut gone = ready.clone();
    gone.available = false;
    gone.id = Some("google.chrome");
    let mut other = ready.clone();
    other.id = Some("zoom.zoom");
    let mut queue = DeferredReviews::default();
    queue.retain_available(
        &[ready, gone, other],
        &std::collections::BTreeSet::from(["mozilla.firefox", "google.chrome"]),
    );
    assert_eq!(queue.take(1), [Retry::Update("mozilla.firefox")]);
}
#[test]
fn split_update_retains_unselected_apps_without_install_authority() {
    let mut queue = DeferredReviews::default();
    let code = "microsoft.visualstudiocode";
    let firefox = "mozilla.firefox";
    queue.save(&[Retry::Update(code)]);
    queue.save(&[Retry::Download(code)]);
    queue.save_remaining(
        code,
        [code, firefox, firefox, "unknown", "zoom.zoom"].into_iter(),
        &[Retry::Skipped("google.chrome")],
    );
    assert_eq!(
        queue.take(1),
        [
            Retry::Update("google.chrome"),
            Retry::Update(firefox),
            Retry::Update("zoom.zoom")
        ]
    );
    assert_eq!(queue.take(3), [Retry::Download(code)]);
}
#[test]
fn deferred_reviews_preserve_separate_scopes_and_forget_duplicates() {
    let mut queue = DeferredReviews::default();
    let update = Retry::Update("mozilla.firefox");
    let download = Retry::Download("mozilla.firefox");
    assert_eq!(queue.save(&[update, download]), None);
    assert_eq!(queue.save(&[]), None);
    assert_eq!(queue.save(&[update]), Some(1));
    assert_eq!(
        queue.save(&[
            Retry::Skipped("mozilla.firefox"),
            Retry::Skipped("google.chrome")
        ]),
        Some(1)
    );
    assert_eq!(queue.save(&[download]), Some(3));
    assert_eq!(queue.count(1), 2);
    assert!(queue.take(4).is_empty());
    assert_eq!(queue.take(1), [Retry::Update("google.chrome"), update]);
    assert!(queue.take(1).is_empty());
    assert_eq!(queue.take(3), [download]);
}

pub fn retry_selection(
    retry: &[Retry],
) -> Option<(usize, std::collections::BTreeSet<&'static str>)> {
    let updates = matches!(retry.first()?, Retry::Update(_) | Retry::Skipped(_));
    let mut ids = std::collections::BTreeSet::new();
    for item in retry {
        ids.insert(match *item {
            Retry::Update(id) | Retry::Skipped(id) if updates => id,
            Retry::Download(id) if !updates => id,
            _ => return None,
        });
    }
    Some((if updates { 1 } else { 3 }, ids))
}
#[test]
fn retries_preserve_review_context() {
    use patchhandler::download::audit::Source;
    let update = Retry::new("mozilla.firefox", Source::DesktopUpdates);
    let download = Retry::new("mozilla.firefox", Source::Desktop);
    let open = Retry::Skipped("microsoft.visualstudiocode");
    let rows = vec![update, open];
    assert_eq!(retry_selection(&rows).unwrap().1.len(), 2);
    assert_eq!(retry_selection(&[open]).unwrap().0, 1);
    assert!(retry_selection(&[open, download]).is_none());
    assert_eq!(
        retry_selection(&[update, update]),
        Some((1, std::collections::BTreeSet::from(["mozilla.firefox"])))
    );
    assert_eq!(retry_selection(&[download]).unwrap().0, 3);
    assert!(retry_selection(&[update, download]).is_none());
    assert!(retry_selection(&[]).is_none());
}
fn retry_id(id: &str, reason: patchhandler::download::Failure) -> Option<&'static str> {
    patchhandler::known_products()
        .find(|p| p.0 == id && reason.retryable())
        .map(|p| p.0)
}
pub fn retry_ids(results: &[patchhandler::download::Outcome]) -> Vec<&'static str> {
    results
        .iter()
        .filter_map(|item| retry_id(&item.id, item.result.err()?))
        .collect()
}
pub fn append_skipped(text: &mut String, skipped: &[patchhandler::download::Skipped]) {
    for item in skipped {
        text.push_str(&format!(
            "\n\n{} {}    /    Skipped\n{}",
            item.name, item.version, item.reason
        ));
    }
}

pub fn verification_summary(results: &[patchhandler::download::Outcome]) -> String {
    let passed = results.iter().filter(|r| r.result.is_ok()).count();
    let mut text = format!("{passed} of {} verified. No apps installed.", results.len());
    for outcome in results {
        let state = match outcome.result {
            Ok(bytes) => format!("Verified ({bytes} bytes)"),
            Err(patchhandler::download::Failure::Stopped) => "Download stopped".into(),
            Err(e) => format!("Failed\n{}", e.guidance()),
        };
        text.push_str(&format!(
            "\n\n{} {}    /    {state}",
            product_name(&outcome.id),
            outcome.version
        ));
    }
    text
}

#[test]
fn mixed_verification_results() {
    use patchhandler::download::{Failure, Outcome};
    let mut result = verification_summary(&[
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
    append_skipped(
        &mut result,
        &[patchhandler::download::Skipped {
            id: "google.chrome".into(),
            name: "Google Chrome".into(),
            version: "1.0".into(),
            reason: "No download.",
        }],
    );
    assert!(result.contains("Google Chrome 1.0") && result.contains("Skipped"));
    assert!(result.starts_with("1 of 2 verified. No apps installed."));
    assert!(result.contains("checksum") && result.contains("100 bytes"));
}

fn mark_open_updates(
    rows: &mut [Row],
    probe: impl FnOnce() -> Option<std::collections::BTreeSet<&'static str>>,
) {
    if !rows.iter().any(|r| r.available && r.id.is_some()) {
        return;
    }
    let Some(open) = probe() else { return };
    for row in rows {
        if row.available && row.id.is_some_and(|id| open.contains(id)) {
            row.status = "Open at last check".into();
            row.detail.push_str("\n\nThis app or a helper was running at the last check. Save your work and quit the app before reviewing. PatchHandler checks again and skips apps that are still open.");
        }
    }
}

#[test]
fn badge_time_invalidates_coverage_at_signed_deadline() {
    use crate::badge::Badge;
    let mut data = Data {
        badge: Badge::Current,
        badge_window: Some((100, 200)),
        ..Default::default()
    };
    assert_eq!(data.check_badge_time(100), Some(60));
    assert_eq!(data.check_badge_time(199), Some(1));
    assert_eq!(data.check_badge_time(200), None);
    assert_eq!(data.badge, Badge::Unknown);
    data.badge = Badge::Partial {
        covered: 1,
        total: 2,
    };
    assert_eq!(data.check_badge_time(199), Some(1));
    assert_eq!(data.check_badge_time(200), None);
    assert_eq!(data.badge, Badge::Unknown);
    data.badge = Badge::Current;
    assert_eq!(data.check_badge_time(99), None);
    assert_eq!(data.badge, Badge::Unknown);
    data.badge_window = None;
    data.badge = Badge::Current;
    assert_eq!(data.check_badge_time(101), None);
    assert_eq!(data.badge, Badge::Unknown);
    for security in [false, true] {
        let alert = Badge::Attention { count: 1, security };
        data.badge = alert;
        assert_eq!(data.check_badge_time(201), None);
        assert_eq!(data.badge, alert);
    }
}

#[test]
fn open_update_hints_keep_fresh_review_and_skip_blocked_rows() {
    let mut row = Row::new(
        "Browser",
        "1.0 → 2.0".into(),
        "Update available",
        String::new(),
    );
    row.id = Some("google.chrome");
    let mut rows = vec![row.clone()];
    mark_open_updates(&mut rows, || panic!("no reviewable items"));
    row.available = true;
    rows.push(row.clone());
    row.id = Some("mozilla.firefox");
    rows.push(row);
    mark_open_updates(&mut rows, || None);
    assert!(rows.iter().all(|r| r.status == "Update available"));
    mark_open_updates(&mut rows, || Some(["google.chrome"].into_iter().collect()));
    assert!(rows[0].detail.is_empty());
    assert_eq!(rows[1].status, "Open at last check");
    assert!(rows[1].detail.contains("checks again"));
    assert!(rows[2].detail.is_empty());
    assert_eq!(
        review_ids(&rows, "", &Default::default()),
        ["google.chrome", "mozilla.firefox"]
    );
}

fn update_row(
    row: &Row,
    assessment: &report::Assessment,
    installed: &str,
    staged: Option<&str>,
) -> Row {
    let mut update = row.clone();
    update.available = assessment.status == "newer_version_listed"
        && staged.is_none()
        && assessment.blocked_by.is_empty();
    update.target = assessment
        .blocked_by
        .is_empty()
        .then(|| assessment.latest.clone())
        .flatten();
    let destination = staged.or(assessment.latest.as_deref()).unwrap_or("?");
    update.meta = format!("{installed}  \u{2192}  {destination}");
    update
}

#[test]
fn staged_browser_is_visible_but_cannot_be_selected() {
    let mut browser = Row::new("Chrome", String::new(), "Update staged", String::new());
    browser.id = Some("google.chrome");
    let assessment = report::Assessment {
        blocked_by: vec![],
        status: "newer_version_listed",
        latest: Some("159.0.1.3".into()),
        coverage: "partial",
        findings: vec![],
        cached: false,
        observed: None,
    };
    let staged = update_row(&browser, &assessment, "158.0.1.1", Some("159.0.1.2"));
    assert!(staged.meta.ends_with("159.0.1.2"));
    assert!(!staged.available);
    assert!(review_ids(&[staged], "", &["google.chrome"].into_iter().collect()).is_empty());
    assert!(update_row(&browser, &assessment, "158.0.1.1", None).available);
    let blocked = report::Assessment {
        status: "blocked_affected",
        blocked_by: vec!["CVE-2026-1234".into()],
        ..assessment
    };
    let row = update_row(&browser, &blocked, "158.0.1.1", None);
    assert!(!row.available && row.target.is_none());
    let mut blocked = blocked;
    blocked.status = "newer_version_listed";
    assert!(!update_row(&browser, &blocked, "158.0.1.1", None).available);
}

pub fn review_ids(
    rows: &[Row],
    query: &str,
    selected: &std::collections::BTreeSet<&str>,
) -> Vec<String> {
    rows.iter()
        .filter(|row| row.available && row.matches(query))
        .filter_map(|row| row.id)
        .filter(|id| selected.is_empty() || selected.contains(id))
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .map(String::from)
        .collect()
}

#[test]
fn review_only_visible_available_products() {
    use std::collections::BTreeSet;
    let mut chrome = Row::new("Chrome", String::new(), "", String::new());
    chrome.id = Some("google.chrome");
    chrome.available = true;
    let mut firefox = Row::new("Firefox", String::new(), "", String::new());
    firefox.id = Some("mozilla.firefox");
    firefox.available = true;
    let mut excluded = chrome.clone();
    excluded.id = Some("videolan.vlc");
    excluded.available = false;
    let rows = [chrome.clone(), chrome, firefox, excluded];
    let empty = BTreeSet::new();
    assert_eq!(
        review_ids(&rows, "", &empty),
        ["google.chrome", "mozilla.firefox"]
    );
    assert_eq!(review_ids(&rows, "fire", &empty), ["mozilla.firefox"]);
    let selected = BTreeSet::from(["google.chrome"]);
    assert_eq!(review_ids(&rows, "", &selected), ["google.chrome"]);
    assert!(review_ids(&rows, "fire", &selected).is_empty());
    assert!(review_ids(&rows, "", &BTreeSet::from(["videolan.vlc"])).is_empty());
}

#[test]
fn retries_require_known_products_and_recoverable_failures() {
    use patchhandler::download::{Failure, Outcome};
    let item = |id: &str, result| Outcome {
        id: id.into(),
        version: "1".into(),
        result,
    };
    let results = [
        item("mozilla.firefox", Err(Failure::Transport)),
        item("videolan.vlc", Ok(12)),
        item("unknown", Err(Failure::Storage)),
    ];
    assert_eq!(retry_ids(&results), ["mozilla.firefox"]);
    let text = verification_summary(&results);
    assert!(text.contains("Firefox") && text.contains("Check your connection"));
    for failure in [
        Failure::PublisherRejected,
        Failure::DigestMismatch,
        Failure::InvalidSource,
        Failure::PackageMismatch,
        Failure::Expired,
        Failure::Redirect,
        Failure::DetachFailed,
    ] {
        assert!(retry_id("mozilla.firefox", failure).is_none());
    }
}

pub struct VerificationProgress {
    rows: Vec<(String, Option<patchhandler::download::Progress>)>,
    skipped: usize,
}
impl VerificationProgress {
    pub fn new(names: impl Iterator<Item = String>, skipped: usize) -> Self {
        Self {
            rows: names.map(|name| (name, None)).collect(),
            skipped,
        }
    }
    pub fn can_stop(&self) -> bool {
        self.rows.iter().any(|(_, stage)| {
            matches!(
                stage,
                None | Some(patchhandler::download::Progress::Downloading)
            )
        })
    }
    pub fn update(&mut self, index: usize, stage: patchhandler::download::Progress) {
        if let Some((_, state)) = self.rows.get_mut(index) {
            *state = Some(stage);
        }
    }
    pub fn label(&self) -> String {
        use patchhandler::download::Progress::*;
        let done = self
            .rows
            .iter()
            .filter(|(_, stage)| matches!(stage, Some(Verified | Failed | Stopped)))
            .count();
        format!("Downloads   {done}/{}", self.rows.len())
    }
    pub fn text(&self) -> String {
        use patchhandler::download::Progress::*;
        let mut text = format!("{} complete", self.label());
        if self.skipped != 0 {
            text.push_str(&format!("    /    {} skipped", self.skipped));
        }
        for (name, stage) in &self.rows {
            let label = match stage {
                None => "Waiting",
                Some(Downloading) => "Downloading and checking hash",
                Some(WaitingForCheck) => "Waiting for publisher check",
                Some(Checking) => "Checking publisher and package",
                Some(Verified) => "Verified",
                Some(Stopped) => "Stopped",
                Some(Failed) => "Failed",
            };
            text.push_str(&format!("\n\n{name}    /    {label}"));
        }
        text.push_str("\n\nNo apps will be installed. You can switch tabs and reopen Downloads while checks continue.");
        text
    }
}

#[test]
fn progress_preserves_selection_order_and_counts_finished_checks() {
    use patchhandler::download::Progress::*;
    let mut progress =
        VerificationProgress::new(["Firefox".into(), "VS Code".into()].into_iter(), 1);
    assert_eq!(progress.label(), "Downloads   0/2");
    progress.update(1, Downloading);
    progress.update(0, WaitingForCheck);
    assert!(progress.text().contains("Waiting for publisher check"));
    progress.update(0, Checking);
    progress.update(1, Failed);
    assert_eq!(progress.label(), "Downloads   1/2");
    progress.update(0, Verified);
    let text = progress.text();
    assert!(text.contains("2/2 complete") && text.contains("1 skipped"));
    assert!(text.find("Firefox").unwrap() < text.find("VS Code").unwrap());
    assert!(text.contains("Verified") && text.contains("Failed"));
}

#[test]
fn stopped_download_is_not_a_failure_or_retry() {
    use patchhandler::download::{Failure, Outcome, Progress};
    let mut progress = VerificationProgress::new(["Firefox".into()].into_iter(), 0);
    assert!(progress.can_stop());
    progress.update(0, Progress::Downloading);
    assert!(progress.can_stop());
    progress.update(0, Progress::Stopped);
    assert!(!progress.can_stop());
    assert!(progress.text().contains("1/1 complete"));
    assert!(progress.text().contains("Stopped"));
    let results = [Outcome {
        id: "mozilla.firefox".into(),
        version: "1".into(),
        result: Err(Failure::Stopped),
    }];
    let text = verification_summary(&results);
    assert!(text.contains("Download stopped") && !text.contains("Failed"));
    assert!(retry_ids(&results).is_empty());
}

#[test]
fn installed_listing_retains_identity() {
    let mut row = Row::new(
        "Firefox",
        "stable".into(),
        "Verified",
        "Select this app".into(),
    );
    row.id = Some("mozilla.firefox");
    row.winget_index = Some(4);
    row.mark_installed();
    assert!(row.installed);
    assert_eq!(row.winget_index, Some(4));
    assert_eq!(row.id, Some("mozilla.firefox"));
    assert_eq!(row.status, "Installed");
    assert!(!row.detail.contains("Select this app"));
}

pub struct AdditionalUpdates {
    hidden_since_check: usize,
    #[cfg(any(windows, target_os = "macos"))]
    pub skipped: Option<String>,
    pub rows: Vec<Row>,
    pub summary: String,
}

#[cfg(windows)]
pub fn review_packages(rows: &[Row], query: &str) -> Vec<String> {
    rows.iter()
        .filter(|row| row.matches(query))
        .filter_map(|row| row.update_package.clone())
        .collect()
}

impl AdditionalUpdates {
    #[cfg(any(windows, target_os = "macos", test))]
    pub fn sync_review_rows(&self, primary: &mut Vec<Row>) {
        primary.retain(|row| row.additional_id.is_none());
        // A primary decision, including a block, takes precedence over another target.
        let mut seen = primary
            .iter()
            .filter_map(|r| r.id)
            .collect::<std::collections::BTreeSet<_>>();
        primary.extend(
            self.rows
                .iter()
                .filter(|row| {
                    row.additional_id
                        .as_deref()
                        .is_some_and(|id| seen.insert(id))
                })
                .cloned(),
        );
    }

    #[cfg(any(windows, target_os = "macos", test))]
    pub fn remove_primary_updates(&mut self, primary: &[Row]) {
        let shown: std::collections::BTreeSet<_> = primary
            .iter()
            .filter(|row| row.available && row.id.is_some())
            .filter_map(Row::detail_target)
            .collect();
        let before = self.rows.len();
        self.rows
            .retain(|row| !row.detail_target().is_some_and(|key| shown.contains(&key)));
        let repeated = before - self.rows.len();
        if repeated > 0 {
            self.summary = format!(
                "{} additional updates  ·  {repeated} already in Updates",
                self.rows.len()
            );
        }
    }

    pub fn apply_exclusions(
        &mut self,
        policy: &patchhandler::exclusions::Policy,
        query: &mut String,
    ) {
        let before = self.rows.len();
        self.rows.retain(|row| {
            !row.detail_target()
                .is_some_and(|(id, v)| policy.excluded(&id, &v))
        });
        if self.rows.len() == before {
            return;
        }
        self.hidden_since_check += before - self.rows.len();
        self.summary = format!(
            "{} possible updates  |  {} hidden since check",
            self.rows.len(),
            self.hidden_since_check
        );
        let filter = query.to_lowercase();
        if !self.rows.iter().any(|r| r.matches(&filter)) {
            query.clear();
        }
    }
}

#[test]
fn additional_exclusions_keep_other_suggestions() {
    use patchhandler::exclusions::{Policy, Rule};
    let dir = tempfile::tempdir().unwrap();
    let mut extra = AdditionalUpdates {
        hidden_since_check: 0,
        #[cfg(any(windows, target_os = "macos"))]
        skipped: Some("Original check".into()),
        rows: vec![
            cask_update_row("Inkscape", "inkscape".into(), "1.0", "1.1,42", false, false),
            cask_update_row(
                "Inkscape Beta",
                "inkscape@beta".into(),
                "1.0",
                "1.1,42",
                false,
                false,
            ),
            cask_update_row("Other", "other".into(), "1.0", "1.1", false, false),
        ],
        summary: String::new(),
    };
    let mut query = "inkscape".to_owned();
    for (id, count) in [("macos:inkscape", 2), ("macos:inkscape@beta", 1)] {
        let policy = Policy::edit(
            dir.path(),
            Rule::new(id, "version", Some("1.1,42")).unwrap(),
            false,
        )
        .unwrap();
        extra.apply_exclusions(&policy, &mut query);
        extra.apply_exclusions(&policy, &mut query);
        assert_eq!(extra.rows.len(), count);
        assert_eq!(extra.hidden_since_check, 3 - count);
        assert_eq!(query, if count == 2 { "inkscape" } else { "" });
        assert!(extra.rows.iter().all(|r| !r.available));
    }
    assert_eq!(extra.rows[0].name, "Other");
    assert!(extra.summary.contains("2 hidden since check"));
    #[cfg(any(windows, target_os = "macos"))]
    assert_eq!(extra.skipped.as_deref(), Some("Original check"));
}

#[test]
fn additional_updates_keep_distinct_releases_and_identities() {
    let mut primary = Row::new("Mozilla Firefox", String::new(), "", String::new());
    primary.id = Some("mozilla.firefox");
    primary.target = Some("131.0".into());
    let mut windows = Row::new("Firefox", String::new(), "", String::new());
    windows.update_artwork = Some(Listing::WinGet("Mozilla.Firefox".into()));
    windows.target = primary.target.clone();
    let mac = |token: &str, target: &str| {
        cask_update_row("Firefox", token.into(), "130.0", target, true, false)
    };
    let mut extra = AdditionalUpdates {
        hidden_since_check: 0,
        #[cfg(any(windows, target_os = "macos"))]
        skipped: Some("Earlier skips".into()),
        rows: vec![
            windows,
            mac("firefox", "131.0,42"),
            mac("firefox", "132.0"),
            mac("firefox@beta", "131.0"),
        ],
        summary: String::new(),
    };
    extra.remove_primary_updates(std::slice::from_ref(&primary));
    assert_eq!(extra.rows.len(), 4);
    primary.available = true;
    extra.remove_primary_updates(&[primary]);
    assert_eq!(extra.rows.len(), 2);
    assert_eq!(extra.rows[0].target.as_deref(), Some("132.0"));
    assert_eq!(
        extra.rows[1].detail_target().unwrap().0,
        "macos:firefox@beta"
    );
    assert!(extra.summary.contains("2 already in Updates"));
}

#[cfg(any(target_os = "macos", test))]
fn cask_update_row(
    name: &str,
    token: String,
    recorded: &str,
    available: &str,
    checked_bundle: bool,
    protected_runtime: bool,
) -> Row {
    let evidence = if checked_bundle {
        "The installed app version matches the local Homebrew receipt."
    } else {
        "The local Homebrew receipt may be older than the app. Check the app's actual version."
    };
    let mut row = Row::new(
        name,
        format!("{}  →  {}", recorded, available),
        if protected_runtime {
            "Protected runtime"
        } else {
            "Possible update"
        },
        format!(
            "{}\nRecorded    {}\nCatalog    {}\n\n{evidence} Use the existing update method. No software was changed.",
            token, recorded, available
        ),
    );
    row.keywords = Some(format!("{} {} {}", name, token, row.meta).to_lowercase());
    let id = patchhandler::exclusions::listing_id("macos", &token);
    row.target = Some(
        if id.starts_with("macos:") {
            available
        } else {
            patchhandler::exclusions::mac_release(available)
                .map_or(available, |(release, _)| release)
        }
        .into(),
    );
    if checked_bundle && !protected_runtime && !id.starts_with("macos:") {
        row.additional_id = Some(id);
    }
    row.update_artwork = Some(Listing::Cask(token));
    row
}

#[test]
fn additional_badge_requires_distinct_matching_apps_and_preserves_security() {
    use crate::badge::Badge;
    let mut data = Data {
        badge: Badge::Current,
        ..Default::default()
    };
    let hint = |token: &str, checked: bool, protected: bool| {
        cask_update_row("App", token.into(), "1.0", "2.0", checked, protected)
    };
    let mut extra = AdditionalUpdates {
        hidden_since_check: 0,
        #[cfg(any(windows, target_os = "macos"))]
        skipped: None,
        summary: String::new(),
        rows: vec![
            hint("firefox", false, false),
            hint("unknown", true, false),
            hint("firefox", true, true),
        ],
    };
    extra.sync_review_rows(&mut data.sections[1]);
    assert_eq!(data.tray_badge(), Badge::Current);
    extra
        .rows
        .extend([hint("firefox", true, false), hint("firefox", true, false)]);
    extra.sync_review_rows(&mut data.sections[1]);
    assert_eq!(data.sections[1].len(), 1);
    assert_eq!(data.update_count(), 1);
    assert_eq!(
        data.tray_badge(),
        Badge::Attention {
            count: 1,
            security: false
        }
    );
    assert_eq!(data.tray_badge().tab(), 1);
    assert!(review_ids(&data.sections[1], "", &Default::default()).is_empty());
    let mut other = Row::new("Other", String::new(), "", String::new());
    other.id = Some("google.chrome");
    other.available = true;
    data.sections[1].push(other.clone());
    data.sections[1].push(other.clone());
    data.badge = Badge::Attention {
        count: 1,
        security: false,
    };
    assert_eq!(data.update_count(), 2);
    assert_eq!(
        data.tray_badge(),
        Badge::Attention {
            count: 2,
            security: false
        }
    );
    other.id = Some("mozilla.firefox");
    other.available = false;
    data.sections[1].push(other);
    extra.sync_review_rows(&mut data.sections[1]);
    assert_eq!(data.update_count(), 1);
    assert_eq!(data.tray_badge(), data.badge);
    data.sections[1].clear();
    extra.sync_review_rows(&mut data.sections[1]);
    data.badge = Badge::Attention {
        count: 3,
        security: true,
    };
    assert_eq!(data.tray_badge(), data.badge);
    assert_eq!(data.tray_badge().tab(), 2);
    data.badge = Badge::Unknown;
    extra.rows.clear();
    extra.sync_review_rows(&mut data.sections[1]);
    assert_eq!(data.tray_badge(), Badge::Unknown);
}

#[test]
fn cask_update_artwork_does_not_enable_installation() {
    let icons = crate::icons::Icons::new();
    for (token, expected) in [
        ("inkscape", true),
        ("inkscape@beta", false),
        ("Git.Git", false),
    ] {
        let row = cask_update_row("Inkscape", token.to_owned(), "1.0", "1.1", false, false);
        assert_eq!(
            icons
                .update_artwork(row.update_artwork.as_ref().unwrap())
                .is_some(),
            expected
        );
        assert!(row.id.is_none() && !row.available && row.cask_token.is_none());
        assert!(row.detail.contains("may be older"));
        let build = cask_update_row("Inkscape", "inkscape".into(), "1.0", "1.1,42", false, false);
        assert_eq!(
            build.detail_target(),
            Some(("macos:inkscape".into(), "1.1,42".into()))
        );
        assert!(review_ids(&[row], "", &Default::default()).is_empty());
    }
}

#[cfg(target_os = "macos")]
pub fn additional_updates() -> Result<AdditionalUpdates, String> {
    let report = publication::cask::updates::available_updates(&catalog(), &cache()?)
        .map_err(|e| e.to_string())?;
    package_rows(report)
}

#[cfg(target_os = "macos")]
fn package_rows(report: publication::cask::updates::Report) -> Result<AdditionalUpdates, String> {
    let summary = format!("{}  ·  Review only", report.summary());
    let skipped = (report.skipped() > 0).then(|| report.reasons());
    let mut rows = Vec::new();
    for item in report.items {
        rows.push(cask_update_row(
            &item.name,
            item.token.clone(),
            &item.recorded,
            &item.available,
            item.checked_bundle(),
            item.protected_runtime(),
        ));
    }
    rows.sort_by_cached_key(|r| r.name.to_lowercase());
    Ok(AdditionalUpdates {
        hidden_since_check: 0,
        rows,
        summary,
        skipped,
    })
}

#[cfg(windows)]
pub fn additional_updates() -> Result<AdditionalUpdates, String> {
    let cache = cache()?;
    let folder = catalog();
    let report = publication::winget::handoff::available_updates(&folder, &cache)
        .map_err(|e| e.to_string())?;
    package_rows(report)
}

#[cfg(windows)]
fn package_rows(report: publication::winget::updates::Report) -> Result<AdditionalUpdates, String> {
    let cache = cache()?;
    let folder = catalog();
    let policy = patchhandler::exclusions::Policy::load(&cache)
        .map_err(|_| "Check your update exclusions before trying again.")?;
    let directory = publication::winget::Directory::current(&folder, &cache)
        .map_err(|_| "Check the catalog and try again.")?;
    Ok(additional_rows(report, &directory, |id, version| {
        policy.excluded(id, version)
    }))
}

#[cfg(windows)]
fn additional_rows(
    report: publication::winget::updates::Report,
    directory: &publication::winget::Directory,
    excluded: impl Fn(&str, &str) -> bool,
) -> AdditionalUpdates {
    let mut rows = vec![];
    let total = report.items.len() + report.skipped;
    let names: std::collections::BTreeMap<_, _> = directory
        .packages
        .iter()
        .map(|p| (p.id.as_str(), p.name.as_str()))
        .collect();
    for item in report.items {
        let Some(name) = names.get(item.id.as_str()) else {
            continue;
        };
        if excluded(
            &patchhandler::exclusions::listing_id("windows", &item.id),
            &item.available,
        ) {
            continue;
        }
        let mut row = Row::new(
            name,
            format!("{}  →  {}", item.installed, item.available),
            if publication::winget::updates::protected_runtime(&item.id) {
                "Protected runtime"
            } else {
                "Possible update"
            },
            format!(
                "{}\nInstalled    {}\nAvailable    {}\n\nWindows reports a newer version. Check the edition and installation source before updating. Keep any other runtime versions you need.",
                item.id, item.installed, item.available
            ),
        );
        row.keywords = Some(format!("{} {} {}", name, item.id, row.meta).to_lowercase());
        row.target = Some(item.available);
        if publication::winget::handoff::update_supported(&item.id) {
            row.additional_id = Some(patchhandler::exclusions::listing_id("windows", &item.id));
            row.update_package = Some(item.id.clone());
        }
        row.update_artwork = Some(Listing::WinGet(item.id));
        rows.push(row);
    }
    rows.sort_by_cached_key(|r| r.name.to_lowercase());
    let summary = format!(
        "{} possible updates  ·  {} skipped",
        rows.len(),
        total - rows.len()
    );
    let count = total - rows.len();
    let skipped = (count > 0).then(|| {
        let mut text = format!("Skipped apps ({count})");
        for (n, reason) in [
            (
                report.reasons.affected,
                "The proposed release matches a published affected range.",
            ),
            (
                report.reasons.security_unavailable,
                "Security data could not be verified.",
            ),
            (
                report.reasons.unconfirmed_installation,
                "Windows could not confirm a single matching installation without a pending update.",
            ),
            (report.reasons.excluded, "Hidden by your exclusions."),
            (
                report.reasons.missing_history,
                "The signed directory lacks one or both versions.",
            ),
            (
                report.reasons.protected_branch,
                "The proposed version belongs to another runtime branch or SDK feature band.",
            ),
            (
                report.reasons.unsupported_version,
                "The versions could not be compared reliably.",
            ),
            (
                report.reasons.ambiguous,
                "The package or its version details could not be identified uniquely.",
            ),
            (
                report.reasons.explicit_only,
                "Windows requires an individual update request.",
            ),
            (
                count - report.skipped,
                "Hidden by your exclusions or a changed listing.",
            ),
        ] {
            if n > 0 {
                text.push_str(&format!("\n\n{n}   {reason}"));
            }
        }
        let mut details = report
            .skipped_items
            .iter()
            .filter(|item| !item.hidden_by(&excluded))
            .filter_map(|item| {
                let name = names.get(item.id.as_str())?;
                Some(format!(
                    "{name}  ·  {}  —  {}",
                    item.id,
                    item.reason.label()
                ))
            });
        for (index, line) in details.by_ref().take(50).enumerate() {
            if index == 0 {
                text.push_str("\n\nIdentified apps");
            }
            text.push_str(&format!("\n{line}"));
        }
        if details.next().is_some() {
            text.push_str("\nShowing the first 50 apps.");
        }
        text.push_str("\n\nCheck the app’s own updater for details. No software was changed.");
        text
    });
    AdditionalUpdates {
        hidden_since_check: 0,
        rows,
        summary,
        skipped,
    }
}

#[test]
fn unavailable_catalog_is_explained() {
    assert_eq!(label("catalog_unavailable"), "Check unavailable");
    assert!(CATALOG_UNAVAILABLE.contains("expired"));
    assert_eq!(unchecked_note(0), "");
    assert_eq!(
        unchecked_note(15),
        "   /   15 not checked: catalog unavailable"
    );
}

#[cfg(all(windows, test))]
#[test]
fn additional_rows_separate_update_review_from_install_approval() {
    use publication::winget::{
        Directory,
        updates::{Candidate, Report},
    };
    let directory = Directory::open(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../catalog")
            .as_path(),
    )
    .unwrap();
    let report = Report {
        skipped_items: vec![],
        reasons: publication::winget::updates::Skipped {
            missing_history: 1,
            protected_branch: 1,
            ..Default::default()
        },
        skipped: 2,
        items: [
            "Git.Git",
            "Mozilla.Firefox",
            "Unknown.Fixture",
            "Microsoft.DotNet.SDK.8",
        ]
        .into_iter()
        .map(|id| Candidate {
            id: id.into(),
            installed: "1.0".into(),
            available: "2.0".into(),
        })
        .collect(),
    };
    let mut extra = additional_rows(report, &directory, |id, v| {
        id == "mozilla.firefox" && v == "2.0"
    });
    assert_eq!(extra.rows.len(), 2);
    assert!(
        extra
            .rows
            .iter()
            .any(|r| r.status == "Protected runtime" && !r.available && r.id.is_none())
    );
    assert_eq!(
        extra.rows[0].update_artwork,
        Some(Listing::WinGet("Git.Git".to_owned()))
    );
    assert_eq!(
        extra.rows[0].detail_target(),
        Some(("windows:Git.Git".into(), "2.0".into()))
    );
    let mut primary = vec![Row::new("Existing", String::new(), "", String::new())];
    extra.sync_review_rows(&mut primary);
    extra.sync_review_rows(&mut primary);
    assert_eq!(primary.len(), 2);
    let mut data = Data::default();
    data.sections[1] = primary.clone();
    assert_eq!(data.update_count(), 1);
    assert_eq!(data.tray_badge().tab(), 1);
    assert_eq!(primary[0].name, "Existing");
    assert_eq!(review_packages(&primary, "git"), ["Git.Git"]);
    assert!(review_packages(&primary, "sdk").is_empty());
    assert!(review_ids(&primary, "", &Default::default()).is_empty());
    assert_eq!(review_packages(&extra.rows, ""), ["Git.Git"]);
    assert_eq!(review_packages(&extra.rows, "git.git"), ["Git.Git"]);
    assert!(review_packages(&extra.rows, "sdk").is_empty());
    assert!(extra.rows[0].matches("git.git"));
    assert!(extra.rows[0].matches("2.0"));
    assert!(extra.rows[0].winget_index.is_none() && extra.rows[0].id.is_none());
    assert!(review_ids(&extra.rows, "", &Default::default()).is_empty());
    assert!(extra.summary.contains("4 skipped"));
    let dir = tempfile::tempdir().unwrap();
    let rule = patchhandler::exclusions::Rule::new("windows:Git.Git", "all", None).unwrap();
    let policy = patchhandler::exclusions::Policy::edit(dir.path(), rule, false).unwrap();
    let mut query = "Git".to_owned();
    extra.apply_exclusions(&policy, &mut query);
    assert!(query.is_empty());
    assert_eq!(extra.rows.len(), 1);
    assert_eq!(extra.rows[0].status, "Protected runtime");
    assert!(review_packages(&extra.rows, "").is_empty());
    extra.sync_review_rows(&mut primary);
    assert_eq!(primary.len(), 1);
    assert!(review_ids(&extra.rows, "", &Default::default()).is_empty());
    let details = extra.skipped.unwrap();
    assert!(details.contains("1   The signed directory"));
    assert!(details.contains("1   The proposed version"));
    assert!(details.contains("2   Hidden by your exclusions"));
    assert!(!details.contains("Windows requires"));
}

fn explain_exclusion(row: &mut Row, policy: &patchhandler::exclusions::Policy) {
    if row.available {
        return;
    }
    let (Some(id), Some(version)) = (row.id, row.target.as_deref()) else {
        return;
    };
    let Ok(reason) = policy.explain(id, version) else {
        return;
    };
    if !reason.excluded {
        row.detail
            .push_str("\n\nExclusions changed. Check for updates again.");
        return;
    }
    let labels = reason
        .matching_rules
        .iter()
        .map(|r| r.description())
        .collect::<Vec<_>>()
        .join(", ");
    row.detail.push_str(&format!(
        "\n\nExcluded by {labels}. Manage exclusions in Settings. Security alerts stay on."
    ));
}

#[test]
fn exclusion_details_only_show_active_matches() {
    use patchhandler::exclusions::{Policy, Rule};
    let dir = tempfile::tempdir().unwrap();
    let id = "mozilla.firefox";
    let mut row = Row::new("Firefox", String::new(), "Excluded", String::new());
    row.id = Some(id);
    row.target = Some("162.1".into());
    let rule = Rule::new(id, "major", Some("162.0")).unwrap();
    Policy::edit(
        dir.path(),
        Rule::new(id, "version", Some("161.0")).unwrap(),
        false,
    )
    .unwrap();
    let policy = Policy::edit(dir.path(), rule.clone(), false).unwrap();
    explain_exclusion(&mut row, &policy);
    assert!(row.detail.contains("162.*") && !row.detail.contains("161.0"));
    row.detail.clear();
    let policy = Policy::edit(dir.path(), rule, true).unwrap();
    explain_exclusion(&mut row, &policy);
    assert!(row.detail.contains("Exclusions changed"));
}

#[test]
fn sdk_bands_are_compared_without_install_actions() {
    let row = runtime_row(&inventory::Instance {
        name: ".NET SDK".into(),
        publisher: None,
        version: Some("8.0.112".into()),
        staged_version: None,
        id: None,
        scope: "user",
        source: "sdk-directory",
        identity: "private".into(),
        location: None,
    })
    .unwrap();
    let review = patchhandler::portable::Review {
        mappings: vec![],
        listings: vec![],
        excluded_listings: vec![],
        other_platform: vec![],
        manual_python_series: vec![],
        manual_sdk_bands: vec!["8.0.1xx".into(), "8.0.2xx".into()],
        unsupported: vec![],
        plan: None,
    };
    let preview = ImportedList::preview(&review, &[row], &[]);
    assert!(preview.ids.is_empty());
    assert!(preview.text.contains(".NET SDK 8.0.1xx  |  Band detected"));
    assert!(preview.text.contains(".NET SDK 8.0.2xx  |  Not detected"));
    assert!(!preview.text.contains("private"));
}

#[test]
fn conda_rows_distinguish_local_environments_without_exporting_names() {
    let mut inventory = inventory::Inventory::default();
    for (path, expected) in [
        (r"C:\miniconda3\python.exe", "Conda · miniconda3 (base)"),
        (
            r"C:\miniconda3\envs\work\python.exe",
            "Conda · work · miniconda3",
        ),
        (
            "/opt/miniforge3/envs/research/bin/python3.11",
            "Conda · research · miniforge3",
        ),
        (
            "/opt/miniforge3/envs/test\n\u{202e}copy/bin/python3.11",
            "Conda · test��copy · miniforge3",
        ),
    ] {
        let item = inventory::Instance {
            name: "python".into(),
            publisher: None,
            version: Some("3.11.9".into()),
            staged_version: None,
            id: None,
            scope: "user",
            source: "conda-meta",
            identity: "Conda 3.11".into(),
            location: Some(path.into()),
        };
        let row = runtime_row(&item).unwrap();
        assert_eq!(row.meta, expected);
        assert!(!row.detail.contains('\u{202e}'));
        assert_eq!(row.python_id.as_deref(), Some("python.series.3.11"));
        assert!(!row.available && row.winget_index.is_none() && row.target.is_none());
        inventory.instances.push(item);
    }
    let exported = patchhandler::portable::installed(&inventory, true).unwrap();
    assert_eq!(
        exported.lines().skip(1).collect::<Vec<_>>(),
        ["python.series.3.11"]
    );
}

#[test]
fn parallel_python_rows_keep_identity_without_install_actions() {
    for (source, scope, location) in [
        (
            "pyenv-header",
            "user",
            "/Users/Example/.pyenv/versions/3.11.9/bin/python3.11",
        ),
        ("pep514-64", "machine", "C:/Python311/python.exe"),
        ("pep514-64", "user", "C:/Users/Example/Python311/python.exe"),
        (
            "python-framework",
            "machine",
            "/Library/Frameworks/Python.framework/Versions/3.11",
        ),
    ] {
        let item = inventory::Instance {
            name: "python (3.11)".into(),
            publisher: None,
            version: Some("3.11.9".into()),
            staged_version: None,
            id: None,
            scope,
            source,
            identity: "3.11".into(),
            location: Some(location.into()),
        };
        let row = runtime_row(&item).unwrap();
        assert_eq!(row.name, "Python 3.11.9");
        let imported = ImportedList::preview(
            &patchhandler::portable::Review {
                mappings: vec![],
                listings: vec![],
                excluded_listings: vec![],
                other_platform: vec![],
                manual_sdk_bands: vec![],
                manual_python_series: vec!["3.11".into(), "3.14".into()],
                unsupported: vec![],
                plan: None,
            },
            std::slice::from_ref(&row),
            &[],
        );
        assert!(imported.ids.is_empty());
        assert!(imported.text.contains("Python 3.11  |  Series detected"));
        assert!(imported.text.contains("Python 3.14  |  Not detected"));
        assert!(row.detail.contains(location));
        assert!(row.matches(&location.to_lowercase()));
        assert_eq!(
            row.meta,
            if source == "pyenv-header" {
                "pyenv · Current user"
            } else if scope == "user" {
                "Current user"
            } else {
                "All users"
            }
        );
        assert_eq!(
            row.update_artwork,
            Some(Listing::WinGet("Python.Python.3.11".to_owned()))
        );
        assert!(
            !row.available
                && row.id.is_none()
                && row.winget_index.is_none()
                && row.target.is_none()
        );
    }
}

#[test]
fn rollback_actions_require_same_product_version_increase() {
    use patchhandler::observations::{Change, Entry};
    let entry = |id: &str, v: &str| Entry {
        product: id.into(),
        scope: "user".into(),
        source: "registry64".into(),
        version: Some(v.into()),
    };
    let id = "mozilla.firefox";
    let mut change = Change {
        at: 1,
        before: Some(entry(id, "131.0.1")),
        after: Some(entry(id, "132.0")),
    };
    let row = observation_row(&change, 2);
    assert_eq!(row.name, product_name(id));
    assert!(row.meta.contains("131.0.1"));
    assert_eq!(row.id, Some(id));
    assert_eq!(row.target.as_deref(), Some("131.0.1"));
    assert!(!row.available);
    for after in [
        None,
        Some(entry(id, "131.0.1")),
        Some(entry(id, "130.0")),
        Some(entry(id, "132.0b")),
        Some(entry("google.chrome", "132.0")),
        Some(Entry {
            scope: "machine".into(),
            ..entry(id, "132.0")
        }),
    ] {
        change.after = after;
        assert!(previous_version(&change).is_none());
    }
    change.before = Some(entry("python", "3.11.8"));
    change.after = Some(entry("python", "3.11.9"));
    assert!(previous_version(&change).is_none());
}

#[test]
fn discover_security_uses_the_listed_version_and_platform() {
    let chrome: patchhandler::advisory::Feed = serde_json::from_str(include_str!(
        "../../catalog/vulnerabilities/google.chrome.json"
    ))
    .unwrap();
    for (version, heading) in [
        ("159.0.8154.111", "Impact unverified"),
        ("159.0.8154.112", "Fixed in this release"),
        ("159.0.8154.113", "Fixed in earlier releases"),
    ] {
        let text = release_security(Some(&chrome), "windows", version);
        assert!(text.contains(heading) && text.contains("CVE-2026-155242"));
        assert!(!text.contains("Published affected range"));
    }
    let firefox: patchhandler::advisory::Feed = serde_json::from_str(include_str!(
        "../../catalog/vulnerabilities/mozilla.firefox.json"
    ))
    .unwrap();
    let text = release_security(Some(&firefox), "windows", "131.0.1");
    assert!(text.contains("Published affected range includes this version\nCVE-2024-9680"));
    assert!(text.contains("CISA KEV"));
    assert!(!release_security(Some(&firefox), "macos", "136.0.4").contains("CVE-2025-2857"));
    assert!(release_security(None, "windows", "1.0").contains("unavailable"));
}

#[test]
fn advisory_summary_separates_fix_status_and_technical_evidence() {
    use report::Remediation::*;
    let mut finding = report::Notice {
        cve: "CVE-2026-12345".into(),
        status: "affected",
        severity: "high".into(),
        fixed: Some("2.0".into()),
        evidence: "https://example.invalid/vendor".into(),
        kev_added: None,
        details: report::Evidence {
            vector: "CVSS:3.1/test".into(),
            affected: vec![patchhandler::advisory::Interval {
                start: Some("1.0".into()),
                include_start: true,
                end: Some("2.0".into()),
                include_end: false,
            }],
            ..Default::default()
        },
    };
    for (state, label) in [
        (StagedFix, "Fix staged"),
        (StagedAffected, "Newer fix needed"),
        (StagedBelowFix, "Newer fix needed"),
        (StagedUnknown, "Check publisher"),
        (ListedUpdate, "Fix available"),
        (BlockedRelease, "Update blocked"),
        (Excluded, "Fix excluded"),
        (PolicyUnavailable, "Check settings"),
        (ListedVersionInsufficient, "Check publisher"),
        (CheckPublisher, "Check publisher"),
        (NoFixListed, "No fix listed"),
    ] {
        finding.details.remediation = state;
        if state == NoFixListed {
            finding.fixed = None;
        }
        let row = notice_row(&finding, "Example", "1.1", 100);
        assert_eq!(row.status, label);
        assert!(row.alert && row.detail.contains(state.guidance()));
        assert!(!row.detail.contains("https:") && !row.detail.contains("CVSS:"));
        let evidence = row.evidence.unwrap().text;
        assert!(
            evidence.contains("From 1.0 / Before 2.0")
                && evidence.contains(&finding.evidence)
                && evidence.contains(&finding.details.vector)
        );
    }
    finding.kev_added = Some("2026-01-02".into());
    finding.status = "unverified";
    finding.details.affected.clear();
    let row = notice_row(&finding, "Example", "1.1", 100);
    assert!(!row.alert);
    assert_eq!(row.status, "Unverified");
    assert!(row.meta.contains("CISA KEV"));
    assert!(row.detail.contains("catalog on 2026-01-02"));
    assert!(
        row.evidence
            .unwrap()
            .text
            .contains("No affected range confirmed")
    );
}

#[cfg(windows)]
#[test]
fn imported_windows_reviews_are_separate_and_bounded() {
    let mut review = patchhandler::portable::Review {
        mappings: vec![],
        listings: (0..5).map(|i| format!("windows:App.{i}")).collect(),
        excluded_listings: vec!["windows:Git.Git".into()],
        other_platform: vec!["macos:inkscape".into()],
        unsupported: vec!["windows:unknown".into()],
        manual_sdk_bands: vec![],
        manual_python_series: vec!["3.11".into()],
        plan: None,
    };
    let list = ImportedList::preview(&review, &[], &[]);
    assert!(list.text.contains("Git.Git  |  Excluded on this computer"));
    assert!(!list.windows.iter().any(|id| id == "Git.Git"));
    assert_eq!(list.windows.len(), 5);
    assert_eq!(list.windows[0], "App.0");
    assert!(list.ids.is_empty());
    let mut installed = Row::new("Firefox", String::new(), "Installed", String::new());
    installed.id = Some("mozilla.firefox");
    review.listings.push("windows:Mozilla.Firefox".into());
    let filtered = ImportedList::preview(&review, &[installed], &[]);
    assert_eq!(filtered.windows, list.windows);
    assert!(
        filtered
            .text
            .contains("windows:Mozilla.Firefox  |  Already installed")
    );
    review.listings.pop();
    review.listings.push("windows:App.5".into());
    let oversized = ImportedList::preview(&review, &[], &[]);
    assert!(oversized.ids.is_empty());
    let mut groups = WindowsGroups::new(oversized.windows).unwrap();
    let first = groups.text();
    assert_eq!(groups.selection(&first).unwrap(), list.windows);
    assert!(groups.move_page(false, &first).is_none());
    let second = groups.move_page(true, &first).unwrap();
    assert!(groups.selection(&first).is_none());
    assert!(groups.move_page(false, &first).is_none());
    assert_eq!(groups.selection(&second).unwrap(), ["App.5"]);
    assert!(groups.move_page(true, &second).is_none());
    assert_eq!(groups.move_page(false, &second).unwrap(), first);
}

#[cfg(windows)]
#[test]
fn imported_windows_groups_cover_each_entry_once() {
    assert!(WindowsGroups::new(vec![]).is_none());
    for length in [1, 5, 6, 10, 11, 255, 256, 257] {
        let ids: Vec<_> = (0..length).map(|n| format!("Example.App{n}")).collect();
        let Some(mut groups) = WindowsGroups::new(ids.clone()) else {
            assert_eq!(length, 257);
            continue;
        };
        let mut seen = vec![];
        loop {
            let text = groups.text();
            let batch = groups.selection(&text).unwrap();
            assert!((1..=5).contains(&batch.len()));
            seen.extend(batch);
            if groups.move_page(true, &text).is_none() {
                break;
            }
        }
        assert_eq!(seen, ids);
    }
}

#[test]
fn discover_ranking_is_shared_without_reordering_inventory() {
    let mut data = Data::default();
    let rows = vec![
        Row::new("Digital", "x".into(), "", String::new()),
        Row::new("GitHub", "y".into(), "", String::new()),
        Row::new("Git", "z".into(), "", String::new()),
    ];
    data.sections[3] = rows.clone();
    data.sections[0] = rows;
    assert_eq!(data.visible_rows(3, None, " git ")[0].name, "Git");
    assert_eq!(data.visible_rows(3, None, "git")[1].name, "GitHub");
    assert_eq!(data.visible_rows(0, None, "git")[0].name, "Digital");
    assert_eq!(data.visible_rows(3, None, "")[0].name, "Digital");
}

#[test]
fn protected_toolchains_keep_signed_history_and_search() {
    let directory = publication::winget::Directory::open(
        &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../catalog"),
    )
    .unwrap();
    let mut data = Data::default();
    data.add_winget(directory);
    for id in [
        "Nvidia.CUDA",
        "Swift.Toolchain",
        "KhronosGroup.VulkanSDK",
        "Unity.Unity.6000",
    ] {
        let row = data.sections[3]
            .iter()
            .find(|r| r.meta.starts_with(&format!("{id}    /")))
            .unwrap();
        assert_eq!(row.status, "Protected toolchain");
        assert!(row.matches(&id.to_ascii_lowercase()));
        assert!(
            data.listing_details(row.detail.clone(), row.winget_index)
                .contains(" versions")
        );
    }
}

#[test]
fn restored_suggestions_expire_with_desktop_open() {
    let mut data = Data {
        badge: crate::badge::Badge::Current,
        badge_window: Some((100, 300)),
        restored_window: Some((100, 200)),
        ..Default::default()
    };
    let mut row = Row::new("Git", String::new(), "Possible update", String::new());
    row.additional_id = Some("windows:Git.Git".into());
    data.sections[1].push(row);
    assert_eq!(data.check_badge_time(199), Some(1));
    assert_eq!(data.update_count(), 1);
    assert_eq!(data.check_badge_time(200), Some(60));
    assert_eq!(data.update_count(), 0);
    assert_eq!(data.tray_badge(), crate::badge::Badge::Current);
}
