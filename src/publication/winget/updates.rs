//! On-demand evidence from the manager. Never produces install selections.
use super::{BTreeMap, Directory, Result};
use serde::Serialize;

#[derive(Serialize, Debug)]
pub struct Candidate {
    pub id: String,
    pub installed: String,
    pub available: String,
}
#[derive(Serialize, Debug)]
pub struct Report {
    pub items: Vec<Candidate>,
    pub skipped: usize,
    pub reasons: Skipped,
    pub skipped_items: Vec<SkippedItem>,
}

#[derive(Serialize, Debug, PartialEq, Eq, Clone, Copy)]
#[serde(rename_all = "snake_case")]
pub enum SkipReason {
    InstalledMissing,
    AvailableMissing,
    BothMissing,
    UnsupportedVersion,
    ProtectedBranch,
    AffectedRelease,
    SecurityUnavailable,
    UnconfirmedInstallation,
}
impl SkipReason {
    pub fn label(self) -> &'static str {
        match self {
            Self::AffectedRelease => "Target matches a published affected range",
            Self::SecurityUnavailable => "Could not verify security data",
            Self::UnconfirmedInstallation => {
                "Check Installed for multiple copies, a pending update or a version mismatch"
            }
            Self::InstalledMissing => "Installed version missing from history",
            Self::AvailableMissing => "New version missing from history",
            Self::BothMissing => "Both versions missing from history",
            Self::UnsupportedVersion => "Cannot reliably compare versions",
            Self::ProtectedBranch => "Different runtime branch or SDK feature band",
        }
    }
}

#[derive(Serialize, Debug)]
pub struct SkippedItem {
    pub id: String,
    pub reason: SkipReason,
    #[serde(skip)]
    target: String,
}
impl SkippedItem {
    pub fn hidden_by(&self, excluded: impl Fn(&str, &str) -> bool) -> bool {
        excluded(
            &crate::exclusions::listing_id("windows", &self.id),
            &self.target,
        )
    }
}

#[derive(Serialize, Debug, Default)]
pub struct Skipped {
    pub excluded: usize,
    pub affected: usize,
    pub security_unavailable: usize,
    pub unconfirmed_installation: usize,
    pub explicit_only: usize,
    pub ambiguous: usize,
    pub missing_history: usize,
    pub unsupported_version: usize,
    pub protected_branch: usize,
}

impl Report {
    #[cfg(any(windows, test))]
    pub(super) fn reconcile(
        &mut self,
        scan: impl FnOnce() -> std::io::Result<crate::inventory::Inventory>,
    ) {
        let inventory = std::cell::LazyCell::new(|| scan().ok());
        self.items.retain(|item| {
            let id = crate::exclusions::listing_id("windows", &item.id);
            if id.starts_with("windows:") {
                return true;
            }
            let confirmed = inventory.as_ref().is_some_and(|inv| {
                let mut copies = inv
                    .instances
                    .iter()
                    .filter(|app| app.id == Some(id.as_str()));
                inv.unreadable == 0
                    && copies.next().is_some_and(|app| {
                        matches!(app.source, "registry64" | "registry32")
                            && app.staged_version.is_none()
                            && app.version.as_deref() == Some(item.installed.as_str())
                    })
                    && copies.next().is_none()
            });
            if !confirmed {
                self.skipped += 1;
                self.reasons.unconfirmed_installation += 1;
                self.skipped_items.push(SkippedItem {
                    id: item.id.clone(),
                    target: item.available.clone(),
                    reason: SkipReason::UnconfirmedInstallation,
                });
            }
            confirmed
        });
        self.skipped_items.sort_by(|a, b| a.id.cmp(&b.id));
    }

    pub(super) fn filter_mapped(
        &mut self,
        excluded: impl Fn(&str, &str) -> bool,
        security: impl Fn(&str, &str) -> Result<Option<crate::publication::plan::Security>>,
    ) {
        self.skipped_items.retain(|item| !item.hidden_by(&excluded));
        self.items.retain(|item| {
            let id = crate::exclusions::listing_id("windows", &item.id);
            if excluded(&id, &item.available) {
                self.reasons.excluded += 1;
                self.skipped += 1;
                return false;
            }
            if id.starts_with("windows:") {
                return true;
            }
            let reason = match security(&id, &item.available) {
                Ok(Some(check)) if !check.affected.is_empty() => {
                    self.reasons.affected += 1;
                    SkipReason::AffectedRelease
                }
                Err(_) => {
                    self.reasons.security_unavailable += 1;
                    SkipReason::SecurityUnavailable
                }
                _ => return true,
            };
            self.skipped += 1;
            self.skipped_items.push(SkippedItem {
                id: item.id.clone(),
                target: item.available.clone(),
                reason,
            });
            false
        });
        self.skipped_items.sort_by(|a, b| a.id.cmp(&b.id));
    }
}
impl Skipped {
    pub fn summary(&self) -> String {
        format!(
            "{} missing history, {} unsupported versions, {} ambiguous rows, {} explicit only, {} protected runtime branches, {} excluded, {} affected releases, {} security checks unavailable, {} unconfirmed installations",
            self.missing_history,
            self.unsupported_version,
            self.ambiguous,
            self.explicit_only,
            self.protected_branch,
            self.excluded,
            self.affected,
            self.security_unavailable,
            self.unconfirmed_installation
        )
    }
}

// The directory still has to contain the original, unmodified strings.
fn order_key(id: &str, version: &str) -> Option<[u32; 4]> {
    if id.starts_with("Python.Python.") && !crate::runtime::python_package_matches(id, version) {
        return None;
    }
    if let Some(series) = id.strip_prefix("Unity.Unity.") {
        let (core, build) = version.split_once('f')?;
        if core.split('.').count() != 3
            || core.split('.').next() != Some(series)
            || build.is_empty()
            || build.starts_with('0')
            || !build.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        let mut value = crate::numeric(core)?;
        value[3] = build.parse().ok()?;
        return Some(value);
    }
    let widths: &[usize] = match id {
        "Bambulab.Bambustudio" => &[2, 2, 2, 2],
        "LightBurnSoftware.LightBurn" => &[1, 1, 2],
        _ => return crate::numeric(version),
    };
    if !version.split('.').map(str::len).eq(widths.iter().copied()) {
        return crate::numeric(version);
    }
    let mut value = [0; 4];
    for (slot, part) in value.iter_mut().zip(version.split('.')) {
        if !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        *slot = part.parse().ok()?;
    }
    Some(value)
}

const EXPLICIT: &str =
    "The following packages have an upgrade available, but require explicit targeting for upgrade:";

pub(super) fn review(directory: &Directory, text: &str) -> Result<Report> {
    let mut lines = text.lines().skip_while(|l| !l.starts_with("Name "));
    let header = lines.next().ok_or("No supported WinGet update table.")?;
    if !header.is_ascii()
        || header.bytes().any(|b| b.is_ascii_control())
        || header.split_ascii_whitespace().collect::<Vec<_>>()
            != ["Name", "Id", "Version", "Available"]
        || !lines
            .next()
            .is_some_and(|l| l.len() >= header.trim_end().len() && l.bytes().all(|b| b == b'-'))
    {
        return Err("Unexpected WinGet update columns.".into());
    }
    let id = header.find("Id").unwrap();
    let ver = header.find("Version").unwrap();
    let avail = header.find("Available").unwrap();
    let mut rows = BTreeMap::new();
    let mut total = 0usize;
    let mut reasons = Skipped::default();
    // Only name exact, unique directory IDs. Never echo raw table cells.
    let mut skipped_items = Vec::new();
    let mut skip = |id: &str, target: &str, reason| {
        skipped_items.push(SkippedItem {
            id: id.to_owned(),
            target: target.to_owned(),
            reason,
        });
    };
    // Only the first table describes normal updates. Pinned or explicit-only
    // tables after the count are excluded even when the columns look identical.
    loop {
        let line = lines.next().ok_or("Incomplete WinGet update table.")?;
        if let Some(count) = line
            .strip_suffix(" upgrades available.")
            .or_else(|| line.strip_suffix(" upgrade available."))
        {
            let reported = count.parse::<usize>()?;
            if reported > 4096 || reported < total {
                return Err("Invalid WinGet update count.".into());
            }
            if reported > total {
                let mut tail = lines.filter(|l| !l.trim().is_empty());
                if tail.next() != Some(EXPLICIT)
                    || !tail.next().is_some_and(|l| {
                        l.split_ascii_whitespace()
                            .eq(["Name", "Id", "Version", "Available"])
                    })
                    || !tail.next().is_some_and(|l| l.bytes().all(|b| b == b'-'))
                    || tail
                        .take_while(|l| !l.contains(" --include-unknown "))
                        .count()
                        != reported - total
                {
                    return Err("Incomplete WinGet update table.".into());
                }
                reasons.explicit_only = reported - total;
                total = reported;
            }
            break;
        }
        total += 1;
        if total > 4096 {
            return Err("Oversized WinGet update table.".into());
        }
        if !line.is_ascii()
            || line.bytes().any(|b| b.is_ascii_control())
            || line.len() <= avail
            || ![id, ver, avail]
                .iter()
                .all(|&i| line.as_bytes()[i - 1] == b' ')
            || line[..id].trim().is_empty()
        {
            continue;
        }
        let key = line[id..ver].trim();
        let pair = (line[ver..avail].trim(), line[avail..].trim());
        rows.entry(key)
            .and_modify(|p| *p = None)
            .or_insert(Some(pair));
    }
    let mut groups: BTreeMap<usize, Vec<_>> = BTreeMap::new();
    for p in &directory.packages {
        if let Some(&Some((old, new))) = rows.get(p.id.as_str()) {
            if !matches!((order_key(&p.id,old),order_key(&p.id,new)),(Some(a),Some(b)) if a<b) {
                reasons.unsupported_version += 1;
                skip(&p.id, new, SkipReason::UnsupportedVersion);
            } else if !crate::runtime::parallel::same_branch(&p.id, old, new) {
                reasons.protected_branch += 1;
                skip(&p.id, new, SkipReason::ProtectedBranch);
            } else {
                groups.entry(p.shard).or_default().push((&p.id, old, new));
            }
        }
    }
    let mut items = Vec::new();
    for (shard, group) in groups {
        let versions = directory.part(shard)?;
        for (key, old, new) in group {
            let history = &versions[key];
            let installed = history.iter().any(|s| s == old);
            let available = history.iter().any(|s| s == new);
            if installed && available {
                items.push(Candidate {
                    id: key.clone(),
                    installed: old.into(),
                    available: new.into(),
                });
            } else {
                reasons.missing_history += 1;
                skip(
                    key,
                    new,
                    if installed {
                        SkipReason::AvailableMissing
                    } else if available {
                        SkipReason::InstalledMissing
                    } else {
                        SkipReason::BothMissing
                    },
                );
            }
        }
    }
    items.sort_by(|a, b| a.id.cmp(&b.id));
    let skipped = total - items.len();
    reasons.ambiguous = skipped
        - reasons.explicit_only
        - reasons.unsupported_version
        - reasons.missing_history
        - reasons.protected_branch;
    skipped_items.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(Report {
        skipped_items,
        skipped,
        reasons,
        items,
    })
}

#[test]
fn exact_upgrade_evidence() -> Result<()> {
    let d = Directory::open(std::path::Path::new("catalog"))?;
    let table = "Name Id      Version Available\n------------------------------\n";
    let git = "Git  Git.Git 2.51.0  2.56.1.2\n";
    let report = review(
        &d,
        &format!("{table}{git}1 upgrade available.\n{table}{git}"),
    )?;
    assert_eq!(report.items.len(), 1);
    assert_eq!(report.items[0].id, "Git.Git");
    assert_eq!(report.skipped, 0);
    let explicit = review(
        &d,
        &format!(
            "{table}{git}2 upgrades available.\n\n{EXPLICIT}\n{table}App  App.Id  1.0     2.0\n1 package(s) have version numbers that cannot be determined. Use --include-unknown to see all results."
        ),
    )?;
    assert_eq!((explicit.items.len(), explicit.skipped), (1, 1));
    assert_eq!(explicit.reasons.explicit_only, 1);
    assert!(review(&d, &format!("{table}{git}2 upgrades available.")).is_err());
    assert!(
        review(&d, &format!("{table}{git}{git}2 upgrades available."))?
            .items
            .is_empty()
    );
    let mixed = review(
        &d,
        &format!(
            "{table}Git  Git.Git 2.51.0  9.9.9.9\nBad  Bad.X   1.0     2.0\n2 upgrades available."
        ),
    )?;
    assert_eq!(mixed.reasons.missing_history, 1);
    assert_eq!(mixed.reasons.ambiguous, 1);
    let firefox = review(
        &d,
        "Name Id              Version Available\n-------------------------------------------\nApp  Mozilla.Firefox 0.0.1   9999.1.0\n1 upgrade available.",
    )?;
    assert_eq!(firefox.skipped_items.len(), 1);
    let skipped = &firefox.skipped_items[0];
    assert!(skipped.hidden_by(|id, target| id == "mozilla.firefox" && target == "9999.1.0"));
    assert!(!skipped.hidden_by(|_, target| target == "9999.2.0"));
    assert_eq!(mixed.skipped, 2);
    assert_eq!(mixed.skipped_items.len(), 1);
    assert_eq!(mixed.skipped_items[0].reason, SkipReason::AvailableMissing);
    assert!(explicit.skipped_items.is_empty());
    assert!(
        review(&d, &format!("{table}{git}{git}2 upgrades available."))?
            .skipped_items
            .is_empty()
    );
    for (old, new, reason) in [
        ("0.0.1", "2.56.1.2", SkipReason::InstalledMissing),
        ("0.0.1", "9.9.9.9", SkipReason::BothMissing),
        ("2.51.0", "private-text", SkipReason::UnsupportedVersion),
    ] {
        let result = review(
            &d,
            &format!("{table}Git  Git.Git {old:<8}{new}\n1 upgrade available."),
        )?;
        assert_eq!(result.skipped_items[0].reason, reason);
        let json = serde_json::to_string(&result)?;
        assert!(!json.contains("private-text") && !json.contains("target"));
    }
    for bad in [
        "Git  Git.Git 2.51.0  9.9.9.9",
        "Git  Git.Git 2.51.0  2.51.0",
        "Git  Git.Git 2.51.0  2.50.0",
        "Git  Git.Git Unknown 2.56.1.2",
        "Git  Git.GitX2.51.0  2.56.1.2",
        "Git  Git.Git 2.51.0  2.56.1.2 extra",
    ] {
        assert_eq!(
            review(&d, &format!("{table}{bad}\n1 upgrade available."))?.skipped,
            1
        );
    }
    Ok(())
}

#[test]
fn version_formats_are_product_specific() {
    assert_eq!(
        order_key("Bambulab.Bambustudio", "01.02.03.04"),
        Some([1, 2, 3, 4])
    );
    assert_eq!(
        order_key("LightBurnSoftware.LightBurn", "1.2.09"),
        Some([1, 2, 9, 0])
    );
    assert_eq!(
        order_key("Unity.Unity.6000", "6000.1.3f10"),
        Some([6000, 1, 3, 10])
    );
    for version in [
        "6000.1.3b1",
        "6000.1.3f0",
        "6000.1.3f01",
        "6000.1.3f2a",
        "6001.1.3f1",
        "6000.1.3",
    ] {
        assert_eq!(order_key("Unity.Unity.6000", version), None);
    }
    for version in ["01.02.03.04", "1.2.09", "6000.1.3f10", "< 3.14.2"] {
        assert_eq!(order_key("Other.App", version), None);
    }
}

#[test]
fn python_update_evidence_stays_in_one_series() -> Result<()> {
    let d = Directory::open(std::path::Path::new("catalog"))?;
    let id = "Python.Python.3.11";
    let table = |old: &str, new: &str| {
        format!(
            "Name   {0:<26}{1:<16}Available\n--------------------------------------------------------------\nPython {2:<26}{3:<16}{4}\n1 upgrade available.",
            "Id", "Version", id, old, new
        )
    };
    let ok = review(&d, &table("3.11.8", "3.11.9"))?;
    assert_eq!(ok.items.len(), 1);
    for (old, new) in [
        ("3.11.8", "3.12.1"),
        ("3.10.9", "3.11.9"),
        ("3.11.8", "3.11.9rc1"),
        ("3.11", "3.11.9"),
    ] {
        let result = review(&d, &table(old, new))?;
        assert!(result.items.is_empty());
        assert_eq!(result.reasons.unsupported_version, 1);
    }
    Ok(())
}

pub fn protected_runtime(id: &str) -> bool {
    crate::runtime::manual_toolchain(id) || crate::runtime::parallel::family(id).is_some()
}

#[test]
fn mapped_windows_hints_enforce_exclusions_and_security() -> Result<()> {
    use crate::publication::plan::Security;
    let folder = std::path::Path::new("catalog");
    let cache = tempfile::tempdir()?;
    let manifest: serde_json::Value =
        serde_json::from_str(include_str!("../../../catalog/publication.json"))?;
    let now = manifest["issued"].as_u64().unwrap();
    let mut report = Report {
        items: [
            "Mozilla.Firefox",
            "Google.Chrome",
            "Microsoft.VisualStudioCode",
            "Git.Git",
        ]
        .into_iter()
        .map(|id| Candidate {
            id: id.into(),
            installed: "130.0".into(),
            available: "131.0.1".into(),
        })
        .collect(),
        skipped: 0,
        reasons: Skipped::default(),
        skipped_items: vec![],
    };
    report.filter_mapped(
        |id, _| id == "google.chrome",
        |id, v| {
            assert_ne!(id, "google.chrome");
            let time = if id == "microsoft.visualstudiocode" {
                manifest["expires"].as_u64().unwrap()
            } else {
                now
            };
            Security::mapped(folder, cache.path(), "windows", id, v, time)
        },
    );
    assert_eq!(report.items.len(), 1);
    assert_eq!(report.items[0].id, "Git.Git");
    assert_eq!(
        (
            report.skipped,
            report.reasons.excluded,
            report.reasons.affected,
            report.reasons.security_unavailable
        ),
        (3, 1, 1, 1)
    );
    assert_eq!(report.skipped_items.len(), 2);
    assert!(!serde_json::to_string(&report)?.contains("Google.Chrome"));
    Ok(())
}
#[test]
fn signed_runtime_updates_require_one_branch() -> Result<()> {
    let directory = Directory::open(std::path::Path::new("catalog"))?;
    for (id, old, new, other) in [
        ("Microsoft.DotNet.Runtime.8", "8.0.0", "8.0.1", "9.0.0"),
        ("Microsoft.DotNet.AspNetCore.8", "8.0.0", "8.0.1", "9.0.0"),
        (
            "Microsoft.DotNet.DesktopRuntime.8",
            "8.0.0",
            "8.0.1",
            "9.0.0",
        ),
        ("Microsoft.DotNet.SDK.8", "8.0.100", "8.0.101", "8.0.428"),
        ("OpenJS.NodeJS.LTS", "26.13.0", "26.13.1", "27.0.0"),
        ("PHP.PHP.8.3", "8.3.36", "8.3.37", "8.4.1"),
        ("Microsoft.OpenJDK.17", "17.0.0.35", "17.0.1.12", "18.0.1.1"),
    ] {
        let check = |target: &str| {
            review(
                &directory,
                &format!(
                    "Name   {0:<44}{1:<16}Available\n-------------------------------------------------------------------------------\nApp    {id:<44}{old:<16}{target}\n1 upgrade available.",
                    "Id", "Version"
                ),
            )
        };
        assert!(protected_runtime(id));
        assert_eq!(check(new)?.items.len(), 1, "{id}");
        let skipped = check(other)?;
        assert!(skipped.items.is_empty());
        assert_eq!(skipped.skipped, 1);
        assert_eq!(skipped.reasons.protected_branch, 1);
        assert_eq!(skipped.reasons.ambiguous, 0);
    }
    for (id, old, new) in [
        ("OpenJS.NodeJS.20", "22.1.0", "22.2.0"),
        ("Microsoft.DotNet.SDK.9", "8.0.100", "8.0.101"),
        ("PHP.PHP.NTS.8.4", "8.3.1", "8.3.2"),
        ("Microsoft.OpenJDK.21", "17.0.1", "17.0.2"),
        ("Rustlang.Rust.MSVC", "1.90.0", "2.0.0"),
        ("Python.PythonEmbeddablePackage.3.14", "3.14.1", "3.15.0"),
    ] {
        assert!(!crate::runtime::parallel::same_branch(id, old, new));
    }
    Ok(())
}

#[test]
fn registry_confirmation_requires_one_current_unstaged_copy() {
    use crate::inventory::{Instance, Inventory};
    let copy = || Instance {
        id: Some("mozilla.firefox"),
        name: "Firefox".into(),
        version: Some("130.0".into()),
        staged_version: None,
        source: "registry32",
        scope: "user",
        identity: "private-key".into(),
        publisher: None,
        location: None,
    };
    let report = || Report {
        items: ["Mozilla.Firefox", "Git.Git"]
            .into_iter()
            .map(|id| Candidate {
                id: id.into(),
                installed: "130.0".into(),
                available: "131.0".into(),
            })
            .collect(),
        reasons: Skipped::default(),
        skipped: 0,
        skipped_items: vec![],
    };
    for (instances, unreadable, skipped) in [
        (vec![copy()], 0, 0),
        (
            vec![Instance {
                source: "registry64",
                ..copy()
            }],
            0,
            0,
        ),
        (vec![], 0, 1),
        (vec![copy(), copy()], 0, 1),
        (vec![copy()], 1, 1),
        (
            vec![Instance {
                staged_version: Some("131.0".into()),
                ..copy()
            }],
            0,
            1,
        ),
        (
            vec![Instance {
                version: Some("131.0".into()),
                ..copy()
            }],
            0,
            1,
        ),
        (
            vec![Instance {
                version: None,
                ..copy()
            }],
            0,
            1,
        ),
        (vec![Instance { id: None, ..copy() }], 0, 1),
    ] {
        let mut result = report();
        result.reconcile(|| {
            Ok(Inventory {
                instances,
                unreadable,
            })
        });
        assert_eq!(result.skipped, skipped);
        assert_eq!(result.reasons.unconfirmed_installation, skipped);
        assert_eq!(result.items.len(), 2 - skipped);
        assert_eq!(result.skipped_items.len(), skipped);
        assert!(
            !serde_json::to_string(&result)
                .unwrap()
                .contains("private-key")
        );
    }
    let mut result = report();
    result.reconcile(|| Err(std::io::Error::other("unavailable")));
    assert_eq!(result.items[0].id, "Git.Git");
    assert_eq!(
        result.skipped_items[0].reason,
        SkipReason::UnconfirmedInstallation
    );
    result.reconcile(|| panic!("directory-only suggestions need no registry scan"));
}
