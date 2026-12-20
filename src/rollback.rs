use crate::{advisory::Finding, exclusions::Policy, inventory, numeric, publication};
use serde::Serialize;
use std::{
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const WARNING: &str = "Older versions can expose security flaws or break newer profiles and data. Back up first. A version listing does not establish installer availability. No changes made.";

#[derive(Serialize)]
pub struct Review {
    pub id: String,
    pub target: String,
    pub current: Option<String>,
    pub platform: &'static str,
    pub listed: Option<bool>,
    pub excluded: Option<bool>,
    pub coverage: &'static str,
    pub affected: Vec<String>,
    pub known_exploited: Vec<String>,
    pub unverified: Vec<String>,
    pub status: &'static str,
    pub warning: &'static str,
    pub execution_available: bool,
}
impl Review {
    pub fn summary(&self) -> String {
        let yes = |v| match v {
            Some(true) => "yes",
            Some(false) => "no",
            None => "unknown",
        };
        let reason = match self.status {
            "incomplete_scan" => "The local inventory is incomplete.",
            "not_detected" => "No matching installation detected.",
            "multiple_copies" => "Multiple copies detected. No installation selected.",
            "version_unknown" => "The installed version could not be compared.",
            "not_older" => "The requested version is not older.",
            "staged" => "Finish the staged update before considering recovery.",
            "excluded" => "Your exclusions block this version.",
            "policy_unavailable" => "Exclusions could not be verified.",
            "review_local_backup" => {
                "A matching local backup passed review. Restoring requires a separate terminal confirmation."
            }
            "backup_unverified" => {
                "No matching local backup could be verified. Check the installed version, app status and backup location."
            }
            _ => "This build has no verified restore method for this app.",
        };
        let name = crate::known_products()
            .find(|p| p.0 == self.id)
            .map(|p| p.3)
            .unwrap_or(&self.id);
        format!(
            "{}  |  Target {}\nCurrent version: {}\n{}\nListed target: {}  |  Excluded: {}\nAdvisory coverage: {}  |  {} affected  |  {} unverified\n{}\n{}",
            name,
            self.target,
            self.current.as_deref().unwrap_or("unknown"),
            reason,
            yes(self.listed),
            yes(self.excluded),
            self.coverage,
            self.affected.len(),
            self.unverified.len(),
            self.affected
                .iter()
                .map(|id| if self.known_exploited.contains(id) {
                    format!("{id} (known exploitation)")
                } else {
                    id.clone()
                })
                .collect::<Vec<_>>()
                .join(", "),
            self.warning
        )
    }
}

fn eligibility(
    current: &[Option<&str>],
    target: [u32; 4],
    unreadable: usize,
    staged: bool,
    excluded: Option<bool>,
) -> &'static str {
    if unreadable > 0 {
        return "incomplete_scan";
    }
    let version = match current {
        [] => return "not_detected",
        [v] => v.and_then(numeric),
        _ => return "multiple_copies",
    };
    let Some(installed) = version else {
        return "version_unknown";
    };
    if installed <= target {
        return "not_older";
    }
    if staged {
        return "staged";
    }
    match excluded {
        None => "policy_unavailable",
        Some(true) => "excluded",
        Some(false) => "unsupported",
    }
}

pub fn check(folder: &Path, cache: &Path, id: &str, version: &str) -> Result<Review> {
    let target = numeric(version).ok_or("Expected a numeric target version")?;
    let (_, win, mac, _) = crate::known_products()
        .find(|p| p.0 == id)
        .ok_or("Unknown product")?;
    let platform = std::env::consts::OS;
    let _activity = crate::schedule::guard(cache)?;
    let inv = inventory::scan()?;
    let copies: Vec<_> = inv.instances.iter().filter(|i| i.id == Some(id)).collect();
    let versions: Vec<_> = copies.iter().map(|i| i.version.as_deref()).collect();
    let excluded = Policy::load(cache).ok().map(|p| p.excluded(id, version));
    let status = eligibility(
        &versions,
        target,
        inv.unreadable,
        copies.iter().any(|i| i.staged_version.is_some()),
        excluded,
    );
    let listed = match platform {
        "windows" => publication::winget::Directory::current(folder, cache)
            .and_then(|d| d.versions(win))
            .ok()
            .map(|v| v.iter().any(|s| s == version)),
        "macos" => publication::cask::Directory::current(folder, cache)
            .ok()
            .and_then(|d| {
                d.casks
                    .get(mac)
                    .map(|(_, tags)| tags.values().any(|v| v.as_deref() == Some(version)))
            }),
        _ => return Err("Unsupported platform".into()),
    };
    let mut review = Review {
        id: id.into(),
        target: version.into(),
        platform,
        current: match versions.as_slice() {
            [Some(v)] if numeric(v).is_some() => Some((*v).into()),
            _ => None,
        },
        listed,
        excluded,
        coverage: "unknown",
        affected: vec![],
        known_exploited: vec![],
        unverified: vec![],
        status,
        warning: WARNING,
        execution_available: false,
    };
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    if let Ok((r, _, feed)) = publication::lookup(folder, cache, platform, id, now) {
        if r.version == version {
            review.listed = Some(true)
        }
        if let Some(feed) = feed {
            review.coverage = "partial";
            for entry in feed.entries {
                match entry.assess(platform, &r.channel, version) {
                    Finding::Affected => {
                        if entry.kev_added.is_some() {
                            review.known_exploited.push(entry.cve.clone());
                        }
                        review.affected.push(entry.cve);
                    }
                    Finding::Unknown => review.unverified.push(entry.cve),
                    _ => {}
                }
            }
        }
    }
    #[cfg(all(
        target_os = "macos",
        any(feature = "firefox-pilot", feature = "code-pilot")
    ))]
    if status == "unsupported" {
        drop(_activity);
        let preview = match id {
            #[cfg(feature = "firefox-pilot")]
            "mozilla.firefox" => crate::download::pilot::rollback_preview(folder, cache),
            #[cfg(feature = "code-pilot")]
            "microsoft.visualstudiocode" => crate::download::code::rollback_preview(folder, cache),
            _ => return Ok(review),
        };
        review.status = match preview {
            Ok(plan)
                if plan["target"] == version
                    && plan["current"].as_str() == review.current.as_deref() =>
            {
                "review_local_backup"
            }
            _ => "backup_unverified",
        };
    }
    Ok(review)
}

#[test]
fn rollback_never_infers_an_installer() {
    let target = numeric("130.0").unwrap();
    let current = [Some("131.0")];
    for (versions, expected) in [
        (&[][..], "not_detected"),
        (&[None], "version_unknown"),
        (&[Some("131.0beta")], "version_unknown"),
        (&[Some("131.0"), Some("133.0")], "multiple_copies"),
        (&[Some("130.0.0")], "not_older"),
        (&current, "unsupported"),
    ] {
        assert_eq!(
            eligibility(versions, target, 0, false, Some(false)),
            expected
        );
    }
    assert_eq!(
        eligibility(&current, target, 1, false, Some(false)),
        "incomplete_scan"
    );
    assert_eq!(
        eligibility(&current, target, 0, true, Some(false)),
        "staged"
    );
    assert_eq!(
        eligibility(&current, target, 0, false, None),
        "policy_unavailable"
    );
    assert_eq!(
        eligibility(&current, target, 0, false, Some(true)),
        "excluded"
    );
}
