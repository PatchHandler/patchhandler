mod descriptions;
#[derive(serde::Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
#[serde(rename_all = "lowercase")]
pub enum ReleaseStatus {
    Affected,
    Unknown,
    Fixed,
    Earlier,
}

use crate::numeric;
pub use descriptions::Description;
use serde::{Deserialize, Serialize};
#[derive(Debug, PartialEq)]
pub enum Finding {
    Affected,
    OutsideRange,
    Unknown,
    NotApplicable,
}
#[derive(Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Interval {
    pub start: Option<String>,
    pub include_start: bool,
    pub end: Option<String>,
    pub include_end: bool,
}
impl Interval {
    fn bounds(&self) -> Option<([u32; 4], [u32; 4])> {
        let lo = match &self.start {
            Some(v) => numeric(v)?,
            None => [0; 4],
        };
        let hi = match &self.end {
            Some(v) => numeric(v)?,
            None => [u32::MAX; 4],
        };
        (lo < hi || lo == hi && self.include_start && self.include_end).then_some((lo, hi))
    }
    pub fn contains(&self, version: &str) -> Option<bool> {
        let v = numeric(version)?;
        let (lo, hi) = self.bounds()?;
        Some(
            (v > lo || v == lo && (self.start.is_none() || self.include_start))
                && (v < hi || v == hi && (self.end.is_none() || self.include_end)),
        )
    }
}
#[derive(Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Advisory {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display: Option<Description>,
    pub cve: String,
    pub vendor_advisory: String,
    pub platforms: Vec<String>,
    pub affected: Vec<Interval>,
    pub fixed: Option<String>,
    pub severity: String,
    pub published: String,
    pub updated: String,
    pub reporter: String,
    pub discovery: String,
    pub kev_added: Option<String>,
    pub cvss_source: String,
    pub vector: String,
    pub score: f64,
    pub evidence: String,
}
fn desktop_bulletin(url: &str) -> bool {
    let Some(path) = url.strip_prefix("https://chromereleases.googleblog.com/") else {
        return false;
    };
    let mut parts = path.split('/');
    let (Some(year), Some(month), Some(slug), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    let Some(suffix) = slug
        .strip_prefix("stable-channel-update-for-desktop")
        .and_then(|s| s.strip_suffix(".html"))
    else {
        return false;
    };
    year.len() == 4
        && year.bytes().all(|b| b.is_ascii_digit())
        && year >= "2026"
        && month.len() == 2
        && month.bytes().all(|b| b.is_ascii_digit())
        && ("01"..="12").contains(&month)
        && (suffix.is_empty()
            || suffix.strip_prefix('_').is_some_and(|s| {
                (1..=20).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit())
            }))
}
#[derive(Clone, Debug)]
pub struct SourceLinks {
    publisher: String,
    record: String,
}
impl SourceLinks {
    pub fn publisher(&self) -> &str {
        &self.publisher
    }
    pub fn record(&self) -> &str {
        &self.record
    }
}
impl Advisory {
    pub(crate) fn source_links(&self, product: &str) -> Option<SourceLinks> {
        if !self.valid_source(product)
            || self.evidence != format!("https://www.cve.org/CVERecord?id={}", self.cve)
            || self.vendor_advisory.len() > 512
            || self.cve.len() > 32
        {
            return None;
        }
        Some(SourceLinks {
            publisher: self.vendor_advisory.clone(),
            record: self.evidence.clone(),
        })
    }
    fn valid_source(&self, product: &str) -> bool {
        let Some((year, serial)) = self
            .cve
            .strip_prefix("CVE-")
            .and_then(|v| v.split_once('-'))
        else {
            return false;
        };
        let digits = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
        if year.len() != 4 || !digits(year) || serial.len() < 4 || !digits(serial) {
            return false;
        }
        if let Some(copy) = &self.display
            && (product != "google.chrome" || !copy.valid())
        {
            return false;
        }
        match product {
            "mozilla.firefox" => {
                if self.cve == "CVE-2025-2857" {
                    return self.vendor_advisory
                        == "https://www.mozilla.org/security/advisories/mfsa2025-19/"
                        && self.platforms == ["windows"]
                        && self.discovery == "unknown"
                        && self.fixed.as_deref() == Some("136.0.4")
                        && self.optional_before_fix();
                }
                let Some((year, number)) = self
                    .vendor_advisory
                    .strip_prefix("https://www.mozilla.org/security/advisories/mfsa")
                    .and_then(|v| v.strip_suffix('/'))
                    .and_then(|v| v.split_once('-'))
                else {
                    return false;
                };
                year.len() == 4
                    && digits(year)
                    && !number.is_empty()
                    && digits(number)
                    && self.discovery == "unknown"
            }
            "microsoft.visualstudiocode" => {
                let fix = match self.cve.as_str() {
                    "CVE-2026-139929" | "CVE-2026-139930" | "CVE-2026-139931" => "1.149.1",
                    _ => "1.145.3",
                };
                let scope = if self.cve == "CVE-2026-119976" {
                    self.severity == "moderate"
                        && (4.0..7.0).contains(&self.score)
                        && self.platforms == ["windows"]
                } else {
                    self.severity == "high"
                        && (7.0..9.0).contains(&self.score)
                        && self.platforms == ["windows", "macos"]
                };
                scope
                    && self.description(product).is_some()
                    && self.discovery == "unknown"
                    && self.reporter == "Unknown"
                    && self.fixed.as_deref() == Some(fix)
                    && matches!(self.affected.as_slice(),[r] if r.start.as_deref()==Some("1.0.0")&&r.include_start&&r.end==self.fixed&&!r.include_end)
            }
            "google.chrome" => {
                const BULLETIN: &str = "https://chromereleases.googleblog.com/2026/12/stable-channel-update-for-desktop_01147941507.html";
                if self.vendor_advisory != BULLETIN {
                    return self.display.is_some()
                        && self.discovery == "unknown"
                        && !(year == "2026"
                            && serial
                                .parse::<u64>()
                                .is_ok_and(|n| (155242..=155257).contains(&n)))
                        && self.platforms == ["windows", "macos"]
                        && (self.affected.is_empty()
                            || (self.cve == "CVE-2026-125350"
                                && self.vendor_advisory
                                    == "https://chromereleases.googleblog.com/2026/11/stable-channel-update-for-desktop_018223192.html"
                                && self.fixed.as_deref() == Some("157.0.8103.50")
                                && self.optional_before_fix()))
                        && self
                            .fixed
                            .as_deref()
                            .is_some_and(|v| v.split('.').count() == 4 && numeric(v).is_some())
                        && desktop_bulletin(&self.vendor_advisory);
                }
                let discovery = match self.cve.as_str() {
                    "CVE-2026-155243" => "ai_assisted",
                    "CVE-2026-155242" | "CVE-2026-155244" | "CVE-2026-155245"
                    | "CVE-2026-155246" | "CVE-2026-155247" | "CVE-2026-155248"
                    | "CVE-2026-155249" | "CVE-2026-155250" | "CVE-2026-155251"
                    | "CVE-2026-155252" | "CVE-2026-155253" | "CVE-2026-155254"
                    | "CVE-2026-155256" | "CVE-2026-155257" => "unknown",
                    _ => return false,
                };
                self.vendor_advisory == BULLETIN
                    && self.fixed.as_deref() == Some("159.0.8154.112")
                    && self.affected.is_empty()
                    && self.discovery == discovery
            }
            _ => false,
        }
    }

    /// Classify a listed stable release independently of any installed copy.
    pub fn release_status(&self, platform: &str, version: &str) -> Option<ReleaseStatus> {
        use ReleaseStatus::*;
        let current = numeric(version)?;
        match self.assess(platform, "stable", version) {
            Finding::NotApplicable => None,
            Finding::Affected => Some(Affected),
            Finding::Unknown => Some(Unknown),
            Finding::OutsideRange => match numeric(self.fixed.as_deref()?)?.cmp(&current) {
                std::cmp::Ordering::Equal => Some(Fixed),
                std::cmp::Ordering::Less => Some(Earlier),
                std::cmp::Ordering::Greater => None,
            },
        }
    }
    fn optional_before_fix(&self) -> bool {
        self.affected.is_empty()
            || matches!(self.affected.as_slice(),
            [r] if r.start.is_none() && !r.include_start && r.end == self.fixed && !r.include_end)
    }

    pub fn assess(&self, platform: &str, channel: &str, version: &str) -> Finding {
        if channel != "stable" || !matches!(platform, "windows" | "macos") {
            return Finding::Unknown;
        }
        if !self.platforms.iter().any(|p| p == platform) {
            return Finding::NotApplicable;
        }
        let Some(v) = numeric(version) else {
            return Finding::Unknown;
        };
        let Some(matches) = self
            .affected
            .iter()
            .map(|r| r.contains(version))
            .collect::<Option<Vec<_>>>()
        else {
            return Finding::Unknown;
        };
        if matches.contains(&true) {
            return Finding::Affected;
        }
        if self.affected.is_empty()
            && self
                .fixed
                .as_deref()
                .and_then(numeric)
                .is_none_or(|f| v < f)
        {
            return Finding::Unknown;
        }
        Finding::OutsideRange
    }
}
#[derive(Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Feed {
    pub schema: u8,
    pub id: String,
    pub channel: String,
    pub verified: u64,
    pub kev_source: String,
    pub entries: Vec<Advisory>,
}
fn valid_kev_date(date: &str, verified: u64) -> bool {
    if date.len() != 10 {
        return false;
    }
    let mut parts = date.split('-');
    let (Some(y), Some(m), Some(d), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    if y.len() != 4
        || m.len() != 2
        || d.len() != 2
        || !y
            .bytes()
            .chain(m.bytes())
            .chain(d.bytes())
            .all(|b| b.is_ascii_digit())
    {
        return false;
    }
    let (Ok(year), Ok(month), Ok(day)) = (y.parse::<u64>(), m.parse::<usize>(), d.parse::<u64>())
    else {
        return false;
    };
    if year < 1970 || !(1..=12).contains(&month) {
        return false;
    }
    let leaps = |n: u64| n / 4 - n / 100 + n / 400;
    let lengths = [
        31,
        28 + leaps(year) - leaps(year - 1),
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    if day == 0 || day > lengths[month - 1] {
        return false;
    }
    let elapsed = (year - 1970) * 365 + leaps(year - 1) - leaps(1969)
        + lengths[..month - 1].iter().sum::<u64>()
        + day
        - 1;
    elapsed <= verified / 86400
}
impl Feed {
    pub fn valid(&self, issued: u64) -> bool {
        let mut ids = std::collections::BTreeSet::new();
        self.schema == 1
            && matches!(
                self.id.as_str(),
                "mozilla.firefox" | "google.chrome" | "microsoft.visualstudiocode"
            )
            && self.channel == "stable"
            && self.verified > 0
            && self.verified <= issued
            && self.kev_source
                == "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
            && !self.entries.is_empty()
            && self.entries.iter().all(|a| {
                ids.insert(&a.cve)
                    && a.kev_added
                        .as_deref()
                        .is_none_or(|date| valid_kev_date(date, self.verified))
                    && a.valid_source(&self.id)
                    && a.evidence == format!("https://www.cve.org/CVERecord?id={}", a.cve)
                    && !a.platforms.is_empty()
                    && a.platforms
                        .iter()
                        .all(|p| matches!(p.as_str(), "windows" | "macos"))
                    && a.fixed.as_ref().is_none_or(|v| numeric(v).is_some())
                    && a.affected.iter().all(|r| r.bounds().is_some())
                    && (0.0..=10.0).contains(&a.score)
                    && a.cvss_source
                        == if self.id == "microsoft.visualstudiocode" {
                            "Microsoft CNA"
                        } else {
                            "CISA-ADP"
                        }
                    && a.vector.starts_with("CVSS:3.1/")
                    && matches!(
                        a.severity.as_str(),
                        "low" | "moderate" | "high" | "critical"
                    )
                    && [
                        &a.vendor_advisory,
                        &a.reporter,
                        &a.vector,
                        &a.published,
                        &a.updated,
                    ]
                    .iter()
                    .all(|v| !v.is_empty() && !v.chars().any(char::is_control))
            })
    }
}
#[test]
fn kev_date_must_be_real_and_observed() {
    let mut feed: Feed = serde_json::from_str(include_str!(
        "../catalog/vulnerabilities/google.chrome.json"
    ))
    .unwrap();
    let issued = feed.verified;
    for date in ["2024-02-29", "2000-02-29"] {
        feed.entries[0].kev_added = Some(date.into());
        assert!(feed.valid(issued));
    }
    for date in [
        "2025-02-29",
        "2024-04-31",
        "2026-00-00",
        "2026-1-01",
        "2026-01-01\n",
        "9999-01-01",
        "",
    ] {
        feed.entries[0].kev_added = Some(date.into());
        assert!(!feed.valid(issued));
    }
    assert!(valid_kev_date("1970-01-01", 0));
    assert!(!valid_kev_date("1970-01-02", 86399));
    assert!(valid_kev_date("1970-01-02", 86400));
}

#[test]
fn boundaries() {
    for l in [false, true] {
        for h in [false, true] {
            let r = Interval {
                start: Some("1.2".into()),
                include_start: l,
                end: Some("1.4".into()),
                include_end: h,
            };
            for (v, expected) in [
                ("1.1", false),
                ("1.2.0", l),
                ("1.3", true),
                ("1.4", h),
                ("1.4.1", false),
            ] {
                assert_eq!(r.contains(v), Some(expected))
            }
            assert_eq!(r.contains("1.3rc1"), None);
        }
    }
}

#[test]
fn code_security_bounds_and_evidence() {
    let mut f = Feed {
        schema: 1,
        id: "microsoft.visualstudiocode".into(),
        channel: "stable".into(),
        verified: 1,
        kev_source:
            "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
                .into(),
        entries: vec![Advisory {
            display: None,
            cve: "CVE-2026-139931".into(),
            vendor_advisory:
                "https://github.com/microsoft/vscode/security/advisories/GHSA-x468-fqwv-r2vp".into(),
            platforms: vec!["windows".into(), "macos".into()],
            affected: vec![Interval {
                start: Some("1.0.0".into()),
                include_start: true,
                end: Some("1.149.1".into()),
                include_end: false,
            }],
            fixed: Some("1.149.1".into()),
            severity: "high".into(),
            published: "2026-12-08".into(),
            updated: "2026-12-18".into(),
            reporter: "Unknown".into(),
            discovery: "unknown".into(),
            kev_added: None,
            cvss_source: "Microsoft CNA".into(),
            score: 8.8,
            vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H/E:U/RL:O/RC:C".into(),
            evidence: "https://www.cve.org/CVERecord?id=CVE-2026-139931".into(),
        }],
    };
    assert!(f.valid(1));
    for os in ["windows", "macos"] {
        let a = &f.entries[0];
        for v in ["1.0.0", "1.134.0", "1.149.0"] {
            assert_eq!(a.assess(os, "stable", v), Finding::Affected);
        }
        for v in ["0.99.9", "1.149.1", "1.151.1"] {
            assert_eq!(a.assess(os, "stable", v), Finding::OutsideRange);
        }
        assert_eq!(a.assess(os, "insiders", "1.134.0"), Finding::Unknown);
    }
    f.entries[0].affected[0].include_end = true;
    assert!(!f.valid(1));
    f.entries[0].affected[0].include_end = false;
    f.entries[0].vendor_advisory.push('x');
    assert!(!f.valid(1));
}

#[test]
fn source_links_reject_untrusted_destinations() {
    let feed: Feed = serde_json::from_str(include_str!(
        "../catalog/vulnerabilities/google.chrome.json"
    ))
    .unwrap();
    let mut a = feed.entries.into_iter().next().unwrap();
    let links = a.source_links(&feed.id).unwrap();
    assert_eq!(links.publisher(), a.vendor_advisory);
    assert_eq!(links.record(), a.evidence);
    assert!(a.source_links("mozilla.firefox").is_none());
    let original = a.vendor_advisory.clone();
    for bad in [
        "file:///tmp/test",
        "https://chromereleases.googleblog.com.invalid/",
        "javascript:alert(1)",
        "https://chromereleases.googleblog.com/@example.com",
    ] {
        a.vendor_advisory = bad.into();
        assert!(a.source_links(&feed.id).is_none());
    }
    a.vendor_advisory = original;
    a.evidence.push_str("&redirect=elsewhere");
    assert!(a.source_links(&feed.id).is_none());
}
