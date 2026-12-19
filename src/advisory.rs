mod descriptions;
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
impl Advisory {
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
        match product {
            "mozilla.firefox" => {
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
            "google.chrome" => {
                const BULLETIN: &str = "https://chromereleases.googleblog.com/2026/12/stable-channel-update-for-desktop_01147941507.html";
                let discovery = match self.cve.as_str() {
                    "CVE-2026-155243" => "ai_assisted",
                    "CVE-2026-155242" | "CVE-2026-155244" => "unknown",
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
impl Feed {
    pub fn valid(&self, issued: u64) -> bool {
        let mut ids = std::collections::BTreeSet::new();
        self.schema == 1
            && matches!(self.id.as_str(), "mozilla.firefox" | "google.chrome")
            && self.channel == "stable"
            && self.verified > 0
            && self.verified <= issued
            && self.kev_source
                == "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
            && !self.entries.is_empty()
            && self.entries.iter().all(|a| {
                ids.insert(&a.cve)
                    && a.valid_source(&self.id)
                    && a.evidence == format!("https://www.cve.org/CVERecord?id={}", a.cve)
                    && !a.platforms.is_empty()
                    && a.platforms
                        .iter()
                        .all(|p| matches!(p.as_str(), "windows" | "macos"))
                    && a.fixed.as_ref().is_none_or(|v| numeric(v).is_some())
                    && a.affected.iter().all(|r| r.bounds().is_some())
                    && (0.0..=10.0).contains(&a.score)
                    && a.cvss_source == "CISA-ADP"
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
