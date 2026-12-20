//! Reviewed display text. Matching and severity come only from the signed feed.
use super::Advisory;

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Description {
    pub title: String,
    pub summary: String,
}
impl Description {
    pub(super) fn valid(&self) -> bool {
        [(&self.title, 64), (&self.summary, 280)]
            .into_iter()
            .all(|(s, max)| {
                !s.is_empty()
                    && s.len() <= max
                    && s.trim() == s
                    && s.bytes()
                        .all(|b| (32..=126).contains(&b) && !b"<>".contains(&b))
            })
    }
}
impl Advisory {
    pub fn description(&self, product: &str) -> Option<Description> {
        if let Some(display) = &self.display {
            return self.valid_source(product).then(|| display.clone());
        }
        let (title, summary) = match (product, self.cve.as_str(), self.vendor_advisory.as_str()) {
            (
                "microsoft.visualstudiocode",
                "CVE-2026-139931",
                "https://github.com/microsoft/vscode/security/advisories/GHSA-x468-fqwv-r2vp",
            ) => (
                "Untrusted terminal environment",
                "Terminal suggestions could use untrusted environment settings and run unintended code.",
            ),
            (
                "microsoft.visualstudiocode",
                "CVE-2026-139930",
                "https://github.com/microsoft/vscode/security/advisories/GHSA-7qfr-jccp-vwq6",
            ) => (
                "Task approval bypass",
                "A task with a conflicting label could run without the expected approval prompt.",
            ),
            (
                "microsoft.visualstudiocode",
                "CVE-2026-139929",
                "https://github.com/microsoft/vscode/security/advisories/GHSA-69r7-f49h-xw5p",
            ) => (
                "Unsafe terminal suggestions",
                "Accepting a crafted terminal suggestion could run unintended commands.",
            ),
            (
                "google.chrome",
                "CVE-2026-155242",
                "https://chromereleases.googleblog.com/2026/12/stable-channel-update-for-desktop_01147941507.html",
            ) => (
                "File API sandbox escape",
                "A web page could exploit a memory error in Chrome file handling to run code outside the browser sandbox.",
            ),
            (
                "google.chrome",
                "CVE-2026-155243",
                "https://chromereleases.googleblog.com/2026/12/stable-channel-update-for-desktop_01147941507.html",
            ) => (
                "XML memory error",
                "A page that triggers an XML processing error could run code inside the Chrome sandbox.",
            ),
            (
                "google.chrome",
                "CVE-2026-155244",
                "https://chromereleases.googleblog.com/2026/12/stable-channel-update-for-desktop_01147941507.html",
            ) => (
                "Download data exposure",
                "A missing permission check could let a site read data from another site through Chrome downloads.",
            ),
            (
                "mozilla.firefox",
                "CVE-2024-9680",
                "https://www.mozilla.org/security/advisories/mfsa2024-51/",
            ) => (
                "Animation memory flaw exploited in the wild",
                "Firefox could reuse freed memory when processing animations. Mozilla reported active exploitation, and CISA lists this issue as known exploited.",
            ),
            (
                "mozilla.firefox",
                "CVE-2025-2857",
                "https://www.mozilla.org/security/advisories/mfsa2025-19/",
            ) => (
                "Windows sandbox escape risk",
                "A problem with Windows resource handles could let code break out of the Firefox sandbox. Mozilla limits this issue to Windows.",
            ),
            (
                "mozilla.firefox",
                "CVE-2026-151049",
                "https://www.mozilla.org/security/advisories/mfsa2026-142/",
            ) => (
                "Memory error in page layout",
                "Firefox could use an invalid memory address while laying out lists, counters or generated page content.",
            ),
            (
                "mozilla.firefox",
                "CVE-2026-147141",
                "https://www.mozilla.org/security/advisories/mfsa2026-139/",
            ) => (
                "Information exposure in Firefox Toolkit",
                "A flaw in the shared Toolkit component could disclose information. Mozilla does not specify the data involved in its bulletin.",
            ),
            (
                "mozilla.firefox",
                "CVE-2026-147061",
                "https://www.mozilla.org/security/advisories/mfsa2026-136/",
            ) => (
                "WebGL privilege escalation",
                "The WebGL graphics code could reuse freed memory, potentially granting more privileges than intended.",
            ),
            (
                "mozilla.firefox",
                "CVE-2026-147062",
                "https://www.mozilla.org/security/advisories/mfsa2026-136/",
            ) => (
                "WebGL site isolation failure",
                "A graphics issue could weaken the separation Firefox maintains between content from different sites.",
            ),
            (
                "mozilla.firefox",
                "CVE-2026-147025",
                "https://www.mozilla.org/security/advisories/mfsa2026-136/",
            ) => (
                "Network cache boundary error",
                "The network cache mishandled a boundary condition while processing cached data.",
            ),
            (
                "mozilla.firefox",
                "CVE-2026-147063",
                "https://www.mozilla.org/security/advisories/mfsa2026-136/",
            ) => (
                "Cross-origin navigation bypass",
                "During navigation, Firefox could fail to enforce restrictions that keep content from different origins separate.",
            ),
            (
                "mozilla.firefox",
                "CVE-2026-147026",
                "https://www.mozilla.org/security/advisories/mfsa2026-136/",
            ) => (
                "Uninitialized memory in WebGL",
                "Firefox could use graphics memory before the WebGL component had initialized it.",
            ),
            (
                "mozilla.firefox",
                "CVE-2026-147064",
                "https://www.mozilla.org/security/advisories/mfsa2026-136/",
            ) => (
                "Sandbox escape in XPCOM",
                "An error in how XPCOM checked boundaries could allow code to escape the browser sandbox.",
            ),
            (
                "mozilla.firefox",
                "CVE-2026-147065",
                "https://www.mozilla.org/security/advisories/mfsa2026-136/",
            ) => (
                "Sandbox escape in Firefox Places",
                "A memory lifetime issue in Places, which handles bookmarks and history, could allow code to escape sandbox restrictions.",
            ),
            (
                "mozilla.firefox",
                "CVE-2026-147027",
                "https://www.mozilla.org/security/advisories/mfsa2026-136/",
            ) => (
                "Freed memory reused in SVG rendering",
                "The browser could reference memory after releasing it while processing SVG graphics.",
            ),
            _ => return None,
        };
        Some(Description {
            title: title.into(),
            summary: summary.into(),
        })
    }
}

#[test]
fn reviewed_descriptions_require_matching_sources() {
    for bytes in [
        include_str!("../../catalog/vulnerabilities/google.chrome.json"),
        include_str!("../../catalog/vulnerabilities/mozilla.firefox.json"),
    ] {
        let feed: super::Feed = serde_json::from_str(bytes).unwrap();
        for mut entry in feed.entries {
            let text = entry.description(&feed.id).unwrap();
            assert!(!text.title.is_empty() && text.title.len() <= 64);
            assert!(!text.summary.is_empty() && text.summary.len() <= 280);
            assert!(entry.description("other").is_none());
            entry.vendor_advisory.push_str("?unreviewed");
            assert!(entry.description(&feed.id).is_none());
        }
    }
}
