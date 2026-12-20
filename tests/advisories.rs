use patchhandler::advisory::{Feed, Finding::*, Interval};
#[test]
fn vscode_november_scope() {
    let mut feed: Feed = serde_json::from_str(include_str!(
        "../catalog/vulnerabilities/microsoft.visualstudiocode.json"
    ))
    .unwrap();
    let mut a = feed
        .entries
        .into_iter()
        .find(|a| a.cve == "CVE-2026-139931")
        .unwrap();
    a.fixed = Some("1.145.3".into());
    a.affected[0].end = a.fixed.clone();
    feed.entries = vec![a];
    for (id, gh) in [
        ("CVE-2026-114171", "GHSA-crhv-2887-p3xr"),
        ("CVE-2026-119975", "GHSA-h6q5-jg88-2p8v"),
        ("CVE-2026-119976", "GHSA-36gp-85m2-88vw"),
        ("CVE-2026-119983", "GHSA-4x35-6qr8-ww48"),
        ("CVE-2026-119985", "GHSA-g3fj-wc2g-v3j5"),
        ("CVE-2026-120780", "GHSA-xfg5-fq3p-cx69"),
        ("CVE-2026-121660", "GHSA-5q2c-26xp-69q2"),
        ("CVE-2026-121661", "GHSA-g69c-c2mc-6h4j"),
        ("CVE-2026-121662", "GHSA-fp22-hgv9-mq6q"),
        ("CVE-2026-121663", "GHSA-x5cm-xmvw-73rv"),
        ("CVE-2026-121664", "GHSA-fr44-qgmq-4w24"),
        ("CVE-2026-121665", "GHSA-c367-h9jc-pjr7"),
        ("CVE-2026-70094", "GHSA-3grj-pfwj-fffm"),
    ] {
        let windows_only = id == "CVE-2026-119976";
        let a = &mut feed.entries[0];
        a.cve = id.into();
        a.vendor_advisory = format!("https://github.com/microsoft/vscode/security/advisories/{gh}");
        a.evidence = format!("https://www.cve.org/CVERecord?id={id}");
        a.platforms = if windows_only {
            vec!["windows".into()]
        } else {
            vec!["windows".into(), "macos".into()]
        };
        a.severity = if windows_only { "moderate" } else { "high" }.into();
        a.score = if windows_only { 6.5 } else { 8.8 };
        assert_eq!(a.assess("windows", "stable", "1.145.2"), Affected);
        assert_eq!(
            a.assess("macos", "stable", "1.145.2"),
            if windows_only {
                NotApplicable
            } else {
                Affected
            }
        );
        assert_eq!(a.assess("windows", "stable", "1.145.3"), OutsideRange);
        assert_eq!(a.assess("windows", "insiders", "1.145.2"), Unknown);
        assert!(feed.valid(feed.verified), "{id}");
        feed.entries[0].platforms.reverse();
        if windows_only {
            feed.entries[0].platforms.push("macos".into());
        }
        assert!(!feed.valid(feed.verified));
    }
}
#[test]
fn stable_firefox() {
    let mut feed: Feed = serde_json::from_str(include_str!(
        "../catalog/vulnerabilities/mozilla.firefox.json"
    ))
    .unwrap();
    let find = |id: &str| feed.entries.iter().find(|a| a.cve == id).unwrap();
    let a = find("CVE-2024-9680");
    for os in ["macos", "windows"] {
        assert_eq!(a.assess(os, "stable", "131.0.1"), Affected);
        assert_eq!(a.assess(os, "stable", "131.0.2"), OutsideRange);
        assert_eq!(a.assess(os, "esr", "128.3.1"), Unknown);
        assert_eq!(a.assess(os, "stable", "131.0b1"), Unknown);
    }
    let b = find("CVE-2025-2857");
    assert_eq!(b.assess("macos", "stable", "136.0.3"), NotApplicable);
    assert_eq!(
        b.assess("windows", "stable", "136.0.3"),
        if b.affected.is_empty() {
            Unknown
        } else {
            Affected
        }
    );
    assert_eq!(b.assess("windows", "stable", "136.0.4"), OutsideRange);
    let dec = find("CVE-2026-151049");
    assert_eq!(dec.assess("windows", "stable", "162.0"), Unknown);
    assert_eq!(dec.assess("macos", "stable", "162.0.1"), OutsideRange);
    let source = feed.entries[0].vendor_advisory.clone();
    feed.entries[0].vendor_advisory.push_str("?unexpected");
    assert!(!feed.valid(feed.verified));
    feed.entries[0].vendor_advisory = source;
    assert!(feed.valid(feed.verified));
    let sample = &mut feed.entries[0];
    sample.affected = ["1.0", "3.0"]
        .map(|v| Interval {
            start: Some(v.into()),
            end: Some(v.into()),
            include_start: true,
            include_end: true,
        })
        .into();
    sample.fixed = None;
    assert_eq!(sample.assess("windows", "stable", "1.0"), Affected);
    assert_eq!(sample.assess("windows", "stable", "2.0"), OutsideRange);
    assert_eq!(sample.assess("windows", "stable", "3.0"), Affected);
}

#[test]
fn chrome_is_optional_and_product_bound() {
    let mut feed: Feed = serde_json::from_str(include_str!(
        "../catalog/vulnerabilities/mozilla.firefox.json"
    ))
    .unwrap();
    feed.id = "google.chrome".into();
    feed.entries.truncate(1);
    assert!(!feed.valid(feed.verified));
    let a = &mut feed.entries[0];
    a.cve = "CVE-2026-155243".into();
    a.vendor_advisory="https://chromereleases.googleblog.com/2026/12/stable-channel-update-for-desktop_01147941507.html".into();
    a.evidence = format!("https://www.cve.org/CVERecord?id={}", a.cve);
    a.discovery = "ai_assisted".into();
    a.fixed = Some("159.0.8154.112".into());
    a.affected.clear();
    assert_eq!(a.assess("windows", "stable", "158.0.0.1"), Unknown);
    assert_eq!(a.assess("macos", "stable", "159.0.8154.112"), OutsideRange);
    assert!(feed.valid(feed.verified));
    feed.entries[0].vendor_advisory.push_str("?untrusted");
    assert!(!feed.valid(feed.verified));
}

#[test]
fn chrome_desktop_excludes_android_and_unreviewed_ids() {
    let mut feed: Feed = serde_json::from_str(include_str!(
        "../catalog/vulnerabilities/google.chrome.json"
    ))
    .unwrap();
    feed.entries.truncate(1);
    for n in 155241..=155258 {
        let a = &mut feed.entries[0];
        a.cve = format!("CVE-2026-{n}");
        a.evidence = format!("https://www.cve.org/CVERecord?id={}", a.cve);
        a.discovery = if n == 155243 {
            "ai_assisted"
        } else {
            "unknown"
        }
        .into();
        assert_eq!(
            feed.valid(feed.verified),
            !matches!(n, 155241 | 155255 | 155258),
            "{n}"
        );
        feed.entries[0].discovery = "ai_discovered".into();
        assert!(!feed.valid(feed.verified));
    }
}

#[test]
fn signed_desktop_copy_requires_a_scoped_bulletin() {
    let mut feed: Feed = serde_json::from_str(include_str!(
        "../catalog/vulnerabilities/google.chrome.json"
    ))
    .unwrap();
    feed.entries.truncate(1);
    let a = &mut feed.entries[0];
    a.cve = "CVE-2027-12345".into();
    a.evidence = format!("https://www.cve.org/CVERecord?id={}", a.cve);
    let url =
        "https://chromereleases.googleblog.com/2027/01/stable-channel-update-for-desktop_12.html";
    a.vendor_advisory = url.into();
    assert!(!feed.valid(feed.verified));
    feed.entries[0].display = Some(patchhandler::advisory::Description {
        title: "Example".into(),
        summary: "Reviewed summary.".into(),
    });
    assert!(feed.valid(feed.verified));
    assert_eq!(
        feed.entries[0].description("google.chrome").unwrap().title,
        "Example"
    );
    assert!(
        feed.entries[0]
            .description("microsoft.visualstudiocode")
            .is_none()
    );
    for n in [155243, 155255] {
        feed.entries[0].cve = format!("CVE-2026-{n}");
        feed.entries[0].evidence = format!("https://www.cve.org/CVERecord?id=CVE-2026-{n}");
        assert!(!feed.valid(feed.verified));
    }
    feed.entries[0].cve = "CVE-2027-12345".into();
    feed.entries[0].evidence = "https://www.cve.org/CVERecord?id=CVE-2027-12345".into();
    for bad in [
        url.replace("2027", ".."),
        url.replace("/01/", "/13/"),
        url.replace(".com/", ".com.example/"),
        format!("{url}?next=x"),
        url.replace("desktop", "android"),
    ] {
        feed.entries[0].vendor_advisory = bad;
        assert!(!feed.valid(feed.verified));
    }
    feed.entries[0].vendor_advisory = url.into();
    for bad in ["".into(), "x".repeat(281), "a\nb".into(), "<script>".into()] {
        feed.entries[0].display.as_mut().unwrap().summary = bad;
        assert!(!feed.valid(feed.verified));
    }
}

#[test]
fn reviewed_desktop_ranges_require_exact_exclusive_fix() {
    for (body, id, before, fixed) in [
        (
            include_str!("../catalog/vulnerabilities/mozilla.firefox.json"),
            "CVE-2025-2857",
            "136.0.3",
            "136.0.4",
        ),
        (
            include_str!("../catalog/vulnerabilities/google.chrome.json"),
            "CVE-2026-125350",
            "157.0.8103.49",
            "157.0.8103.50",
        ),
    ] {
        let mut feed: Feed = serde_json::from_str(body).unwrap();
        let index = feed.entries.iter().position(|a| a.cve == id).unwrap();
        feed.entries[index].affected.clear();
        assert!(feed.valid(feed.verified));
        assert_eq!(
            feed.entries[index].assess("windows", "stable", before),
            Unknown
        );
        feed.entries[index].affected.push(Interval {
            start: None,
            include_start: false,
            end: Some(fixed.into()),
            include_end: false,
        });
        assert!(feed.valid(feed.verified));
        let a = &feed.entries[index];
        assert_eq!(a.assess("windows", "stable", before), Affected);
        assert_eq!(a.assess("windows", "stable", fixed), OutsideRange);
        assert_eq!(a.assess("windows", "esr", before), Unknown);
        assert_eq!(
            a.assess("macos", "stable", before),
            if id == "CVE-2025-2857" {
                NotApplicable
            } else {
                Affected
            }
        );
        feed.entries[index].affected[0].include_end = true;
        assert!(!feed.valid(feed.verified));
        feed.entries[index].affected[0].include_end = false;
        feed.entries[index].affected[0].end = Some("999.0".into());
        assert!(!feed.valid(feed.verified));
    }
}
