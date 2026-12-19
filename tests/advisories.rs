use patchhandler::advisory::{Feed, Finding::*, Interval};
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
    assert_eq!(b.assess("windows", "stable", "136.0.3"), Unknown);
    assert_eq!(b.assess("windows", "stable", "136.0.4"), OutsideRange);
    let dec = find("CVE-2026-151049");
    assert_eq!(dec.assess("windows", "stable", "162.0"), Unknown);
    assert_eq!(dec.assess("macos", "stable", "162.0.1"), OutsideRange);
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
