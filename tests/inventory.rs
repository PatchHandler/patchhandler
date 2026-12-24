use patchhandler::{
    inventory::{Instance, Inventory},
    report,
};
use std::{fs, path::Path};
fn instance(version: &str, id: Option<&'static str>) -> Instance {
    Instance {
        staged_version: None,
        name: "Fixture".into(),
        id,
        version: Some(version.into()),
        identity: format!("test-{version}"),
        source: "fixture",
        scope: "user",
        location: None,
        publisher: None,
    }
}
#[test]
fn local_assessments_and_history() {
    let now =
        serde_json::from_str::<serde_json::Value>(include_str!("../catalog/publication.json"))
            .unwrap()["issued"]
            .as_u64()
            .unwrap();
    let cache = std::env::temp_dir().join(format!(
        "ph-inventory-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&cache).unwrap();
    for platform in ["windows", "macos"] {
        let ff = Some("mozilla.firefox");
        let items = Inventory {
            instances: vec![
                instance("131.0.1", ff),
                instance("131.0.2", ff),
                instance("130.0rc1", ff),
                instance("5.0", None),
            ],
            unreadable: 1,
        };
        let r = report::check(items, Path::new("catalog"), &cache, platform, now);
        assert_eq!(r.assessments.len(), 4);
        assert!(
            r.assessments[0]
                .findings
                .iter()
                .any(|n| n.status == "affected" && n.kev_added.is_some())
        );
        // 131.0.2 fixed the exploited flaw that 131.0.1 has. Signed catalogs from 2026.12.24.1
        // also mark Windows Stable Firefox before 136.0.4 affected by CVE-2025-2857, Windows only.
        assert!(
            !r.assessments[1]
                .findings
                .iter()
                .any(|n| n.status == "affected" && n.kev_added.is_some())
        );
        assert_eq!(
            r.assessments[1]
                .findings
                .iter()
                .any(|n| n.status == "affected" && n.cve == "CVE-2025-2857"),
            platform == "windows"
        );
        assert_eq!(r.assessments[2].status, "unsupported_version");
        assert_eq!(r.assessments[3].status, "unmapped");
        report::record(&cache, "check", now, &r).unwrap();
    }
    use patchhandler::exclusions::{Policy, Rule};
    Policy::edit(
        &cache,
        Rule::new("mozilla.firefox", "all", None).unwrap(),
        false,
    )
    .unwrap();
    let excluded = report::assess(
        Path::new("catalog"),
        &cache,
        "windows",
        "mozilla.firefox",
        "131.0.1",
        now,
    )
    .unwrap();
    assert_eq!(excluded.status, "update_excluded");
    assert!(excluded.findings.iter().any(|a| a.status == "affected"));
    assert!(
        excluded
            .findings
            .iter()
            .any(|a| a.status == "affected"
                && a.details.remediation == report::Remediation::Excluded)
    );
    let events = report::history(&cache).unwrap();
    assert_eq!(events.len(), 2);
    assert_eq!(events[1].affected, 1);
    let saved = fs::read_to_string(cache.join("history.json")).unwrap();
    assert!(!saved.contains("131.0") && !saved.contains("Fixture"));
    fs::remove_dir_all(cache).unwrap();
}

#[test]
fn chrome_evidence_and_fix_boundary() {
    let now =
        serde_json::from_str::<serde_json::Value>(include_str!("../catalog/publication.json"))
            .unwrap()["issued"]
            .as_u64()
            .unwrap();
    let temp = tempfile::tempdir().unwrap();
    for platform in ["windows", "macos"] {
        let assess = |v| {
            report::assess(
                Path::new("catalog"),
                temp.path(),
                platform,
                "google.chrome",
                v,
                now,
            )
            .unwrap()
        };
        let before = assess("159.0.8154.111");
        assert_eq!(before.coverage, "partial");
        assert_eq!(
            serde_json::to_value(&before).unwrap()["findings"][0]["details"]["remediation"],
            "listed_update"
        );
        let catalog: patchhandler::advisory::Feed = serde_json::from_str(include_str!(
            "../catalog/vulnerabilities/google.chrome.json"
        ))
        .unwrap();
        let mut expected = vec![155242, 155243, 155244];
        if catalog.entries.len() > 3 {
            expected.extend((155245..=155257).filter(|n| *n != 155255));
        }
        let mut ids = before
            .findings
            .iter()
            .map(|f| f.cve.clone())
            .collect::<Vec<_>>();
        ids.sort();
        assert_eq!(
            ids,
            expected
                .iter()
                .map(|n| format!("CVE-2026-{n}"))
                .collect::<Vec<_>>()
        );
        assert!(
            before
                .findings
                .windows(2)
                .all(|pair| pair[0].priority() <= pair[1].priority())
        );
        assert!(
            before
                .findings
                .iter()
                .all(|f| f.details.description.is_some())
        );
        assert!(
            before
                .findings
                .iter()
                .all(|f| f.status == "unverified" && f.details.affected.is_empty())
        );
        assert_eq!(before.findings[0].severity, "critical");
        let position = |id: &str| before.findings.iter().position(|f| f.cve == id).unwrap();
        let assisted = &before.findings[position("CVE-2026-155243")];
        let downloads = &before.findings[position("CVE-2026-155244")];
        assert!(assisted.details.score > downloads.details.score);
        assert!(position(&assisted.cve) < position(&downloads.cve));
        assert_eq!(assisted.cve, "CVE-2026-155243");
        assert_eq!(assisted.details.discovery, "ai_assisted");
        assert!(assisted.details.reference.ends_with(&assisted.cve));
        assert!(assisted.details.verified <= now);
        assert!(assess("159.0.8154.112").findings.is_empty());
        assert!(assess("159.0.8154.113").findings.is_empty());
        let firefox = report::assess(
            Path::new("catalog"),
            temp.path(),
            platform,
            "mozilla.firefox",
            "131.0.1",
            now,
        )
        .unwrap();
        for finding in before.findings.iter().chain(&firefox.findings) {
            let links = finding.details.links.as_ref().unwrap();
            assert_eq!(links.publisher(), finding.evidence);
            assert_eq!(
                links.record(),
                format!("https://www.cve.org/CVERecord?id={}", finding.cve)
            );
            assert!(
                serde_json::to_value(&finding.details)
                    .unwrap()
                    .get("links")
                    .is_none()
            );
        }
        let first = &firefox.findings[0];
        assert_eq!(first.status, "affected");
        assert!(first.kev_added.is_some());
        assert!(first.priority() < before.findings[0].priority());
    }
}

#[test]
fn staged_chrome_guidance_keeps_installed_findings() {
    use report::Remediation::*;
    let now =
        serde_json::from_str::<serde_json::Value>(include_str!("../catalog/publication.json"))
            .unwrap()["issued"]
            .as_u64()
            .unwrap();
    let cache = tempfile::tempdir().unwrap();
    for (platform, version, expected) in [
        ("windows", "159.0.8154.111", StagedBelowFix),
        ("windows", "159.0.8154.112", StagedFix),
        ("windows", "159.0.8154.113", StagedFix),
        ("macos", "159.0.8154.112", ListedUpdate),
        ("windows", "158.0.0.1", ListedUpdate),
        ("windows", "159.0", ListedUpdate),
    ] {
        let mut app = instance("158.0.8127.108", Some("google.chrome"));
        app.staged_version = Some(version.into());
        let scan = report::check(
            Inventory {
                instances: vec![app],
                unreadable: 0,
            },
            Path::new("catalog"),
            cache.path(),
            platform,
            now,
        );
        let issue = scan.assessments[0]
            .findings
            .iter()
            .find(|f| f.cve == "CVE-2026-155242")
            .unwrap();
        assert_eq!(issue.status, "unverified");
        assert_eq!(issue.details.remediation, expected);
        assert_eq!(
            issue.details.staged_version.as_deref(),
            (expected != ListedUpdate).then_some(version)
        );
    }
}

#[test]
fn store_source_keeps_package_version_separate() {
    let mut app = instance("4.3.2.1", None);
    app.name = "Google Chrome".into();
    app.identity = "Example.Test_4.3.2.1_arm64__publisher".into();
    assert_eq!(app.store_architecture(), None);
    app.source = "msix-store";
    assert_eq!(app.store_architecture(), Some("ARM64"));
    app.version = Some("5.0.0.0".into());
    assert_eq!(app.store_architecture(), None);
    let dir = tempfile::tempdir().unwrap();
    let report = report::check(
        Inventory {
            instances: vec![app],
            unreadable: 0,
        },
        dir.path(),
        dir.path(),
        "windows",
        0,
    );
    let a = &report.assessments[0];
    assert_eq!(a.status, "store_managed");
    assert_eq!(a.coverage, "unknown");
    assert!(a.latest.is_none() && a.findings.is_empty());
    assert!(
        patchhandler::portable::export(report.inventory.instances.iter().filter_map(|i| i.id))
            .is_err()
    );
}

#[test]
fn scheduled_history_counts_unavailable_exclusion_policy() {
    let now =
        serde_json::from_str::<serde_json::Value>(include_str!("../catalog/publication.json"))
            .unwrap()["issued"]
            .as_u64()
            .unwrap();
    let profile = tempfile::tempdir().unwrap();
    fs::write(profile.path().join("exclusions.json"), "{}").unwrap();
    let inventory = Inventory {
        instances: vec![instance("131.0.1", Some("mozilla.firefox"))],
        unreadable: 0,
    };
    let result = report::check(
        inventory,
        Path::new("catalog"),
        profile.path(),
        "windows",
        now,
    );
    assert_eq!(result.assessments[0].status, "policy_unavailable");
    let saved = report::record(profile.path(), "scheduled-check", now, &result).unwrap();
    assert_eq!(
        (saved.unavailable, saved.updates, saved.affected),
        (1, Some(0), 1)
    );
    let history = report::history(profile.path()).unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(
        serde_json::to_value(saved).unwrap(),
        serde_json::to_value(&history[0]).unwrap()
    );
}

#[test]
fn notification_outcome_belongs_to_one_scheduled_event() {
    use patchhandler::schedule::alerts::Outcome;
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let empty = report::Report {
        inventory: Inventory {
            instances: vec![],
            unreadable: 0,
        },
        additional: Default::default(),
        assessments: vec![],
    };
    let scan = report::record(dir, "scan", 100, &empty).unwrap();
    assert!(report::record_notification(dir, &scan, Outcome::Disabled).is_err());
    let first = report::record(dir, "scheduled-check", 101, &empty).unwrap();
    let second = report::record(dir, "scheduled-check", 102, &empty).unwrap();
    assert!(report::record_notification(dir, &first, Outcome::Requested).is_err());
    report::record_notification(dir, &second, Outcome::QuietHours).unwrap();
    assert!(report::record_notification(dir, &second, Outcome::Requested).is_err());
    let history = report::history(dir).unwrap();
    assert_eq!(history.len(), 3);
    assert_eq!(history[0].advisory_summary, None);
    assert_eq!(history[0].notification, None);
    assert_eq!(history[1].notification, None);
    assert_eq!(history[2].notification, Some(Outcome::QuietHours));
    use patchhandler::schedule::power::Deferral;
    let saved = report::record_deferred(dir, 103, &empty, Deferral::NetworkLimited).unwrap();
    report::record_notification(dir, &saved, Outcome::Disabled).unwrap();
    let history = report::history(dir).unwrap();
    assert_eq!(history[2].refresh_deferred, None);
    assert_eq!(history[3].refresh_deferred, Some(Deferral::NetworkLimited));
    assert_eq!(history[3].notification, Some(Outcome::Disabled));
    let mut json = serde_json::to_value(history).unwrap();
    assert_eq!(json[3]["refresh_deferred"], "network_limited");
    assert!(json[0].get("refresh_deferred").is_none());
    json[0]["refresh_deferred"] = "battery".into();
    fs::write(dir.join("history.json"), json.to_string()).unwrap();
    assert!(report::history(dir).is_err());
}

#[test]
fn advisory_counts_distinguish_copies_and_unknown_coverage() {
    let notice = |cve: &str, status| report::Notice {
        cve: cve.into(),
        status,
        severity: "high".into(),
        fixed: None,
        evidence: String::new(),
        kev_added: (cve != "B" || status == "unverified").then(|| "2026-01-01".into()),
        details: Default::default(),
    };
    let assessment = |findings| report::Assessment {
        blocked_by: vec![],
        status: "matches_catalog",
        latest: None,
        coverage: "partial",
        findings,
        cached: false,
        observed: None,
    };
    let app = || instance("1.0", Some("mozilla.firefox"));
    let result = report::Report {
        inventory: Inventory {
            instances: vec![app(), app(), instance("1.0", None), app()],
            unreadable: 0,
        },
        additional: Default::default(),
        assessments: vec![
            assessment(vec![notice("A", "affected"), notice("B", "unverified")]),
            assessment(vec![
                notice("A", "affected"),
                notice("B", "affected"),
                notice("C", "unverified"),
            ]),
            assessment(vec![notice("D", "affected")]),
            report::Assessment {
                coverage: "unknown",
                ..assessment(vec![])
            },
        ],
    };
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let event = report::record(dir, "scheduled-check", 10, &result).unwrap();
    assert_eq!(event.affected, 2);
    assert_eq!(event.advisory_summary, Some(result.advisory_summary()));
    let stored = fs::read_to_string(dir.join("history.json")).unwrap();
    assert!(!stored.contains("mozilla.firefox") && !stored.contains("2026-01-01"));
    let mut rows: serde_json::Value = serde_json::from_str(&stored).unwrap();
    rows[0]["advisory_summary"]["confirmed_kev_cves"] = 3.into();
    fs::write(dir.join("history.json"), rows.to_string()).unwrap();
    assert!(report::history(dir).is_err());
    rows[0].as_object_mut().unwrap().remove("advisory_summary");
    fs::write(dir.join("history.json"), rows.to_string()).unwrap();
    report::record(dir, "check", 11, &result).unwrap();
    let history = report::history(dir).unwrap();
    assert_eq!(history[0].advisory_summary, None);
    assert_eq!(history[1].advisory_summary, Some(result.advisory_summary()));
    assert_eq!(
        result.advisory_summary(),
        report::AdvisorySummary {
            installations: 4,
            with_advisories: 2,
            confirmed_cves: 2,
            confirmed_kev_cves: 1,
            unverified_only_cves: 1
        }
    );
}
#[test]
fn expired_catalog_leaves_featured_apps_unknown() {
    let manifest: serde_json::Value =
        serde_json::from_str(include_str!("../catalog/publication.json")).unwrap();
    let (issued, expires) = (
        manifest["issued"].as_u64().unwrap(),
        manifest["expires"].as_u64().unwrap(),
    );
    let cache = std::env::temp_dir().join(format!("ph-expired-{}", std::process::id()));
    let _ = fs::remove_dir_all(&cache);
    fs::create_dir(&cache).unwrap();
    let firefox = || Inventory {
        instances: vec![instance("131.0.1", Some("mozilla.firefox"))],
        unreadable: 0,
    };
    let fresh = report::check(firefox(), Path::new("catalog"), &cache, "windows", issued);
    assert_ne!(fresh.assessments[0].status, "catalog_unavailable");
    // Past the deadline neither the catalog nor the copy cached while it was valid is used.
    let empty = std::env::temp_dir().join(format!("ph-expired-empty-{}", std::process::id()));
    let _ = fs::remove_dir_all(&empty);
    fs::create_dir(&empty).unwrap();
    for folder in [&cache, &empty] {
        let late = report::check(
            firefox(),
            Path::new("catalog"),
            folder,
            "windows",
            expires + 1,
        );
        let a = &late.assessments[0];
        assert_eq!(a.status, "catalog_unavailable", "{folder:?}");
        assert!(a.latest.is_none() && a.findings.is_empty());
    }
    fs::remove_dir_all(&cache).unwrap();
    fs::remove_dir_all(&empty).unwrap();
}
