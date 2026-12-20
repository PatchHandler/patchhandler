use patchhandler::portable;
use std::{fs, path::Path, process::Command};

#[test]
fn review_both_targets() {
    let cache = tempfile::tempdir().unwrap();
    let manifest: serde_json::Value =
        serde_json::from_slice(&fs::read("catalog/publication.json").unwrap()).unwrap();
    let now = manifest["issued"].as_u64().unwrap();
    let text = portable::export(["mozilla.firefox", "google.chrome"]).unwrap() + "unlisted.app\n";
    for (platform, arch, format) in [("windows", "x64", "msi"), ("macos", "arm64", "dmg")] {
        let result = portable::review(
            &text,
            Path::new("catalog"),
            cache.path(),
            platform,
            arch,
            now,
        )
        .unwrap();
        assert_eq!(result.unsupported, ["unlisted.app"]);
        let plan = result.plan.unwrap();
        assert_eq!(plan.items().len(), 2);
        assert_eq!(plan.items()[0].status, "unsupported");
        let artifact = plan.items()[1].artifact.as_ref().unwrap();
        assert_eq!(artifact.platform, platform);
        assert_eq!(artifact.format, format);
    }
    assert!(
        portable::review(
            &text,
            Path::new("catalog"),
            cache.path(),
            "windows",
            "x64",
            manifest["expires"].as_u64().unwrap() + 1
        )
        .is_err()
    );
}

#[test]
fn cli_never_overwrites() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("test list.txt");
    let export = |id: &str| {
        Command::new(env!("CARGO_BIN_EXE_patchhandler"))
            .env("LOCALAPPDATA", dir.path())
            .arg("export")
            .arg(&path)
            .arg(id)
            .output()
            .unwrap()
            .status
            .success()
    };
    assert!(export("mozilla.firefox"));
    assert!(!export("videolan.vlc"));
    assert_eq!(
        fs::read_to_string(path).unwrap(),
        "# PatchHandler package list v1\nmozilla.firefox\n"
    );
}

#[test]
fn reviewed_aliases_cross_platform_once() {
    let folder = Path::new("catalog");
    let cache = tempfile::tempdir().unwrap();
    let manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(folder.join("publication.json")).unwrap()).unwrap();
    let issued = manifest["issued"].as_u64().unwrap();
    for (os, arch, other) in [
        ("windows", "x64", "macos"),
        ("windows", "arm64", "macos"),
        ("macos", "x64", "windows"),
        ("macos", "arm64", "windows"),
    ] {
        let aliases = patchhandler::known_products()
            .map(|(_, win, mac, _)| format!("{other}:{}", if other == "macos" { mac } else { win }))
            .collect::<Vec<_>>();
        let text =
            portable::export_selected(folder, cache.path(), aliases.iter().map(String::as_str))
                .unwrap();
        let text = format!("{text}mozilla.firefox\nwindows:mozilla.firefox\n");
        let review = portable::review(&text, folder, cache.path(), os, arch, issued).unwrap();
        assert_eq!(review.unsupported, ["windows:mozilla.firefox"]);
        assert!(review.other_platform.is_empty() && review.listings.is_empty());
        assert_eq!(review.mappings.len(), aliases.len());
        let plan = review.plan.unwrap();
        assert_eq!(plan.items().len(), aliases.len());
        for (id, win, mac, _) in patchhandler::known_products() {
            let alias = format!("{other}:{}", if other == "macos" { mac } else { win });
            assert!(
                review
                    .mappings
                    .iter()
                    .any(|m| m.source == alias && m.target == id)
            );
            let item = plan.items().iter().find(|i| i.id == id).unwrap();
            if let Some(artifact) = &item.artifact {
                assert_eq!(artifact.platform, os);
                assert_eq!(artifact.architecture, arch);
            }
        }
        assert!(
            portable::review(
                &text,
                folder,
                cache.path(),
                os,
                arch,
                manifest["expires"].as_u64().unwrap() + 1
            )
            .is_err()
        );
        let both = "# PatchHandler package list v1\nmozilla.firefox\nwindows:Mozilla.Firefox\nmacos:firefox\n";
        let review = portable::review(both, folder, cache.path(), os, arch, issued).unwrap();
        assert!(review.plan.is_none());
        assert_eq!(review.listings.len(), 1);
        assert_eq!(review.mappings.len(), 2);
        assert!(
            review
                .mappings
                .iter()
                .all(|m| m.target == review.listings[0])
        );
    }
}
