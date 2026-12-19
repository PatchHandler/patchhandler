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
