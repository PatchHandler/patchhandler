#![cfg(windows)]

#[test]
fn invalid_preview_returns_json_without_handoff() {
    let profile = tempfile::tempdir().unwrap();
    for ids in [
        vec![],
        vec!["Git.Git", "git.git"],
        vec!["--install"],
        vec!["a", "b", "c", "d", "e", "f"],
    ] {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_patchhandler"))
            .env("LOCALAPPDATA", profile.path())
            .current_dir(profile.path())
            .arg("review-winget")
            .args(ids)
            .arg("--json")
            .output()
            .unwrap();
        assert!(!output.status.success());
        let doc: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(doc["schema"], 1);
        assert_eq!(doc["action"], "review-winget");
        assert_eq!(doc["read_only"], true);
        assert!(doc["error"].as_str().unwrap().contains("distinct apps"));
        assert!(doc.get("ready").is_none());
        assert_eq!(doc["retry"], serde_json::json!([]));
    }
    assert!(
        !profile
            .path()
            .join(".patchhandler/pilot-v1/manager-actions.jsonl")
            .exists()
    );
}

#[test]
fn redirected_install_refuses_before_package_lookup() {
    let profile = tempfile::tempdir().unwrap();
    for action in ["install-winget", "update-winget"] {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_patchhandler"))
            .env("LOCALAPPDATA", profile.path())
            .current_dir(profile.path())
            .args([action, "Demo.Fixture", "--json"])
            .stdin(std::process::Stdio::null())
            .output()
            .unwrap();
        assert!(!output.status.success());
        let doc: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(doc["action"], action);
        assert!(
            doc["error"]
                .as_str()
                .unwrap()
                .contains("Interactive terminal required")
        );
        assert!(!profile.path().join(".patchhandler").exists());
    }
}
