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
    }
    assert!(
        !profile
            .path()
            .join(".patchhandler/pilot-v1/manager-actions.jsonl")
            .exists()
    );
}
