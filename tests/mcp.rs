use serde_json::{Value, json};
use std::{
    io::Write,
    process::{Command, Stdio},
};
fn run(local: bool) -> Vec<Value> {
    let dir = tempfile::tempdir().unwrap();
    let cache = dir.path().join(".patchhandler/pilot-v1");
    std::fs::create_dir_all(&cache).unwrap();
    let mut a =
        patchhandler::installer::Artifact::expected("mozilla.firefox", "162.0", "windows", "x64")
            .unwrap();
    a.sha256 = "ab".repeat(32);
    use patchhandler::download::{Failure, audit::State};
    let events = [
        State::Passed { bytes: 100 },
        State::Interrupted,
        State::Failed(Failure::Stopped),
        State::Failed(Failure::DigestMismatch),
        State::Approved,
    ]
    .into_iter()
    .enumerate()
    .map(|(i, state)| {
        json!({
            "source":"Desktop","event":i+1,"timestamp":10+i,
            "completed":matches!(state,State::Passed{..}|State::Failed(_)).then_some(20+i),
            "plan":"cd".repeat(32),"publisher":false,"workers":1,"bytes_per_second":0,
            "artifact":a,"state":state
        })
    })
    .collect::<Vec<_>>();
    let journal = cache.join("verification.json");
    let data = json!({"schema":1,"events":events}).to_string();
    std::fs::write(&journal, &data).unwrap();
    for (time, code) in [(5, 0), (10, 1), (20, 3010)] {
        patchhandler::updates::results::record_exit(&cache, &a, time, Some(code)).unwrap();
    }
    let manager=[
        json!({"id":"Example.App","version":"1.0","at":32,"state":"version_observed","sha256":"a".repeat(64)}),
        json!({"id":"Python.Python.3.12","version":"3.12.1","at":33,"state":"wait_failed","manager_code":6,"sha256":"b".repeat(64),"python_baseline":"c".repeat(64)}),
        json!({"id":"Example.App","previous":"1.0","version":"2.0","at":34,"state":"failed","manager_code":0x8A150001u32,"sha256":"d".repeat(64),"requested":{"architecture":"x64","scope":"machine"}})
    ].map(|row|row.to_string()).join("\n");
    std::fs::write(cache.join("manager-actions.jsonl"), manager).unwrap();
    use patchhandler::exclusions::{Policy, Rule};
    let major = Rule::new("mozilla.firefox", "major", Some("162.0")).unwrap();
    let exact = Rule::new("mozilla.firefox", "version", Some("162.1")).unwrap();
    let unrelated = Rule::new("google.chrome", "all", None).unwrap();
    for (rule, remove) in [
        (major, false),
        (exact.clone(), false),
        (unrelated, false),
        (exact, true),
        (
            Rule::new("windows:Python.Python.3.11", "all", None).unwrap(),
            false,
        ),
        (
            Rule::new("macos:inkscape", "version", Some("1.2,34")).unwrap(),
            false,
        ),
    ] {
        Policy::edit(&cache, rule, remove).unwrap();
    }
    let original = std::fs::read(cache.join("exclusions.json")).unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_patchhandler"));
    cmd.env("LOCALAPPDATA", dir.path()).arg("mcp");
    if local {
        cmd.arg("--inventory");
    }
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    writeln!(input, "invalid").unwrap();
    for (i,(method,params)) in [
 ("tools/list",json!({})),
 ("initialize",json!({"protocolVersion":"2025-11-25","clientInfo":{"name":"fixture","version":"1"},"capabilities":{}})),
 ("tools/list",json!({})),
 ("notifications/initialized",json!({})),
 ("tools/list",json!({})),
 ("tools/call",json!({"name":"search_catalog","arguments":{"query":"FiReFox"}})),
 ("tools/call",json!({"name":"prepare_install","arguments":{"ids":["mozilla.firefox"],"platform":"windows","architecture":"x64","flags":"/s"}})),
 ("tools/call",json!({"name":"execute_approved_plan","arguments":{"approved":true}})),
 ("tools/call",json!({"name":"get_audit_history"})),
 ("tools/call",json!({"name":"get_software_details","arguments":{"id":"../escape","platform":"windows"}})),
 ("ping",json!({})),
 ("tools/call",json!({"name":"export_software_list","arguments":{"ids":["mozilla.firefox"]}})),
 ("tools/call",json!({"name":"import_software_list","arguments":{"text":"# PatchHandler package list v1\nunknown.app","platform":"macos","architecture":"arm64"}})),
 ("tools/call",json!({"name":"get_catalog_counts","arguments":{}})),
 ("tools/call",json!({"name":"get_catalog_counts","arguments":{"inventory":true}})),
 ("tools/call",json!({"name":"search_catalog","arguments":{"query":"Microsoft.Edge"}})),
 ("tools/call",json!({"name":"get_installation_results","arguments":{}})),
 ("tools/call",json!({"name":"get_installation_results","arguments":{"path":"other"}})),
 ("tools/call",json!({"name":"prepare_rollback","arguments":{"id":"mozilla.firefox","apply":true}})),
 ("tools/call",json!({"name":"get_package_versions","arguments":{"platform":"windows","id":"Microsoft.VisualStudioCode","offset":0}})),
 ("tools/call",json!({"name":"get_package_versions","arguments":{"platform":"windows","id":"Microsoft.VisualStudioCode","offset":32}})),
 ("tools/call",json!({"name":"get_package_versions","arguments":{"platform":"macos","id":"visual-studio-code","offset":0}})),
 ("tools/call",json!({"name":"get_package_versions","arguments":{"platform":"windows","id":"Microsoft.VisualStudioCode","offset":-1}})),
 ("tools/call",json!({"name":"get_package_versions","arguments":{"platform":"windows","id":"Microsoft.VisualStudioCode","offset":"0"}})),
 ("tools/call",json!({"name":"get_package_versions","arguments":{"platform":"windows","id":"microsoft.visualstudiocode","offset":0}})),
 ("tools/call",json!({"name":"search_catalog","arguments":{"query":" Microsoft Corporation "}})),
 ("tools/call",json!({"name":"explain_update_exclusion","arguments":{"id":"mozilla.firefox","version":"162.1"}})),
 ("tools/call",json!({"name":"explain_update_exclusion","arguments":{"id":"mozilla.firefox","version":"163.0"}})),
 ("tools/call",json!({"name":"explain_update_exclusion","arguments":{"id":"mozilla.firefox","version":"162.1","remove":true}})),
 ("tools/call",json!({"name":"explain_update_exclusion","arguments":{"id":"unknown.app","version":"162.1"}})),
 ("tools/call",json!({"name":"explain_update_exclusion","arguments":{"id":"mozilla.firefox","version":"162.*"}})),
 ("tools/call",json!({"name":"check_rollback","arguments":{"id":"mozilla.firefox","version":"131.0.1"}})),
 ("tools/call",json!({"name":"check_rollback","arguments":{"id":"mozilla.firefox","version":"131.0.1","apply":true}})),
 ("tools/call",json!({"name":"prepare_all_updates","arguments":{}})),
 ("tools/call",json!({"name":"prepare_all_updates","arguments":{"approved":true}})),
 ("tools/call",json!({"name":"prepare_all_updates","arguments":{"ids":["mozilla.firefox"]}})),
 ("tools/call",json!({"name":"prepare_update","arguments":{"ids":[]}})),
 ("tools/call",json!({"name":"get_download_results","arguments":{}})),
 ("tools/call",json!({"name":"get_download_results","arguments":{"retry":true}})),
 ("tools/call",json!({"name":"prepare_local_install","arguments":{"ids":["mozilla.firefox","videolan.vlc"]}})),
 ("tools/call",json!({"name":"prepare_local_install","arguments":{"ids":["mozilla.firefox"],"approved":true}})),
 ("tools/call",json!({"name":"prepare_local_install","arguments":{"ids":[]}})),
 ("tools/call",json!({"name":"import_software_list","arguments":{"text":"# PatchHandler package list v1\npython.series.3.11","platform":"macos","architecture":"arm64"}})),
 ("tools/call",json!({"name":"export_installed_with_python","arguments":{"path":"other"}})),
 ("tools/call",json!({"name":"export_software_list","arguments":{"ids":["windows:Git.Git","macos:godot@3"]}})),
 ("tools/call",json!({"name":"export_software_list","arguments":{"ids":["windows:Git.Git","windows:Git.Git"]}})),
 ("tools/call",json!({"name":"explain_update_exclusion","arguments":{"id":"windows:Python.Python.3.11","version":"3.11.2"}})),
 ("tools/call",json!({"name":"explain_update_exclusion","arguments":{"id":"windows:Python.Python.3.14","version":"3.14.2"}})),
 ("tools/call",json!({"name":"explain_update_exclusion","arguments":{"id":"macos:inkscape","version":"1.2,34"}})),
 ("tools/call",json!({"name":"explain_update_exclusion","arguments":{"id":"macos:inkscape","version":"1.2,35"}})),
 ("tools/call",json!({"name":"explain_update_exclusion","arguments":{"id":"macos:firefox","version":"162.1,35"}})),
 ("tools/call",json!({"name":"explain_update_exclusion","arguments":{"id":"macos:../firefox","version":"162.1"}})),
 ("tools/call",json!({"name":"explain_update_exclusion","arguments":{"id":"macos:firefox","version":"162.1,bad"}})),
 ("tools/call",json!({"name":"recheck_installation","arguments":{"id":"mozilla.firefox"}})),
 ("tools/call",json!({"name":"recheck_installation","arguments":{"id":"mozilla.firefox","retry":true}})),
 ("tools/call",json!({"name":"import_local_software_list","arguments":{"text":"# PatchHandler package list v1\npython.series.3.11"}})),
 ].into_iter().enumerate(){
 let mut request=json!({"jsonrpc":"2.0","method":method,"params":params});
 if i!=3{request["id"]=json!(i)}
 writeln!(input,"{request}").unwrap();
 }
    drop(input);
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    assert_eq!(std::fs::read_to_string(journal).unwrap(), data);
    assert_eq!(
        original,
        std::fs::read(cache.join("exclusions.json")).unwrap()
    );
    String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}
#[test]
fn stdio_boundaries() {
    for local in [false, true] {
        let r = run(local);
        assert_eq!(r.len(), 56);
        if local && cfg!(any(windows, target_os = "macos")) {
            let result = &r[55]["result"]["structuredContent"];
            assert_eq!(result["already_installed"], json!([]));
            assert_eq!(result["manual_python_series"], json!(["3.11"]));
            assert!(result["plan"].is_null());
            assert!(
                result["detected_reminders"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .all(|v| v == "python.series.3.11")
            );
        }
        assert_eq!(r[54]["error"]["code"], -32602);
        if local && cfg!(any(windows, target_os = "macos")) {
            let data = &r[53]["result"]["structuredContent"];
            assert_eq!(data["id"], "mozilla.firefox");
            assert_eq!(data["original_state"], "pending");
            assert_eq!(data.as_object().unwrap().len(), 5);
        }
        assert_eq!(r[51]["error"]["code"], -32602);
        if local {
            for (i, expected) in [(46, true), (47, false), (48, true), (49, false), (50, true)] {
                let data = &r[i]["result"]["structuredContent"];
                assert_eq!(data["excluded"], expected, "{data}");
                assert!(!data.to_string().contains("google.chrome"));
            }
            assert_eq!(
                r[50]["result"]["structuredContent"]["id"],
                "mozilla.firefox"
            );
            assert_eq!(r[52]["result"]["isError"], true);
        } else {
            for row in &r[46..] {
                assert_eq!(row["error"]["code"], -32602);
            }
        }
        assert_eq!(
            r[44]["result"]["structuredContent"]["text"],
            "# PatchHandler package list v1\nmacos:godot@3\nwindows:Git.Git\n"
        );
        assert_eq!(r[45]["error"]["code"], -32602);
        let manual = &r[42]["result"]["structuredContent"];
        assert_eq!(manual["manual_python_series"], json!(["3.11"]));
        assert!(manual["plan"].is_null());
        assert_eq!(r[43]["error"]["code"], -32602);
        for i in [40, 41] {
            assert_eq!(r[i]["error"]["code"], -32602);
        }
        if !local {
            assert_eq!(r[39]["error"]["code"], -32602);
        } else if cfg!(any(windows, target_os = "macos")) {
            let preview = &r[39]["result"]["structuredContent"];
            assert_eq!(preview["preview_only"], true);
            let rows = preview["decisions"].as_array().unwrap();
            assert_eq!(rows.len(), 2);
            for (i, row) in rows.iter().enumerate() {
                assert_eq!(row["id"], preview["plan"]["items"][i]["id"]);
                assert!(row["message"].is_string());
            }
            for field in [
                "location",
                "identity",
                "review_id",
                "approval",
                "command",
                "arguments",
            ] {
                assert!(!preview.to_string().contains(&format!("\"{field}\":")));
            }
        }
        assert_eq!(r[38]["error"]["code"], -32602);
        if local {
            let rows = &r[37]["result"]["structuredContent"]["results"];
            assert_eq!(rows.as_array().unwrap().len(), 5);
            for (i, state) in ["pending", "failed", "stopped", "interrupted", "passed"]
                .iter()
                .enumerate()
            {
                assert_eq!(rows[i]["outcome"], *state);
                assert_eq!(rows[i].as_object().unwrap().len(), 8);
            }
            assert!(
                rows[1]["summary"]
                    .as_str()
                    .unwrap()
                    .contains(patchhandler::download::Failure::DigestMismatch.guidance())
            );
            for secret in ["https:", &"ab".repeat(32), &"cd".repeat(32)] {
                assert!(!r[37].to_string().contains(secret));
            }
        } else {
            assert_eq!(r[37]["error"]["code"], -32602);
        }
        for i in [34, 35, 36] {
            assert_eq!(r[i]["error"]["code"], -32602);
        }
        if !local {
            assert_eq!(r[33]["error"]["code"], -32602);
        } else if cfg!(any(windows, target_os = "macos")) {
            let preview = &r[33]["result"]["structuredContent"];
            assert_eq!(preview["preview_only"], true);
            assert_eq!(preview["review"]["action"], "update");
            assert_eq!(preview["fingerprint"].as_str().unwrap().len(), 64);
            assert!(
                preview["guidance"]
                    .as_str()
                    .unwrap()
                    .starts_with("Update review")
            );
            assert!(preview["review"]["decisions"].is_array());
            for field in ["location", "identity", "approval", "command", "arguments"] {
                assert!(!preview.to_string().contains(&format!("\"{field}\":")));
            }
        }
        assert_eq!(r[32]["error"]["code"], -32602);
        if !local {
            assert_eq!(r[31]["error"]["code"], -32602);
        } else if cfg!(any(windows, target_os = "macos")) {
            let plan = &r[31]["result"]["structuredContent"];
            assert_eq!(plan["execution_available"], false);
            assert_eq!(plan["target"], "131.0.1");
            assert_eq!(plan["known_exploited"], json!(["CVE-2024-9680"]));
            assert_eq!(plan["coverage"], "partial");
            assert!(plan.get("location").is_none());
        }
        for i in [28, 29] {
            assert_eq!(r[i]["error"]["code"], -32602);
        }
        if local {
            let data = &r[26]["result"]["structuredContent"];
            assert_eq!(data["excluded"], true);
            assert_eq!(data["matching_rules"].as_array().unwrap().len(), 1);
            assert_eq!(data["matching_rules"][0]["kind"], "major");
            assert_eq!(data["recent_matching_changes"][0]["removed"], true);
            assert_eq!(data["recent_matching_changes"].as_array().unwrap().len(), 3);
            assert!(!data.to_string().contains("google.chrome"));
            let other = &r[27]["result"]["structuredContent"];
            assert_eq!(other["excluded"], false);
            assert_eq!(other["recent_matching_changes"], json!([]));
            assert_eq!(r[30]["result"]["isError"], true);
        } else {
            for i in [26, 27, 30] {
                assert_eq!(r[i]["error"]["code"], -32602);
            }
        }
        assert_eq!(r[0]["error"]["code"], -32700);
        assert_eq!(r[1]["error"]["code"], -32002);
        assert_eq!(r[2]["result"]["protocolVersion"], "2025-11-25");
        assert_eq!(r[3]["error"]["code"], -32002);
        assert_eq!(
            r[4]["result"]["tools"]
                .as_array()
                .unwrap()
                .iter()
                .any(|t| t["name"] == "export_installed_with_sdks"),
            local
        );
        assert_eq!(
            r[4]["result"]["tools"]
                .as_array()
                .unwrap()
                .iter()
                .any(|t| t["name"] == "export_installed_with_python_and_sdks"),
            local
        );
        assert_eq!(
            r[4]["result"]["tools"].as_array().unwrap().len(),
            if local {
                25 + usize::from(cfg!(all(
                    target_os = "macos",
                    any(feature = "firefox-pilot", feature = "code-pilot")
                )))
            } else {
                8
            }
        );
        assert_eq!(
            r[5]["result"]["structuredContent"]["matches"][0]["id"],
            "mozilla.firefox"
        );
        for i in [6, 7, 9, 17, 18] {
            assert_eq!(r[i]["error"]["code"], -32602)
        }
        if local {
            assert_eq!(
                r[8]["result"]["structuredContent"]["last_scheduled"],
                json!({"state":"empty"})
            );
            assert_eq!(r[8]["result"]["structuredContent"]["events"], json!([]))
        } else {
            assert_eq!(r[8]["error"]["code"], -32602)
        }
        assert_eq!(
            r[11]["result"]["structuredContent"]["text"],
            "# PatchHandler package list v1\nmozilla.firefox\n"
        );
        assert_eq!(
            r[12]["result"]["structuredContent"]["unsupported"],
            json!(["unknown.app"])
        );
        assert_eq!(r[10]["result"], json!({}));
        assert_eq!(r[14]["error"]["code"], -32602);
        let tools = r[4]["result"]["tools"].as_array().unwrap();
        let ids = tools
            .iter()
            .find(|t| t["name"] == "get_software_details")
            .unwrap()["inputSchema"]["properties"]["id"]["enum"]
            .as_array()
            .unwrap();
        assert_eq!(
            tools.iter().any(|t| t["name"] == "prepare_rollback"),
            local
                && cfg!(all(
                    target_os = "macos",
                    any(feature = "firefox-pilot", feature = "code-pilot")
                ))
        );
        if local {
            let entries = &r[16]["result"]["structuredContent"]["manager_results"];
            assert_eq!(entries[0]["previous"], "1.0");
            assert!(entries[1]["previous"].is_null());
            assert_eq!(entries[0]["manager_code"], 0x8A150001u32);
            assert_eq!(
                entries[0]["requested"],
                json!({"architecture":"x64","scope":"machine"})
            );
            assert!(entries[1]["requested"].is_null());
            assert_eq!(entries[0]["code_source"], "winget");
            assert!(
                entries[0]["summary"]
                    .as_str()
                    .unwrap()
                    .contains("0x8A150001")
            );
            assert_eq!(entries[1]["code_source"], "windows");
            assert!(
                entries[1]["guidance"]
                    .as_str()
                    .unwrap()
                    .contains("running installer")
            );
            assert!(!r[16].to_string().contains(&"c".repeat(64)));
            assert!(!entries.to_string().contains("sha256"));
            let manager = &entries[2];
            assert!(manager["code_source"].is_null());
            assert!(manager["guidance"].is_null());
            assert_eq!(manager["state"], "version_observed");
            assert_eq!(manager["id"], "Example.App");
            assert!(manager.get("sha256").is_none());
            let results = &r[16]["result"]["structuredContent"]["results"];
            assert_eq!(results[0]["state"], "pending");
            assert_eq!(results[1]["state"], "failed");
            assert_eq!(results[2]["verification_issue"], "superseded");
            assert!(results[0]["verification_issue"].is_null());
            assert_eq!(results[0]["finished"], 20);
            assert_eq!(results[0]["restart_report"], "required");
            assert!(results[1]["restart_report"].is_null());
            assert!(results[0]["failure_guidance"].is_null());
            assert!(
                results[1]["failure_guidance"]
                    .as_str()
                    .unwrap()
                    .contains("publisher")
            );
            assert!(results[2]["failure_guidance"].is_null());
            for item in results.as_array().unwrap() {
                let allowed = [
                    "id",
                    "version",
                    "platform",
                    "architecture",
                    "started",
                    "finished",
                    "checked",
                    "exit_code",
                    "state",
                    "restart_report",
                    "failure_guidance",
                    "verification_issue",
                ];
                let fields = item.as_object().unwrap();
                assert_eq!(fields.len(), allowed.len());
                assert!(allowed.iter().all(|key| fields.contains_key(*key)));
            }
            assert!(!r[16].to_string().contains("https://"));
            assert!(!r[16].to_string().contains("sha256"));
        } else {
            assert_eq!(r[16]["error"]["code"], -32602);
        }
        let first = &r[19]["result"]["structuredContent"];
        let second = &r[20]["result"]["structuredContent"];
        assert_eq!(first["listing_only"], true);
        assert_eq!(first["entries"].as_array().unwrap().len(), 32);
        assert_eq!(first["next_offset"], 32);
        assert_eq!(first["next_offset"], second["offset"]);
        assert_eq!(first["revision"].as_str().unwrap().len(), 40);
        assert_eq!(second["revision"], first["revision"]);
        assert_ne!(first["entries"][0], second["entries"][0]);
        let mac = &r[21]["result"]["structuredContent"];
        assert!(mac["entries"].as_array().unwrap().iter().any(|entry| {
            entry["platform_tag"]
                .as_str()
                .unwrap()
                .starts_with("arm64_")
                && entry["version"].is_string()
        }));
        assert!(mac["next_offset"].is_null());
        for i in [22, 23] {
            assert_eq!(r[i]["error"]["code"], -32602);
        }
        assert_eq!(r[24]["result"]["isError"], true);
        let search = &r[25]["result"]["structuredContent"];
        let code = search["matches"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["id"] == "microsoft.visualstudiocode")
            .unwrap();
        assert_eq!(code["listings"][0]["id"], "Microsoft.VisualStudioCode");
        assert_eq!(code["listings"][1]["id"], "visual-studio-code");
        let extra = search["winget_listings"].as_array().unwrap();
        assert!(
            extra.len() <= 50
                && extra
                    .iter()
                    .all(|p| p["id"] != "Microsoft.VisualStudioCode")
        );
        let edge = r[15]["result"]["structuredContent"]["matches"]
            .as_array()
            .unwrap();
        assert_eq!(!edge.is_empty(), ids.contains(&json!("microsoft.edge")));
        let meta: Value =
            serde_json::from_str(include_str!("../catalog/publication.json")).unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        if (meta["issued"].as_u64().unwrap()..meta["expires"].as_u64().unwrap()).contains(&now) {
            assert_ne!(r[13]["result"]["isError"], true);
            let counts = &r[13]["result"]["structuredContent"];
            assert_eq!(counts["reviewed"]["apps"], ids.len());
            assert!(counts["apps"].as_u64().unwrap() >= ids.len() as u64);
            if let Some(n) = counts["winget"]["packages"].as_u64() {
                assert!(counts["apps"].as_u64().unwrap() >= n);
                assert!(
                    counts["versions"].as_u64().unwrap()
                        >= counts["winget"]["versions"].as_u64().unwrap()
                );
            }
            assert_eq!(counts["scope"], "all");
            assert!(counts["versions"].as_u64().unwrap() >= ids.len() as u64);
            assert!(counts["vulnerabilities"].is_u64());
            assert_eq!(counts["revision"].as_str().unwrap().split('.').count(), 4);
        }
    }
}
