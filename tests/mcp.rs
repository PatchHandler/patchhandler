use serde_json::{Value, json};
use std::{
    io::Write,
    process::{Command, Stdio},
};
fn run(local: bool) -> Vec<Value> {
    let dir = tempfile::tempdir().unwrap();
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

 ].into_iter().enumerate(){
 let mut request=json!({"jsonrpc":"2.0","method":method,"params":params});
 if i!=3{request["id"]=json!(i)}
 writeln!(input,"{request}").unwrap();
 }
    drop(input);
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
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
        assert_eq!(r.len(), 13);
        assert_eq!(r[0]["error"]["code"], -32700);
        assert_eq!(r[1]["error"]["code"], -32002);
        assert_eq!(r[2]["result"]["protocolVersion"], "2025-11-25");
        assert_eq!(r[3]["error"]["code"], -32002);
        assert_eq!(
            r[4]["result"]["tools"].as_array().unwrap().len(),
            if local { 12 } else { 6 }
        );
        assert_eq!(
            r[5]["result"]["structuredContent"]["matches"][0]["id"],
            "mozilla.firefox"
        );
        for i in [6, 7, 9] {
            assert_eq!(r[i]["error"]["code"], -32602)
        }
        if local {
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
    }
}
