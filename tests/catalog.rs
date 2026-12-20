use patchhandler::{PRODUCTS, Record};
#[test]
fn complete_catalog() {
    let mut products = PRODUCTS.to_vec();
    products.extend(patchhandler::EXPANSION.into_iter().filter(|(id, ..)| {
        std::path::Path::new(&format!("catalog/indexes/windows/{id}.json")).is_file()
    }));
    for platform in ["windows", "macos"] {
        let folder = format!("catalog/indexes/{platform}");
        assert_eq!(std::fs::read_dir(&folder).unwrap().count(), products.len());
        for (id, ..) in &products {
            let path = format!("indexes/{platform}/{id}.json");
            let raw = std::fs::read_to_string(format!("catalog/{path}")).unwrap();
            let r: Record = serde_json::from_str(&raw).unwrap();
            assert!(r.valid());
            assert_eq!(r.path(), path);
            assert_eq!(
                raw.replace("\r\n", "\n"),
                serde_json::to_string_pretty(&r).unwrap() + "\n"
            );
        }
    }
}

#[test]
fn search_preserves_runtime_series_and_exact_aliases() {
    let dir = tempfile::tempdir().unwrap();
    let search = |query: &str| {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_patchhandler"))
            .env("LOCALAPPDATA", dir.path())
            .args(["search", query, "--json"])
            .output()
            .unwrap();
        assert!(out.status.success());
        serde_json::from_slice::<Vec<serde_json::Value>>(&out.stdout).unwrap()
    };
    let rows = search(" Microsoft Corporation ");
    let code = rows
        .iter()
        .filter(|row| {
            row["id"]
                .as_str()
                .unwrap()
                .eq_ignore_ascii_case("microsoft.visualstudiocode")
        })
        .collect::<Vec<_>>();
    assert_eq!(code.len(), 1);
    assert_eq!(code[0]["listings"][0]["id"], "Microsoft.VisualStudioCode");
    assert_eq!(code[0]["listings"][1]["id"], "visual-studio-code");
    assert_eq!(search("chrome")[0]["id"], "google.chrome");
    assert_eq!(search(" git ")[0]["id"], "Git.Git");
    assert_eq!(search("Python 3.1")[0]["id"], "Python.Python.3.1");
    assert!(
        search("python")[0]["id"]
            .as_str()
            .unwrap()
            .starts_with("Python.Python.")
    );
    let rows = search("Python.Python");
    let position = |id: &str| rows.iter().position(|r| r["id"] == id).unwrap();
    assert!(position("Python.Python.3.14") < position("Python.Python.3.9"));
    assert!(position("Python.Python.3.9") < position("Python.Python.2"));
    for id in ["Python.Python.3.12", "Python.Python.3.13"] {
        let row = rows.iter().find(|row| row["id"] == id).unwrap();
        assert_eq!(row["listing_only"], true);
        assert!(row["versions"].as_u64().unwrap() > 0);
    }
}
