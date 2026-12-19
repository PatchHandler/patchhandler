use patchhandler::{PRODUCTS, Record};
#[test]
fn complete_catalog() {
    for platform in ["windows", "macos"] {
        let folder = format!("catalog/indexes/{platform}");
        assert_eq!(std::fs::read_dir(&folder).unwrap().count(), PRODUCTS.len());
        for (id, ..) in PRODUCTS {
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
