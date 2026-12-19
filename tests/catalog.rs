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
