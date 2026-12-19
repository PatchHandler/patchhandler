use patchhandler::{PRODUCTS, Record, numeric};
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let [platform, id, installed]: [String; 3] = std::env::args()
        .skip(1)
        .collect::<Vec<_>>()
        .try_into()
        .map_err(|_| "usage: patchhandler windows|macos ID VERSION")?;
    if !matches!(platform.as_str(), "windows" | "macos") || !PRODUCTS.iter().any(|p| p.0 == id) {
        return Err("unknown platform or product".into());
    }
    let r: Record = serde_json::from_slice(&std::fs::read(format!(
        "catalog/indexes/{platform}/{id}.json"
    ))?)?;
    if !r.valid() || r.platform != platform || r.id != id {
        return Err("invalid catalog record".into());
    }
    let order = numeric(&installed)
        .ok_or("unsupported installed version")?
        .cmp(&numeric(&r.version).unwrap());
    let status = match order {
        std::cmp::Ordering::Less => "newer version listed",
        std::cmp::Ordering::Equal => "matches catalog",
        std::cmp::Ordering::Greater => "installed version ahead of catalog",
    };
    println!(
        "{} installed {} | catalog {} | {status}",
        r.name, installed, r.version
    );
    Ok(())
}
