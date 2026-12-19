use patchhandler::{numeric, publication};
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let [platform, id, installed]: [String; 3] = std::env::args()
        .skip(1)
        .collect::<Vec<_>>()
        .try_into()
        .map_err(|_| "usage: patchhandler windows|macos ID VERSION")?;

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    let base = std::env::var_os("LOCALAPPDATA")
        .or_else(|| std::env::var_os("HOME"))
        .ok_or("no local profile")?;
    let cache = std::path::PathBuf::from(base).join(".patchhandler/pilot-v1");
    let (r, fallback, feed) =
        publication::lookup(std::path::Path::new("catalog"), &cache, &platform, &id, now)?;
    println!(
        "Verified {} | observation age {} hours",
        if fallback { "cache" } else { "catalog" },
        (now - r.retrieved_unix) / 3600
    );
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
    if let Some(feed) = feed {
        println!(
            "Partial advisory coverage | {} records | verified {} hours ago",
            feed.entries.len(),
            (now - feed.verified) / 3600
        );
        for a in feed.entries {
            use patchhandler::advisory::Finding;
            let status = match a.assess(&platform, &r.channel, &installed) {
                Finding::Affected => "affected",
                Finding::Unknown => "unverified",
                Finding::OutsideRange | Finding::NotApplicable => continue,
            };
            println!(
                "{} | {} | {} | fixed in {} | {}{}",
                a.cve,
                status,
                a.severity,
                a.fixed.as_deref().unwrap_or("unknown"),
                a.vendor_advisory,
                if a.kev_added.is_some() {
                    " | CISA KEV"
                } else {
                    ""
                }
            );
        }
    } else {
        println!("No advisory coverage for this product")
    }
    println!("Absence of a match does not establish safety.");
    Ok(())
}
