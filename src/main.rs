use patchhandler::{
    inventory,
    report::{self, Assessment, Report},
};
use std::path::Path;
fn print_assessment(a: &Assessment) {
    println!(
        "{} | catalog {} | coverage {}{}",
        a.status,
        a.latest.as_deref().unwrap_or("unknown"),
        a.coverage,
        if a.cached { " | verified cache" } else { "" }
    );
    for f in &a.findings {
        println!(
            "  {} | {} | {} | fixed in {} | {}{}",
            f.cve,
            f.status,
            f.severity,
            f.fixed.as_deref().unwrap_or("unknown"),
            f.evidence,
            if f.kev_added.is_some() {
                " | CISA KEV"
            } else {
                ""
            }
        );
    }
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args: Vec<_> = std::env::args().skip(1).collect();
    let json = args.last().is_some_and(|a| a == "--json");
    if json {
        args.pop();
    }
    let folder = Path::new("catalog");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    let base = std::env::var_os("LOCALAPPDATA")
        .or_else(|| std::env::var_os("HOME"))
        .ok_or("no local profile")?;
    let cache = std::path::PathBuf::from(base).join(".patchhandler/pilot-v1");

    match args.as_slice() {
        [op, platform, id] if op == "refresh" => {
            let r = patchhandler::publication::refresh(&cache, platform, id)?;
            if json {
                println!("{}", serde_json::to_string(&r)?);
            } else {
                println!("Verified {} {} for {}", r.name, r.version, r.platform);
            }
        }
        [op] if op == "history" => {
            let events = report::history(&cache)?;
            if json {
                println!("{}", serde_json::to_string(&events)?);
            } else {
                for e in events {
                    println!(
                        "{} {} | {} instances | {} mapped | {} unreadable | {} unavailable | {} affected",
                        e.timestamp,
                        e.operation,
                        e.instances,
                        e.mapped,
                        e.unreadable,
                        e.unavailable,
                        e.affected
                    );
                }
            }
        }
        [op] if matches!(op.as_str(), "scan" | "check" | "vulnerabilities") => {
            let inventory = inventory::scan()?;
            let result = if op == "scan" {
                Report {
                    inventory,
                    assessments: vec![],
                }
            } else {
                report::check(inventory, folder, &cache, std::env::consts::OS, now)
            };
            report::record(&cache, op, now, &result)?;
            if json {
                println!("{}", serde_json::to_string(&result)?);
            } else {
                println!(
                    "{} instances | {} unreadable",
                    result.inventory.instances.len(),
                    result.inventory.unreadable
                );
                for (i, item) in result.inventory.instances.iter().enumerate() {
                    if op == "vulnerabilities" && item.id.is_none() {
                        continue;
                    }
                    println!(
                        "{} {} | {} | {} | {}",
                        item.name.escape_debug(),
                        item.version.as_deref().unwrap_or("?").escape_debug(),
                        item.scope,
                        item.source,
                        item.id.unwrap_or("unmapped")
                    );
                    if let Some(a) = result.assessments.get(i) {
                        print_assessment(a);
                    }
                }
                if op != "scan" {
                    caution();
                }
            }
        }
        [platform, id, version] => {
            let a = report::assess(folder, &cache, platform, id, version, now)?;
            if json {
                println!("{}", serde_json::to_string(&a)?);
            } else {
                if let Some(t) = a.observed {
                    println!(
                        "Verified catalog | observation age {} hours",
                        (now - t) / 3600
                    );
                }
                println!("{} installed {}", id.escape_debug(), version.escape_debug());
                print_assessment(&a);
                caution();
            }
        }
        _ => {
            return Err(concat!(
                "usage: patchhandler scan|check|vulnerabilities|history",
                " OR refresh PLATFORM ID OR windows|macos ID VERSION [--json]"
            )
            .into());
        }
    }
    Ok(())
}

fn caution() {
    println!("Absence of a match does not establish safety.");
}
