//! On-demand evidence from the manager. Never produces install selections.
use super::{BTreeMap, Directory, Result};
use serde::Serialize;

#[derive(Serialize, Debug)]
pub struct Candidate {
    pub id: String,
    pub installed: String,
    pub available: String,
}
#[derive(Serialize, Debug)]
pub struct Report {
    pub items: Vec<Candidate>,
    pub skipped: usize,
}

const EXPLICIT: &str =
    "The following packages have an upgrade available, but require explicit targeting for upgrade:";

pub(super) fn review(directory: &Directory, text: &str) -> Result<Report> {
    let mut lines = text.lines().skip_while(|l| !l.starts_with("Name "));
    let header = lines.next().ok_or("No supported WinGet update table.")?;
    if !header.is_ascii()
        || header.bytes().any(|b| b.is_ascii_control())
        || header.split_ascii_whitespace().collect::<Vec<_>>()
            != ["Name", "Id", "Version", "Available"]
        || !lines
            .next()
            .is_some_and(|l| l.len() >= header.trim_end().len() && l.bytes().all(|b| b == b'-'))
    {
        return Err("Unexpected WinGet update columns.".into());
    }
    let id = header.find("Id").unwrap();
    let ver = header.find("Version").unwrap();
    let avail = header.find("Available").unwrap();
    let mut rows = BTreeMap::new();
    let mut total = 0usize;
    // Only the first table describes normal updates. Pinned or explicit-only
    // tables after the count are excluded even when the columns look identical.
    loop {
        let line = lines.next().ok_or("Incomplete WinGet update table.")?;
        if let Some(count) = line
            .strip_suffix(" upgrades available.")
            .or_else(|| line.strip_suffix(" upgrade available."))
        {
            let reported = count.parse::<usize>()?;
            if reported > 4096 || reported < total {
                return Err("Invalid WinGet update count.".into());
            }
            if reported > total {
                let mut tail = lines.filter(|l| !l.trim().is_empty());
                if tail.next() != Some(EXPLICIT)
                    || !tail.next().is_some_and(|l| {
                        l.split_ascii_whitespace()
                            .eq(["Name", "Id", "Version", "Available"])
                    })
                    || !tail.next().is_some_and(|l| l.bytes().all(|b| b == b'-'))
                    || tail
                        .take_while(|l| !l.contains(" --include-unknown "))
                        .count()
                        != reported - total
                {
                    return Err("Incomplete WinGet update table.".into());
                }
                total = reported;
            }
            break;
        }
        total += 1;
        if total > 4096 {
            return Err("Oversized WinGet update table.".into());
        }
        if !line.is_ascii()
            || line.bytes().any(|b| b.is_ascii_control())
            || line.len() <= avail
            || ![id, ver, avail]
                .iter()
                .all(|&i| line.as_bytes()[i - 1] == b' ')
            || line[..id].trim().is_empty()
        {
            continue;
        }
        let key = line[id..ver].trim();
        let pair = (line[ver..avail].trim(), line[avail..].trim());
        rows.entry(key)
            .and_modify(|p| *p = None)
            .or_insert(Some(pair));
    }
    let mut groups: BTreeMap<usize, Vec<_>> = BTreeMap::new();
    for p in &directory.packages {
        if let Some(&Some((old, new))) = rows.get(p.id.as_str())
            && let (Some(a), Some(b)) = (crate::numeric(old), crate::numeric(new))
            && a < b
        {
            groups.entry(p.shard).or_default().push((&p.id, old, new));
        }
    }
    let mut items = Vec::new();
    for (shard, group) in groups {
        let versions = directory.part(shard)?;
        for (key, old, new) in group {
            let history = &versions[key];
            if [old, new].iter().all(|v| history.iter().any(|s| s == v)) {
                items.push(Candidate {
                    id: key.clone(),
                    installed: old.into(),
                    available: new.into(),
                });
            }
        }
    }
    items.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(Report {
        skipped: total - items.len(),
        items,
    })
}

#[test]
fn exact_upgrade_evidence() -> Result<()> {
    let d = Directory::open(std::path::Path::new("catalog"))?;
    let table = "Name Id      Version Available\n------------------------------\n";
    let git = "Git  Git.Git 2.51.0  2.56.1.2\n";
    let report = review(
        &d,
        &format!("{table}{git}1 upgrade available.\n{table}{git}"),
    )?;
    assert_eq!(report.items.len(), 1);
    assert_eq!(report.items[0].id, "Git.Git");
    assert_eq!(report.skipped, 0);
    let explicit = review(
        &d,
        &format!(
            "{table}{git}2 upgrades available.\n\n{EXPLICIT}\n{table}App  App.Id  1.0     2.0\n1 package(s) have version numbers that cannot be determined. Use --include-unknown to see all results."
        ),
    )?;
    assert_eq!((explicit.items.len(), explicit.skipped), (1, 1));
    assert!(review(&d, &format!("{table}{git}2 upgrades available.")).is_err());
    assert!(
        review(&d, &format!("{table}{git}{git}2 upgrades available."))?
            .items
            .is_empty()
    );
    for bad in [
        "Git  Git.Git 2.51.0  9.9.9.9",
        "Git  Git.Git 2.51.0  2.51.0",
        "Git  Git.Git 2.51.0  2.50.0",
        "Git  Git.Git Unknown 2.56.1.2",
        "Git  Git.GitX2.51.0  2.56.1.2",
        "Git  Git.Git 2.51.0  2.56.1.2 extra",
    ] {
        assert_eq!(
            review(&d, &format!("{table}{bad}\n1 upgrade available."))?.skipped,
            1
        );
    }
    Ok(())
}
