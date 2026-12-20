use crate::{known_products, publication::plan};
use std::{collections::BTreeSet, path::Path};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
pub const LIMIT: usize = 32768;
const HEADER: &str = "# PatchHandler package list v1";

fn supported(id: &str) -> bool {
    known_products().any(|p| p.0 == id)
}

const PYTHON: &str = "python.series.";

fn series(id: &str) -> Option<&str> {
    let branch = id.strip_prefix(PYTHON)?;
    (crate::runtime::python_series(&format!("{branch}.0"))?.as_str() == branch).then_some(branch)
}

pub fn python_id(item: &crate::inventory::Instance) -> Option<String> {
    if item.runtime_family() != Some("python") {
        return None;
    }
    let branch = crate::runtime::python_series(item.version.as_deref()?)?;
    Some(format!("{PYTHON}{branch}"))
}

pub fn installed(inv: &crate::inventory::Inventory, include_python: bool) -> Result<String> {
    let runtime_ids: Vec<_> = inv
        .instances
        .iter()
        .filter(|_| include_python)
        .filter_map(python_id)
        .collect();
    export(
        inv.instances
            .iter()
            .filter_map(|i| i.id)
            .chain(runtime_ids.iter().map(String::as_str)),
    )
}

pub fn export<'a>(ids: impl IntoIterator<Item = &'a str>) -> Result<String> {
    let ids: BTreeSet<_> = ids.into_iter().collect();
    if ids.is_empty()
        || ids.len() > 256
        || ids.iter().any(|id| !supported(id) && series(id).is_none())
    {
        return Err("select up to 256 mapped applications or Python series".into());
    }
    let mut text = format!("{HEADER}\n");
    for id in ids {
        text.push_str(id);
        text.push('\n')
    }
    Ok(text)
}

#[derive(serde::Serialize)]
pub struct Review {
    pub unsupported: Vec<String>,
    pub manual_python_series: Vec<String>,
    pub plan: Option<plan::Plan>,
}
impl Review {
    pub fn summary(&self) -> String {
        let mut out = String::from("Preview only. No changes made.");
        if let Some(plan) = &self.plan {
            for item in plan.items() {
                out.push_str(&format!(
                    "\n{} {} | {} | {}",
                    item.id, item.version, item.status, item.interaction
                ));
            }
        }
        for branch in &self.manual_python_series {
            out.push_str(&format!(
                "\nPython {branch} | manual setup only. Keep other series and defaults."
            ));
        }
        for id in &self.unsupported {
            out.push_str(&format!("\n{id} | unsupported ID"))
        }
        out
    }
}
fn parse(text: &str) -> Result<BTreeSet<&str>> {
    if text.len() > LIMIT {
        return Err("list exceeds 32 KiB".into());
    }
    let mut lines = text.trim_start_matches('\u{feff}').lines();
    if lines.next() != Some(HEADER) {
        return Err("missing or unsupported list header".into());
    }
    let mut ids = BTreeSet::new();
    for line in lines {
        let id = line.trim();
        if id.is_empty() {
            continue;
        }
        if id.len() > 128
            || !id.contains('.')
            || !id.split('.').all(|s| {
                !s.is_empty()
                    && s.bytes().all(|c| {
                        c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'-' | b'_')
                    })
            })
        {
            return Err("expected one lowercase canonical ID per line".into());
        }
        ids.insert(id);
        if ids.len() > 256 {
            return Err("too many IDs".into());
        }
    }
    if ids.is_empty() {
        return Err("empty package list".into());
    }
    Ok(ids)
}
pub fn review(
    text: &str,
    folder: &Path,
    cache: &Path,
    platform: &str,
    arch: &str,
    now: u64,
) -> Result<Review> {
    if !matches!(platform, "windows" | "macos") || !matches!(arch, "x64" | "arm64") {
        return Err("unsupported target".into());
    }
    let (mapped, unsupported): (Vec<String>, Vec<String>) = parse(text)?
        .into_iter()
        .map(String::from)
        .partition(|s| supported(s));
    let plan = if mapped.is_empty() {
        None
    } else {
        Some(plan::preview(folder, cache, platform, arch, &mapped, now)?)
    };
    let mut manual_python_series = Vec::new();
    let mut unsupported = unsupported;
    unsupported.retain(|id| {
        if let Some(branch) = series(id) {
            manual_python_series.push(branch.to_owned());
            false
        } else {
            true
        }
    });
    Ok(Review {
        unsupported,
        plan,
        manual_python_series,
    })
}

#[test]
fn portable_round_trip() {
    let text = export(["videolan.vlc", "mozilla.firefox", "mozilla.firefox"]).unwrap();
    assert_eq!(text, format!("{HEADER}\nmozilla.firefox\nvideolan.vlc\n"));
    assert_eq!(parse(&text.replace('\n', "\r\n")).unwrap().len(), 2);
    assert!(export(["unknown.app"]).is_err());
    for bad in [
        "../bad",
        "https://example.org",
        "app.id --silent",
        "app.id@1",
        "",
        "a..b",
        "a.b\n# extra",
    ] {
        assert!(parse(&format!("{HEADER}\n{bad}")).is_err());
    }
    assert!(parse(&text.replace("v1", "v2")).is_err());
    assert!(parse(&text.repeat(2000)).is_err());
}

#[test]
fn portable_python_series_are_manual_and_private() {
    let mut inv = crate::inventory::Inventory::default();
    for (source, version) in [
        ("pep514-64", "3.11.8"),
        ("pep514-32", "3.11.9"),
        ("python-framework", "3.14.1"),
        ("pep514-64", "3.15.0rc1"),
        ("java-release", "3.12.4"),
    ] {
        inv.instances.push(crate::inventory::Instance {
            name: "private".into(),
            publisher: None,
            version: Some(version.into()),
            staged_version: None,
            id: None,
            scope: "user",
            source,
            identity: "private".into(),
            location: Some("private".into()),
        });
    }
    assert!(installed(&inv, false).is_err());
    let text = installed(&inv, true).unwrap();
    assert_eq!(
        text,
        format!("{HEADER}\npython.series.3.11\npython.series.3.14\n")
    );
    for platform in ["windows", "macos"] {
        let result = review(&text, Path::new("."), Path::new("."), platform, "arm64", 1).unwrap();
        assert_eq!(result.manual_python_series, ["3.11", "3.14"]);
        assert!(result.unsupported.is_empty() && result.plan.is_none());
    }
    for bad in [
        "python.series.3",
        "python.series.03.11",
        "python.series.3.11.1",
        "python.series.1.0",
    ] {
        assert!(export([bad]).is_err());
    }
}
