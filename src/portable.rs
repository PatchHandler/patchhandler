use crate::{known_products, publication::plan};
use std::{collections::BTreeSet, path::Path};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
pub const LIMIT: usize = 32768;
const HEADER: &str = "# PatchHandler package list v1";

fn supported(id: &str) -> bool {
    known_products().any(|p| p.0 == id)
}

pub fn export<'a>(ids: impl IntoIterator<Item = &'a str>) -> Result<String> {
    let ids: BTreeSet<_> = ids.into_iter().collect();
    if ids.is_empty() || ids.iter().any(|id| !supported(id)) {
        return Err("select mapped applications only".into());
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
    Ok(Review { unsupported, plan })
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
