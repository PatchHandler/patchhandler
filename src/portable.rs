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

const SDK: &str = "dotnet.sdk.";

fn band(id: &str) -> Option<&str> {
    let label = id.strip_prefix(SDK)?;
    let (major, minor, feature) =
        crate::runtime::sdk_band(&format!("{}00", label.strip_suffix("xx")?))?;
    (major > 0 && format!("{major}.{minor}.{feature}xx") == label).then_some(label)
}

pub fn sdk_id(item: &crate::inventory::Instance) -> Option<String> {
    let version = item.version.as_deref()?;
    if item.runtime_family() != Some("dotnet-sdk") || version.contains('-') {
        return None;
    }
    let (major, minor, feature) = crate::runtime::sdk_band(version)?;
    (major > 0).then(|| format!("{SDK}{major}.{minor}.{feature}xx"))
}

pub fn installed(inv: &crate::inventory::Inventory, include_python: bool) -> Result<String> {
    installed_with(inv, include_python, false)
}

pub fn installed_with(
    inv: &crate::inventory::Inventory,
    include_python: bool,
    include_sdk: bool,
) -> Result<String> {
    let runtime_ids: Vec<_> = inv
        .instances
        .iter()
        .filter(|_| include_python)
        .filter_map(python_id)
        .chain(
            inv.instances
                .iter()
                .filter(|_| include_sdk)
                .filter_map(sdk_id),
        )
        .collect();
    export(
        inv.instances
            .iter()
            .filter_map(|i| i.id)
            .chain(runtime_ids.iter().map(String::as_str)),
    )
}

pub(crate) fn listing(key: &str) -> Option<(&str, &str)> {
    let (os, id) = key.split_once(':')?;
    let limit = match os {
        "windows" => 160,
        "macos" => 240,
        _ => return None,
    };
    (id.len() <= limit
        && id.starts_with(char::is_alphanumeric)
        && !id.contains("..")
        && id
            .chars()
            .all(|c| c.is_alphanumeric() || "._-+@&,!".contains(c)))
    .then_some((os, id))
}

fn resolve<'a>(
    ids: impl IntoIterator<Item = &'a str>,
    folder: &Path,
    cache: &Path,
) -> Result<BTreeSet<String>> {
    let mut found = BTreeSet::new();
    let mut win = BTreeSet::new();
    let mut mac = BTreeSet::new();
    for key in ids {
        match listing(key) {
            Some(("windows", token)) => {
                win.insert(token);
            }
            Some(("macos", token)) => {
                mac.insert(token);
            }
            _ => {}
        }
    }
    if !win.is_empty() {
        let directory = crate::publication::winget::Directory::current(folder, cache)?;
        for item in directory.packages {
            if win.contains(item.id.as_str()) {
                found.insert(format!("windows:{}", item.id));
            }
        }
    }
    if !mac.is_empty() {
        let directory = crate::publication::cask::Directory::current(folder, cache)?;
        for token in mac {
            if directory.casks.contains_key(token) {
                found.insert(format!("macos:{token}"));
            }
        }
    }
    Ok(found)
}

pub fn export_selected<'a>(
    folder: &Path,
    cache: &Path,
    ids: impl IntoIterator<Item = &'a str>,
) -> Result<String> {
    let ids: BTreeSet<_> = ids.into_iter().collect();
    if ids.is_empty() || ids.len() > 256 {
        return Err("select 1 to 256 entries".into());
    }
    let found = resolve(ids.iter().copied(), folder, cache)?;
    if ids.iter().any(|id| {
        !supported(id) && series(id).is_none() && band(id).is_none() && !found.contains(*id)
    }) {
        return Err("unknown app or listing ID".into());
    }
    let text = format!(
        "{HEADER}\n{}\n",
        ids.into_iter().collect::<Vec<_>>().join("\n")
    );
    parse(&text)?;
    Ok(text)
}

pub fn export<'a>(ids: impl IntoIterator<Item = &'a str>) -> Result<String> {
    let ids: BTreeSet<_> = ids.into_iter().collect();
    if ids.is_empty()
        || ids.len() > 256
        || ids
            .iter()
            .any(|id| !supported(id) && series(id).is_none() && band(id).is_none())
    {
        return Err("select up to 256 mapped apps or runtime reminders".into());
    }
    let mut text = format!("{HEADER}\n");
    for id in ids {
        text.push_str(id);
        text.push('\n')
    }
    Ok(text)
}

#[derive(serde::Serialize)]
pub struct Mapping {
    pub source: String,
    pub target: String,
}
impl Mapping {
    pub fn label(&self) -> String {
        format!("{} maps to {}", self.source, self.target)
    }
}

#[derive(serde::Serialize)]
pub struct Review {
    pub mappings: Vec<Mapping>,
    pub unsupported: Vec<String>,
    pub listings: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub excluded_listings: Vec<String>,
    pub other_platform: Vec<String>,
    pub manual_sdk_bands: Vec<String>,
    pub manual_python_series: Vec<String>,
    pub plan: Option<plan::Plan>,
}
/// Only reviewed aliases can match an installed product. No display-name guesses.
pub fn listing_product(key: &str) -> Option<&'static str> {
    let (os, token) = listing(key)?;
    let mut products = known_products().filter(|p| {
        if os == "windows" {
            p.1 == token
        } else {
            p.2 == token
        }
    });
    let product = products.next()?;
    products.next().is_none().then_some(product.0)
}

#[derive(serde::Serialize)]
pub struct LocalReview {
    #[serde(flatten)]
    pub review: Review,
    pub already_installed: BTreeSet<String>,
    pub detected_reminders: BTreeSet<String>,
    pub unreadable: usize,
}
impl LocalReview {
    fn compare(mut review: Review, inventory: &crate::inventory::Inventory) -> Self {
        let installed: BTreeSet<_> = inventory.instances.iter().filter_map(|i| i.id).collect();
        let mut already_installed = BTreeSet::new();
        review.listings.retain(|key| {
            if listing_product(key).is_some_and(|id| installed.contains(id)) {
                already_installed.insert(key.clone());
                return false;
            }
            true
        });
        if let Some(plan) = &mut review.plan {
            plan.retain_for_verification(|item| {
                if installed.contains(item.id.as_str()) {
                    already_installed.insert(item.id.clone());
                    return false;
                }
                true
            });
            if plan.items().is_empty() {
                review.plan = None;
            }
        }
        let detected_reminders = inventory
            .instances
            .iter()
            .flat_map(|i| [python_id(i), sdk_id(i)])
            .flatten()
            .filter(|id| {
                series(id).is_some_and(|v| review.manual_python_series.iter().any(|s| s == v))
                    || band(id).is_some_and(|v| review.manual_sdk_bands.iter().any(|s| s == v))
            })
            .collect();
        Self {
            review,
            already_installed,
            detected_reminders,
            unreadable: inventory.unreadable,
        }
    }
    pub fn summary(&self) -> String {
        let mut text = self.review.summary();
        for key in &self.already_installed {
            text.push_str(&format!("\n{key} | already installed"));
        }
        for key in &self.detected_reminders {
            text.push_str(&format!("\n{key} | detected, keep existing copies"));
        }
        if self.unreadable > 0 {
            text.push_str("\nIncomplete inventory. Some copies may be missing from this preview.");
        }
        text
    }
}
pub fn review_local(text: &str, folder: &Path, cache: &Path, now: u64) -> Result<LocalReview> {
    let arch = match std::env::consts::ARCH {
        "x86_64" => "x64",
        "aarch64" => "arm64",
        _ => return Err("unsupported architecture".into()),
    };
    let _guard = crate::schedule::guard(cache)?;
    let mut review = review(text, folder, cache, std::env::consts::OS, arch, now)?;
    review.apply_listing_exclusions(cache)?;
    Ok(LocalReview::compare(review, &crate::inventory::scan()?))
}

impl Review {
    // Directory imports do not select an installer version until separate review.
    pub fn apply_listing_exclusions(&mut self, cache: &Path) -> Result<()> {
        if self.listings.is_empty() {
            return Ok(());
        }
        let policy = crate::exclusions::Policy::load(cache)?;
        self.listings.retain(|key| {
            let Some((platform, token)) = listing(key) else {
                return true;
            };
            let id = crate::exclusions::listing_id(platform, token);
            if policy
                .rules
                .iter()
                .any(|r| r.id == id && r.kind == crate::exclusions::Match::All)
            {
                self.excluded_listings.push(key.clone());
                return false;
            }
            true
        });
        Ok(())
    }
    pub fn summary(&self) -> String {
        let mut out = String::from("Preview only. No changes made.");
        for mapping in &self.mappings {
            out.push_str(&format!("\n{}", mapping.label()));
        }
        if let Some(plan) = &self.plan {
            for item in plan.items() {
                out.push_str(&format!(
                    "\n{} {} | {} | {}",
                    item.id, item.version, item.status, item.interaction
                ));
            }
        }
        for key in &self.excluded_listings {
            out.push_str(&format!("\n{key} | excluded on this computer"));
        }
        for key in &self.listings {
            out.push_str(&format!(
                "\n{key} | signed listing, separate review required"
            ));
        }
        for key in &self.other_platform {
            out.push_str(&format!("\n{key} | different platform"));
        }
        for label in &self.manual_sdk_bands {
            out.push_str(&format!(
                "\n.NET SDK {label} | manual setup only. Keep other feature bands."
            ));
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
        if listing(id).is_none()
            && (id.len() > 128
                || !id.contains('.')
                || !id.split('.').all(|s| {
                    !s.is_empty()
                        && s.bytes().all(|c| {
                            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'-' | b'_')
                        })
                }))
        {
            return Err("expected one canonical ID or exact platform listing per line".into());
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
    let inputs = parse(text)?;
    let found = resolve(inputs.iter().copied(), folder, cache)?;
    let mut mapped = BTreeSet::new();
    let mut unsupported = Vec::new();
    let mut other_platform = Vec::new();
    let mut listings = Vec::new();
    let mut manual_sdk_bands = Vec::new();
    let mut manual_python_series = Vec::new();
    let mut mappings = Vec::new();
    for key in inputs {
        if let Some(label) = band(key) {
            manual_sdk_bands.push(label.to_owned());
            continue;
        }
        if let Some(branch) = series(key) {
            manual_python_series.push(branch.to_owned());
            continue;
        }
        let product = if found.contains(key) {
            let (source, token) = listing(key).ok_or("invalid listing")?;
            if source == platform {
                listings.push(key.to_owned());
                continue;
            }
            let mut candidates = known_products().filter(|p| match source {
                "windows" => p.1 == token,
                "macos" => p.2 == token,
                _ => false,
            });
            let Some(product) = candidates.next() else {
                other_platform.push(key.to_owned());
                continue;
            };
            if candidates.next().is_some() {
                return Err("ambiguous product mapping".into());
            }
            product
        } else if let Some(product) = known_products().find(|p| p.0 == key) {
            product
        } else {
            unsupported.push(key.to_owned());
            continue;
        };
        // An explicit target listing keeps its own review path. Never add a
        // second installer for the same app via a foreign or canonical alias.
        let native = format!(
            "{platform}:{}",
            if platform == "windows" {
                product.1
            } else {
                product.2
            }
        );
        let target = if found.contains(&native) {
            native
        } else {
            mapped.insert(product.0.to_owned());
            product.0.to_owned()
        };
        if target != key {
            mappings.push(Mapping {
                source: key.to_owned(),
                target,
            });
        }
    }
    let plan = if mapped.is_empty() {
        None
    } else {
        Some(plan::preview(
            folder,
            cache,
            platform,
            arch,
            &mapped.into_iter().collect::<Vec<_>>(),
            now,
        )?)
    };
    Ok(Review {
        mappings,
        listings,
        excluded_listings: Vec::new(),
        other_platform,
        unsupported,
        plan,
        manual_sdk_bands,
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
        ("sdk-directory", "8.0.100"),
        ("sdk-directory", "8.0.112"),
        ("sdk-directory", "8.0.200"),
        ("sdk-directory", "11.0.100-preview.1"),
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
    let sdk = installed_with(&inv, false, true).unwrap();
    assert_eq!(
        sdk,
        format!("{HEADER}\ndotnet.sdk.8.0.1xx\ndotnet.sdk.8.0.2xx\n")
    );
    for platform in ["windows", "macos"] {
        let combined = installed_with(&inv, true, true).unwrap();
        let result = review(
            &combined,
            Path::new("."),
            Path::new("."),
            platform,
            "x64",
            1,
        )
        .unwrap();
        assert_eq!(result.manual_sdk_bands, ["8.0.1xx", "8.0.2xx"]);
        assert_eq!(result.manual_python_series.len(), 2);
        assert!(result.plan.is_none() && result.unsupported.is_empty());
    }
    for bad in [
        "dotnet.sdk.8.0.100",
        "dotnet.sdk.08.0.1xx",
        "dotnet.sdk.8.0.0xx",
        "dotnet.sdk.8.0.1xx-preview",
    ] {
        assert!(export([bad]).is_err());
    }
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

#[test]
fn local_import_matches_only_requested_products_and_runtime_series() -> Result<()> {
    let folder = Path::new("catalog");
    let issued = serde_json::from_str::<serde_json::Value>(include_str!(
        "../catalog/publication.json"
    ))?["issued"]
        .as_u64()
        .unwrap();
    let cache = tempfile::tempdir()?;
    let mut inventory = crate::inventory::Inventory {
        instances: vec![],
        unreadable: 1,
    };
    for (id, source, version) in [
        (Some("mozilla.firefox"), "fixture", "100.0"),
        (Some("mozilla.firefox"), "fixture", "101.0"),
        (Some("google.chrome"), "fixture", "1.2"),
        (Some("zoom.zoom"), "fixture", "1.2"),
        (None, "pyenv-header", "3.11.1"),
        (None, "pep514-64", "3.12.1"),
        (None, "sdk-directory", "8.0.105"),
    ] {
        inventory.instances.push(crate::inventory::Instance {
            name: "private".into(),
            publisher: None,
            version: Some(version.into()),
            staged_version: None,
            id,
            scope: "user",
            source,
            identity: "private".into(),
            location: Some("private".into()),
        });
    }
    for (os, key, unmapped) in [
        ("windows", "windows:Mozilla.Firefox", "windows:Git.Git"),
        ("macos", "macos:firefox", "macos:godot@3"),
    ] {
        let text = format!(
            "{HEADER}\n{key}\n{unmapped}\nmozilla.firefox\ngoogle.chrome\npython.series.3.11\ndotnet.sdk.8.0.1xx\n"
        );
        let preview = review(&text, folder, cache.path(), os, "x64", issued)?;
        let local = LocalReview::compare(preview, &inventory);
        assert_eq!(
            local.already_installed,
            BTreeSet::from([key.into(), "google.chrome".into()])
        );
        assert_eq!(
            local.detected_reminders,
            BTreeSet::from(["python.series.3.11".into(), "dotnet.sdk.8.0.1xx".into()])
        );
        assert_eq!(local.review.listings, [unmapped]);
        assert!(local.review.plan.is_none());
        assert!(local.summary().contains("Incomplete inventory"));
        let output = serde_json::to_string(&local)?;
        for omitted in ["private", "zoom.zoom", "3.12.1", "3.11.1"] {
            assert!(!output.contains(omitted));
        }
    }
    Ok(())
}

#[test]
fn portable_exact_listings() {
    let tmp = tempfile::tempdir().unwrap();
    let folder = Path::new("catalog");
    let cache = tmp.path();
    let ids = ["windows:Git.Git", "macos:godot@3", "python.series.3.11"];
    let text = export_selected(folder, cache, ids).unwrap();
    for (os, expected, other) in [("windows", ids[0], ids[1]), ("macos", ids[1], ids[0])] {
        let result = review(
            &format!("{text}windows:git.git\n"),
            folder,
            cache,
            os,
            "x64",
            1,
        )
        .unwrap();
        assert_eq!(result.listings, [expected]);
        assert_eq!(result.other_platform, [other]);
        assert_eq!(result.unsupported, ["windows:git.git"]);
        assert!(result.plan.is_none());
    }
    assert!(export_selected(folder, cache, ["windows:git.git"]).is_err());
    for bad in [
        "windows:--help",
        "windows:Git.Git /s",
        "macos:../git",
        "windows:git:foo",
        "linux:Git.Git",
        "macos:https://example.org",
    ] {
        assert!(parse(&format!("{HEADER}\n{bad}")).is_err());
    }
}

#[test]
fn portable_local_listing_rules() -> Result<()> {
    use crate::exclusions::{Policy, Rule};
    let tmp = tempfile::tempdir()?;
    let cache = tmp.path();
    for id in ["windows:Git.Git", "mozilla.firefox", "macos:godot@3"] {
        Policy::edit(cache, Rule::new(id, "all", None)?, false)?;
    }
    Policy::edit(
        cache,
        Rule::new("windows:Microsoft.PowerToys", "version", Some("1.0"))?,
        false,
    )?;
    let folder = Path::new("catalog");
    let ids = [
        "windows:Git.Git",
        "windows:Mozilla.Firefox",
        "windows:Microsoft.PowerToys",
        "macos:godot@3",
    ];
    let text = export_selected(folder, cache, ids)?;
    assert_eq!(text.lines().count(), 5);
    let mut win = review(&text, folder, cache, "windows", "x64", 1)?;
    assert_eq!(win.listings.len(), 3);
    win.apply_listing_exclusions(cache)?;
    assert_eq!(win.listings, [ids[2]]);
    assert_eq!(win.excluded_listings, [ids[0], ids[1]]);
    assert!(win.summary().contains("excluded on this computer"));
    let mac_text = export_selected(folder, cache, [ids[0], ids[3]])?;
    let mut mac = review(&mac_text, folder, cache, "macos", "arm64", 1)?;
    mac.apply_listing_exclusions(cache)?;
    assert_eq!(mac.excluded_listings, [ids[3]]);
    Ok(())
}

#[test]
fn portable_signed_directory_coverage() {
    let folder = Path::new("catalog");
    let win = crate::publication::winget::Directory::open(folder).unwrap();
    let mac = crate::publication::cask::Directory::open(folder).unwrap();
    for (os, ids) in [
        (
            "windows",
            win.packages
                .iter()
                .map(|item| item.id.as_str())
                .collect::<Vec<_>>(),
        ),
        ("macos", mac.casks.keys().map(String::as_str).collect()),
    ] {
        for id in ids {
            let key = format!("{os}:{id}");
            assert_eq!(listing(&key), Some((os, id)));
        }
    }
}
