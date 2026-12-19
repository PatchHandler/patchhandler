//! Local update review. This type deliberately has no execution or approval capability.
use crate::{
    exclusions::Policy,
    inventory::{self, Instance},
    numeric,
    publication::plan,
};
use serde::Serialize;
use std::{collections::BTreeSet, path::Path};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(Serialize)]
pub struct Review {
    action: &'static str,
    targets: Option<plan::Plan>,
    decisions: Vec<Decision>,
    unreadable: usize,
    unmapped: usize,
    protected: usize,
}
#[derive(Serialize)]
struct Decision {
    id: String,
    installed: Option<String>,
    scope: Option<&'static str>,
    source: Option<&'static str>,
    status: &'static str,
}
impl Review {
    pub fn fingerprint(&self) -> Result<String> {
        let hash = ring::digest::digest(&ring::digest::SHA256, &serde_json::to_vec(self)?);
        Ok(hash.as_ref().iter().map(|b| format!("{b:02x}")).collect())
    }
    pub fn summary(&self) -> String {
        let mut text = format!(
            "Update preview only. No changes made.\n{} protected runtimes | {} unmapped | {} unreadable",
            self.protected, self.unmapped, self.unreadable
        );
        if let Some(plan) = &self.targets {
            for (d, t) in self.decisions.iter().zip(plan.items()) {
                text.push_str(&format!(
                    "\n\n{} | {} | {}\n{} -> {} | {}",
                    d.id,
                    d.scope.unwrap_or("unknown"),
                    d.source.unwrap_or("unknown"),
                    d.installed.as_deref().unwrap_or("unknown"),
                    t.version,
                    d.status
                ));
                if d.status == "preview_only" {
                    text.push_str(&format!("\n{} | {}", t.privileges, t.interaction));
                    if let Some(a) = &t.artifact {
                        text.push_str(&format!("\n{}\nSHA-256 {}", a.url, a.sha256))
                    }
                }
            }
        }
        text
    }
}

#[cfg(any(windows, target_os = "macos", test))]
fn running(output: &str, windows: bool) -> Option<BTreeSet<&'static str>> {
    let mut found = BTreeSet::new();
    let mut count = 0;
    for row in output.lines().filter(|s| !s.trim().is_empty()) {
        let name = if windows {
            let (name, rest) = row.strip_prefix('"')?.split_once("\",\"")?;
            rest.split_once("\",\"")?.0.parse::<u32>().ok()?;
            name
        } else {
            row.trim().rsplit('/').next()?
        };
        count += 1;
        match name.to_ascii_lowercase().as_str() {
            "firefox.exe" | "firefox" | "firefox-bin" => {
                found.insert("mozilla.firefox");
            }
            "vlc.exe" | "vlc" => {
                found.insert("videolan.vlc");
            }
            _ => {}
        }
    }
    (count > 0).then_some(found)
}
#[cfg(any(windows, target_os = "macos"))]
fn processes() -> Option<BTreeSet<&'static str>> {
    use std::process::Command;
    #[cfg(windows)]
    let output = Command::new(
        std::path::PathBuf::from(std::env::var_os("SystemRoot")?).join("System32/tasklist.exe"),
    )
    .args(["/FO", "CSV", "/NH"])
    .output()
    .ok()?;
    #[cfg(target_os = "macos")]
    let output = Command::new("/bin/ps")
        .args(["-axww", "-o", "comm="])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    running(&String::from_utf8_lossy(&output.stdout), cfg!(windows))
}
#[cfg(not(any(windows, target_os = "macos")))]
fn processes() -> Option<BTreeSet<&'static str>> {
    None
}

fn status(
    target: &plan::Selection,
    instances: &[&Instance],
    policy: &Policy,
    active: Option<&BTreeSet<&str>>,
) -> &'static str {
    let item = match instances {
        [] => return "not_installed",
        [one] => one,
        _ => return "multiple_installations",
    };
    let Some(v) = item.version.as_deref().and_then(numeric) else {
        return "unknown_version";
    };
    let Some(next) = numeric(&target.version) else {
        return "unknown_target";
    };
    if v == next {
        return "current";
    }
    if v > next {
        return "ahead_of_catalog";
    }
    if policy.excluded(&target.id, &target.version) {
        return "update_excluded";
    }
    let Some(a) = &target.artifact else {
        return "unsupported_installer";
    };
    let Some(active) = active else {
        return "running_state_unknown";
    };
    if active.contains(target.id.as_str()) {
        return "running";
    }
    if item.scope != "machine" {
        return "scope_mismatch";
    }
    if a.platform == "windows" {
        if item.source != "registry64" {
            return "architecture_unverified";
        }
        if target.id == "mozilla.firefox" && item.name != "Mozilla Firefox (x64 en-US)" {
            return "variant_unverified";
        }
    }
    "preview_only"
}

pub fn prepare(folder: &Path, cache: &Path, requested: &[String]) -> Result<Review> {
    let _activity = crate::schedule::guard(cache)?;
    let inv = inventory::scan()?;
    let arch = match std::env::consts::ARCH {
        "x86_64" => "x64",
        "aarch64" => "arm64",
        _ => return Err("unsupported architecture".into()),
    };
    let ids: Vec<String> = if requested.is_empty() {
        inv.instances
            .iter()
            .filter_map(|i| i.id)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .map(String::from)
            .collect()
    } else {
        requested.to_vec()
    };
    let policy = Policy::load(cache)?;
    let active = processes();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    let targets = if ids.is_empty() {
        None
    } else {
        Some(plan::preview(
            folder,
            cache,
            std::env::consts::OS,
            arch,
            &ids,
            now,
        )?)
    };
    let mut decisions = vec![];
    if let Some(plan) = &targets {
        for t in plan.items() {
            let matches: Vec<_> = inv
                .instances
                .iter()
                .filter(|i| i.id == Some(t.id.as_str()))
                .collect();
            let item = if matches.len() == 1 {
                matches.first()
            } else {
                None
            };
            decisions.push(Decision {
                id: t.id.clone(),
                installed: item
                    .and_then(|i| i.version.as_ref())
                    .filter(|v| numeric(v).is_some())
                    .cloned(),
                scope: item.map(|i| i.scope),
                source: item.map(|i| i.source),
                status: status(t, &matches, &policy, active.as_ref()),
            });
        }
    }
    let protected = inv
        .instances
        .iter()
        .filter(|i| i.protected_runtime())
        .count();
    let unmapped = inv
        .instances
        .iter()
        .filter(|i| i.id.is_none() && !i.protected_runtime())
        .count();
    Ok(Review {
        action: "update",
        targets,
        decisions,
        unreadable: inv.unreadable,
        unmapped,
        protected,
    })
}

#[test]
fn process_formats() {
    assert!(running("", true).is_none());
    assert!(running("unavailable", true).is_none());
    assert!(
        running(
            "\"FireFox.EXE\",\"123\",\"Console\",\"1\",\"1,024 K\"\r\n",
            true
        )
        .unwrap()
        .contains("mozilla.firefox")
    );
    let mac=running("/Applications/VLC.app/Contents/MacOS/VLC\n/Applications/My Firefox.app/Contents/MacOS/firefox",false).unwrap();
    assert_eq!(mac.len(), 2);
    assert!(running("myfirefox", false).unwrap().is_empty());
}

#[test]
fn decisions_are_conservative() {
    let dir = tempfile::tempdir().unwrap();
    let mut policy = Policy::load(dir.path()).unwrap();
    let id = "mozilla.firefox";
    let mut target = plan::Selection {
        id: id.into(),
        name: "Firefox".into(),
        version: "162.0".into(),
        artifact: crate::installer::Artifact::expected(id, "162.0", "windows", "x64"),
        privileges: "machine",
        interaction: "interactive",
        status: "preview_only",
    };
    let mut app = Instance {
        name: "Mozilla Firefox (x64 en-US)".into(),
        version: Some("161.0".into()),
        scope: "machine",
        source: "registry64",
        id: Some(id),
        identity: "fixture".into(),
        location: None,
        publisher: None,
    };
    let stopped = BTreeSet::new();
    let active = Some(&stopped);
    assert_eq!(status(&target, &[], &policy, active), "not_installed");
    assert_eq!(
        status(&target, &[&app, &app], &policy, active),
        "multiple_installations"
    );
    assert_eq!(
        status(&target, &[&app], &policy, None),
        "running_state_unknown"
    );
    assert_eq!(
        status(&target, &[&app], &policy, Some(&BTreeSet::from([id]))),
        "running"
    );
    assert_eq!(status(&target, &[&app], &policy, active), "preview_only");
    policy
        .rules
        .push(crate::exclusions::Rule::new(id, "minor", Some("162.0")).unwrap());
    assert_eq!(status(&target, &[&app], &policy, active), "update_excluded");
    policy.rules.clear();
    app.scope = "user";
    assert_eq!(status(&target, &[&app], &policy, active), "scope_mismatch");
    app.scope = "machine";
    app.source = "registry32";
    assert_eq!(
        status(&target, &[&app], &policy, active),
        "architecture_unverified"
    );
    app.source = "registry64";
    app.name = "Mozilla Firefox (x64 fr)".into();
    assert_eq!(
        status(&target, &[&app], &policy, active),
        "variant_unverified"
    );
    target.artifact = crate::installer::Artifact::expected(id, "162.0", "macos", "arm64");
    app.source = "Info.plist";
    assert_eq!(status(&target, &[&app], &policy, active), "preview_only");
    target.artifact = None;
    assert_eq!(
        status(&target, &[&app], &policy, active),
        "unsupported_installer"
    );
    app.version = Some("163.0".into());
    assert_eq!(
        status(&target, &[&app], &policy, active),
        "ahead_of_catalog"
    );
    app.version = None;
    assert_eq!(status(&target, &[&app], &policy, active), "unknown_version");
}
