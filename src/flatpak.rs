//! Linux: reviewed Flatpak app updates from Flathub, one app at a time.
//!
//! Every field from `flatpak` is untrusted. An update is offered only when the app's origin
//! remote points at Flathub's exact URL in the same installation, the offered commit is a full
//! OSTree checksum, the app is not running and no exclusion blocks the version. The update runs
//! `flatpak update` for that exact commit in the person's terminal, so Flatpak itself shows any
//! new permissions or runtimes and asks again. Nothing here installs a new app or downgrades.
use serde::Serialize;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

pub const FLATHUB: &str = "https://dl.flathub.org/repo/";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Installation {
    User,
    System,
}
impl Installation {
    pub fn flag(self) -> &'static str {
        match self {
            Self::User => "--user",
            Self::System => "--system",
        }
    }
    fn label(self) -> &'static str {
        match self {
            Self::User => "Your user installation",
            Self::System => "The system installation (may ask for an administrator password)",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Candidate {
    pub id: String,
    pub installation: Installation,
    pub branch: String,
    pub origin: String,
    pub installed: String,
    pub available: String,
    pub commit: String,
}

#[derive(Default, Debug, Serialize)]
pub struct Report {
    pub items: Vec<Candidate>,
    /// Offered updates PatchHandler will not run, by app ID, with the reason.
    pub skipped: Vec<(String, &'static str)>,
}

fn cell(value: &str, max: usize) -> Option<&str> {
    let value = value.trim();
    (!value.is_empty() && value.len() <= max && !value.chars().any(char::is_control))
        .then_some(value)
}

fn name_like(value: &str, max: usize) -> bool {
    (1..=max).contains(&value.len())
        && !value.starts_with(['-', '.'])
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

/// Reverse-DNS application IDs such as `org.videolan.VLC`.
pub fn valid_id(id: &str) -> bool {
    name_like(id, 255) && id.split('.').count() >= 2 && id.split('.').all(|p| !p.is_empty())
}

fn valid_commit(commit: &str) -> bool {
    commit.len() == 64
        && commit
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// `flatpak remotes --user|--system --columns=name,url`: names that are exactly Flathub.
pub fn flathub_remotes(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|line| {
            let (name, url) = line.split_once('\t')?;
            let name = cell(name, 64)?;
            (name_like(name, 64) && url.trim() == FLATHUB).then(|| name.to_owned())
        })
        .collect()
}

struct Installed<'a> {
    id: &'a str,
    version: &'a str,
    branch: &'a str,
    origin: &'a str,
    active: &'a str,
}

/// `flatpak list --app --user|--system --columns=application,version,branch,origin,active`.
fn installed(text: &str) -> Vec<Installed<'_>> {
    text.lines()
        .filter_map(|line| {
            let cells: Vec<&str> = line.split('\t').collect();
            let [id, version, branch, origin, active] = cells.as_slice() else {
                return None;
            };
            Some(Installed {
                id: cell(id, 255)?,
                version: cell(version, 128)?,
                branch: cell(branch, 64)?,
                origin: cell(origin, 64)?,
                active: cell(active, 64)?,
            })
        })
        .collect()
}

/// Joins `flatpak remote-ls --updates --app --user|--system
/// --columns=application,version,branch,origin,commit` with the installed list and remotes of
/// the same installation.
pub fn candidates(
    installation: Installation,
    remotes: &str,
    list: &str,
    updates: &str,
    excluded: impl Fn(&str, &str) -> bool,
    report: &mut Report,
) {
    let flathub = flathub_remotes(remotes);
    let installed = installed(list);
    for line in updates.lines().filter(|l| !l.trim().is_empty()) {
        let cells: Vec<&str> = line.split('\t').collect();
        let [id, version, branch, origin, commit] = cells.as_slice() else {
            continue;
        };
        let Some(id) = cell(id, 255).filter(|id| valid_id(id)) else {
            continue;
        };
        let mut skip = |reason| report.skipped.push((id.to_owned(), reason));
        let (Some(version), Some(branch), Some(origin), Some(commit)) = (
            cell(version, 128),
            cell(branch, 64).filter(|b| name_like(b, 64)),
            cell(origin, 64),
            cell(commit, 64).filter(|c| valid_commit(c)),
        ) else {
            skip("Flatpak's update details are incomplete.");
            continue;
        };
        if !flathub.iter().any(|name| name == origin) {
            skip("Only updates from Flathub are supported.");
            continue;
        }
        let mut copies = installed
            .iter()
            .filter(|i| i.id == id && i.branch == branch && i.origin == origin);
        let (Some(copy), None) = (copies.next(), copies.next()) else {
            skip("Cannot confirm one installed copy.");
            continue;
        };
        if copy.active == commit || copy.version == version {
            skip("Flatpak offers the same version. Nothing to review.");
            continue;
        }
        if excluded(id, version) {
            skip("Your exclusions block this version.");
            continue;
        }
        report.items.push(Candidate {
            id: id.to_owned(),
            installation,
            branch: branch.to_owned(),
            origin: origin.to_owned(),
            installed: copy.version.to_owned(),
            available: version.to_owned(),
            commit: commit.to_owned(),
        });
    }
}

/// `flatpak ps --columns=application`.
pub fn running(text: &str, id: &str) -> bool {
    text.lines().any(|line| line.trim() == id)
}

impl Candidate {
    /// `flatpak update` for exactly this ref and commit. No `-y`: Flatpak asks before it changes
    /// permissions or installs a runtime.
    pub fn args(&self) -> Result<Vec<String>> {
        if !valid_id(&self.id) || !name_like(&self.branch, 64) || !valid_commit(&self.commit) {
            return Err("Unsupported Flatpak selection.".into());
        }
        Ok(vec![
            "update".into(),
            self.installation.flag().into(),
            "--app".into(),
            format!("--commit={}", self.commit),
            format!("{}//{}", self.id, self.branch),
        ])
    }

    pub fn summary(&self) -> String {
        format!(
            "Update {}  |  {} to {}\n{} · branch {} · from Flathub ({})\nCommit {}\n\nFlatpak downloads this exact commit and checks Flathub's signature. It may also install or update the runtime the app needs, and it shows any new permissions and asks again before changing anything. Close the app first. No automatic rollback.",
            self.id,
            self.installed,
            self.available,
            self.installation.label(),
            self.branch,
            self.origin,
            self.commit
        )
    }

    /// Whether a fresh `flatpak list` shows this commit active for this app.
    pub fn observed(&self, list: &str) -> bool {
        installed(list).iter().any(|i| {
            i.id == self.id
                && i.branch == self.branch
                && i.origin == self.origin
                && i.active == self.commit
        })
    }
}

#[cfg(target_os = "linux")]
mod native {
    use super::*;
    use std::{process::Command, time::Duration};

    const FLATPAK: &str = "/usr/bin/flatpak";

    fn read(args: &[&str]) -> Result<String> {
        let out = crate::query::run(
            Command::new(FLATPAK).args(args).env("LC_ALL", "C"),
            Duration::from_secs(120),
            16 * 1024 * 1024,
        )?;
        if !out.status.success() {
            return Err("Flatpak could not list updates. Try again.".into());
        }
        Ok(String::from_utf8(out.stdout).map_err(|_| "Unreadable Flatpak output.")?)
    }

    fn list(installation: Installation) -> Result<String> {
        read(&[
            "list",
            "--app",
            installation.flag(),
            "--columns=application,version,branch,origin,active",
        ])
    }

    pub fn report(cache: &std::path::Path) -> Result<Report> {
        if !std::path::Path::new(FLATPAK).exists() {
            return Err("Flatpak is not installed.".into());
        }
        let policy = crate::exclusions::Policy::load(cache)
            .map_err(|_| "Exclusions could not be verified.")?;
        let mut report = Report::default();
        for installation in [Installation::User, Installation::System] {
            let remotes = read(&["remotes", installation.flag(), "--columns=name,url"])?;
            let updates = read(&[
                "remote-ls",
                "--updates",
                "--app",
                installation.flag(),
                "--columns=application,version,branch,origin,commit",
            ])?;
            candidates(
                installation,
                &remotes,
                &list(installation)?,
                &updates,
                |id, v| policy.excluded(id, v),
                &mut report,
            );
        }
        Ok(report)
    }

    /// Typed confirmation in this terminal, then Flatpak runs in the foreground.
    pub fn interactive(cache: &std::path::Path, id: &str) -> Result<()> {
        use std::io::{self, BufRead, IsTerminal, Write};
        if !io::stdin().is_terminal() || !io::stderr().is_terminal() {
            return Err("Interactive terminal required. Use flatpak-updates to review.".into());
        }
        let mut found = report(cache)?.items.into_iter().filter(|c| c.id == id);
        let (Some(candidate), None) = (found.next(), found.next()) else {
            return Err("No single reviewed Flatpak update for that app.".into());
        };
        let mut nonce = [0u8; 4];
        ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut nonce)
            .map_err(|_| "Cannot create confirmation code.")?;
        let phrase = format!("UPDATE {:08X}", u32::from_be_bytes(nonce));
        let summary = candidate.summary();
        eprint!("{summary}\n\nType {phrase} to continue, or press Enter to cancel.\n> ");
        io::stderr().flush()?;
        let mut answer = String::new();
        io::stdin().lock().read_line(&mut answer)?;
        if answer.trim_end_matches(['\r', '\n']) != phrase {
            return Err("Cancelled. Nothing changed.".into());
        }
        // Re-read everything: the offer must be unchanged and the app closed.
        let mut again = report(cache)?.items.into_iter().filter(|c| c.id == id);
        if again.next().as_ref() != Some(&candidate) || again.next().is_some() {
            return Err("The Flatpak update changed. Review again.".into());
        }
        if running(&read(&["ps", "--columns=application"])?, id) {
            return Err("Skipped. Close the app and review again.".into());
        }
        let status = Command::new(FLATPAK).args(candidate.args()?).status()?;
        let list = list(candidate.installation)?;
        if candidate.observed(&list) {
            println!("Updated {} to {}.", candidate.id, candidate.available);
            Ok(())
        } else if status.success() {
            Err("Flatpak finished, but the new commit is not active yet. The next scan will show the version.".into())
        } else {
            Err("Flatpak did not update the app. Nothing was confirmed.".into())
        }
    }
}
#[cfg(target_os = "linux")]
pub use native::{interactive, report};

#[cfg(test)]
mod tests {
    use super::*;

    const COMMIT: &str = "1f2e3d4c5b6a79881f2e3d4c5b6a79881f2e3d4c5b6a79881f2e3d4c5b6a7988";
    const OLD: &str = "0000000000000000000000000000000000000000000000000000000000000001";

    fn run(remotes: &str, list: &str, updates: &str) -> Report {
        let mut report = Report::default();
        candidates(
            Installation::User,
            remotes,
            list,
            updates,
            |id, v| id == "org.blocked.App" && v == "2.0",
            &mut report,
        );
        report
    }

    #[test]
    fn flathub_updates_pin_the_offered_commit() {
        let remotes =
            format!("flathub\t{FLATHUB}\nfedora\toci+https://registry.fedoraproject.org\n");
        let list = format!(
            "org.videolan.VLC\t3.0.20\tstable\tflathub\t{OLD}\norg.fedora.App\t1.0\tstable\tfedora\t{OLD}\n"
        );
        let updates = format!(
            "org.videolan.VLC\t3.0.21\tstable\tflathub\t{COMMIT}\norg.fedora.App\t1.1\tstable\tfedora\t{COMMIT}\n"
        );
        let report = run(&remotes, &list, &updates);
        assert_eq!(report.items.len(), 1);
        let c = &report.items[0];
        assert_eq!(
            (c.installed.as_str(), c.available.as_str()),
            ("3.0.20", "3.0.21")
        );
        assert_eq!(
            c.args().unwrap(),
            [
                "update",
                "--user",
                "--app",
                &format!("--commit={COMMIT}"),
                "org.videolan.VLC//stable"
            ]
        );
        assert!(
            !c.args()
                .unwrap()
                .iter()
                .any(|a| a == "-y" || a == "--noninteractive")
        );
        assert!(c.summary().contains("asks again"));
        assert_eq!(
            report.skipped,
            [(
                "org.fedora.App".to_owned(),
                "Only updates from Flathub are supported."
            )]
        );
        assert!(c.observed(&format!(
            "org.videolan.VLC\t3.0.21\tstable\tflathub\t{COMMIT}\n"
        )));
        assert!(!c.observed(&list));
    }

    #[test]
    fn untrusted_rows_are_skipped() {
        let remotes = format!("flathub\t{FLATHUB}\nevil\thttps://dl.flathub.org.evil/repo/\n");
        let list = format!(
            "org.a.App\t1\tstable\tflathub\t{OLD}\norg.b.App\t1\tstable\tflathub\t{OLD}\norg.b.App\t1\tstable\tflathub\t{OLD}\norg.blocked.App\t1.0\tstable\tflathub\t{OLD}\norg.same.App\t1\tstable\tflathub\t{COMMIT}\norg.e.App\t1\tstable\tevil\t{OLD}\n"
        );
        let updates = [
            format!("org.a.App\t2\tstable\tflathub\t{}", &COMMIT[..40]),
            format!("org.b.App\t2\tstable\tflathub\t{COMMIT}"),
            format!("org.blocked.App\t2.0\tstable\tflathub\t{COMMIT}"),
            format!("org.same.App\t2\tstable\tflathub\t{COMMIT}"),
            format!("org.e.App\t2\tstable\tevil\t{COMMIT}"),
            format!("org.missing.App\t2\tstable\tflathub\t{COMMIT}"),
            format!("org.c.App\t2\t--x\tflathub\t{COMMIT}"),
            format!("-bad\t2\tstable\tflathub\t{COMMIT}"),
            "short\trow".to_owned(),
        ]
        .join("\n");
        let report = run(&remotes, &list, &updates);
        assert!(report.items.is_empty(), "{:?}", report.items);
        let ids: Vec<&str> = report.skipped.iter().map(|(id, _)| id.as_str()).collect();
        assert_eq!(
            ids,
            [
                "org.a.App",
                "org.b.App",
                "org.blocked.App",
                "org.same.App",
                "org.e.App",
                "org.missing.App",
                "org.c.App"
            ]
        );
    }

    #[test]
    fn ids_branches_and_running_apps() {
        for ok in [
            "org.videolan.VLC",
            "com.github.tchx84.Flatseal",
            "io.a_b.C-d",
        ] {
            assert!(valid_id(ok), "{ok}");
        }
        for bad in [
            "VLC", "org..x", ".org.x", "-org.x", "org.x;rm", "org.x y", "",
        ] {
            assert!(!valid_id(bad), "{bad}");
        }
        assert!(running(
            "org.videolan.VLC\norg.other.App\n",
            "org.videolan.VLC"
        ));
        assert!(!running("org.videolan.VLC.Plugin\n", "org.videolan.VLC"));
        let mut c = Candidate {
            id: "org.videolan.VLC".into(),
            installation: Installation::System,
            branch: "stable".into(),
            origin: "flathub".into(),
            installed: "1".into(),
            available: "2".into(),
            commit: COMMIT.into(),
        };
        assert_eq!(c.args().unwrap()[1], "--system");
        c.branch = "--force".into();
        assert!(c.args().is_err());
    }
}
