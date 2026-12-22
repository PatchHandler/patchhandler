//! Local update review. This type deliberately has no execution or approval capability.
pub mod results;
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
    unavailable: Vec<String>,
    unreadable: usize,
    unmapped: usize,
    protected: usize,
}
#[derive(Serialize)]
struct Decision {
    id: String,
    installed: Option<String>,
    staged_version: Option<String>,
    scope: Option<&'static str>,
    source: Option<&'static str>,
    status: &'static str,
}
const RETRYABLE: &[&str] = &["running", "running_state_unknown", "incomplete_scan"];

impl Decision {
    // A local review can rule out unattended work, never authorize it.
    fn unattended_blocker(&self, target: Option<&plan::Selection>) -> &'static str {
        if !self.can_verify() {
            return self.status;
        }
        let Some(artifact) = target
            .filter(|t| t.id == self.id)
            .and_then(|t| t.artifact.as_ref())
        else {
            return "missing_installer_metadata";
        };
        match (artifact.platform.as_str(), artifact.format.as_str()) {
            ("windows", "msi") => "administrator_required",
            ("windows", "exe") if self.id == "microsoft.visualstudiocode" => "interactive_setup",
            ("macos", "dmg") => "manual_app_replacement",
            _ => "unsupported_installer",
        }
    }

    fn review_guidance(&self, target: &plan::Selection) -> &'static str {
        match self.unattended_blocker(Some(target)) {
            "administrator_required" => "This installer requires administrator approval.",
            "interactive_setup" => {
                "VS Code needs interactive setup. You can also use Help > Check for Updates."
            }
            "manual_app_replacement" => "Replacing this Mac app requires a separate review.",
            _ => self.guidance(),
        }
    }

    fn check_receipts(&mut self, history: Option<&[results::Receipt]>) {
        if !self.can_verify() {
            return;
        }
        let Some(history) = history else {
            self.status = "installer_history_unavailable";
            return;
        };
        if history
            .iter()
            .rev()
            .find(|r| r.artifact.id == self.id)
            .is_some_and(|r| r.state == results::State::Pending)
        {
            self.status = "pending_verification";
        }
    }
    // A recommendation for the next human review, never an installer command.
    fn next_step(&self) -> &'static str {
        match self.status {
            "current" | "ahead_of_catalog" | "not_installed" | "update_excluded" => "none",
            "update_staged" => "relaunch_and_rescan",
            "review_install_source" | "store_conflict" => "check_source",
            "unsupported_installer" => "check_publisher",
            "missing_installer_metadata" => "refresh_catalog",
            "pending_verification" => "rescan",
            status if RETRYABLE.contains(&status) => "retry_review",
            _ if self.can_verify() => "review_download",
            _ => "investigate",
        }
    }

    fn guidance(&self) -> &'static str {
        match self.status {
            "current" => "Already current.",
            "pending_verification" => InstallState::PendingVerification.message(),
            "installer_history_unavailable" => {
                "Could not read local installer history. Check History before retrying."
            }
            "missing_installer_metadata" => {
                "Skipped. Installer details are missing. Refresh the catalog and review again."
            }
            "ahead_of_catalog" => "Installed version is newer than the catalog.",
            "not_installed" => "No matching installation found.",
            "store_conflict" => {
                "A similar Microsoft Store app was found. Check which copy needs updating."
            }
            "possible_conflict" => {
                "Another edition may be installed. Check each copy before updating."
            }
            "incomplete_scan" => "Some apps could not be read. Scan again before updating.",
            "review_install_source" => {
                "Check the original package manager before updating this app."
            }
            "update_staged" => {
                "Chrome has a pending replacement. Save your work, open Help > About Google Chrome and relaunch when prompted. Check again afterward."
            }
            "running" => {
                "Skipped while open. Save your work and close the app before checking again."
            }
            "unsigned_image" => crate::download::UNSIGNED_IMAGE,
            "running_state_unknown" => {
                "Could not check whether this app is open. Retry the review."
            }
            "blocked_affected" => {
                "This release is affected by a published vulnerability. Choose a newer release."
            }
            "multiple_installations" => "Multiple copies found. Update each copy separately.",
            "update_excluded" => "Skipped by your update settings.",
            "local_copy_unverified" => {
                "Could not verify the installed VS Code file and Microsoft signature. Check the installation before updating."
            }
            "architecture_mismatch"
            | "architecture_unverified"
            | "variant_unverified"
            | "scope_mismatch" => "Use the app's own updater to keep your current edition.",
            "unsupported_installer" if self.id == "google.chrome" => {
                "In Chrome, open Help > About Google Chrome to update."
            }
            "unsupported_installer" if self.id == "microsoft.visualstudiocode" => {
                "In VS Code, open Help > Check for Updates on Windows or Code > Check for Updates on Mac."
            }
            "unsupported_installer" => "Use the app's own updater or its official website.",
            "verify_only" => "User setup matches. Update from Help > Check for Updates in VS Code.",
            "preview_only" => "Installation is manual.",
            _ => "Could not confirm the installed version.",
        }
    }
    fn can_verify(&self) -> bool {
        matches!(self.status, "preview_only" | "verify_only")
    }
}
impl Review {
    /// Display-only context for the results of a mixed verification batch.
    pub fn preflight_skips(&self) -> Vec<crate::download::Skipped> {
        let Some(plan) = &self.targets else {
            return vec![];
        };
        self.decisions
            .iter()
            .zip(plan.items())
            .filter(|(d, t)| d.id == t.id && !d.can_verify())
            .map(|(d, t)| crate::download::Skipped {
                id: t.id.clone(),
                name: t.name.clone(),
                version: t.version.clone(),
                reason: d.guidance(),
            })
            .collect()
    }

    pub fn fingerprint(&self) -> Result<String> {
        let hash = ring::digest::digest(&ring::digest::SHA256, &serde_json::to_vec(self)?);
        Ok(hash.as_ref().iter().map(|b| format!("{b:02x}")).collect())
    }
    /// Consume only the signed targets that passed this local review.
    pub fn verification(
        self,
        limits: crate::download::Limits,
    ) -> std::io::Result<Option<crate::download::Review>> {
        let Some(mut plan) = self.targets else {
            return Ok(None);
        };
        if self.unreadable != 0 {
            return Ok(None);
        }
        if self.decisions.len() != plan.items().len()
            || self
                .decisions
                .iter()
                .zip(plan.items())
                .any(|(d, t)| d.id != t.id)
        {
            return Err(std::io::Error::other("Mismatched update review"));
        }
        plan.retain_for_verification(|item| {
            self.decisions
                .iter()
                .any(|d| d.id == item.id && d.can_verify())
        });
        if plan.items().is_empty() {
            return Ok(None);
        }
        crate::download::Review::batch(
            plan,
            limits,
            true,
            crate::download::audit::Source::DesktopUpdates,
        )
        .map(Some)
    }
    /// Exact products skipped because a process was open. A fresh review is
    /// required even after the user closes the application.
    pub fn open_apps(&self) -> Vec<&'static str> {
        self.products_with_status(&["running"])
    }

    /// Retry only transient checks. Never carry prior approval into another review.
    pub fn retryable_skips(&self) -> Vec<&'static str> {
        self.products_with_status(RETRYABLE)
    }

    fn products_with_status(&self, statuses: &[&str]) -> Vec<&'static str> {
        self.decisions
            .iter()
            .filter(|d| statuses.contains(&d.status))
            .filter_map(|d| crate::known_products().find(|p| p.0 == d.id).map(|p| p.0))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    /// Shared CLI/MCP preview. The fingerprint identifies the reviewed data
    /// only, never permission to launch an installer.
    pub fn preview_json(&self) -> Result<serde_json::Value> {
        let mut steps = std::collections::BTreeMap::new();
        for (index, decision) in self.decisions.iter().enumerate() {
            let target = self.targets.as_ref().and_then(|p| p.items().get(index));
            let step = decision.next_step();
            let guidance = match step {
                "none" => None,
                "review_download" => Some(
                    "Review the download for verification only. Installation requires a separate decision.",
                ),
                _ => Some(decision.guidance()),
            };
            steps.insert(
                &decision.id,
                serde_json::json!({"action":step,"guidance":guidance,
                    "unattended_blocker":decision.unattended_blocker(target)}),
            );
        }
        for id in &self.unavailable {
            steps.insert(id, serde_json::json!({
                "action":"refresh_catalog",
                "unattended_blocker":"catalog_unavailable",
                "guidance":"Refresh the catalog and check again. No verified record was available."
            }));
        }
        Ok(serde_json::json!({
            "preview_only":true,
            "unattended_install_supported":false,
            "next_steps":steps,
            "open_apps":self.open_apps(),
            "retryable_skips":self.retryable_skips(),
            "review":self,
            "fingerprint":self.fingerprint()?,
            "guidance":self.desktop_summary()
        }))
    }
    pub fn desktop_summary(&self) -> String {
        let mut text = String::from("Update review");
        let mut count = 0;
        if let Some(plan) = &self.targets {
            for (d, t) in self.decisions.iter().zip(plan.items()) {
                if matches!(d.status, "current" | "ahead_of_catalog" | "not_installed") {
                    continue;
                }
                let advice = d.review_guidance(t);
                count += 1;
                text.push_str(&format!(
                    "\n\n{}    {}  \u{2192}  {}\n{}",
                    t.name,
                    d.installed.as_deref().unwrap_or("Unknown"),
                    t.version,
                    advice
                ));
                if d.status == "update_staged"
                    && let Some(staged) = &d.staged_version
                {
                    text.push_str(&format!("\nStaged version {staged}"));
                }
            }
        }
        if !self.unavailable.is_empty() {
            text.push_str(&format!(
                "\n\nCould not verify a catalog entry for {}",
                self.unavailable.join(", ")
            ));
        } else if count == 0 {
            text.push_str("\n\nNo updates found for supported apps.");
        }
        if self.unreadable > 0 {
            text.push_str("\n\nSome apps could not be checked.");
        }
        text
    }
    pub fn summary(&self) -> String {
        let mut text = format!(
            "Update preview only. No changes made. Unattended installation is unavailable.\n{} protected runtimes | {} unmapped | {} unreadable",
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
                if d.can_verify()
                    || matches!(
                        d.status,
                        "pending_verification" | "installer_history_unavailable"
                    )
                {
                    text.push_str(&format!("\n{}", d.review_guidance(t)));
                }
                if let Some(security) = &t.security {
                    text.push_str(&format!("\n{}", security.notice().trim()));
                }
                if let Some(staged) = &d.staged_version {
                    text.push_str(&format!(
                        "\nStaged version {staged}. Check again after the browser relaunches."
                    ));
                }
                if matches!(d.status, "preview_only" | "verify_only") {
                    text.push_str(&format!("\n{} | {}", t.privileges, t.interaction));
                    if let Some(a) = &t.artifact {
                        text.push_str(&format!("\n{}\nSHA-256 {}", a.url, a.sha256))
                    }
                }
            }
        }
        for id in &self.unavailable {
            text.push_str(&format!("\n\n{id} | catalog_unavailable"));
        }
        text
    }
}

// These image names can only veto a Windows handoff. Shared executables
// may block several editions and never identify the installed package.
#[cfg(any(windows, target_os = "macos", test))]
const MANAGER_IMAGES: &[(&str, &[&str])] = &[
    ("7zip.7zip", &["7zfm.exe", "7zg.exe", "7z.exe"]),
    ("Adobe.Acrobat.Pro", &["acrobat.exe", "acrord32.exe"]),
    (
        "Adobe.Acrobat.Reader.32-bit",
        &["acrord32.exe", "acrobat.exe"],
    ),
    (
        "Adobe.Acrobat.Reader.64-bit",
        &["acrord32.exe", "acrobat.exe"],
    ),
    ("AgileBits.1Password", &["1password.exe"]),
    ("Alacritty.Alacritty", &["alacritty.exe"]),
    ("AnyDesk.AnyDesk", &["anydesk.exe"]),
    ("Apple.iTunes", &["itunes.exe"]),
    (
        "Atlassian.Sourcetree",
        &["sourcetree.exe", "git.exe", "git-remote-https.exe"],
    ),
    (
        "Docker.DockerDesktop",
        &["docker desktop.exe", "com.docker.backend.exe"],
    ),
    ("DominikReichl.KeePass", &["keepass.exe"]),
    ("Dropbox.Dropbox", &["dropbox.exe"]),
    ("Element.Element", &["element.exe"]),
    (
        "EpicGames.EpicGamesLauncher",
        &["epicgameslauncher.exe", "epicwebhelper.exe"],
    ),
    ("Flameshot.Flameshot", &["flameshot.exe"]),
    (
        "GIMP.GIMP",
        &["gimp-2.10.exe", "gimp-3.0.exe", "gimp-3.exe"],
    ),
    ("GIMP.GIMP.2", &["gimp-2.10.exe"]),
    ("GIMP.GIMP.3", &["gimp-3.0.exe", "gimp-3.exe"]),
    ("Git.Git", &["git.exe", "git-bash.exe", "git-cmd.exe"]),
    ("GitHub.cli", &["gh.exe"]),
    ("GitHub.GitHubDesktop", &["githubdesktop.exe"]),
    ("Google.GoogleDrive", &["googledrivefs.exe"]),
    ("Greenshot.Greenshot", &["greenshot.exe"]),
    ("HeidiSQL.HeidiSQL", &["heidisql.exe"]),
    ("Inkscape.Inkscape", &["inkscape.exe"]),
    (
        "JAMSoftware.TreeSize.Free",
        &["treesizefree.exe", "treesize.exe"],
    ),
    ("JohnMacFarlane.Pandoc", &["pandoc.exe"]),
    ("Joplin.Joplin", &["joplin.exe"]),
    ("KDE.Krita", &["krita.exe"]),
    ("KeePassXCTeam.KeePassXC", &["keepassxc.exe"]),
    (
        "Microsoft.PowerToys",
        &["powertoys.exe", "powertoys.settings.exe"],
    ),
    (
        "Kitware.CMake",
        &[
            "cmake.exe",
            "cmake-gui.exe",
            "ctest.exe",
            "cpack.exe",
            "cmcldeps.exe",
        ],
    ),
    ("Microsoft.Teams", &["ms-teams.exe", "teams.exe"]),
    (
        "Microsoft.VisualStudioCode.Insiders",
        &["code - insiders.exe"],
    ),
    ("Microsoft.WindowsTerminal", &["windowsterminal.exe"]),
    ("Mozilla.Thunderbird", &["thunderbird.exe"]),
    ("Notepad++.Notepad++", &["notepad++.exe"]),
    ("Notion.Notion", &["notion.exe"]),
    ("OpenAI.ChatGPT", &["chatgpt.exe", "codex.exe"]),
    ("OpenWhisperSystems.Signal", &["signal.exe"]),
    ("PeterPawlowski.foobar2000", &["foobar2000.exe"]),
    ("Postman.Postman", &["postman.exe"]),
    (
        "PuTTY.PuTTY",
        &[
            "putty.exe",
            "pageant.exe",
            "plink.exe",
            "pscp.exe",
            "psftp.exe",
            "puttygen.exe",
        ],
    ),
    ("RARLab.WinRAR", &["winrar.exe", "rar.exe", "unrar.exe"]),
    (
        "RProject.R",
        &["r.exe", "rgui.exe", "rterm.exe", "rscript.exe"],
    ),
    ("ShareX.ShareX", &["sharex.exe"]),
    ("Spotify.Spotify", &["spotify.exe"]),
    ("SublimeHQ.SublimeText.4", &["sublime_text.exe"]),
    ("SumatraPDF.SumatraPDF", &["sumatrapdf.exe"]),
    ("TeamViewer.TeamViewer", &["teamviewer.exe"]),
    ("Telegram.TelegramDesktop", &["telegram.exe"]),
    (
        "TheDocumentFoundation.LibreOffice",
        &[
            "soffice.exe",
            "soffice.bin",
            "swriter.exe",
            "scalc.exe",
            "simpress.exe",
            "sdraw.exe",
            "sbase.exe",
            "smath.exe",
        ],
    ),
    (
        "TortoiseGit.TortoiseGit",
        &[
            "tortoisegitproc.exe",
            "tgitcache.exe",
            "tortoisegitmerge.exe",
        ],
    ),
    (
        "TortoiseSVN.TortoiseSVN",
        &["tortoiseproc.exe", "tsvncache.exe", "tortoisemerge.exe"],
    ),
    ("Valve.Steam", &["steam.exe", "steamwebhelper.exe"]),
    ("Vivaldi.Vivaldi", &["vivaldi.exe"]),
    (
        "WinDirStat.WinDirStat",
        &["windirstat.exe", "windirstat64.exe"],
    ),
    ("WinMerge.WinMerge", &["winmergeu.exe"]),
    ("WinSCP.WinSCP", &["winscp.exe"]),
    ("WireGuard.WireGuard", &["wireguard.exe"]),
    (
        "WiresharkFoundation.Wireshark",
        &["wireshark.exe", "tshark.exe", "dumpcap.exe"],
    ),
    (
        "calibre.calibre",
        &["calibre.exe", "ebook-viewer.exe", "ebook-edit.exe"],
    ),
    ("ZedIndustries.Zed", &["zed.exe"]),
    ("dotPDN.PaintDotNet", &["paintdotnet.exe"]),
    ("qBittorrent.qBittorrent", &["qbittorrent.exe"]),
    ("shinchiro.mpv", &["mpv.exe"]),
    ("voidtools.Everything", &["everything.exe"]),
    ("wez.wezterm", &["wezterm.exe", "wezterm-gui.exe"]),
];

#[cfg(any(windows, test))]
fn manager_image_key(package: &str) -> Option<&str> {
    if MANAGER_IMAGES.iter().any(|(id, _)| *id == package) {
        Some(package)
    } else {
        crate::runtime::parallel::family(package).map(|kind| {
            if crate::runtime::parallel::dotnet(kind) {
                "dotnet-sdk"
            } else {
                kind
            }
        })
    }
}

#[cfg(windows)]
pub(crate) fn has_process_check(package: &str) -> bool {
    crate::known_products().any(|p| p.1 == package) || manager_image_key(package).is_some()
}

#[cfg(any(windows, target_os = "macos", test))]
fn versioned_python_image(image: &str) -> bool {
    // A family veto only. A process name never identifies an installed interpreter.
    let Some(stem) = image.strip_suffix(".exe") else {
        return false;
    };
    let stem = stem.strip_suffix("_d").unwrap_or(stem);
    if stem == "python3w" {
        return true;
    }
    let Some(tag) = stem
        .strip_prefix("pythonw")
        .or_else(|| stem.strip_prefix("python"))
    else {
        return false;
    };
    matches!(tag, "" | "3" | "3t")
        || tag
            .strip_suffix('t')
            .unwrap_or(tag)
            .split_once('.')
            .is_some_and(|(major, minor)| {
                matches!(major, "2" | "3" | "4")
                    && !minor.is_empty()
                    && minor.len() <= 2
                    && (minor.len() == 1 || !minor.starts_with('0'))
                    && minor.bytes().all(|b| b.is_ascii_digit())
            })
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
            // A helper may outlive its main window. Bundle paths are vetoes
            // only, never positive identity or permission to replace an app.
            let path = row.trim();
            if path.starts_with('/') {
                let mut components = path.split('/').peekable();
                while let Some(part) = components.next() {
                    if !components
                        .peek()
                        .is_some_and(|next| next.eq_ignore_ascii_case("Contents"))
                    {
                        continue;
                    }
                    let owner = match part.to_ascii_lowercase().as_str() {
                        "firefox.app" => "mozilla.firefox",
                        "visual studio code.app" => "microsoft.visualstudiocode",
                        "vlc.app" => "videolan.vlc",
                        "google chrome.app" => "google.chrome",
                        "microsoft edge.app" => "microsoft.edge",
                        "brave browser.app" => "brave.brave",
                        "slack.app" => "slacktechnologies.slack",
                        "zoom.us.app" => "zoom.zoom",
                        "handbrake.app" => "handbrake.handbrake",
                        "discord.app" => "discord.discord",
                        "obs.app" => "obsproject.obsstudio",
                        "obsidian.app" => "obsidian.obsidian",
                        "audacity.app" => "audacity.audacity",
                        "bitwarden.app" => "bitwarden.bitwarden",
                        "blender.app" => "blenderfoundation.blender",
                        _ => continue,
                    };
                    found.insert(owner);
                }
            }
            path.rsplit('/').next()?
        };
        count += 1;
        let image = name.to_ascii_lowercase();
        if windows {
            for &(package, names) in MANAGER_IMAGES {
                if names.contains(&image.as_str()) {
                    found.insert(package);
                }
            }
        }
        let id = match image.as_str() {
            name if windows && versioned_python_image(name) => "python",
            "py.exe" | "pyw.exe" | "pymanager.exe" | "pypy.exe" | "pypy3.exe" | "ipy.exe"
            | "ipy64.exe" | "conda.exe" | "mamba.exe"
                if windows =>
            {
                "python"
            }
            "java.exe" | "javaw.exe" | "javac.exe" | "jshell.exe" | "javadoc.exe" | "jar.exe"
                if windows =>
            {
                "java"
            }
            "node.exe" if windows => "nodejs",
            "php.exe" | "php-cgi.exe" | "php-win.exe" if windows => "php",
            "rustc.exe" | "cargo.exe" | "rustup.exe" | "rustdoc.exe" if windows => "rust",
            "dotnet.exe" | "msbuild.exe" | "vbcscompiler.exe" if windows => "dotnet-sdk",
            "firefox.exe" | "firefox" | "firefox-bin" => "mozilla.firefox",
            "chrome.exe" | "google chrome" => "google.chrome",
            "msedge.exe" | "microsoft edge" => "microsoft.edge",
            "brave.exe" | "brave browser" => "brave.brave",
            "slack.exe" | "slack" => "slacktechnologies.slack",
            "zoom.exe" | "zoom.us" => "zoom.zoom",
            "handbrake.exe" | "handbrake" => "handbrake.handbrake",
            "discord.exe" | "discord" => "discord.discord",
            "code" | "code.exe" | "visual studio code" => "microsoft.visualstudiocode",
            "obs64.exe" | "obs32.exe" | "obs" => "obsproject.obsstudio",
            "obsidian.exe" | "obsidian" => "obsidian.obsidian",
            "audacity.exe" | "audacity" => "audacity.audacity",
            "bitwarden.exe" | "bitwarden" => "bitwarden.bitwarden",
            "blender.exe" | "blender" => "blenderfoundation.blender",
            "vlc.exe" | "vlc" => "videolan.vlc",
            _ => continue,
        };
        found.insert(id);
    }
    (count > 0).then_some(found)
}
/// Local display hints for mapped apps only. Never reuse for approval.
pub fn open_products() -> Option<BTreeSet<&'static str>> {
    let active = processes()?;
    Some(
        crate::known_products()
            .map(|p| p.0)
            .filter(|id| active.contains(id))
            .collect(),
    )
}

#[cfg(any(windows, target_os = "macos"))]
fn processes() -> Option<BTreeSet<&'static str>> {
    use std::process::Command;
    #[cfg(windows)]
    let mut command = {
        let mut cmd = Command::new(
            std::path::PathBuf::from(std::env::var_os("SystemRoot")?).join("System32/tasklist.exe"),
        );
        cmd.args(["/FO", "CSV", "/NH"]);
        cmd
    };
    #[cfg(target_os = "macos")]
    let mut command = {
        let mut cmd = Command::new("/bin/ps");
        cmd.args(["-axww", "-o", "comm="]);
        cmd
    };
    let output = crate::query::run(
        &mut command,
        std::time::Duration::from_secs(15),
        4 * 1024 * 1024,
    )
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

#[cfg(any(windows, test))]
fn x64_executable(file: impl std::io::Read + std::io::Seek) -> Option<bool> {
    pe_arch(file).map(|arch| arch == "x64")
}

#[cfg(any(windows, test))]
pub(crate) fn pe_arch(mut file: impl std::io::Read + std::io::Seek) -> Option<&'static str> {
    let mut dos = [0u8; 64];
    file.read_exact(&mut dos).ok()?;
    if &dos[..2] != b"MZ" {
        return None;
    }
    let offset = u32::from_le_bytes(dos[60..].try_into().ok()?);
    if !(64..=1048576).contains(&offset) {
        return None;
    }
    file.seek(std::io::SeekFrom::Start(offset.into())).ok()?;
    let mut pe = [0u8; 26];
    file.read_exact(&mut pe).ok()?;
    let flags = u16::from_le_bytes([pe[22], pe[23]]);
    if &pe[..4] != b"PE\0\0" || flags & 0x2002 != 2 || u16::from_le_bytes([pe[20], pe[21]]) < 2 {
        return None;
    }
    match (
        u16::from_le_bytes([pe[4], pe[5]]),
        u16::from_le_bytes([pe[24], pe[25]]),
    ) {
        (0x8664, 0x20b) => Some("x64"),
        (0x14c, 0x10b) => Some("x86"),
        (0xaa64, 0x20b) => Some("arm64"),
        _ => None,
    }
}

#[cfg(any(windows, test))]
fn code_user_status(
    item: &Instance,
    arch: &str,
    binary: impl FnOnce() -> Option<(String, &'static str)>,
) -> &'static str {
    if item.scope != "user" {
        return "scope_mismatch";
    }
    if item.source != "registry64"
        || item.name != "Microsoft Visual Studio Code (User)"
        || item.publisher.as_deref() != Some("Microsoft Corporation")
        || arch != "x64"
    {
        return "variant_unverified";
    }
    if !item
        .identity
        .eq_ignore_ascii_case("{771FD6B0-FA20-440A-A002-3B3BAC16DC50}_is1")
    {
        return "variant_unverified";
    }
    let Some((version, actual)) = binary() else {
        return "local_copy_unverified";
    };
    if actual != arch {
        return "architecture_mismatch";
    }
    if item.version.as_deref() != Some(version.as_str()) {
        return "variant_unverified";
    }
    "verify_only"
}

#[cfg(windows)]
fn installed_code(
    item: &Instance,
    artifact: &crate::installer::Artifact,
) -> Option<(String, &'static str)> {
    let root = std::path::PathBuf::from(std::env::var_os("LOCALAPPDATA")?);
    if !root.is_absolute() {
        return None;
    }
    let programs = root.join("Programs");
    let expected = programs.join("Microsoft VS Code");
    if !item
        .location
        .as_deref()?
        .trim_end_matches(['\\', '/'])
        .eq_ignore_ascii_case(expected.to_str()?)
    {
        return None;
    }
    let exe = expected.join("Code.exe");
    if !exe.symlink_metadata().ok()?.is_file()
        || programs.canonicalize().ok()?.parent()? != root.canonicalize().ok()?
        || expected.canonicalize().ok()?.parent()? != programs.canonicalize().ok()?
        || exe.canonicalize().ok()?.parent()? != expected.canonicalize().ok()?
    {
        return None;
    }
    let file = checked_executable(&exe, Some(artifact))?;
    let version =
        crate::runtime::windows_version::resource(&exe, "Visual Studio Code", "electron.exe")?;
    let arch = pe_arch(file)?;
    Some((version, arch))
}

#[cfg(any(windows, test))]
fn firefox_registration_matches(item: &Instance, binary_version: &str) -> bool {
    let Some(version) = item.version.as_deref() else {
        return false;
    };
    item.id == Some("mozilla.firefox")
        && item.source == "registry64"
        && item.scope == "machine"
        && item.publisher.as_deref() == Some("Mozilla")
        && item.name == "Mozilla Firefox (x64 en-US)"
        && numeric(version).is_some()
        && item.identity == format!("Mozilla Firefox {version} (x64 en-US)")
        && version == binary_version
}

#[cfg(windows)]
fn compatible(item: &Instance, a: &crate::installer::Artifact) -> Option<bool> {
    windows_compatible(item, a, false)
}

#[cfg(windows)]
fn checked_executable(
    path: &Path,
    receipt: Option<&crate::installer::Artifact>,
) -> Option<std::fs::File> {
    use std::os::windows::fs::OpenOptionsExt;
    let mut options = std::fs::File::options();
    options.read(true);
    if receipt.is_some() {
        // Deny writes and deletion during the signature, resource and architecture checks.
        options.share_mode(1);
    }
    let file = options.open(path).ok()?;
    if let Some(artifact) = receipt {
        crate::download::publisher::installed_executable(artifact, path).ok()?;
    }
    Some(file)
}

#[cfg(windows)]
fn windows_compatible(
    item: &Instance,
    a: &crate::installer::Artifact,
    after_install: bool,
) -> Option<bool> {
    let receipt = after_install.then_some(a);
    if a.platform != "windows" || a.architecture != "x64" {
        return None;
    }
    if a.id == "microsoft.visualstudiocode" {
        return Some(
            a.format == "exe"
                && code_user_status(item, &a.architecture, || installed_code(item, a))
                    == "verify_only",
        );
    }
    let (subdir, exe) = match a.id.as_str() {
        "mozilla.firefox" => ("Mozilla Firefox", "firefox.exe"),
        "videolan.vlc" => (r"VideoLAN\VLC", "vlc.exe"),
        _ => return None,
    };
    let root = std::path::PathBuf::from(std::env::var_os("ProgramFiles")?);
    let expected = root.join(subdir);
    let location = Path::new(item.location.as_deref()?);
    if !location
        .to_str()?
        .trim_end_matches(['\\', '/'])
        .eq_ignore_ascii_case(expected.to_str()?)
    {
        return None;
    }
    let binary = expected.join(exe);
    if !binary.symlink_metadata().ok()?.is_file()
        || binary.canonicalize().ok()?.parent()? != expected.canonicalize().ok()?
        || !expected
            .canonicalize()
            .ok()?
            .starts_with(root.canonicalize().ok()?)
    {
        return None;
    }
    let file = checked_executable(&binary, receipt)?;
    if a.id == "mozilla.firefox" {
        let version = crate::runtime::windows_version::resource(&binary, "Firefox", "firefox.exe")?;
        if !firefox_registration_matches(item, &version) {
            return None;
        }
    }
    x64_executable(file)
}

#[cfg(target_os = "macos")]
fn compatible(item: &Instance, a: &crate::installer::Artifact) -> Option<bool> {
    let code;
    let (app, exe) = match a.id.as_str() {
        "microsoft.visualstudiocode" if item.scope == "user" => {
            code =
                Path::new(&std::env::var_os("HOME")?).join("Applications/Visual Studio Code.app");
            (code.to_str()?, "Code")
        }
        "mozilla.firefox" => ("/Applications/Firefox.app", "firefox"),
        "videolan.vlc" => ("/Applications/VLC.app", "VLC"),
        _ => return None,
    };
    if a.platform != "macos" || item.source != "Info.plist" || item.location.as_deref() != Some(app)
    {
        return None;
    }
    let binary = Path::new(app).join("Contents/MacOS").join(exe);
    if binary.canonicalize().ok()? != binary || !binary.is_file() {
        return None;
    }
    let arch = match a.architecture.as_str() {
        "arm64" => "arm64",
        "x64" => "x86_64",
        _ => return None,
    };
    mac_arch(&binary, arch)
}
#[cfg(target_os = "macos")]
fn mac_arch(binary: &Path, arch: &str) -> Option<bool> {
    let output = crate::query::run(
        std::process::Command::new("/usr/bin/lipo")
            .arg("-archs")
            .arg(binary),
        std::time::Duration::from_secs(10),
        4096,
    )
    .ok()?;
    let names = std::str::from_utf8(&output.stdout).ok()?;
    if !output.status.success() || names.trim().is_empty() {
        return None;
    }
    Some(names.split_whitespace().any(|n| n == arch))
}

#[cfg(not(any(windows, target_os = "macos")))]
fn compatible(_: &Instance, _: &crate::installer::Artifact) -> Option<bool> {
    None
}

fn status(
    target: &plan::Selection,
    instances: &[&Instance],
    policy: &Policy,
    active: Option<&BTreeSet<&str>>,
) -> &'static str {
    if target.status == "blocked_affected" {
        return "blocked_affected";
    }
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
    if target.id == "google.chrome" && item.staged_version.is_some() {
        return "update_staged";
    }
    if target.status == "missing_installer_metadata" {
        return "missing_installer_metadata";
    }
    if target
        .artifact
        .as_ref()
        .and_then(crate::download::unsigned_image)
        .is_some()
    {
        return "unsigned_image";
    }
    if active.is_some_and(|apps| apps.contains(target.id.as_str())) {
        return "running";
    }
    if target.id == "microsoft.visualstudiocode" {
        #[cfg(all(target_os = "macos", feature = "code-pilot"))]
        if let Some(a) = target
            .artifact
            .as_ref()
            .filter(|a| a.platform == "macos" && a.format == "zip")
        {
            if active.is_none() {
                return "running_state_unknown";
            }
            if item.scope != "user" {
                return "scope_mismatch";
            }
            if item.staged_version.is_some() {
                return "update_staged";
            }
            return match compatible(item, a) {
                Some(true) => "preview_only",
                Some(false) => "architecture_mismatch",
                None => "architecture_unverified",
            };
        }
        #[cfg(windows)]
        if let Some(a) = target
            .artifact
            .as_ref()
            .filter(|a| a.platform == "windows" && a.format == "exe")
        {
            if active.is_none() {
                return "running_state_unknown";
            }
            return code_user_status(item, &a.architecture, || installed_code(item, a));
        }
        return "unsupported_installer";
    }
    let Some(a) = &target.artifact else {
        return "unsupported_installer";
    };
    if active.is_none() {
        return "running_state_unknown";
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
    match compatible(item, a) {
        Some(true) => "preview_only",
        Some(false) => "architecture_mismatch",
        None => "architecture_unverified",
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InstallState {
    BlockedAffected,
    PendingVerification,
    UnsignedImage,
    NoCopyDetected,
    ExistingCopy,
    MultipleCopies,
    PossibleConflict,
    StoreManaged,
    ManagerRecord(crate::managers::Manager),
    ManagerConflict,
    ManagerUnavailable,
    IncompleteScan,
    Running,
    UnknownProcessState,
    InstallerRegistration,
    InstallerStateUnknown,
    DestinationOccupied,
    DestinationUnknown,
    Excluded,
    Unsupported,
    AlreadyCurrent,
    NewerInstalled,
    ReviewRequired,
}
impl InstallState {
    pub fn message(self) -> &'static str {
        match self {
            Self::BlockedAffected => "This release matches a published affected range.",
            Self::PendingVerification => {
                "A previous install is awaiting verification. Run a complete scan before trying again."
            }
            Self::UnsignedImage => crate::download::UNSIGNED_IMAGE,
            Self::NoCopyDetected => "No existing copy detected in the checked locations.",
            Self::ExistingCopy => {
                "An existing installation would be replaced. Review it under Updates."
            }
            Self::MultipleCopies => {
                "Multiple installations found. Choose the right copy in the original installer."
            }
            Self::PossibleConflict => {
                "A similar app is present. Check its edition and installation source first."
            }
            Self::ManagerRecord(crate::managers::Manager::Homebrew) => {
                "A Homebrew record may belong to this app. Check Homebrew before installing another copy."
            }
            Self::ManagerRecord(crate::managers::Manager::WinGet) => {
                "A WinGet package folder may belong to this app. Check the original installation first."
            }
            Self::ManagerRecord(crate::managers::Manager::Chocolatey) => {
                "A Chocolatey record may belong to this app. Check the original installation first."
            }
            Self::ManagerConflict => {
                "Several package managers have records for this app. Check how it was installed."
            }
            Self::ManagerUnavailable => {
                "Some package records could not be checked. Review the installation source."
            }
            Self::StoreManaged => {
                "A matching Store entry was found. Check Microsoft Store before installing another copy."
            }
            Self::IncompleteScan => {
                "Some installations could not be read. A new installation cannot be confirmed."
            }
            Self::Running => "The app is open. Close it before making changes.",
            Self::UnknownProcessState => "Could not check whether the app is running.",
            Self::InstallerRegistration => {
                "Windows Installer has a related registration. Check existing installations before adding a copy."
            }
            Self::InstallerStateUnknown => {
                "Windows Installer could not confirm the registration state."
            }
            Self::DestinationOccupied => {
                "The expected install folder already exists. Check its contents first."
            }
            Self::DestinationUnknown => "The expected install location could not be checked.",
            Self::Excluded => "This version is excluded in Settings.",
            Self::Unsupported => "PatchHandler cannot install this package.",
            Self::AlreadyCurrent => "This version is already installed.",
            Self::NewerInstalled => "A newer version is installed. Keep the newer version.",
            Self::ReviewRequired => {
                "An existing copy needs manual review. Use its original update source."
            }
        }
    }
}
#[derive(Serialize)]
pub struct InstallPreview {
    pub(crate) plan: plan::Plan,
    pub(crate) states: Vec<InstallState>,
    review_id: Option<String>,
}

impl InstallPreview {
    pub fn demo(plan: plan::Plan) -> Self {
        Self {
            plan,
            states: vec![],
            review_id: None,
        }
    }
    pub fn installation_warnings(&self) -> String {
        let mut text = String::new();
        for (item, state) in self.plan.items().iter().zip(&self.states) {
            if *state == InstallState::NoCopyDetected {
                continue;
            }
            if text.is_empty() {
                text.push_str("\n\nInstallation warnings from review");
            }
            text.push_str(&format!(
                "\n{} {}  /  {}",
                item.name,
                item.version,
                state.message()
            ));
        }
        text
    }
    /// Only the signed plan and classified decisions leave the local profile.
    pub fn preview_json(&self) -> Result<serde_json::Value> {
        if self.review_id.is_none() || self.plan.items().len() != self.states.len() {
            return Err("incomplete local installation review".into());
        }
        let guidance = self
            .plan
            .items()
            .iter()
            .zip(&self.states)
            .map(|(item, state)| {
                serde_json::json!({
                    "id":item.id,"state":state,"message":state.message()
                })
            })
            .collect::<Vec<_>>();
        Ok(
            serde_json::json!({"action":"install","preview_only":true,"plan":self.plan,"decisions":guidance,"fingerprint":self.plan.fingerprint()?}),
        )
    }
    pub fn into_parts(self) -> (plan::Plan, Vec<InstallState>) {
        (self.plan, self.states)
    }
    pub fn review_id(&self) -> Option<&str> {
        self.review_id.as_deref()
    }
    /// Read-only final check. This cannot launch an installer or grant download consent.
    pub fn recheck(self, cache: &Path, reviewed: &str) -> Result<()> {
        if self.review_id() != Some(reviewed) {
            return Err("local review changed".into());
        }
        let _guard = crate::schedule::guard(cache)?;
        self.recheck_locked(cache, reviewed)
    }
    pub(crate) fn recheck_locked(&self, cache: &Path, reviewed: &str) -> Result<()> {
        let inv = inventory::scan()?;
        let fresh = local_review(self.plan.clone(), cache, &inv)?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs();
        fresh.validate(cache, reviewed, now)
    }
    fn validate(self, cache: &Path, reviewed: &str, now: u64) -> Result<()> {
        if self.review_id() != Some(reviewed)
            || self.states.len() != self.plan.items().len()
            || !self
                .states
                .iter()
                .all(|s| matches!(s, InstallState::NoCopyDetected | InstallState::ExistingCopy))
        {
            return Err("installation target unavailable or changed, review again".into());
        }
        let key = self.plan.fingerprint()?;
        self.plan.confirm(&key, now)?.ensure_current(cache)
    }
}

fn bind_review(
    plan: plan::Plan,
    mut states: Vec<InstallState>,
    inv: &inventory::Inventory,
    limits: crate::download::Limits,
    cache: &Path,
) -> Result<InstallPreview> {
    if plan.items().len() != states.len() {
        return Err("Mismatched installation decisions".into());
    }
    // A second approval must not outlive another handoff for a selected
    // product, even if the installer exited before inventory changed.
    let history = results::history(cache)?;
    let mut previous = Vec::new();
    for (item, state) in plan.items().iter().zip(&mut states) {
        let last = history.iter().rev().find(|r| r.artifact.id == item.id);
        if matches!(
            state,
            InstallState::NoCopyDetected | InstallState::ExistingCopy
        ) && last.is_some_and(|r| r.state == results::State::Pending)
        {
            *state = InstallState::PendingVerification;
        }
        previous.push(last);
    }
    let selected: Vec<_> = inv
        .instances
        .iter()
        .filter(|i| plan.items().iter().any(|t| i.id == Some(&t.id)))
        .collect();
    let roots: Vec<_> = match std::env::consts::OS {
        "windows" => vec!["ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"],
        "macos" => vec!["HOME"],
        _ => vec![],
    }
    .into_iter()
    .map(|k| std::env::var_os(k).map(|s| s.as_encoded_bytes().to_vec()))
    .collect();
    let bytes = serde_json::to_vec(&(
        "local-install-v2",
        &plan,
        &states,
        selected,
        roots,
        limits,
        previous,
    ))?;
    let digest = ring::digest::digest(&ring::digest::SHA256, &bytes);
    let review_id = Some(digest.as_ref().iter().map(|b| format!("{b:02x}")).collect());
    Ok(InstallPreview {
        plan,
        states,
        review_id,
    })
}

type Clear = std::result::Result<(), InstallState>;
#[cfg(any(windows, target_os = "macos", test))]
fn vacant(root: &Path, relative: &Path) -> Clear {
    use InstallState::*;
    let plain_dir = |meta: &std::fs::Metadata| {
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            if meta.file_attributes() & 0x400 != 0 {
                return false;
            }
        }
        meta.is_dir()
    };
    if !root.is_absolute()
        || !root.symlink_metadata().is_ok_and(|m| plain_dir(&m))
        || relative.as_os_str().is_empty()
        || relative
            .components()
            .any(|part| !matches!(part, std::path::Component::Normal(_)))
    {
        return Err(DestinationUnknown);
    }
    let mut path = root.to_owned();
    for part in relative.components() {
        let std::path::Component::Normal(name) = part else {
            return Err(DestinationUnknown);
        };
        path.push(name);
        match path.symlink_metadata() {
            Ok(meta) if path != root.join(relative) => {
                if !plain_dir(&meta) {
                    return Err(DestinationUnknown);
                }
            }
            Ok(_) => return Err(DestinationOccupied),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(_) => return Err(DestinationUnknown),
        }
    }
    Err(DestinationUnknown)
}
#[cfg(windows)]
fn firefox_registration() -> Clear {
    use InstallState::*;
    use windows::{
        Win32::System::ApplicationInstallationAndServicing::*,
        core::{PWSTR, w},
    };
    // SAFETY: static terminated GUIDs. MSI writes 38 characters and a terminator.
    // A single related product suffices to veto a fresh install.
    let product = unsafe { MsiQueryProductStateW(w!("{1294A4C5-9977-480F-9497-C0EA1E630130}")) };
    match product {
        INSTALLSTATE_UNKNOWN => {}
        INSTALLSTATE_DEFAULT | INSTALLSTATE_ABSENT | INSTALLSTATE_ADVERTISED => {
            return Err(InstallerRegistration);
        }
        _ => return Err(InstallerStateUnknown),
    }
    let mut guid = [0u16; 39];
    let result = unsafe {
        MsiEnumRelatedProductsW(
            w!("{3118AB4C-B433-4FBB-B9FA-8F9CA4B5C103}"),
            None,
            0,
            PWSTR(guid.as_mut_ptr()),
        )
    };
    match result {
        259 => Ok(()), // ERROR_NO_MORE_ITEMS
        0 => Err(InstallerRegistration),
        _ => Err(InstallerStateUnknown),
    }
}
#[cfg(windows)]
fn destination(id: &str) -> Clear {
    let folder = match id {
        "mozilla.firefox" => {
            firefox_registration()?;
            "Mozilla Firefox"
        }
        "videolan.vlc" => r"VideoLAN\VLC",
        _ => return Err(InstallState::DestinationUnknown),
    };
    for key in ["ProgramFiles", "ProgramFiles(x86)"] {
        let root = std::env::var_os(key).ok_or(InstallState::DestinationUnknown)?;
        vacant(Path::new(&root), Path::new(folder))?;
    }
    Ok(())
}
#[cfg(target_os = "macos")]
fn destination(id: &str) -> Clear {
    let app = match id {
        "mozilla.firefox" => "Firefox.app",
        "videolan.vlc" => "VLC.app",
        "microsoft.visualstudiocode" => "Visual Studio Code.app",
        _ => return Err(InstallState::DestinationUnknown),
    };
    let home = std::env::var_os("HOME").ok_or(InstallState::DestinationUnknown)?;
    vacant(Path::new("/Applications"), Path::new(app))?;
    vacant(Path::new(&home), &Path::new("Applications").join(app))
}
#[cfg(not(any(windows, target_os = "macos")))]
fn destination(_: &str) -> Clear {
    Err(InstallState::DestinationUnknown)
}
// The ChatGPT desktop manifest uses a Codex MSIX family. Display names
// can change independently. The separate Codex CLI ID is not an alias.
#[cfg(any(windows, test))]
fn chatgpt_copy(item: &Instance) -> bool {
    let full = item.identity.to_ascii_lowercase();
    (item.source == "msix-store"
        && full.starts_with("openai.codex_")
        && full.ends_with("_2p2nqsd0c76g0"))
        || item.name.eq_ignore_ascii_case("ChatGPT")
}

#[cfg(any(windows, test))]
#[derive(Debug)]
pub(crate) enum ProcessBlock {
    Open,
    Unknown,
}
#[cfg(any(windows, test))]
impl std::fmt::Display for ProcessBlock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Open => {
                "Skipped while open. Save your work and close the app before reviewing again."
            }
            Self::Unknown => "Unable to check running apps. Try again.",
        })
    }
}
#[cfg(any(windows, test))]
impl std::error::Error for ProcessBlock {}

// A process or inventory hint can veto a fresh handoff, never authorize it.
#[cfg(any(windows, test))]
fn manager_checks(
    cache: &Path,
    package: &str,
    version: &str,
    inventory: impl FnOnce() -> std::io::Result<inventory::Inventory>,
    running: impl FnOnce() -> Option<BTreeSet<&'static str>>,
) -> Result<()> {
    let policy = Policy::load(cache)?;
    if policy.excluded(&crate::exclusions::listing_id("windows", package), version) {
        return Err("Skipped by your update settings.".into());
    }
    let id = if let Some((id, _, _, title)) = crate::known_products().find(|p| p.1 == package) {
        let inv = inventory()?;
        if inv.unreadable != 0 {
            return Err("Local scan incomplete. Check Installed before trying again.".into());
        }
        if inv.instances.iter().any(|item| item.id == Some(id))
            || conflicting_copy(id, title, &inv).is_some()
        {
            return Err("Possible existing copy. Check Installed before trying again.".into());
        }
        id
    } else if let Some(family) = manager_image_key(package) {
        if package == "OpenAI.ChatGPT" {
            let inv = inventory()?;
            if inv.unreadable != 0 {
                return Err("Local scan incomplete. Check Installed before trying again.".into());
            }
            if inv.instances.iter().any(chatgpt_copy) {
                return Err("A ChatGPT or Codex desktop copy may already be installed. Check Installed before trying again.".into());
            }
        }
        // A launcher or shared tool may serve several installed branches.
        // An image name can veto a handoff, never establish an installation.
        family
    } else {
        return Ok(());
    };
    let active = running().ok_or(ProcessBlock::Unknown)?;
    if active.contains(id) {
        return Err(ProcessBlock::Open.into());
    }
    Ok(())
}

#[cfg(any(windows, test))]
fn fresh_source(package: &str, evidence: &crate::managers::Evidence) -> Result<()> {
    if let Some((id, _, _, _)) = crate::known_products().find(|p| p.1 == package)
        && let Some(reason) = manager_warning(evidence, id)
    {
        return Err(reason.message().into());
    }
    if let Some(manager) = evidence.windows_conflict(package) {
        return Err(InstallState::ManagerRecord(manager).message().into());
    }
    if evidence.unreadable != 0 {
        return Err(InstallState::ManagerUnavailable.message().into());
    }
    Ok(())
}

#[cfg(windows)]
pub(crate) fn check_manager_install(cache: &Path, package: &str, version: &str) -> Result<()> {
    fresh_source(package, &crate::managers::scan())?;
    manager_checks(cache, package, version, inventory::scan, processes)
}

fn conflicting_copy(id: &str, title: &str, inv: &inventory::Inventory) -> Option<InstallState> {
    use InstallState::*;
    let mut conflict = None;
    for item in &inv.instances {
        if item.id == Some(id) {
            continue;
        }
        // Similar names can veto a proposed new copy, never prove an identity.
        let name = item.name.to_ascii_lowercase();
        let similar = match id {
            "microsoft.visualstudiocode" => {
                name.contains("visual studio code")
                    || item
                        .identity
                        .to_ascii_lowercase()
                        .starts_with("com.microsoft.vscode")
            }
            "mozilla.firefox" => {
                name.contains("firefox") || item.identity.to_ascii_lowercase().contains("firefox")
            }
            "videolan.vlc" => {
                name.contains("vlc") || item.identity.to_ascii_lowercase().contains("vlc")
            }
            _ => item.name.eq_ignore_ascii_case(title),
        };
        if similar {
            if item.source == "msix-store" {
                return Some(StoreManaged);
            }
            conflict = Some(PossibleConflict);
        }
    }
    conflict
}
fn update_guard(
    t: &plan::Selection,
    inv: &inventory::Inventory,
    initial: &'static str,
) -> &'static str {
    if !matches!(
        initial,
        "preview_only" | "verify_only" | "unsupported_installer"
    ) {
        return initial;
    }
    match conflicting_copy(&t.id, &t.name, inv) {
        Some(InstallState::StoreManaged) => "store_conflict",
        Some(_) => "possible_conflict",
        None if inv.unreadable != 0 => "incomplete_scan",
        None => initial,
    }
}
fn classify_install(
    t: &plan::Selection,
    inv: &inventory::Inventory,
    policy: &Policy,
    active: Option<&BTreeSet<&str>>,
    clear: impl FnOnce(&str) -> Clear,
) -> InstallState {
    use InstallState::*;
    if t.status == "blocked_affected" {
        return BlockedAffected;
    }
    if inv.unreadable != 0 {
        return IncompleteScan;
    }
    if let Some(conflict) = conflicting_copy(&t.id, &t.name, inv) {
        return conflict;
    }
    let exact: Vec<_> = inv
        .instances
        .iter()
        .filter(|i| i.id == Some(t.id.as_str()))
        .collect();
    if !exact.is_empty() {
        return match status(t, &exact, policy, active) {
            "multiple_installations" => MultipleCopies,
            "unsigned_image" => UnsignedImage,
            "current" => AlreadyCurrent,
            "ahead_of_catalog" => NewerInstalled,
            "running" => Running,
            "running_state_unknown" => UnknownProcessState,
            "update_excluded" => Excluded,
            #[cfg(all(windows, target_arch = "x86_64", feature = "code-pilot"))]
            "verify_only" if t.id == "microsoft.visualstudiocode" => ExistingCopy,
            "preview_only"
                if t.artifact
                    .as_ref()
                    .is_some_and(|a| crate::download::publisher::expected(a).is_ok()) =>
            {
                ExistingCopy
            }
            "preview_only" => Unsupported,
            _ => ReviewRequired,
        };
    }
    if policy.excluded(&t.id, &t.version) {
        return Excluded;
    }
    let Some(artifact) = &t.artifact else {
        return Unsupported;
    };
    if crate::download::unsigned_image(artifact).is_some() {
        return UnsignedImage;
    }
    let Some(active) = active else {
        return UnknownProcessState;
    };
    if active.contains(t.id.as_str()) {
        return Running;
    }
    match clear(&t.id) {
        Err(reason) => reason,
        Ok(()) if crate::download::publisher::expected(artifact).is_err() => Unsupported,
        Ok(()) => NoCopyDetected,
    }
}
#[cfg(all(
    target_os = "macos",
    any(feature = "firefox-pilot", feature = "code-pilot")
))]
pub(crate) fn restore_checks(
    cache: &Path,
    id: &str,
    scope: &str,
    location: &Path,
    installed: &str,
    target: &str,
) -> Result<()> {
    let title = crate::known_products()
        .find(|p| p.0 == id)
        .ok_or("Unknown recovery product")?
        .3;
    let inv = inventory::scan()?;
    let mut exact = inv.instances.iter().filter(|i| i.id == Some(id));
    let app = exact.next().ok_or("no matching installation")?;
    if inv.unreadable != 0
        || exact.next().is_some()
        || app.scope != scope
        || app.staged_version.is_some()
        || app.source != "Info.plist"
        || app.location.as_deref().map(Path::new) != Some(location)
        || app.version.as_deref() != Some(installed)
        || conflicting_copy(id, title, &inv).is_some()
        || manager_warning(&crate::managers::scan(), id).is_some()
    {
        return Err("cannot confirm a single unmanaged installation".into());
    }
    if Policy::load(cache)?.excluded(id, target) {
        return Err("recovery version is excluded".into());
    }
    if processes().is_none_or(|active| active.contains(id)) {
        return Err("cannot confirm the app is closed".into());
    }
    Ok(())
}
fn manager_warning(evidence: &crate::managers::Evidence, id: &str) -> Option<InstallState> {
    match evidence.sources(id).as_slice() {
        [one] => Some(InstallState::ManagerRecord(*one)),
        [] if evidence.unreadable != 0 => Some(InstallState::ManagerUnavailable),
        [] => None,
        _ => Some(InstallState::ManagerConflict),
    }
}
fn review_source(
    evidence: &crate::managers::Evidence,
    id: &str,
    initial: InstallState,
) -> InstallState {
    match initial {
        InstallState::NoCopyDetected
        | InstallState::ExistingCopy
        | InstallState::ReviewRequired
        | InstallState::Unsupported => manager_warning(evidence, id).unwrap_or(initial),
        _ => initial,
    }
}
pub fn install_preview(folder: &Path, cache: &Path, ids: &[String]) -> Result<InstallPreview> {
    let _activity = crate::schedule::guard(cache)?;
    let arch = match std::env::consts::ARCH {
        "x86_64" => "x64",
        "aarch64" => "arm64",
        _ => return Err("unsupported architecture".into()),
    };
    let inv = inventory::scan()?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    let plan = plan::preview(folder, cache, std::env::consts::OS, arch, ids, now)?;
    local_review(plan, cache, &inv)
}
#[cfg(all(
    any(target_os = "macos", all(windows, target_arch = "x86_64")),
    feature = "code-pilot"
))]
pub(crate) fn code_update_review(folder: &Path, cache: &Path) -> Result<(InstallPreview, String)> {
    let _activity = crate::schedule::guard(cache)?;
    let inv = inventory::scan()?;
    let id = "microsoft.visualstudiocode";
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    let arch = match std::env::consts::ARCH {
        "x86_64" => "x64",
        "aarch64" => "arm64",
        _ => return Err("unsupported architecture".into()),
    };
    let plan = plan::preview(
        folder,
        cache,
        std::env::consts::OS,
        arch,
        &[id.to_string()],
        now,
    )?;
    let review = local_review(plan, cache, &inv)?;
    if review.states != [InstallState::ExistingCopy] {
        return Err(review
            .states
            .first()
            .map(|s| s.message())
            .unwrap_or("No eligible installation")
            .into());
    }
    let version = inv
        .instances
        .iter()
        .find(|i| i.id == Some(id))
        .and_then(|i| i.version.clone())
        .ok_or("Missing installed version")?;
    Ok((review, version))
}
fn local_review(
    plan: plan::Plan,
    cache: &Path,
    inv: &inventory::Inventory,
) -> Result<InstallPreview> {
    let managers = crate::managers::scan();
    let active = processes();
    let policy = Policy::load(cache)?;
    let states = plan
        .items()
        .iter()
        .map(|t| {
            review_source(
                &managers,
                &t.id,
                classify_install(t, inv, &policy, active.as_ref(), destination),
            )
        })
        .collect();
    bind_review(
        plan,
        states,
        inv,
        crate::preferences::Preferences::load(cache)?.limits(),
        cache,
    )
}
fn review_ids(
    inv: &inventory::Inventory,
    requested: &[String],
    mut available: impl FnMut(&str) -> bool,
) -> (Vec<String>, Vec<String>) {
    if !requested.is_empty() {
        return (requested.to_vec(), vec![]);
    }
    inv.instances
        .iter()
        .filter_map(|i| i.id)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .map(String::from)
        .partition(|id| available(id))
}

pub fn prepare(folder: &Path, cache: &Path, requested: &[String]) -> Result<Review> {
    let _activity = crate::schedule::guard(cache)?;
    let inv = inventory::scan()?;
    let managers = crate::managers::scan();
    let arch = match std::env::consts::ARCH {
        "x86_64" => "x64",
        "aarch64" => "arm64",
        _ => return Err("unsupported architecture".into()),
    };
    let policy = Policy::load(cache)?;
    let active = processes();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    let (ids, unavailable) = review_ids(&inv, requested, |id| {
        crate::publication::lookup(folder, cache, std::env::consts::OS, id, now).is_ok()
    });
    let targets = if ids.is_empty() {
        None
    } else {
        Some(plan::update_preview(
            folder,
            cache,
            std::env::consts::OS,
            arch,
            &ids,
            now,
        ).map_err(|error|->Box<dyn std::error::Error>{
            if error.downcast_ref::<std::io::Error>().is_some_and(|e|e.kind()==std::io::ErrorKind::NotFound){
                "A required signed catalog file is missing. Refresh the catalog and check the requested apps.".into()
            }else{error}
        })?)
    };
    let mut decisions = vec![];
    if let Some(plan) = &targets {
        let history = results::history(cache).ok();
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
            let mut decision = Decision {
                id: t.id.clone(),
                installed: item
                    .and_then(|i| i.version.as_ref())
                    .filter(|v| numeric(v).is_some())
                    .cloned(),
                staged_version: item.and_then(|i| i.staged_version.clone()),
                scope: item.map(|i| i.scope),
                source: item.map(|i| i.source),
                status: match update_guard(t, &inv, status(t, &matches, &policy, active.as_ref())) {
                    "preview_only" | "verify_only" | "unsupported_installer"
                        if manager_warning(&managers, &t.id).is_some() =>
                    {
                        "review_install_source"
                    }
                    other => other,
                },
            };
            decision.check_receipts(history.as_deref());
            decisions.push(decision);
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
        unavailable,
        unreadable: inv.unreadable,
        unmapped,
        protected,
    })
}

#[cfg(target_os = "macos")]
#[test]
fn mac_live_helper_veto() -> std::io::Result<()> {
    use std::{fs, process::Command, time::Duration};
    if std::env::var_os("PH_TEST_HELPER").is_some() {
        std::thread::sleep(Duration::from_secs(10));
        return Ok(());
    }
    // Run a copy of this test binary inside a disposable bundle layout.
    // Current macOS kills copies of its own system utilities at launch.
    let temp = tempfile::tempdir()?;
    let helper = temp
        .path()
        .join("Visual Studio Code.app/Contents/Frameworks/Code Helper.app/Contents/MacOS/worker");
    fs::create_dir_all(helper.parent().unwrap())?;
    fs::copy(std::env::current_exe()?, &helper)?;
    let mut child = Command::new(&helper)
        .args(["--exact", "updates::mac_live_helper_veto"])
        .env("PH_TEST_HELPER", "1")
        .stdout(std::process::Stdio::null())
        .spawn()?;
    let mut seen = false;
    for _ in 0..25 {
        if processes().is_some_and(|set| set.contains("microsoft.visualstudiocode")) {
            seen = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(80));
    }
    let _ = child.kill();
    child.wait()?;
    assert!(
        seen,
        "macOS process listing did not identify the nested helper"
    );
    Ok(())
}

#[test]
fn mac_bundle_helpers_block_replacement() {
    let output = [
        "/Applications/Firefox.app/Contents/MacOS/plugin-container.app/Contents/MacOS/plugin-container",
        "/Users/test/Applications/Visual Studio Code.app/Contents/MacOS/Electron",
        "/Applications/Visual Studio Code.app/Contents/Frameworks/Code Helper.app/Contents/MacOS/Code Helper",
        "/Applications/GOOGLE CHROME.APP/Contents/Frameworks/Chrome Helper",
        "/Applications/VLC.app/Contents/Helpers/worker",
    ].join("\n");
    assert_eq!(
        running(&output, false).unwrap(),
        BTreeSet::from([
            "mozilla.firefox",
            "microsoft.visualstudiocode",
            "google.chrome",
            "videolan.vlc"
        ])
    );
    for unrelated in [
        "/Applications/Other.app/Contents/MacOS/Electron",
        "/Applications/Not Firefox.app/Contents/MacOS/helper",
        "/Applications/Firefox.app.old/Contents/MacOS/plugin-container",
        "/Applications/Visual Studio Code.app/ContentsOther/MacOS/worker",
        "/Applications/Visual Studio Code - Insiders.app/Contents/MacOS/Electron",
    ] {
        assert!(running(unrelated, false).unwrap().is_empty());
    }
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
    let win = running(
        r#""msedgewebview2.exe","101","Console"
"Code.exe","102","Console"
"chrome.EXE","103","Console""#,
        true,
    )
    .unwrap();
    assert_eq!(
        win,
        BTreeSet::from(["microsoft.visualstudiocode", "google.chrome"])
    );
    assert_eq!(
        running(
            "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
            false
        )
        .unwrap(),
        BTreeSet::from(["microsoft.edge"])
    );
}

#[test]
fn code_user_setup_requires_matching_copy() {
    let mut item = Instance {
        id: Some("microsoft.visualstudiocode"),
        name: "Microsoft Visual Studio Code (User)".into(),
        publisher: Some("Microsoft Corporation".into()),
        source: "registry64",
        scope: "user",
        identity: "{771FD6B0-FA20-440A-A002-3B3BAC16DC50}_is1".into(),
        version: Some("1.134.0".into()),
        location: None,
        staged_version: None,
    };
    let good = || Some(("1.134.0".into(), "x64"));
    assert_eq!(code_user_status(&item, "x64", good), "verify_only");
    assert_eq!(
        code_user_status(&item, "x64", || None),
        "local_copy_unverified"
    );
    assert_eq!(
        code_user_status(&item, "x64", || Some(("1.134.0".into(), "x86"))),
        "architecture_mismatch"
    );
    item.version = Some("1.135.0".into());
    assert_eq!(code_user_status(&item, "x64", good), "variant_unverified");
    item.identity = "unknown".into();
    assert_eq!(
        code_user_status(&item, "x64", || panic!()),
        "variant_unverified"
    );
    item.scope = "machine";
    assert_eq!(
        code_user_status(&item, "x64", || panic!()),
        "scope_mismatch"
    );
}

#[test]
fn unsigned_image_blocks_fresh_and_existing_mac_reviews() -> Result<()> {
    let cache = tempfile::tempdir()?;
    let policy = Policy::load(cache.path())?;
    let id = "mozilla.firefox";
    let mut image = crate::installer::Artifact::expected(id, "162.0.1", "macos", "arm64").unwrap();
    image.sha256 = "f992f44077efb801d011b7930d8767683281653d1b7ca8c17c0e8251c2b65835".into();
    let target = plan::Selection {
        security: None,
        id: id.into(),
        name: "Firefox".into(),
        version: image.version.clone(),
        artifact: Some(image),
        privileges: "machine",
        interaction: "interactive",
        status: "preview_only",
    };
    let active = BTreeSet::from([id]);
    let inspect = |inv: &inventory::Inventory| {
        classify_install(&target, inv, &policy, Some(&active), |_| {
            panic!("No destination probe needed")
        })
    };
    let mut inv = inventory::Inventory::default();
    assert_eq!(inspect(&inv), InstallState::UnsignedImage);
    inv.instances.push(Instance {
        staged_version: None,
        name: "Firefox".into(),
        version: Some("161.0".into()),
        scope: "machine",
        source: "Info.plist",
        id: Some(id),
        identity: "fixture".into(),
        location: None,
        publisher: None,
    });
    assert_eq!(inspect(&inv), InstallState::UnsignedImage);
    assert_eq!(
        status(&target, &[&inv.instances[0]], &policy, Some(&active)),
        "unsigned_image"
    );
    assert_eq!(
        serde_json::to_string(&inspect(&inv))?,
        r#""unsigned_image""#
    );
    assert_eq!(
        Some(inspect(&inv).message()),
        crate::download::desktop_skip_reason(&target)
    );
    inv.instances[0].version = Some(target.version.clone());
    assert_eq!(inspect(&inv), InstallState::AlreadyCurrent);
    Ok(())
}

#[test]
fn decisions_are_conservative() {
    let dir = tempfile::tempdir().unwrap();
    let mut policy = Policy::load(dir.path()).unwrap();
    let id = "mozilla.firefox";
    let mut target = plan::Selection {
        security: None,
        id: id.into(),
        name: "Firefox".into(),
        version: "162.0".into(),
        artifact: crate::installer::Artifact::expected(id, "162.0", "windows", "x64"),
        privileges: "machine",
        interaction: "interactive",
        status: "preview_only",
    };
    let mut app = Instance {
        staged_version: None,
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
    assert_eq!(
        status(&target, &[&app], &policy, active),
        "architecture_unverified"
    );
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
    assert_eq!(
        status(&target, &[&app], &policy, active),
        "architecture_unverified"
    );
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
    target.id = "google.chrome".into();
    app.id = Some("google.chrome");
    app.version = Some("160.0".into());
    let open = BTreeSet::from(["google.chrome"]);
    assert_eq!(status(&target, &[&app], &policy, Some(&open)), "running");
    app.staged_version = Some("161.0".into());
    assert_eq!(
        status(&target, &[&app], &policy, Some(&open)),
        "update_staged"
    );
    let inv = inventory::Inventory {
        instances: vec![app],
        unreadable: 0,
    };
    let (ids, missing) = review_ids(&inv, &[], |_| false);
    assert!(ids.is_empty());
    assert_eq!(missing, ["google.chrome"]);
    let (ids, skipped) = review_ids(&inv, &missing, |_| {
        panic!("explicit requests must remain strict")
    });
    assert_eq!(ids, missing);
    assert!(skipped.is_empty());
}

#[test]
fn pe_architecture() {
    let mut bytes = [0u8; 90];
    bytes[..2].copy_from_slice(b"MZ");
    bytes[60] = 64;
    bytes[64..70].copy_from_slice(b"PE\0\0\x64\x86");
    bytes[84] = 2;
    bytes[86] = 2;
    bytes[88..].copy_from_slice(&[11, 2]);
    let inspect = |data: &[u8]| x64_executable(std::io::Cursor::new(data));
    assert_eq!(inspect(&bytes), Some(true));
    assert_eq!(inspect(&bytes[..89]), None);
    bytes[68..70].copy_from_slice(&[0x4c, 1]);
    bytes[89] = 1;
    assert_eq!(inspect(&bytes), Some(false));
    bytes[87] = 0x20;
    assert_eq!(inspect(&bytes), None);
    bytes[63] = 255;
    assert_eq!(inspect(&bytes), None);
}
#[cfg(all(windows, target_arch = "x86_64"))]
#[test]
fn native_test_executable() {
    assert_eq!(
        x64_executable(std::fs::File::open(std::env::current_exe().unwrap()).unwrap()),
        Some(true)
    );
}

#[cfg(target_os = "macos")]
#[test]
fn native_mach_architecture() {
    let binary = std::env::current_exe().unwrap();
    let arch = if cfg!(target_arch = "aarch64") {
        "arm64"
    } else {
        "x86_64"
    };
    assert_eq!(mac_arch(&binary, arch), Some(true));
    assert_eq!(mac_arch(&binary, "unsupported"), Some(false));
    assert_eq!(mac_arch(Path::new("Cargo.toml"), arch), None);
}

#[test]
fn installation_preflight_never_promotes_ambiguous_copies() {
    use InstallState::*;
    let dir = tempfile::tempdir().unwrap();
    let policy = Policy::load(dir.path()).unwrap();
    let id = "mozilla.firefox";
    let target = plan::Selection {
        security: None,
        id: id.into(),
        name: "Firefox".into(),
        version: "162.0".into(),
        artifact: crate::installer::Artifact::expected(id, "162.0", "windows", "x64"),
        privileges: "machine",
        interaction: "interactive",
        status: "preview_only",
    };
    let mut inv = inventory::Inventory::default();
    let stopped = BTreeSet::new();
    let active = Some(&stopped);
    let inspect =
        |inv: &inventory::Inventory| classify_install(&target, inv, &policy, active, |_| Ok(()));
    assert_eq!(
        classify_install(&target, &inv, &policy, None, |_| Err(DestinationUnknown)),
        UnknownProcessState
    );
    assert_eq!(
        classify_install(
            &target,
            &inv,
            &policy,
            Some(&BTreeSet::from([id])),
            |_| panic!()
        ),
        Running
    );
    assert_eq!(
        classify_install(&target, &inv, &policy, active, |_| Err(DestinationUnknown)),
        DestinationUnknown
    );
    assert_eq!(
        classify_install(&target, &inv, &policy, active, |_| Err(DestinationOccupied)),
        DestinationOccupied
    );
    inv.unreadable = 1;
    assert_eq!(inspect(&inv), IncompleteScan);
    inv.unreadable = 0;
    let item = || Instance {
        staged_version: None,
        name: "Firefox".into(),
        publisher: None,
        version: Some("162.0".into()),
        id: Some(id),
        scope: "machine",
        source: "registry64",
        identity: "fixture".into(),
        location: None,
    };
    inv.instances.push(item());
    assert_eq!(inspect(&inv), AlreadyCurrent);
    inv.instances[0].version = Some("163.0".into());
    assert_eq!(inspect(&inv), NewerInstalled);
    inv.instances.push(item());
    assert_eq!(inspect(&inv), MultipleCopies);
    inv.instances[0].id = None;
    inv.instances[0].name = "Firefox ESR".into();
    assert_eq!(inspect(&inv), PossibleConflict);
    assert_eq!(
        update_guard(&target, &inv, "preview_only"),
        "possible_conflict"
    );
    assert_eq!(
        update_guard(&target, &inv, "update_excluded"),
        "update_excluded"
    );
    inv.instances[0].source = "msix-store";
    assert_eq!(inspect(&inv), StoreManaged);
    assert_eq!(
        update_guard(&target, &inv, "unsupported_installer"),
        "store_conflict"
    );
    inv.instances.remove(0);
    inv.unreadable = 1;
    assert_eq!(
        update_guard(&target, &inv, "preview_only"),
        "incomplete_scan"
    );
    inv.unreadable = 0;
    assert_eq!(update_guard(&target, &inv, "preview_only"), "preview_only");
}

#[test]
fn destination_conflicts() -> std::io::Result<()> {
    use InstallState::*;
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let app = Path::new("Applications/Firefox.app");
    assert_eq!(vacant(&root.join("missing"), app), Err(DestinationUnknown));
    assert_eq!(
        vacant(root, Path::new("missing/../escape")),
        Err(DestinationUnknown)
    );
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(root, root.join("link"))?;
        assert_eq!(vacant(root, Path::new("link/app")), Err(DestinationUnknown));
    }
    assert_eq!(vacant(root, app), Ok(()));
    std::fs::create_dir(root.join("Applications"))?;
    assert_eq!(vacant(root, app), Ok(()));
    std::fs::write(root.join(app), b"leftover")?;
    assert_eq!(vacant(root, app), Err(DestinationOccupied));
    assert_eq!(
        vacant(root, Path::new("../escape")),
        Err(DestinationUnknown)
    );
    assert_eq!(vacant(Path::new("relative"), app), Err(DestinationUnknown));
    Ok(())
}
#[cfg(windows)]
#[test]
fn native_registration_query() {
    assert!(matches!(
        firefox_registration(),
        Ok(()) | Err(InstallState::InstallerRegistration)
    ));
}

#[test]
fn package_evidence_can_only_restrict() {
    use crate::managers::{Evidence, Manager};
    use InstallState::*;
    let id = "mozilla.firefox";
    let mut evidence = Evidence::default();
    assert_eq!(review_source(&evidence, id, NoCopyDetected), NoCopyDetected);
    evidence.unreadable = 1;
    assert_eq!(
        review_source(&evidence, id, NoCopyDetected),
        ManagerUnavailable
    );
    evidence.matches.insert((id, Manager::WinGet));
    assert_eq!(
        review_source(&evidence, id, ExistingCopy),
        ManagerRecord(Manager::WinGet)
    );
    evidence.matches.insert((id, Manager::Chocolatey));
    assert_eq!(
        review_source(&evidence, id, NoCopyDetected),
        ManagerConflict
    );
    for state in [
        Running,
        Excluded,
        AlreadyCurrent,
        MultipleCopies,
        StoreManaged,
        NewerInstalled,
        InstallerRegistration,
    ] {
        assert_eq!(review_source(&evidence, id, state), state);
    }
}

#[test]
fn unattended_review_keeps_receipt_and_platform_constraints() -> Result<()> {
    let now = serde_json::from_str::<serde_json::Value>(include_str!(
        "../catalog/publication.json"
    ))?["issued"]
        .as_u64()
        .unwrap();
    for (os, id, reason) in [
        ("windows", "microsoft.visualstudiocode", "interactive_setup"),
        ("windows", "mozilla.firefox", "administrator_required"),
        ("macos", "mozilla.firefox", "manual_app_replacement"),
    ] {
        let tmp = tempfile::tempdir()?;
        let cache = tmp.path();
        let plan = plan::preview(Path::new("catalog"), cache, os, "x64", &[id.into()], now)?;
        let target = &plan.items()[0];
        let decision = |status| Decision {
            id: id.into(),
            installed: Some("1.0".into()),
            staged_version: None,
            source: None,
            scope: None,
            status,
        };
        let mut d = decision("preview_only");
        assert_eq!(d.unattended_blocker(Some(target)), reason);
        assert_eq!(d.unattended_blocker(None), "missing_installer_metadata");
        results::record_exit(cache, target.artifact.as_ref().unwrap(), now, Some(0))?;
        let history = results::history(cache)?;
        d.check_receipts(Some(&history));
        assert_eq!(d.next_step(), "rescan");
        assert!(!d.can_verify());
        assert_eq!(d.unattended_blocker(Some(target)), "pending_verification");
        let mut unreadable = decision("verify_only");
        unreadable.check_receipts(None);
        assert_eq!(unreadable.status, "installer_history_unavailable");
        assert!(!unreadable.can_verify());
        for status in [
            "running",
            "update_excluded",
            "multiple_installations",
            "unknown_version",
        ] {
            let mut skipped = decision(status);
            skipped.check_receipts(Some(&history));
            assert_eq!(skipped.unattended_blocker(Some(target)), status);
        }
    }
    Ok(())
}

#[test]
fn local_binding_tracks_only_selected_installer_attempts() -> Result<()> {
    use InstallState::*;
    let folder = Path::new("catalog");
    let manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(folder.join("publication.json"))?)?;
    let now = manifest["issued"].as_u64().unwrap();
    for platform in ["windows", "macos"] {
        let d = tempfile::tempdir()?;
        let dir = d.path();
        let plan_for =
            |id: &str| plan::preview(folder, dir, platform, "x64", &[id.to_owned()], now);
        let plan = plan_for("mozilla.firefox")?;
        let other = plan_for("microsoft.visualstudiocode")?;
        let target = plan.items()[0].artifact.as_ref().unwrap();
        let review = |state| {
            bind_review(
                plan.clone(),
                vec![state],
                &inventory::Inventory::default(),
                crate::download::Limits {
                    workers: 1,
                    bytes_per_second: 0,
                },
                dir,
            )
        };
        let key = review(ExistingCopy)?.review_id().unwrap().to_owned();
        results::record_exit(
            dir,
            other.items()[0].artifact.as_ref().unwrap(),
            now,
            Some(0),
        )?;
        assert_eq!(review(ExistingCopy)?.review_id(), Some(key.as_str()));
        let attempt = results::begin_attempt(dir, target)?;
        let started = review(ExistingCopy)?.review_id().unwrap().to_owned();
        assert_ne!(started, key);
        let at = results::history(dir)?.last().unwrap().started().unwrap();
        attempt.finish(at + 1, Some(1))?;
        let failed = review(ExistingCopy)?;
        assert_eq!(failed.states, [ExistingCopy]);
        assert_ne!(failed.review_id(), Some(started.as_str()));
        assert!(failed.validate(dir, &key, now + 2).is_err());
        results::record_exit(dir, target, at + 3, Some(0))?;
        for state in [NoCopyDetected, ExistingCopy] {
            let held = review(state)?;
            assert_eq!(held.states, [PendingVerification]);
            let preview = held.preview_json()?;
            assert_eq!(preview["decisions"][0]["state"], "pending_verification");
            assert!(!preview.to_string().contains("started_ns"));
            let own = held.review_id().unwrap().to_owned();
            assert!(held.validate(dir, &own, now + 4).is_err());
        }
        assert_eq!(review(Running)?.states, [Running]);
        results::reconcile(dir, &inventory::Inventory::default(), at + 5)?;
        assert_eq!(review(ExistingCopy)?.states, [ExistingCopy]);
        assert_ne!(review(ExistingCopy)?.review_id(), Some(key.as_str()));
    }
    Ok(())
}

#[test]
fn local_binding_rejects_changed_target() -> Result<()> {
    use InstallState::*;
    let folder = Path::new("catalog");
    let manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(folder.join("publication.json"))?)?;
    let now = manifest["issued"].as_u64().unwrap();
    let d = tempfile::tempdir()?;
    let dir = d.path();
    let make = |inv: &inventory::Inventory, state, workers| {
        let plan = plan::preview(
            folder,
            dir,
            "windows",
            "x64",
            &["mozilla.firefox".to_string()],
            now,
        )?;
        bind_review(
            plan,
            vec![state],
            inv,
            crate::download::Limits {
                workers,
                bytes_per_second: 0,
            },
            dir,
        )
    };
    let mut inv = inventory::Inventory::default();
    let original = make(&inv, NoCopyDetected, 1)?;
    assert!(original.installation_warnings().is_empty());
    let blocked = make(&inv, ExistingCopy, 1)?;
    assert!(
        blocked
            .installation_warnings()
            .contains(ExistingCopy.message())
    );
    let preview = blocked.preview_json()?;
    assert_eq!(preview["decisions"][0]["state"], "existing_copy");
    assert!(preview.get("review_id").is_none());
    assert!(
        InstallPreview::demo(original.plan.clone())
            .preview_json()
            .is_err()
    );
    let key = original.review_id().unwrap().to_owned();
    assert_ne!(key, original.plan.fingerprint()?);
    original.validate(dir, &key, now)?;
    assert!(
        make(&inv, NoCopyDetected, 1)?
            .validate(dir, &key, now + 600)
            .is_err()
    );
    assert!(
        make(&inv, NoCopyDetected, 2)?
            .validate(dir, &key, now)
            .is_err()
    );
    for state in [
        Running,
        Excluded,
        PossibleConflict,
        UnknownProcessState,
        ManagerConflict,
    ] {
        let blocked = make(&inv, state, 1)?;
        let own = blocked.review_id().unwrap().to_owned();
        assert_ne!(own, key);
        assert!(blocked.validate(dir, &own, now).is_err());
    }
    inv.instances.push(Instance {
        staged_version: None,
        name: "Firefox".into(),
        publisher: None,
        version: Some("150.0".into()),
        id: Some("mozilla.firefox"),
        scope: "machine",
        source: "registry64",
        identity: "private-registration".into(),
        location: Some("private-location".into()),
    });
    let existing = make(&inv, ExistingCopy, 1)?;
    assert!(!serde_json::to_string(&existing)?.contains("private-"));
    let prior = existing.review_id().unwrap().to_owned();
    inv.instances[0].location = Some("other-location".into());
    assert!(
        make(&inv, ExistingCopy, 1)?
            .validate(dir, &prior, now)
            .is_err()
    );
    std::fs::write(dir.join("checkpoint"), b"{}")?;
    assert!(existing.validate(dir, &prior, now).is_err());
    Ok(())
}

#[test]
fn firefox_registration_requires_matching_binary_version() {
    let mut item = Instance {
        id: Some("mozilla.firefox"),
        scope: "machine",
        source: "registry64",
        name: "Mozilla Firefox (x64 en-US)".into(),
        publisher: Some("Mozilla".into()),
        identity: "Mozilla Firefox 131.0 (x64 en-US)".into(),
        version: Some("131.0".into()),
        staged_version: None,
        location: None,
    };
    assert!(firefox_registration_matches(&item, "131.0"));
    for other in ["131.0esr", "131.0.1", "130.0", ""] {
        assert!(!firefox_registration_matches(&item, other));
    }
    for key in [
        "Mozilla Firefox 130.0 (x64 en-US)",
        "Mozilla Firefox 131.0 (x64 fr)",
        "Mozilla Firefox 131.0 (x86 en-US)",
        "Mozilla Firefox 131.0 ESR (x64 en-US)",
    ] {
        item.identity = key.into();
        assert!(!firefox_registration_matches(&item, "131.0"));
    }
    item.identity = "Mozilla Firefox 131.0 (x64 en-US)".into();
    item.publisher = None;
    assert!(!firefox_registration_matches(&item, "131.0"));
    item.publisher = Some("Mozilla".into());
    item.scope = "user";
    assert!(!firefox_registration_matches(&item, "131.0"));
}

#[test]
fn manager_checks_preserve_open_and_excluded_apps() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    let empty = || {
        Ok(inventory::Inventory {
            instances: vec![],
            unreadable: 0,
        })
    };
    let running_apps = || {
        running(
            r#""7zFM.exe","10","Console"
"Notepad++.exe","11","Console"
"firefox.exe","12","Console""#,
            true,
        )
    };
    for package in ["Mozilla.Firefox", "7zip.7zip", "Notepad++.Notepad++"] {
        assert!(
            manager_checks(dir, package, "1.2", empty, running_apps)
                .unwrap_err()
                .to_string()
                .contains("while open")
        );
        assert!(
            manager_checks(dir, package, "1.2", empty, running_apps)
                .unwrap_err()
                .is::<ProcessBlock>()
        );
        assert!(
            manager_checks(dir, package, "1.2", empty, || None)
                .unwrap_err()
                .is::<ProcessBlock>()
        );
        manager_checks(dir, package, "1.2", empty, || Some(BTreeSet::new()))?;
    }
    manager_checks(dir, "Demo.App", "1.2", || panic!(), || panic!())?;
    crate::exclusions::Policy::edit(
        dir,
        crate::exclusions::Rule::new("windows:Demo.App", "all", None)?,
        false,
    )?;
    assert!(manager_checks(dir, "Demo.App", "1.2", || panic!(), || panic!()).is_err());
    let package = "Mozilla.Firefox";
    let incomplete = || {
        Ok(inventory::Inventory {
            instances: vec![],
            unreadable: 1,
        })
    };
    assert!(manager_checks(dir, package, "1.2", incomplete, || panic!()).is_err());
    let conflicting = || {
        Ok(inventory::Inventory {
            instances: vec![Instance {
                name: "Firefox Portable".into(),
                id: None,
                identity: "fixture".into(),
                source: "portable-folder",
                scope: "user",
                version: None,
                staged_version: None,
                publisher: None,
                location: None,
            }],
            unreadable: 0,
        })
    };
    assert!(manager_checks(dir, package, "1.2", conflicting, || panic!()).is_err());
    Policy::edit(
        dir,
        crate::exclusions::Rule::new("mozilla.firefox", "version", Some("1.2"))?,
        false,
    )?;
    assert!(
        manager_checks(dir, package, "1.2", || panic!(), || panic!())
            .unwrap_err()
            .to_string()
            .contains("settings")
    );
    manager_checks(dir, package, "1.3", empty, || Some(BTreeSet::new()))?;
    Ok(())
}

#[test]
fn fresh_package_respects_other_manager_evidence() -> Result<()> {
    use crate::managers::{Evidence, Manager};
    let mut evidence = Evidence::default();
    fresh_source("Mozilla.Firefox", &evidence)?;
    evidence
        .matches
        .insert(("mozilla.firefox", Manager::Chocolatey));
    assert!(
        fresh_source("Mozilla.Firefox", &evidence)
            .unwrap_err()
            .to_string()
            .contains("Chocolatey")
    );
    fresh_source("Mozilla.FirefoxESR", &evidence)?;
    evidence.unreadable = 1;
    assert!(fresh_source("Other.App", &evidence).is_err());
    Ok(())
}

#[cfg(windows)]
#[test]
#[ignore = "requires a registered Microsoft-signed x64 VS Code user installation"]
fn installed_code_publisher_fixture() {
    let scan = inventory::scan().unwrap();
    let item = scan
        .instances
        .into_iter()
        .find(|i| i.id == Some("microsoft.visualstudiocode") && i.scope == "user")
        .unwrap();
    let artifact: crate::installer::Artifact = serde_json::from_str(include_str!(
        "../catalog/installers/windows/x64/microsoft.visualstudiocode.json"
    ))
    .unwrap();
    assert_eq!(compatible(&item, &artifact), Some(true));
    assert_eq!(windows_compatible(&item, &artifact, true), Some(true));
    let other: crate::installer::Artifact = serde_json::from_str(include_str!(
        "../catalog/installers/windows/x64/mozilla.firefox.json"
    ))
    .unwrap();
    assert_eq!(
        code_user_status(&item, "x64", || installed_code(&item, &other)),
        "local_copy_unverified"
    );
    // Synthetic receipt in an isolated profile for the version already on disk.
    let mut local = artifact;
    let version = item.version.as_deref().unwrap();
    local.url = local.url.replace(
        &format!("-{}.exe", local.version),
        &format!("-{version}.exe"),
    );
    local.version = version.to_string();
    let dir = tempfile::tempdir().unwrap();
    results::record_exit(dir.path(), &local, 10, Some(0)).unwrap();
    let inv = inventory::Inventory {
        instances: vec![item],
        unreadable: 0,
    };
    results::reconcile(dir.path(), &inv, 11).unwrap();
    assert_eq!(
        results::history(dir.path()).unwrap()[0].state,
        results::State::Verified
    );
}

#[cfg(windows)]
#[test]
fn installed_executable_rejects_unsigned_file() {
    let dir = tempfile::tempdir().unwrap();
    let exe = dir.path().join("firefox.exe");
    std::fs::write(&exe, b"unsigned fixture").unwrap();
    let artifact: crate::installer::Artifact = serde_json::from_str(include_str!(
        "../catalog/installers/windows/x64/mozilla.firefox.json"
    ))
    .unwrap();
    assert!(checked_executable(&exe, None).is_some());
    assert!(checked_executable(&exe, Some(&artifact)).is_none());
}

#[cfg(all(test, any(windows, target_os = "macos")))]
#[test]
fn update_verification_keeps_only_reviewed_targets() {
    let tmp = tempfile::tempdir().unwrap();
    let issued =
        serde_json::from_str::<serde_json::Value>(include_str!("../catalog/publication.json"))
            .unwrap()["issued"]
            .as_u64()
            .unwrap();
    let plan = plan::preview(
        Path::new("catalog"),
        tmp.path(),
        std::env::consts::OS,
        "x64",
        &[
            "mozilla.firefox".into(),
            "microsoft.visualstudiocode".into(),
        ],
        issued,
    )
    .unwrap();
    let review = |blocked| Review {
        action: "update",
        decisions: plan
            .items()
            .iter()
            .map(|item| Decision {
                id: item.id.clone(),
                installed: Some("1.0".into()),
                staged_version: None,
                scope: None,
                source: None,
                status: if item.id == "mozilla.firefox" {
                    blocked
                } else {
                    "verify_only"
                },
            })
            .collect(),
        targets: Some(plan.clone()),
        unavailable: vec![],
        unreadable: 0,
        unmapped: 0,
        protected: 0,
    };
    let open = review("running");
    let preview = open.preview_json().unwrap();
    assert_eq!(preview["fingerprint"], open.fingerprint().unwrap());
    assert_eq!(preview["open_apps"], serde_json::json!(["mozilla.firefox"]));
    assert_eq!(preview["retryable_skips"], preview["open_apps"]);
    assert_eq!(preview["unattended_install_supported"], false);
    assert_eq!(
        preview["next_steps"]["microsoft.visualstudiocode"]["action"],
        "review_download"
    );
    for (state, expected) in [
        ("running", "retry_review"),
        ("running_state_unknown", "retry_review"),
        ("incomplete_scan", "retry_review"),
        ("preview_only", "review_download"),
        ("update_staged", "relaunch_and_rescan"),
        ("update_excluded", "none"),
        ("current", "none"),
        ("unsupported_installer", "check_publisher"),
        ("missing_installer_metadata", "refresh_catalog"),
        ("pending_verification", "rescan"),
        ("installer_history_unavailable", "investigate"),
        ("review_install_source", "check_source"),
        ("multiple_installations", "investigate"),
        ("blocked_affected", "investigate"),
        ("unknown_future_status", "investigate"),
    ] {
        let mut batch = review(state);
        batch.unavailable.push("google.chrome".into());
        let result = batch.preview_json().unwrap();
        let steps = &result["next_steps"];
        assert_eq!(steps["mozilla.firefox"]["action"], expected);
        assert_eq!(steps["google.chrome"]["action"], "refresh_catalog");
        assert_eq!(
            steps["mozilla.firefox"]["guidance"].is_null(),
            expected == "none"
        );
        assert_eq!(result["unattended_install_supported"], false);
    }
    for state in ["running_state_unknown", "incomplete_scan"] {
        let skipped = review(state).preview_json().unwrap();
        assert_eq!(skipped["retryable_skips"], preview["open_apps"]);
        assert_eq!(skipped["open_apps"], serde_json::json!([]));
    }
    for state in [
        "update_excluded",
        "current",
        "multiple_installations",
        "update_staged",
        "blocked_affected",
        "unsigned_image",
        "review_install_source",
        "local_copy_unverified",
    ] {
        assert!(review(state).open_apps().is_empty());
        assert!(review(state).retryable_skips().is_empty());
    }
    assert_eq!(preview["review"]["targets"]["expires"], issued + 600);
    assert!(
        preview["guidance"]
            .as_str()
            .unwrap()
            .contains("Skipped while open")
    );
    let excluded = review("update_excluded").preview_json().unwrap();
    assert_ne!(preview["fingerprint"], excluded["fingerprint"]);
    assert!(
        excluded["guidance"]
            .as_str()
            .unwrap()
            .contains("Skipped by your update settings")
    );
    let limits = crate::download::Limits {
        workers: 2,
        bytes_per_second: 0,
    };
    for status in [
        "running",
        "missing_installer_metadata",
        "pending_verification",
        "installer_history_unavailable",
        "current",
        "update_excluded",
        "local_copy_unverified",
        "review_install_source",
        "possible_conflict",
        "unknown",
    ] {
        let review = review(status);
        let skipped = review.preflight_skips();
        assert_eq!(skipped.len(), 1);
        assert_eq!(skipped[0].id, "mozilla.firefox");
        assert!(!skipped[0].reason.is_empty());
        let request = review.verification(limits).unwrap().unwrap();
        assert_eq!(request.items().len(), 1);
        assert_eq!(request.items()[0].id, "microsoft.visualstudiocode");
    }
    let mut incomplete = review("preview_only");
    incomplete.unreadable = 1;
    assert!(incomplete.verification(limits).unwrap().is_none());
    let mut mismatch = review("preview_only");
    mismatch.decisions.reverse();
    assert!(mismatch.verification(limits).is_err());
    let batch = review("preview_only")
        .verification(limits)
        .unwrap()
        .unwrap();
    if plan
        .items()
        .iter()
        .any(|item| crate::download::desktop_skip_reason(item).is_some())
    {
        assert_eq!(batch.items().len(), 1);
        assert_eq!(batch.items()[0].id, "microsoft.visualstudiocode");
        assert_eq!(batch.skipped()[0].id, "mozilla.firefox");
        assert!(batch.skipped()[0].reason.contains("outer signature"));
    } else {
        assert_eq!(batch.items().len(), 2);
    }
}

#[test]
fn manager_runtime_handoffs_skip_shared_tools() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    for other in [
        "pythont.exe",
        "python3.01.exe",
        "pythonw3w.exe",
        "python3.12-helper.exe",
        "python3.12.exe.bak",
    ] {
        assert!(!versioned_python_image(other));
    }
    for (package, exe) in [
        ("CoreyButler.NVMforWindows", "node.exe"),
        ("Volta.Volta", "node.exe"),
        ("Python.Python.3.14", "PythonW.exe"),
        ("Python.Python.3.14", "Python3.11.exe"),
        ("Python.Python.3.14", "Python3.13t.exe"),
        ("Python.Python.3.14", "PythonW3.14t.exe"),
        ("Python.Python.3.14", "Python4.0.exe"),
        ("Python.Python.3.14", "python_d.exe"),
        ("Python.Python.3.13", "py.exe"),
        ("Python.PythonInstallManager", "python.exe"),
        ("Anaconda.Anaconda3", "conda.exe"),
        ("Anaconda.Miniconda3", "python.exe"),
        ("CondaForge.Mambaforge", "mamba.exe"),
        ("PyPy.PyPy.3.11", "pypy3.exe"),
        ("Microsoft.IronPython.3", "ipy.exe"),
        ("winpython.winpython", "pythonw.exe"),
        ("OpenJS.NodeJS.LTS", "node.exe"),
        ("PHP.PHP.NTS.8.4", "php-cgi.exe"),
        ("Rustlang.Rustup", "Cargo.exe"),
        ("Microsoft.DotNet.SDK.9", "dotnet.exe"),
        ("Microsoft.DotNet.Runtime.8", "dotnet.exe"),
        ("Microsoft.DotNet.DesktopRuntime.8.x64", "dotnet.exe"),
        ("Microsoft.DotNet.AspNetCore.9", "dotnet.exe"),
        ("AdoptOpenJDK.OpenJDK.11", "javac.exe"),
        ("IBM.Semeru.11.JRE", "javaw.exe"),
        ("OpenLogic.OpenJDK.17.JDK", "java.exe"),
        ("SAP.SapMachine.17.JRE", "javaw.exe"),
        ("ojdkbuild.openjdk.11.jdk", "jshell.exe"),
    ] {
        let check = |output: &str| {
            manager_checks(
                tmp.path(),
                package,
                "1.2",
                || panic!(),
                || running(output, true),
            )
        };
        let line = format!(r#""{exe}","12","Console""#);
        assert!(
            check(&line)
                .unwrap_err()
                .to_string()
                .contains("Skipped while open"),
            "{package}"
        );
        assert!(check("unavailable").is_err());
        check(&format!(r#""other-{exe}","12","Console""#))?;
    }
    Ok(())
}

#[test]
fn manager_image_guards_match_catalog_and_exact_processes() -> Result<()> {
    let packages: Vec<(String, String, String, u64, u64)> =
        serde_json::from_str(include_str!("../winget/packages.json"))?;
    let ids: BTreeSet<_> = packages.iter().map(|p| p.0.as_str()).collect();
    let mut seen = BTreeSet::new();
    let tmp = tempfile::tempdir()?;
    for &(id, names) in MANAGER_IMAGES {
        assert!(
            ids.contains(id) && seen.insert(id) && !names.is_empty(),
            "{id}"
        );
        let check = |output: &str| {
            manager_checks(
                tmp.path(),
                id,
                "1.2",
                || Ok(inventory::Inventory::default()),
                || running(output, true),
            )
        };
        assert!(check("unavailable").is_err());
        for name in names {
            let row = format!(r#""{}","123","Console""#, name.to_uppercase());
            assert!(
                check(&row).unwrap_err().to_string().contains("while open"),
                "{id}"
            );
            check(&format!(r#""other-{name}","123","Console""#))?;
            assert!(!running(name, false).unwrap().contains(id));
        }
    }
    assert!(manager_image_key("Spotify.Spotify.Beta").is_none());
    for &(id, _) in crate::managers::WINDOWS_UPDATES {
        assert_eq!(manager_image_key(id), Some(id));
    }
    for package in [
        "ZedIndustries.Zed",
        "OpenAI.ChatGPT",
        "TheDocumentFoundation.LibreOffice",
    ] {
        assert!(seen.contains(package));
    }
    Ok(())
}

#[cfg(windows)]
#[test]
fn native_windows_process_list_is_readable() {
    let active = processes().expect("Windows task list unavailable or malformed");
    eprintln!("Recognized {} process guard keys", active.len());
}

#[test]
fn manager_chatgpt_family_is_a_veto_only() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let check = |identity: &str, name: &str, unreadable| {
        manager_checks(
            tmp.path(),
            "OpenAI.ChatGPT",
            "1.2",
            || {
                Ok(inventory::Inventory {
                    instances: vec![Instance {
                        name: name.into(),
                        publisher: None,
                        version: None,
                        staged_version: None,
                        id: None,
                        scope: "user",
                        source: "msix-store",
                        identity: identity.into(),
                        location: None,
                    }],
                    unreadable,
                })
            },
            || Some(BTreeSet::new()),
        )
    };
    for arch in ["x64", "arm64"] {
        let full = format!("OpenAI.Codex_1.2.3.4_{arch}__2p2nqsd0c76g0");
        assert!(
            check(&full, "Renamed", 0)
                .unwrap_err()
                .to_string()
                .contains("already")
        );
    }
    assert!(check("other", "ChatGPT", 0).is_err());
    assert!(check("other", "Other", 1).is_err());
    check("OpenAI.CodexPreview_1.2.3.4_x64__2p2nqsd0c76g0", "Other", 0)?;
    check("OpenAI.Codex_1.2.3.4_x64__other", "Other", 0)?;
    assert!(manager_image_key("OpenAI.Codex").is_none());
    Ok(())
}

#[cfg(windows)]
#[test]
#[ignore = "manual check on a machine with the OpenAI.Codex desktop package"]
fn native_chatgpt_collision() -> Result<()> {
    let inv = inventory::scan()?;
    assert!(
        inv.instances
            .iter()
            .any(|item| item.identity.starts_with("OpenAI.Codex_") && chatgpt_copy(item))
    );
    let tmp = tempfile::tempdir()?;
    assert!(manager_checks(tmp.path(), "OpenAI.ChatGPT", "1.2", || Ok(inv), || panic!()).is_err());
    Ok(())
}
