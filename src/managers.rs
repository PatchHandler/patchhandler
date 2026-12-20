//! Local package directories can veto a direct install, never authorize one.
#[cfg(any(windows, target_os = "macos", test))]
use crate::known_products;
use serde::Serialize;
use std::collections::BTreeSet;
#[cfg(any(windows, target_os = "macos", test))]
use std::{io, path::Path};

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq, PartialOrd, Ord)]
pub enum Manager {
    WinGet,
    Chocolatey,
    Homebrew,
}

#[derive(Default, Serialize)]
pub struct Evidence {
    pub directories: usize,
    // Directory names are local veto evidence only. Never serialize this inventory.
    #[cfg(any(windows, test))]
    #[serde(skip)]
    windows_names: BTreeSet<(Manager, String)>,
    pub unreadable: usize,
    pub matches: BTreeSet<(&'static str, Manager)>,
}

#[cfg(any(windows, target_os = "macos", test))]
fn alias(manager: Manager, name: &str) -> Option<&'static str> {
    known_products().find_map(|(id, winget, brew, _)| {
        let matched = match manager {
            Manager::WinGet => name.split_once('_').is_some_and(|(package, source)| {
                !source.is_empty() && package.eq_ignore_ascii_case(winget)
            }),
            Manager::Homebrew => name == brew,
            Manager::Chocolatey => {
                let package = name.to_ascii_lowercase();
                let base = package.strip_suffix(".install").unwrap_or(&package);
                matches!(
                    (id, base),
                    ("mozilla.firefox", "firefox")
                        | ("videolan.vlc", "vlc")
                        | ("google.chrome", "googlechrome")
                        | ("microsoft.visualstudiocode", "vscode")
                        | ("discord.discord", "discord")
                        | ("obsproject.obsstudio", "obs-studio")
                        | ("bitwarden.bitwarden", "bitwarden")
                        | ("audacity.audacity", "audacity")
                        | ("blenderfoundation.blender", "blender")
                        | ("obsidian.obsidian", "obsidian")
                )
            }
        };
        matched.then_some(id)
    })
}

#[cfg(any(windows, target_os = "macos", test))]
impl Evidence {
    fn inspect(&mut self, root: &Path, manager: Manager) {
        if !root.is_absolute() {
            self.unreadable += 1;
            return;
        }
        match root.symlink_metadata() {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return,
            Ok(m) if m.is_dir() => {}
            _ => {
                self.unreadable += 1;
                return;
            }
        }
        let Ok(entries) = root.read_dir() else {
            self.unreadable += 1;
            return;
        };
        for (index, entry) in entries.enumerate() {
            if index >= 8192 {
                self.unreadable += 1;
                break;
            }
            let Ok(entry) = entry else {
                self.unreadable += 1;
                continue;
            };
            let Ok(kind) = entry.file_type() else {
                self.unreadable += 1;
                continue;
            };
            if kind.is_file() {
                continue;
            }
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                self.unreadable += 1;
                continue;
            };
            if kind.is_dir() {
                self.directories += 1;
            }
            #[cfg(any(windows, test))]
            if matches!(manager, Manager::WinGet | Manager::Chocolatey) {
                self.windows_names
                    .insert((manager, name.to_ascii_lowercase()));
            }
            if let Some(id) = alias(manager, name) {
                self.matches.insert((id, manager));
            }
        }
    }
}

// Only these exact WinGet IDs may enter interactive update review.
// Chocolatey directory aliases are veto evidence only, never identity proof.
#[cfg(any(windows, test))]
pub(crate) const WINDOWS_UPDATES: &[(&str, &[&str])] = &[
    ("7zip.7zip", &["7zip"]),
    ("Atlassian.Sourcetree", &["sourcetree"]),
    ("DominikReichl.KeePass", &["keepass", "keepass-2"]),
    ("Git.Git", &["git", "git.commandline"]),
    ("GitHub.cli", &["gh", "github-cli"]),
    ("Greenshot.Greenshot", &["greenshot"]),
    ("Inkscape.Inkscape", &["inkscape"]),
    ("JohnMacFarlane.Pandoc", &["pandoc"]),
    ("KDE.Krita", &["krita"]),
    ("KeePassXCTeam.KeePassXC", &["keepassxc"]),
    ("Kitware.CMake", &["cmake"]),
    ("Notepad++.Notepad++", &["notepadplusplus"]),
    ("PuTTY.PuTTY", &["putty"]),
    ("RARLab.WinRAR", &["winrar"]),
    ("ShareX.ShareX", &["sharex"]),
    ("SumatraPDF.SumatraPDF", &["sumatrapdf"]),
    (
        "TheDocumentFoundation.LibreOffice",
        &["libreoffice", "libreoffice-fresh", "libreoffice-still"],
    ),
    ("WinDirStat.WinDirStat", &["windirstat"]),
    ("WinMerge.WinMerge", &["winmerge"]),
    ("WinSCP.WinSCP", &["winscp"]),
    ("calibre.calibre", &["calibre"]),
];

impl Evidence {
    #[cfg(any(windows, test))]
    pub(crate) fn windows_conflict(&self, package: &str) -> Option<Manager> {
        // Compare the entire selected ID first. Package IDs and source suffixes can both contain underscores.
        let key = package.to_ascii_lowercase();
        self.windows_names.iter().find_map(|(manager, name)| {
            let matches = match manager {
                Manager::WinGet => {
                    // For the standard source, split from the right to preserve underscores in IDs.
                    // Other source names are ambiguous and can only trigger a manual check.
                    if let Some(id) = name.strip_suffix("_microsoft.winget.source_8wekyb3d8bbwe") {
                        id == key
                    } else {
                        name.strip_prefix(&key)
                            .and_then(|rest| rest.strip_prefix('_'))
                            .is_some_and(|source| !source.is_empty())
                    }
                }
                Manager::Chocolatey => {
                    let base = name
                        .strip_suffix(".install")
                        .or_else(|| name.strip_suffix(".portable"))
                        .unwrap_or(name);
                    WINDOWS_UPDATES.iter().any(|(id, aliases)| {
                        id.eq_ignore_ascii_case(package) && aliases.contains(&base)
                    })
                }
                Manager::Homebrew => false,
            };
            matches.then_some(*manager)
        })
    }

    pub fn sources(&self, id: &str) -> Vec<Manager> {
        self.matches
            .iter()
            .filter_map(|&(product, source)| (id == product).then_some(source))
            .collect()
    }
}

pub fn scan() -> Evidence {
    #[cfg(any(windows, target_os = "macos"))]
    let mut out = Evidence::default();
    #[cfg(not(any(windows, target_os = "macos")))]
    let out = Evidence::default();
    #[cfg(windows)]
    {
        use std::path::PathBuf;
        for (var, subdir) in [
            ("LOCALAPPDATA", "Microsoft/WinGet/Packages"),
            ("ProgramFiles", "WinGet/Packages"),
            ("ProgramFiles(x86)", "WinGet/Packages"),
        ] {
            if let Some(root) = std::env::var_os(var) {
                out.inspect(&PathBuf::from(root).join(subdir), Manager::WinGet);
            }
        }
        if let Some(root) = std::env::var_os("ChocolateyInstall")
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("ProgramData").map(|dir| PathBuf::from(dir).join("chocolatey"))
            })
        {
            out.inspect(&root.join("lib"), Manager::Chocolatey);
        }
    }
    #[cfg(target_os = "macos")]
    for root in ["/opt/homebrew/Caskroom", "/usr/local/Caskroom"] {
        out.inspect(Path::new(root), Manager::Homebrew);
    }
    out
}

#[test]
fn aliases_can_only_warn() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    for name in [
        "Mozilla.Firefox_source_123",
        "firefox.install",
        "firefox",
        "firefox-esr",
        "vlc-beta",
        "google-chrome-beta",
        "vscode-insiders",
    ] {
        std::fs::create_dir(root.join(name)).unwrap();
    }
    let mut evidence = Evidence::default();
    for source in [Manager::WinGet, Manager::Chocolatey, Manager::Homebrew] {
        evidence.inspect(root, source);
    }
    assert_eq!(evidence.matches.len(), 3);
    assert_eq!(evidence.sources("mozilla.firefox").len(), 3);
    assert!(evidence.sources("google.chrome").is_empty());
    assert_eq!(alias(Manager::WinGet, "Mozilla.FirefoxESR_source"), None);
    assert_eq!(
        alias(Manager::Chocolatey, "VLC.INSTALL"),
        Some("videolan.vlc")
    );
    evidence.inspect(Path::new("relative"), Manager::Homebrew);
    assert_eq!(evidence.unreadable, 1);
    assert!(
        !serde_json::to_string(&evidence)
            .unwrap()
            .contains("source_123")
    );
}

#[test]
fn manager_directory_vetoes_are_local_and_package_specific() {
    let dir = tempfile::tempdir().unwrap();
    for name in [
        "Example.Tools_CLI_Microsoft.Winget.Source_8wekyb3d8bbwe",
        "Beta.App.Preview_source",
        "Other.App_",
        "7zip.install",
        "NotepadPlusPlus.Portable",
    ] {
        std::fs::create_dir(dir.path().join(name)).unwrap();
    }
    let mut evidence = Evidence::default();
    evidence.inspect(dir.path(), Manager::WinGet);
    assert_eq!(
        evidence.windows_conflict("example.tools_CLI"),
        Some(Manager::WinGet)
    );
    assert_eq!(evidence.windows_conflict("Example.Tools"), None);
    for id in ["Beta.App", "Other.App", "7zip.7zip", "Notepad++.Notepad++"] {
        assert_eq!(evidence.windows_conflict(id), None);
    }
    evidence.inspect(dir.path(), Manager::Chocolatey);
    for id in ["7zip.7zip", "Notepad++.Notepad++"] {
        assert_eq!(evidence.windows_conflict(id), Some(Manager::Chocolatey));
    }
    assert_eq!(evidence.windows_conflict("7zip.7zip.Beta"), None);
    let json = serde_json::to_string(&evidence).unwrap();
    assert!(
        !json.contains("windows_names")
            && !json.contains("example.tools")
            && !json.contains("notepadplusplus")
    );
}

#[test]
fn update_aliases_veto_only_exact_chocolatey_families() {
    let mut ids = BTreeSet::new();
    for &(id, aliases) in WINDOWS_UPDATES {
        assert!(ids.insert(id) && !aliases.is_empty());
        assert!(crate::runtime::winget::family(id).is_none());
        assert!(!crate::known_products().any(|p| p.1 == id));
        for alias in aliases {
            for suffix in ["", ".install", ".portable", ".beta"] {
                let mut e = Evidence::default();
                e.windows_names
                    .insert((Manager::Chocolatey, format!("{alias}{suffix}")));
                assert_eq!(
                    e.windows_conflict(id),
                    (suffix != ".beta").then_some(Manager::Chocolatey),
                    "{id}"
                );
                assert_eq!(e.windows_conflict(&format!("{id}.Beta")), None);
            }
        }
    }
}
