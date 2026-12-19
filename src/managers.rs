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
            if let Some(id) = alias(manager, name) {
                self.matches.insert((id, manager));
            }
        }
    }
}

impl Evidence {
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
