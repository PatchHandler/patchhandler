use gpui::{Image, ImageFormat};
use std::sync::Arc;
#[cfg(any(windows, target_os = "macos"))]
mod local;

pub struct Icons(std::collections::BTreeMap<&'static str, Arc<Image>>);
#[derive(Clone, Debug, PartialEq)]
pub enum Listing<T> {
    WinGet(T),
    Cask(T),
}
impl Icons {
    pub fn new() -> Self {
        #[cfg(all(any(windows, target_os = "macos"), not(test)))]
        return Self::with_local(local::load);
        #[cfg(any(test, not(any(windows, target_os = "macos"))))]
        Self::with_local(|_| None)
    }
    fn with_local(load: impl Fn(&str) -> Option<Vec<u8>>) -> Self {
        let mut images = std::collections::BTreeMap::new();
        for &(ids, bytes) in include!(concat!(env!("OUT_DIR"), "/icons.rs")) as &[(&str, &[u8])] {
            let image = Arc::new(Image::from_bytes(ImageFormat::Svg, bytes.to_vec()));
            for id in ids.split(',') {
                assert!(images.insert(id, image.clone()).is_none());
            }
        }
        for (id, windows, mac, _) in patchhandler::known_products() {
            if !images.contains_key(windows)
                && let Some(bytes) = load(windows)
            {
                let image = Arc::new(Image::from_bytes(ImageFormat::Png, bytes));
                images.insert(windows, image.clone());
                images.entry(id).or_insert(image.clone());
                let key = match mac {
                    "google-chrome" => "macos:google-chrome",
                    "microsoft-edge" => "macos:microsoft-edge",
                    "firefox" => "macos:firefox",
                    _ => continue,
                };
                images.entry(key).or_insert(image);
            }
        }
        Self(images)
    }
    // Only exact manager update rows carry this display key. No inventory hints.
    pub fn update_artwork(&self, listing: &Listing<impl AsRef<str>>) -> Option<Arc<Image>> {
        match listing {
            Listing::WinGet(id) if !id.as_ref().contains(':') => self.0.get(id.as_ref()).cloned(),
            Listing::Cask(token) => self
                .0
                .get(format!("macos:{}", token.as_ref()).as_str())
                .cloned(),
            _ => None,
        }
    }
    // Inventory package hints can be ambiguous. Only Discover owns a listing ID.
    pub fn for_row(
        &self,
        tab: usize,
        app: Option<&str>,
        listing: Option<Listing<&str>>,
    ) -> Option<Arc<Image>> {
        if let Some(id) = app {
            return self.get(id);
        }
        if tab == 3 {
            return self.update_artwork(&listing?);
        }
        None
    }
    pub fn needs_backplate(&self, icon: &Arc<Image>) -> bool {
        [
            "DenoLand.Deno",
            "Rustlang.Rust.MSVC",
            "macos:kiwix",
            "macos:apache-couchdb",
            "Vivaldi.Vivaldi",
            "KandoMenu.Kando",
            "Debian.Debian",
            "Inkscape.Inkscape",
            "JohnMacFarlane.Pandoc",
            "LuantiTeam.Luanti",
            "Neovim.Neovim",
            "getzola.zola",
        ]
        .iter()
        .any(|id| self.0.get(id).is_some_and(|image| Arc::ptr_eq(icon, image)))
    }
    fn get(&self, id: &str) -> Option<Arc<Image>> {
        self.0.get(id).cloned().or_else(|| {
            patchhandler::known_products()
                .find(|p| p.0 == id)
                .and_then(|p| self.0.get(p.1).cloned())
        })
    }
}
pub fn initial(name: &str) -> String {
    name.chars()
        .find(|c| c.is_alphanumeric())
        .unwrap_or('?')
        .to_ascii_uppercase()
        .to_string()
}

#[test]
fn exact_icons_and_credits() {
    let icons = Icons::new();
    let notice = include_str!("../../icons/README.md");
    for line in include_str!("../../icons/index.tsv").lines() {
        let fields: Vec<_> = line.split('\t').collect();
        assert!(notice.contains(fields[0]));
        for id in fields[2].split(',') {
            assert!(icons.get(id).is_some());
        }
    }
    for key in ["DenoLand.Deno", "Alacritty.Alacritty"] {
        let image = icons.for_row(3, None, Some(Listing::WinGet(key))).unwrap();
        assert_eq!(icons.needs_backplate(&image), key == "DenoLand.Deno");
        assert!(icons.get(&format!("{key}.Preview")).is_none());
    }
    let rust = icons
        .update_artwork(&Listing::WinGet("Rustlang.Rust.MSVC"))
        .unwrap();
    assert!(icons.needs_backplate(&rust));
    for id in ["Rustlang.Rust.GNU", "Rustlang.Rust.GNU.LLVM"] {
        assert!(Arc::ptr_eq(
            &rust,
            &icons.for_row(3, None, Some(Listing::WinGet(id))).unwrap()
        ));
    }
    for id in ["Rustlang.Rustup", "Rustlang.rust-analyzer"] {
        assert!(icons.update_artwork(&Listing::WinGet(id)).is_none());
    }
    assert!(icons.update_artwork(&Listing::WinGet("Git.Git")).is_some());
    assert!(
        icons
            .update_artwork(&Listing::WinGet("Git.Git.Beta"))
            .is_none()
    );
    assert!(
        icons
            .update_artwork(&Listing::WinGet("macos:inkscape"))
            .is_none()
    );
    assert!(icons.get("microsoft.visualstudiocode").is_some());
    assert!(icons.get("Microsoft.VisualStudioCode.Insiders").is_none());
    assert!(Arc::ptr_eq(
        &icons.get("Python.Python.3.11").unwrap(),
        &icons.get("Python.Python.3.14").unwrap()
    ));
    assert!(icons.get("Git.Git.Beta").is_none());
    for tab in [0, 1] {
        assert!(
            icons
                .for_row(tab, None, Some(Listing::WinGet("Brave.Brave")))
                .is_none()
        );
        assert!(
            icons
                .for_row(tab, Some("bitwarden.bitwarden"), None)
                .is_some()
        );
        assert!(
            icons
                .for_row(tab, Some("unknown"), Some(Listing::WinGet("Brave.Brave")))
                .is_none()
        );
    }
    assert!(
        icons
            .for_row(3, None, Some(Listing::WinGet("Microsoft.DotNet.SDK.8")))
            .is_some()
    );
    assert!(
        icons
            .for_row(3, None, Some(Listing::WinGet("Brave.Brave.Beta")))
            .is_none()
    );
    assert!(icons.for_row(3, Some("brave.brave"), None).is_some());
    assert!(icons.needs_backplate(&icons.get("Vivaldi.Vivaldi").unwrap()));
    assert!(!icons.needs_backplate(&icons.get("Yarn.Yarn").unwrap()));
    for id in [
        "Neovim.Neovim",
        "Inkscape.Inkscape",
        "JohnMacFarlane.Pandoc",
        "LuantiTeam.Luanti",
        "getzola.zola",
    ] {
        assert!(icons.needs_backplate(&icons.get(id).unwrap()));
    }
    assert!(icons.get("Neovim.Neovim.Nightly").is_none());
    assert_eq!(initial("  7-Zip"), "7");
    assert_eq!(initial(".demo"), "D");
    assert_eq!(initial(""), "?");
}

#[test]
fn cask_artwork_requires_an_exact_listing() {
    let icons = Icons::new();
    let catalog = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../catalog");
    let directory = patchhandler::publication::cask::Directory::open(&catalog).unwrap();
    assert_eq!(directory.casks["inkscape"].0, "Inkscape");
    assert_eq!(directory.casks["netbeans"].0, "NetBeans IDE");
    assert_eq!(directory.casks["apache-couchdb"].0, "Apache CouchDB");
    assert!(icons.needs_backplate(&icons.get("macos:apache-couchdb").unwrap()));
    assert!(Arc::ptr_eq(
        &icons.get("Apache.NetBeans").unwrap(),
        &icons.get("macos:netbeans").unwrap()
    ));
    assert!(icons.get("Codelerity.NetBeans").is_none());
    assert!(icons.get("FriendsOfApacheNetBeans.NetBeans").is_none());
    assert_eq!(directory.casks["luanti"].0, "Luanti");
    let mut count = 0;
    for line in include_str!("../../icons/index.tsv").lines() {
        let aliases = line.split('\t').nth(2).unwrap().split(',');
        let package = aliases.clone().next().unwrap();
        for token in aliases.filter_map(|id| id.strip_prefix("macos:")) {
            count += 1;
            assert!(
                icons
                    .for_row(3, None, Some(Listing::WinGet(&format!("macos:{token}"))))
                    .is_none()
            );
            assert!(directory.casks.contains_key(token));
            let image = icons.for_row(3, None, Some(Listing::Cask(token))).unwrap();
            let update = icons
                .update_artwork(&Listing::Cask(token.to_owned()))
                .unwrap();
            assert!(Arc::ptr_eq(&image, &update));
            assert!(Arc::ptr_eq(&image, &icons.get(package).unwrap()));
            assert_eq!(
                icons.needs_backplate(&image),
                icons.needs_backplate(&icons.get(package).unwrap())
            );
            assert!(
                icons
                    .for_row(3, Some("unknown"), Some(Listing::Cask(token)))
                    .is_none()
            );
            assert!(
                icons
                    .for_row(3, None, Some(Listing::WinGet(token)))
                    .is_none()
            );
            for tab in [0, 1, 2, 4, 5] {
                assert!(
                    icons
                        .for_row(tab, None, Some(Listing::Cask(token)))
                        .is_none()
                );
            }
        }
    }
    assert!(count >= 16);
    assert_eq!(directory.casks["kiwix"].0, "Kiwix");
    assert_eq!(directory.casks["r-app"].0, "R");
    assert!(icons.needs_backplate(&icons.get("macos:kiwix").unwrap()));
    for id in ["Kiwix.KiwixJS", "Kiwix.WikiMed", "RProject.Rtools"] {
        assert!(icons.get(id).is_none());
    }
    for token in [
        "gimp@dev",
        "brave-browser@beta",
        "Inkscape",
        "inkscape@beta",
        "luanti-beta",
        "unknown",
    ] {
        assert!(icons.update_artwork(&Listing::Cask(token)).is_none());
        assert!(icons.for_row(3, None, Some(Listing::Cask(token))).is_none());
    }
}

#[test]
fn local_browser_keys_are_exact() {
    let icons = Icons::with_local(|id| (id == "Google.Chrome").then(|| vec![0]));
    let chrome = icons.for_row(1, Some("google.chrome"), None).unwrap();
    for key in [
        Listing::WinGet("Google.Chrome"),
        Listing::Cask("google-chrome"),
    ] {
        assert!(Arc::ptr_eq(&chrome, &icons.update_artwork(&key).unwrap()));
    }
    assert!(
        icons
            .update_artwork(&Listing::WinGet("Google.Chrome.Beta"))
            .is_none()
    );
    assert!(
        icons
            .update_artwork(&Listing::Cask("google-chrome@beta"))
            .is_none()
    );
    assert!(
        icons
            .for_row(0, None, Some(Listing::WinGet("Google.Chrome")))
            .is_none()
    );
}
