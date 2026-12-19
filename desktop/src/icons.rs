use gpui::{Image, ImageFormat};
use std::sync::Arc;

pub struct Icons([(&'static str, Arc<Image>); 2]);
impl Icons {
    pub fn new() -> Self {
        let svg = |bytes: &[u8]| Arc::new(Image::from_bytes(ImageFormat::Svg, bytes.to_vec()));
        Self([
            ("Git.Git", svg(include_bytes!("../../icons/Git.Git.svg"))),
            (
                "GodotEngine.GodotEngine",
                svg(include_bytes!("../../icons/GodotEngine.GodotEngine.svg")),
            ),
        ])
    }
    pub fn get(&self, id: &str) -> Option<Arc<Image>> {
        self.0
            .iter()
            .find(|(key, _)| *key == id)
            .map(|(_, image)| image.clone())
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
    for (id, _) in &icons.0 {
        assert!(notice.contains(&format!("{id}.svg")));
        assert!(icons.get(id).is_some());
    }
    assert!(icons.get("Git.Git.Beta").is_none());
    assert_eq!(initial("  7-Zip"), "7");
    assert_eq!(initial(".demo"), "D");
    assert_eq!(initial(""), "?");
}
