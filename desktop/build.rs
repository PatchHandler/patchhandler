fn application_icons() {
    println!("cargo:rerun-if-changed=../icons");
    println!("cargo:rerun-if-changed=../icons/index.tsv");
    let icons =
        std::path::PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").unwrap()).join("../icons");
    let index = std::fs::read_to_string(icons.join("index.tsv")).unwrap();
    let mut entries = String::from("&[");
    for line in index.lines() {
        let fields: Vec<_> = line.split('\t').collect();
        let [file, _, ids] = fields[..] else {
            panic!("invalid icon index")
        };
        assert!(
            file.ends_with(".svg")
                && file
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b".-_".contains(&b))
        );
        let path = icons.join(file);
        let data = std::fs::read(&path).unwrap();
        let tree = resvg::usvg::Tree::from_data(&data, &Default::default())
            .expect("invalid application icon");
        for side in [24, 28] {
            let mut tile = resvg::tiny_skia::Pixmap::new(side, side).unwrap();
            let scale = side as f32 / tree.size().width().max(tree.size().height());
            resvg::render(
                &tree,
                resvg::tiny_skia::Transform::from_scale(scale, scale),
                &mut tile.as_mut(),
            );
            assert!(
                tile.pixels().iter().any(|p| p.alpha() > 0),
                "{file} is blank at {side}px"
            );
        }
        entries.push_str(&format!("({ids:?},include_bytes!({path:?}) as &[u8]),"));
    }
    entries.push(']');
    std::fs::write(
        std::path::PathBuf::from(std::env::var_os("OUT_DIR").unwrap()).join("icons.rs"),
        entries,
    )
    .unwrap();
}
fn main() {
    // Consumers reusing the launcher artwork get the app icons through the desktop library.
    if env!("CARGO_PKG_NAME") == "patchhandler-desktop" {
        application_icons();
    }
    println!("cargo:rerun-if-env-changed=PATCHHANDLER_ICONSET");
    if let Some(folder) = std::env::var_os("PATCHHANDLER_ICONSET") {
        let folder = std::path::PathBuf::from(folder);
        for size in [16, 32, 128, 256, 512] {
            for scale in [1, 2] {
                let suffix = if scale == 1 { "" } else { "@2x" };
                std::fs::write(
                    folder.join(format!("icon_{size}x{size}{suffix}.png")),
                    render(size * scale),
                )
                .unwrap();
            }
        }
    }
    #[cfg(windows)]
    windows_icon();
}
#[cfg(windows)]
fn windows_icon() {
    use std::{fs, path::PathBuf};
    println!("cargo:rerun-if-changed=mark.svg");
    println!("cargo:rerun-if-changed=build.rs");
    let out = PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
    let sizes = [16u32, 20, 24, 32, 40, 48, 64, 96, 128, 256];
    let mut ico = vec![0, 0, 1, 0, sizes.len() as u8, 0];
    let mut data = Vec::new();
    for size in sizes {
        let png = render(size);
        ico.extend([size as u8, size as u8, 0, 0, 1, 0, 32, 0]);
        ico.extend((png.len() as u32).to_le_bytes());
        ico.extend(((6 + 16 * sizes.len() + data.len()) as u32).to_le_bytes());
        data.extend(png);
    }
    ico.extend(data);
    let path = out.join("patchhandler.ico");
    fs::write(&path, ico).unwrap();
    let rc = out.join("patchhandler.rc");
    fs::write(
        &rc,
        format!(
            "1 ICON \"{}\"\n",
            path.display().to_string().replace('\\', "/")
        ),
    )
    .unwrap();
    embed_resource::compile(rc, embed_resource::NONE)
        .manifest_required()
        .unwrap();
}

fn render(size: u32) -> Vec<u8> {
    let tree =
        resvg::usvg::Tree::from_data(include_bytes!("mark.svg"), &Default::default()).unwrap();
    let mut image = resvg::tiny_skia::Pixmap::new(size, size).unwrap();
    let scale = size as f32 / tree.size().width();
    resvg::render(
        &tree,
        resvg::tiny_skia::Transform::from_scale(scale, scale),
        &mut image.as_mut(),
    );
    image.encode_png().unwrap()
}
