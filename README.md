# PatchHandler
Compare a known stable version with a small, local Windows or macOS catalog. From the checkout with stable Rust, run

    cargo test --locked
    cargo run --locked -- windows mozilla.firefox 160.0
    cargo run --locked -- macos videolan.vlc 3.0.24

The version is supplied by you. The CLI reads one product record and performs no network requests or installation. This unsigned development sample cannot establish security status or authorize an update. See docs/CATALOG_SCHEMA.md for accepted inputs.
