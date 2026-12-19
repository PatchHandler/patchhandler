# PatchHandler
Compare a known stable version with a small, local Windows or macOS catalog. From the checkout with stable Rust, run

    cargo test --locked
    cargo run --locked -- windows mozilla.firefox 160.0
    cargo run --locked -- macos videolan.vlc 3.0.24

The version is supplied by you. The CLI reads one product record and performs no network requests or installation. This signed development sample cannot establish security status or authorize an update. See docs/CATALOG_SCHEMA.md for accepted inputs.

The pilot requires a current signed publication. Expired snapshots fail closed. The CLI keeps verified records and a shared sequence checkpoint under .patchhandler/pilot-v1 in LOCALAPPDATA or HOME. It can reuse a cached record only while its signature, sequence and expiry remain valid.
Try cargo run --locked -- windows mozilla.firefox 131.0.1 to see a known match and a separate uncertain assessment. Only two advisories are covered. Sequence 2 requires this updated client. No ESR support.


## Local inventory
Run from the checkout on Windows or macOS. Add --json last for machine-readable output.

    cargo run --locked -- scan
    cargo run --locked -- check --json
    cargo run --locked -- vulnerabilities
    cargo run --locked -- history

Scan enumerates registry or application bundle metadata. Check evaluates exact pilot mappings against local signed files. Assessment positions correspond to inventory.instances. The vulnerabilities text view skips unmapped rows. JSON includes all rows and may contain local paths. A successful command can include incomplete coverage or unavailable shards. Inspect unreadable, status and coverage before acting. No software changes are performed.
