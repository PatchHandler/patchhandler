# Decisions
Use serde and serde_json for typed JSON and a committed Cargo.lock for reviewable dependency changes. One product per file keeps explicit lookups small. Measure request overhead before scaling. Avoid broad semver assumptions for vendor versions. License selection remains open. No public reuse grant yet.
Use ring for Ed25519 and SHA-256. Sign exact LF JSON bytes. Detached binary signatures avoid self-referential hashes and escaping differences.
Use winreg on Windows for typed read-only registry views. macOS reads plist fields through the system plutil utility. Never launch inventory targets. Registry view alone cannot establish binary architecture.
Use tempfile for automatically cleaned temporary file handles. Stream downloads through system curl with fixed HTTPS sources, a 512 MiB per-file limit and at most two transport retries. Bounded batches split the requested average rate across slots.

Python patch candidates must match both major and minor components and require explicit review. Do not offer in-place replacement across series. Keep SDK versions side by side even between feature bands. Unknown or incomplete versions cannot be updated. Runtime records remain outside the generic installer queue.

GPUI 0.3 and its native platform package are pinned in a separate desktop manifest to keep graphics dependencies out of the CLI and collector builds. The desktop lock contains 584 packages across targets. On Titan the unoptimized debug executable measured approximately 31.8 MB before packaging. Measure optimized size and idle resource use before distribution.

Use tray-icon 0.28.0 in the native desktop for Windows notification-area and macOS menu-bar integration. Disable default Linux dependencies. A bounded async-channel 2.5 (already in GPUI's dependency tree) forwards clicks to the main window without polling or sharing a GPUI entity across threads. Draw the 32px RGBA states locally without adding a font renderer or asset dependency. Keep the app usable when tray creation fails.
