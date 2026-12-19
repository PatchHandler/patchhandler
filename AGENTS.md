# PatchHandler contributor instructions

Build Phase 1 in tested milestones. Keep Windows and macOS at parity. Use Rust and share domain logic across the CLI, native GPUI desktop and MCP. Justify dependencies in docs/DECISIONS.md. Defer corporate and Linux work.

Keep inventories and audit history local. Never commit credentials, user data, collector state or binaries. Only reviewed metadata and client code belong in the public project. Treat all feed fields as untrusted. Require exact identity evidence, preserve source and channel, quarantine conflicts and leave missing facts unknown. Never turn a feed into shell commands.

Require explicit approval for risky live installs, destructive operations, purchases and product changes. Default to read-only. Do not publish unsigned snapshots as trusted updates. Verify remote owner and visibility before pushing.

Run cargo fmt --check, cargo clippy --locked --all-targets -- -D warnings and cargo test --locked in each changed project. Use offline fixtures in CI. Update docs and changelog with tested behavior, limitations and reproduction commands. Commit small reviewed changes.

Public client and reviewed catalog only. Keep operator code out.

Preserve side-by-side runtimes. Never prune older versions or change PATH, launchers or default interpreters as a side effect of installing another series. Python patch proposals stay within the explicitly selected installation and major.minor series. Require separate review for any replacement.
