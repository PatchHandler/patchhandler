# macOS development validation

Validated on Apple silicon with Xcode 27.3 and Rust 1.100.1 on 2026-12-19. The native desktop uses GPUI's application menu and focused-window action dispatch. No new dependencies are required.

From the repository root, run:

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
python3 scripts/check_macos.py
cd desktop
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo build --locked
cargo run --locked -- --demo
```

All commands passed. The root suite passed 100 tests with three existing ignored tests; the desktop suite passed 14 tests. The Mac script passed nine side-by-side runtime fixtures, Intel and Apple silicon catalog listing checks and the daily LaunchAgent preview. The preview registers no job.

For a native menu smoke test, stage the built desktop executable as the CFBundleExecutable in a local development .app and launch it with `--demo`. This makes the app discoverable to macOS UI automation without scanning private inventory. The application menu displayed Hide PatchHandler, Hide Others, Show All and Quit PatchHandler. The Window menu displayed Minimize, Zoom and Close Window alongside macOS-managed window items. Selecting Zoom worked, selecting Quit terminated the process, and Command-W closed the last window and quit the app.

The automation exposed window chrome and native menus but no desktop content accessibility nodes; screenshot capture was unavailable for this development bundle. Full visual review, assistive technology support, Hide/Minimize shortcut behavior, Intel execution and Windows execution remain unverified. No live installations, schedule registration, signing, notarization or publication were performed. These checks do not qualify a release.
