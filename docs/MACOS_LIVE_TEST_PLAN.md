# Mac live validation plan

This plan is prepared for a clean or disposable Mac that has not yet been selected. No live installation is approved or recorded here. The existing development-machine VS Code copy stays in place. Overall completion remains governed by [the release gates](MACOS_RELEASE_GATES.md).

## Exact candidate

The default unsigned Apple silicon candidate built from `b7b8022345b7033eb6ab5c8dec873ec2c15304c1` is:

| Field | Value |
| --- | --- |
| Archive | `PatchHandler-0.1.0-aarch64-apple-darwin-release-unsigned.tar.gz` |
| Size | 8,834,201 bytes |
| SHA-256 | `1b25e835990f5325b310e8fa7c6074665d7f634edaf6ae2d9f5a0f7361c06341` |
| Features | Default Mac build; direct installation pilots disabled |
| Distribution | Local candidate only; no new release or signing performed |

Local codesign and Gatekeeper assessment of this exact candidate both reject the incomplete application resource seal. The executable has linker-generated ad-hoc metadata without a team identity. This is an observed unsigned-distribution limitation; a source launch is not evidence of clean-machine acceptance.

This archive is for application/package checks. A Code installation test requires a separately built opt-in pilot from the same reviewed source. Do not describe the default candidate as an installation-enabled build. Rebuilt archives can have different hashes because timestamps are not normalized; identify the actual transferred file before testing.

## Read-only target checks

Record the target's OS, CPU, exact client revision and artifact hash. Use a disposable local PatchHandler profile through `LOCALAPPDATA`; do not change HOME, PATH or interpreter defaults. Keep raw inventory and logs on that device.

For the extracted default app, inspect metadata, executable architecture, native menus, keyboard navigation, dark views under both system appearances, minimum-size layout and assistive technology behavior. Assess Gatekeeper and signing state without changing security settings. An unsigned preview's rejection is a recorded distribution limitation, not a successful production acceptance test. Do not strip quarantine or substitute a local launch for a clean-machine download test.

The packaged CLI can run `verify-catalog`, `scan --json`, `runtimes --json` and `install-plan microsoft.visualstudiocode --json`. Check that catalog data is current, scans are complete, runtime copies are preserved and the Code plan reports NoCopyDetected. Missing or conflicting evidence stops the installation test. No existing app is removed to make that condition true. The pilot also requires existing user-owned home and Applications directories without links or shared write permissions; report an unmet prerequisite rather than changing permissions during preflight.

## Separately approved fresh Code test

Build only the selected pilot from the reviewed checkout:

```sh
cargo build --locked --features code-pilot --bin patchhandler
cargo build --locked --manifest-path desktop/Cargo.toml --features code-pilot
```

Record these executables separately from the default archive. Start the native desktop with the disposable profile. In Discover, select only Code and open its ordinary review, then Review VS Code installation. No install begins during preparation. Capture the actual version, CPU, publisher team, URL, SHA-256, user Applications destination and transfer limit displayed by the fresh review. Any version or plan change requires a new review.

Request explicit approval for that exact download, verification and exclusive app placement on the named target. Only after approval, choose Install VS Code on the current delayed confirmation screen. Download-only approval is insufficient. Back/Escape/navigation before confirmation must discard consent. Do not execute the CLI's typed installation confirmation as a substitute for a desktop progress test.

During an approved operation, observe named stages, leave the view, reopen progress with F6 and check the retained final result. Navigation must not start a second installation. Do not launch the installed app or modify a project. Run a later complete scan and inspect install-history: the result must remain pending until the exact expected user-scoped version is observed, with no duplicate/conflicting copy. Compare the private before/after runtime inventory. A successful copy alone does not close version-verification or runtime-preservation checks.

If handoff or result recording fails, inspect the app and local journal before any retry. Interruption, recovery, cleanup of the test installation, Firefox update/restore and notification/schedule registration tests each need their own concrete approval. Code has no automatic rollback, and Firefox/VLC's current rejected DMGs are not eligible live-update inputs.

## Evidence and acceptance

Record artifact/source identity, target OS/CPU, current reviewed plan, action approval, observed stages, final journal status, complete post-scan outcome and runtime comparison privately. Publish only a redacted outcome and reproducible commands on GitHub. Do not attach raw scan JSON, profiles or local installation paths.

Close only the tests actually observed. Native UI acceptance, Gatekeeper distribution, fresh installation, post-install verification, interruption/recovery, update/restore and accessibility remain independent gates. A passed fresh Code test does not authorize signing, notarization, publication or automatic installation policy.
