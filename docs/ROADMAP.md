# Phase 1 progress

This is a development preview. Milestone work overlaps. No production installer or self-update is published. See [Mac release gates](MACOS_RELEASE_GATES.md) for current evidence, limitations and outstanding approvals.

| Milestone | Available for evaluation | Remaining work |
| --- | --- | --- |
| M0 Foundation | Rust client, separate desktop, locked dependencies, multi-platform CI and schema tests | Finalize licensing, dependency and release policy |
| M1 Catalog | Signed pilot publication 2026.12.20.1 covers fifteen mapped products. Signed Windows and Mac directories add searchable listings and version history. The private collector reports renewal deadlines | Broaden verified sources, automate safe renewal and key rotation |
| M2 Security | 31 selected Firefox, Chrome and VS Code advisories, affected ranges, fix information and exploitation flags | Expand products and attributed disclosures, review uncertain version ranges |
| M3 Inventory | Native scans, Edge and WebView2 separation, runtime protection, opt-in local snapshots, nested app discovery, coverage explanations and selective signed refresh | Increase identity coverage and validate persistence/recovery on additional machines |
| M4 Updates | Plan review, bounded verification queue, publisher checks, exclusions, local receipts and live arm64 VS Code ZIP verification | Validate remaining publisher files; obtain Mac DMGs satisfying signature policy; validate approved installations, result verification and rollback |
| M5 Desktop | Six GPUI views, native status icon, batch preview, keyboard list/button navigation, accessible control labels, live verification and Firefox/VS Code pilot installation stages, settings recovery and exclusion management | Live installation progress validation, broader error recovery and full assistive technology verification |
| M6 Automation | Opt-in native scheduling, count-only notifications, CLI, MCP previews, portable lists and cached daily suggestions | Live registration and notification delivery on both platforms, automatic policy and signed self-update |
| M7 Website | Public pilot catalog and publisher links | Expand coverage, deploy refreshed pages after review and validate caching |
| M8 Communications | Public support address and RSS | Review workflow and communications tooling |
| M9 Release | Published unsigned previews [windows-preview-v0.1.0.1](https://github.com/PatchHandler/patchhandler/releases/tag/windows-preview-v0.1.0.1) (537216e, run 50715348318, no code change from 101af0d) and [macos-preview-v0.1.0.2](https://github.com/PatchHandler/patchhandler/releases/tag/macos-preview-v0.1.0.2) (101af0d), each archive digest equal to its CI build output, plus the locally signed and notarized [macos-signed-v0.1.0.3](https://github.com/PatchHandler/patchhandler/releases/tag/macos-signed-v0.1.0.3) (95bb782, team 64N4NXMEE2), Intel Mac CI, extracted-package checks and [signing assessment](RELEASE_SIGNING.md) | Verified publisher identities, signing and notarization, clean-machine installation and recovery, release trust key and approved distribution |

Run the locked root tests and the separate desktop suite as documented in README.md. Keep enterprise and Linux implementation deferred.

For repeated pushes to main, GitHub Actions finishes the active check and keeps only the latest pending push. Pull requests, tags and manual runs have separate groups. Check the tested commit with `gh run list --workflow check.yml --json headSha,status,conclusion`. A superseded run provides no passing evidence. For a release, verify all seven jobs on the exact candidate commit.

The Windows x64, Apple silicon and Intel Mac jobs check that the runner label, runner architecture, Python process architecture and Rust host agree. A mismatched or overridden target fails before tests. Run `python scripts/check_native_target.py windows-latest X64`, `python3 scripts/check_native_target.py macos-latest ARM64` or `python3 scripts/check_native_target.py macos-15-intel X64` on the corresponding host. Run `python -m unittest discover -s scripts -p test_bundle.py` for mismatch fixtures.

A manual run of check.yml also builds the separate unsigned installer-pilot archive on each desktop host. Check the extracted package step, pilot archive step and platform signature rejection for the same commit. Ordinary push runs exercise both pilot features but package only the standard app. No workflow uploads the archives or authorizes installation. Neither workflow demonstrates live installation, GUI behavior or release trust.
