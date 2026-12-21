Native Windows x64 app and CLI. This is an **unsigned development preview**, not a production release or trusted automatic update. Windows SmartScreen may warn before it opens.

Download the `x86_64-pc-windows-msvc-release-unsigned.zip` archive and its `.sha256` sidecar below. Extract the whole archive and open `PatchHandler\patchhandler-desktop.exe`. Keep the bundled `catalog` folder beside the app. The sidecar detects download corruption; it does not establish publisher identity. The CLI is `PatchHandler\patchhandler.exe`.

This build fixes enabling daily checks from Settings or `schedule enable`, which failed with "Schedule unavailable" in windows-preview-v0.1.0.1.

Includes local software inventory, signed catalog comparisons, update and security review, download verification and opt-in daily check settings. Experimental installation pilots are disabled in this build. No automatic application self-update trust key is provisioned.

The release workflow runs formatting, Clippy with warnings denied, and locked tests for the shared client and native desktop. Packaging checks the extracted executables, side-by-side runtime fixtures, the daily scheduled-task preview, catalog integrity, tamper rejection and application archive review, then confirms the unsigned archive cannot pass the release signature check.

Clean-machine acceptance, Windows on Arm, full visual review and assistive technology support remain separate validation gates. See the [Windows live test plan](https://github.com/PatchHandler/patchhandler/blob/main/docs/WINDOWS_LIVE_TEST_PLAN.md). This preview does not complete Phase 1.

Inventory and audit history stay local. Online metadata checks contact GitHub with the platform and supported app IDs. Daily checks are opt-in. No private inventory, credentials or signing keys are included.
