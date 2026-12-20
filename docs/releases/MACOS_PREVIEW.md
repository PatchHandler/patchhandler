Native Apple silicon macOS app and CLI. This is an **unsigned, unnotarized development preview**, not a production release or trusted automatic update. macOS may block opening the app.

Download the `aarch64-apple-darwin-release-unsigned.tar.gz` archive and its `.sha256` sidecar below. Extract the archive to obtain `PatchHandler.app`. The sidecar detects download corruption; it does not establish publisher identity. The CLI is inside `PatchHandler.app/Contents/MacOS/patchhandler`.

Includes local software inventory, signed catalog comparisons, update and security review, download verification, native application and Window menus, and opt-in background check settings. Experimental installation pilots are disabled in this build. No automatic application self-update trust key is provisioned.

The release workflow runs formatting, Clippy with warnings denied, and locked tests for the shared client and native desktop. Packaging checks the extracted app's CLI, nine side-by-side runtime fixtures, Intel and Apple silicon catalog listings, daily LaunchAgent preview, catalog integrity, tamper rejection and application archive review.

Native Intel builds and fixtures have passed CI; interactive Intel behavior, clean-machine acceptance, older macOS compatibility, full visual review and assistive technology support remain separate validation gates. See [macOS validation](https://github.com/PatchHandler/patchhandler/blob/main/docs/MACOS_VALIDATION.md) for the interactive menu checks and limitations. This preview does not complete Phase 1.

Inventory and audit history stay local. Online metadata checks contact GitHub with the platform and supported app IDs. Daily checks are opt-in. No private inventory, credentials or signing keys are included.
