# Decisions
Windows VS Code User update review and receipt checks both validate the installed Microsoft signature while holding the executable open. A missing or unverifiable local file blocks the review. The catalog version can be newer than the installed version. Run `cargo test --locked --lib installed_code_publisher_fixture -- --ignored` on a Windows x64 host with a registered VS Code User installation. The test only reads the installation and writes synthetic history in a temporary profile.
Windows publisher checks reopen packages by name. Keep read-only sharing on the temporary directory and package until the callback returns, reject reparse points on either handle and release both before cleanup. This assumes a trusted temporary root. Run `cargo test --locked --lib windows_stage_holds_package_and_directory` on Windows with synthetic MSI and EXE bytes. No installer runs.
Mac application discovery descends ordinary Applications subfolders with per-root limits of four folder levels, 256 visited folders and 4096 entries. It stops at .app boundaries, skips links and preserves separate paths instead of collapsing bundle IDs. Filesystem errors and truncation increase the existing unreadable count so shared installation preflight cannot treat a partial scan as clear. Existing plist identity/channel mapping is unchanged. No dependency is added.
The macOS VS Code CLI and opt-in desktop share a consuming InstallRequest. Its review binds the current user, exact destination path, home and Applications directory device/inode identities, package review and transfer settings. Revalidate ownership, permissions, directory identity, local inventory and expiry before placement. Reuse the existing exclusive move, signed ZIP staging and result journal. The desktop has one progress runner for both pilots and clears both pending approvals on navigation or settings changes. No dependency is added.
Settings controls retain GPUI focus handles by element ID for the current frame set. On a new focus transition, label bounds plus padding are revealed within the Settings scroll viewport; a next-frame redraw applies scroll changes requested during prepaint. Manual scrolling does not continuously follow a control that remains focused. Unrendered controls are removed from the registry. No dependency or settings storage change is needed.
Firefox installation progress uses eight fixed shared stages and the existing bounded async channel to the desktop. Reports carry no installer paths or package bytes. Progress is informational: approval checks still run before download and handoff, results are saved separately, and version verification remains pending a complete scan. No dependency is added.
Use existing GPUI AccessKit roles, labels, tab stops and keyboard click synthesis for shared desktop controls. Keep list key handling scoped to the main view focus, retain Control-Tab for section changes, and restore the main view when a removed control loses focus. This adds no dependency and preserves the existing installation consent guards.
Use the existing GPUI menu and action APIs for macOS application and Window menus. Register application actions at app scope and window actions on the focused desktop. Closing the last window follows the existing quit behavior. No dependency, signing or background-service change is needed.
Use serde and serde_json for typed JSON and a committed Cargo.lock for reviewable dependency changes. One product per file keeps explicit lookups small. Measure request overhead before scaling. Avoid broad semver assumptions for vendor versions. License selection remains open. No public reuse grant yet.
Use ring for Ed25519 and SHA-256. Sign exact LF JSON bytes. Detached binary signatures avoid self-referential hashes and escaping differences.
Use winreg on Windows for typed read-only registry views. macOS reads plist fields through the system plutil utility. Never launch inventory targets. Registry view alone cannot establish binary architecture.
Use tempfile for automatically cleaned temporary file handles. Stream downloads through system curl with fixed HTTPS sources, a 512 MiB per-file limit and at most two transport retries. A bounded queue splits the requested average rate across slots. Each slot holds a transfer or a staged file until its ordered inspection ends. Freed slots can start another download while a neighboring transfer is still running. A slow first item can delay later inspections to keep staging bounded.

Python patch candidates must match both major and minor components and require explicit review. Do not offer in-place replacement across series. Keep SDK versions side by side even between feature bands. Unknown or incomplete versions cannot be updated. Runtime records remain outside the generic installer queue.

GPUI 0.3 and its native platform package are pinned in a separate desktop manifest to keep graphics dependencies out of the CLI and collector builds. The desktop lock contains 584 packages across targets. On Titan the unoptimized debug executable measured approximately 31.8 MB before packaging. Measure optimized size and idle resource use before distribution.

Use tray-icon 0.28.0 in the native desktop for Windows notification-area and macOS menu-bar integration. Disable default Linux dependencies. A bounded async-channel 2.5 (already in GPUI's dependency tree) forwards clicks to the main window without polling or sharing a GPUI entity across threads. Draw the 32px RGBA states locally without adding a font renderer or asset dependency. Keep the app usable when tray creation fails.

Use current-user Windows Task Scheduler XML and macOS LaunchAgents with fixed scheduled-check arguments. The user confirms the rendered definition locally. No persistent service, passwords, elevated run level or shell command is needed. See [Microsoft task XML](https://learn.microsoft.com/en-us/windows/win32/taskschd/logon-trigger-example--xml-) and [Apple scheduling guidance](https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/ScheduledJobs.html). The desktop session option uses a GPUI timer. Explicit unlock on drop reduces lock retention across subprocess creation. One macOS runner previously observed pending verification immediately after simulated interruption. Repeat recovery coverage in CI.
Desktop branding uses resvg for build-time SVG rendering and embed-resource for Windows icon resource 1, the ID loaded by GPUI. Both crates were already in the desktop lockfile. macOS packaging converts the same mark using native iconutil.

The Windows core uses Microsoft windows 0.62.2 with ApplicationModel and Management_Deployment for read-only current-user Store package enumeration. This reuses the desktop binding version and avoids shell command parsing and installer consistency checks. Only Store-signed main packages without development or stub flags qualify. Display names cannot assign a direct-install product ID.

Node.js inventory enables Win32_Storage_FileSystem in the existing Windows binding. A narrow version-resource reader bounds allocations, validates returned offsets and checks product name and original filename before accepting a numeric version. This metadata cannot authorize replacement. macOS reads adjacent release headers without running Node or a package manager.

Use the existing windows binding with Win32_System_ApplicationInstallationAndServicing for read-only MSI conflict checks. Avoid Win32_Product, repair calls and installer sessions.

### Opt-in Firefox MSI runner
Use the existing Windows bindings with Win32_System_SystemInformation to locate the system installer without PATH lookup. The pilot uses fixed arguments and a temporary package under a read guard. Mozilla documents the options for preserving distribution files, declining extensions and preventing reboot-dependent work in [Firefox MSI deployment](https://support.mozilla.org/en-US/kb/deploy-firefox-msi-installers). Request no restart through [Windows Installer](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/msiexec). No unattended or elevated helper is added. Live behavior is unverified.

### macOS Firefox pilot
Use the existing transitive libc crate directly only for the macOS pilot to call renamex_np with RENAME_EXCL. This lets the filesystem reject a competing destination atomically. Ordinary rename could replace a newly created empty directory. Stage on the destination filesystem, keep quarantine metadata with ditto, and offer no fallback to overwriting or privilege escalation.

### Scheduled alerts
Enable SystemInformation in the existing Windows bindings for local time. Use the system [Windows Forms notification icon](https://learn.microsoft.com/en-us/dotnet/api/system.windows.forms.notifyicon.showballoontip) through a fixed script and [AppleScript display notification](https://developer.apple.com/library/archive/documentation/LanguagesUtilities/Conceptual/MacAutomationScriptingGuide/DisplayNotifications.html) on macOS. Pass only count summaries as data. These adapters provide best-effort delivery without a resident agent. Native appearance and OS permission behavior still require live validation.

### Existing Firefox bundle on macOS
Use RENAME_SWAP for the separately approved update path. Move staging into an exclusive recovery folder before exchanging names so temporary directory cleanup cannot delete the previous bundle. Recheck directory identities before and after the swap. The [macOS packaging manifest](https://github.com/mozilla-firefox/firefox/blob/main/browser/installer/package-manifest.in) excludes channel-prefs.js. Read the compiled [AppConstants](https://github.com/mozilla-firefox/firefox/blob/main/toolkit/modules/AppConstants.sys.mjs) release channel and follow [UpdateUtils](https://github.com/mozilla-firefox/firefox/blob/main/toolkit/modules/UpdateUtils.sys.mjs) application-first default.locale precedence. Stream fixed members of signed omni.ja archives through the system unzip tool without unpacking to disk. Unsupported archive layouts block updates. Do not infer compatibility from the display name. The exchange can still race concurrent changes and is limited to the opt-in pilot.

### ZIP verification

Use the pinned Rust zip crate on macOS and in offline tests with default features disabled and only the DEFLATE backend enabled. Its entry reader, duplicate detection and overlap checks let PatchHandler enforce per-entry paths, types and output limits before creating files. Avoid invoking a general-purpose extractor on publisher data. The application controls all destination names and link creation.

## Catalog connection recovery

The shared Windows and macOS metadata fetcher retries a transient DNS, connection, timeout or interrupted transfer failure once after two seconds. Each attempt uses a fresh output buffer and the same HTTPS URL, byte cap and 15-second timeout. The bound applies per file. HTTP errors, certificate errors and signature or content failures receive no retries. No new scheduled task or wakeup is created. See [curl exit codes](https://curl.se/docs/manpage.html#EXIT-CODES). Reproduce offline with `cargo test --locked transient_catalog_fetch`.

## SDK coexistence

Treat .NET SDK major, minor and hundreds digit of the patch as a protected feature band, including preview builds. [Microsoft documents in-band replacement](https://learn.microsoft.com/en-us/dotnet/core/additional-tools/dnim-net-installs). Windows package review rejects conflicting bands, uncertain versions and mismatched package branches. Separate bands still require explicit review. Detection covers scanned SDK roots only. Test with `cargo test --locked preserve_sdk_feature_bands` and `cargo test --locked preserve_parallel_installations`.

## Java and PHP coexistence

For recognized Windows package IDs, guard Java by major version (including legacy 1.8) and PHP by major and minor. Detection cannot always distinguish JDK from JRE, vendor or PHP thread safety, so the review guard conservatively protects the entire detected series. Mismatched package and version labels require separate review. This applies only to recognized families and scanned installation roots. Run `cargo test --locked protect_java_and_php_series` with offline fixtures.

## Repeat desktop launches

The public desktop uses a profile file lock and notify 8.2 for native directory events without polling. tempfile creates unique empty activation signals with automatic cleanup. No command payloads or network sockets are accepted. An unavailable profile or watcher falls back to normal startup. Demo and operator windows remain independent. Earlier builds do not hold the lock. Test with cargo test --locked repeated_launch_signals_owner_and_releases_lock in desktop.

## Mac helper processes

Treat an absolute process path with an exact known app bundle component followed by Contents as a running-app warning. This can conservatively skip another copy of the same app. It never proves installed identity or allows an update. Renamed bundles without a recognizable executable may remain undetected. Run `cargo test --locked mac_bundle_helpers_block_replacement` for helper, copy, edition and unrelated Electron fixtures.

## Unattended power checks

The existing windows crate uses its Win32_System_Power feature for [GetSystemPowerStatus](https://learn.microsoft.com/en-us/windows/win32/api/winbase/ns-winbase-system_power_status). macOS reads the first line of /usr/bin/pmset -g batt in the C locale. Only explicit AC permits an unattended refresh when opted in. Unknown values and UPS power defer it. No persistent watcher, extra scheduled jobs or new packages are needed. The power check runs before a refresh and does not interrupt active transfers.

## Unattended network cost

Use the existing windows crate with Networking_Connectivity to read the [connection cost](https://learn.microsoft.com/en-us/uwp/api/windows.networking.connectivity.connectioncost) including roaming and data limits. macOS uses Network.framework to check [expensive](https://developer.apple.com/documentation/network/nwpath/isexpensive) and [constrained](https://developer.apple.com/documentation/network/nwpath/isconstrained) paths. A small ARC bridge built with the macOS SDK handles the native callback and returns a single classification within a two-second wait. No network names or addresses are retained. Classification is a snapshot before refresh and cannot prevent a network change during transfer.

## WinGet selection

Windows review repeats the package lookup with the same exact ID, version, source and installer type arguments used for installation. The result must match the initial ID, version, displayed type, URL and SHA-256. Archive labels such as portable (zip) use the inner type as selector and must still return the identical archive label. Unknown types fail closed. WinGet still selects the architecture and locale, resolves dependencies and verifies its download. PatchHandler cannot enforce a hash against a source change after the last check. Test with `cargo test --locked --lib handoff` on Windows and read-only `patchhandler review-winget 7zip.7zip`.

## Visual Studio Code Windows preview

The stable x64 per-user registration observed on Titan has the Inno key {771FD6B0-FA20-440A-A002-3B3BAC16DC50}_is1. Review checks the matching publisher, product, registry view, standard local Programs directory, Code.exe version resources, original electron.exe filename and PE architecture. Accept trailing UTF-16 null padding but reject hidden suffixes. Keep machine, custom-path and ARM copies outside this preview. This is local compatibility evidence only. It does not verify publisher trust on the installed binary or permit installation. Test with `cargo test --locked code_user_setup_requires_matching_copy`, `cargo test --locked windows_resource_padding` and `patchhandler update-plan microsoft.visualstudiocode` on Windows.
