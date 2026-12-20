<picture>
  <source media="(prefers-color-scheme: dark)" srcset="desktop/mark-dark.svg">
  <img src="desktop/mark.svg" width="72" height="72" alt="PatchHandler">
</picture>

# PatchHandler

**21,797 apps · 217,680 versions · 15 vulnerabilities**

[Light icon](desktop/mark.svg) · [Dark icon](desktop/mark-dark.svg) · [App icons and credits](icons/)

This revision adds Windows and macOS listings for Edge, Brave, Slack, Zoom and HandBrake. They appear in Discover only after verification. Windows inventory recognizes the exact Microsoft Edge registry identity separately from WebView2. macOS inventory recognizes the five stable bundle IDs. These mappings authorize no installs. Scheduled refresh skips optional IDs absent from a verified manifest so other installed apps still refresh. Test with `cargo test --locked identity_constraints`, `cargo test --locked optional_products` and `cargo test --locked immutable_fetch`.

The sidebar counts searchable listings, distinct app/version pairs and tracked CVEs. These totals describe the catalog, not the current device. Matching product IDs share one entry across sources. Runtime series keep their separate IDs. Unmapped packages can represent multiple editions of the same app.

Run `patchhandler catalog-counts` for the same totals. In `--json` and MCP `get_catalog_counts`, the top-level counts now cover the combined catalog. Use the **reviewed** object for the smaller set of reviewed mappings previously reported at the top level. The revision and scope describe those reviewed records. Source breakdowns can overlap. Missing or expired reviewed data leaves totals unavailable.

## Windows directory

The signed [WinGet directory](winget/) includes 17,470 Windows package IDs and 213,155 versions from [Microsoft's WinGet snapshot](https://github.com/microsoft/winget-pkgs/tree/055aa44157260776cc233910f66b291380a3c877) under its [MIT license](winget/LICENSE.txt). Discover searches Windows package IDs, display names and publishers alongside the reviewed catalog. Select a directory row to see historical versions. On reviewed rows use Enter for details. Separate package IDs preserve runtime series. Listings alone grant no update or advisory coverage. Package counts overlap with the reviewed catalog and must not be added together.

Run `patchhandler verify-winget`, `patchhandler search Python.Python` or `patchhandler winget-versions Python.Python.3.12`. CLI search and MCP search_catalog attach verified platform IDs to reviewed apps under listings. Search by publisher, name or package ID. MCP returns up to 50 additional results per directory under winget_listings and homebrew_listings. Only explicit aliases share a result. Test with `cargo test --locked search_preserves_runtime_series_and_exact_aliases`. IDs from that list are never accepted as executable commands. Counts appear under winget in the JSON totals. Test with `cargo test --locked winget_directory`.

## Native build checks
Installed > Scan coverage explains the last scan’s scope and limitations. Partial scans show a persistent warning and an unreadable-or-skipped count. Coverage details contain counts rather than local installation paths. Reading them makes no changes and clears pending reviews.

macOS inventory checks /Applications and ~/Applications, including up to four folder levels beneath each root. It keeps separate app copies, stops at .app bundles and skips symbolic links. Each root is limited to 256 folders and 4096 entries; read errors and exceeded bounds mark the scan incomplete, preventing a fresh-install recommendation. This does not search the whole disk or resolve linked apps. Run `python3 scripts/check_macos.py` for native temporary fixtures.

CI checks the core and desktop on Apple silicon and the `macos-15-intel` runner, including extracted Mac package validation. The Intel job verifies its native architecture before building. A completed job establishes its automated checks; interactive UI, Gatekeeper and real installation validation remain separate.

The Mac desktop provides native application and Window menus, including Command-comma to open Settings, Command-Q to quit, Command-H to hide, Option-Command-H to hide other apps, Command-M to minimize and Command-W to close. Opening Settings clears pending reviews without changing preferences. Closing the last window quits the desktop. See [macOS validation](docs/MACOS_VALIDATION.md) for source-build checks and observed limitations.

Application release review and staging are disabled until an independent release key is provisioned. In a configured client, open Settings > Review PatchHandler update and choose a local folder containing release.json, release.sig and PatchHandler.zip (Windows) or PatchHandler.tar.gz (Mac). Review the version, revision, size and SHA-256. Save verified archive rechecks the signed offer and archive before saving to the local profile. Closing the review cancels the pending choice. This control stays hidden in unconfigured and operator builds. Platform verification and installation remain separate. The offline tests use disposable credentials to exercise `review-release` and the staging path for `stage-release FOLDER`. Nothing is extracted or run by those commands. Run `cargo test --locked signed_archive_review` for the Windows and Mac fixtures.

See [release signing and validation](docs/RELEASE_SIGNING.md) for the Windows trust check and Mac requirements.

Windows packaging checks the extracted CLI and desktop PE headers against the Rust host and the expected console and GUI roles before running the packaged CLI. Run `python -m unittest discover -s scripts -p test_bundle.py` to test mismatched targets and malformed headers without executing fixtures. These checks do not verify publisher signatures or establish clean-machine compatibility.

On Windows or macOS with stable Rust and Python 3.11+, run `python scripts/bundle.py --debug` from the repository root. Omit `--debug` for optimized builds. Use a native toolchain with default target settings. The script stages a Windows ZIP or macOS app in a tar.gz under target/bundles with a SHA-256 sidecar. Only a current signed catalog passes. The extracted CLI exports a mixed list and previews both target platforms, checking alias mapping, duplicate removal, separate Python series and refusal to overwrite. The test corrupts each directory signature in the disposable copy and requires import to fail. A manual run of the check workflow exercises debug staging on both platforms without uploading the archives.

After extraction, run `PatchHandler/patchhandler.exe verify-catalog` on Windows or `PatchHandler.app/Contents/MacOS/patchhandler verify-catalog` on macOS. The CLI prefers the catalog beside the executable, checks the full snapshot offline and advances the local profile checkpoint on success. The build test uses an isolated profile and also checks rejection of an altered signature on a disposable copy.

On macOS 14 or newer with Xcode tools, inspect a separately signed and stapled release using `python3 scripts/check_mac_release.py /path/to/PatchHandler.app --team TEAM_ID --version X.Y.Z`. Supply the independently reviewed Developer ID team and expected version. Each executable must target the current Mac architecture or the explicit `--architecture arm64` or `--architecture x86_64` selection. Sign the CLI with identifier `com.patchhandler.cli` and the desktop app with `com.patchhandler.desktop`. The check validates the app identity, nested signatures, team on the app and CLI, stapled ticket and system distribution assessment. It never launches PatchHandler. An unsigned development bundle must fail at codesign. A successful check does not replace a clean-machine launch test. Run `python -m unittest discover -s scripts -p test_bundle.py` for simulated failures on any host.

The bundle check also creates temporary application metadata for the actual archive and tests it with an ephemeral key against a simulated older client. The packaged CLI must reject that metadata. The archive contains neither the test signature nor the test key. These unsigned builds are for local testing. Checksums detect corruption. Publisher signing, macOS notarization and desktop launch checks are separate release steps.

## Reading a finding
Use `patchhandler advisory CVE-2026-155242` or add `--json` for a signed advisory and reviewed description. MCP `get_vulnerability_details` uses the same check. If a bundled catalog is behind the local checkpoint, only a matching, unexpired verified cached listing can supply the feed. A missing record does not establish safety. Run `cargo test --locked advisory_from_current_cache_only`.

The Vulnerabilities list pairs CVE IDs with reviewed short titles. Open a row to read the impact, affected-version evidence, fix and sources. When the publisher lists a fix but the affected interval is uncertain, the app marks the issue unverified. The CLI and MCP expose the same descriptions. Display text is bound to the exact product, CVE and publisher bulletin. A different bulletin falls back to the ID and evidence until reviewed. Run `cargo test --locked reviewed_descriptions`.

## Pending Chrome updates on Windows
In standard Windows Chrome folders, PatchHandler reads version resources without running the files. If new_chrome.exe matches the newer registration and both files identify as Chrome, the main chrome.exe version drives the comparison and JSON reports the staged version separately. This cannot identify a running process version. Unverified CVEs stay separate from confirmed affected ranges. Run `cargo test --locked staged_requires`.

## Local comparison
Compare a known stable version with a small, local Windows or macOS catalog. From the checkout with stable Rust, run

    cargo test --locked
    cargo run --locked -- windows mozilla.firefox 160.0
    cargo run --locked -- macos videolan.vlc 3.0.24

The version is supplied by you. Local comparisons read one product record and any corresponding advisory data. Refresh and explicitly approved download checks use the network. This signed development sample cannot establish security status or authorize an update. See docs/CATALOG_SCHEMA.md for accepted inputs.

Catalog revisions use YYYY.MM.DD.update in UTC, starting at 1 each day. The signed sequence remains the replay protection counter. Clients built before this change must be updated before the first publication with a separate daily counter. Run `cargo test --locked revision`.

The pilot requires a current signed publication. Expired snapshots fail closed. The CLI keeps verified records and a shared sequence checkpoint under .patchhandler/pilot-v1 in LOCALAPPDATA or HOME. It can reuse a cached record only while its signature, sequence and expiry remain valid.
Try cargo run --locked -- windows mozilla.firefox 131.0.1 to see a known match and a separate uncertain assessment. Catalog 2026.12.19.8 includes twelve Firefox and three Chrome advisories. Try `cargo run --locked -- windows google.chrome 158.0.8127.108`. Versions below the documented Chrome fix 159.0.8154.112 remain unverified because the affected range is unknown. No ESR support.


## Vulnerability evidence
The desktop counts confirmed and unverified findings separately. When every finding is unverified, the sidebar labels the total as possible. The tray uses only confirmed matches for urgent security alerts. The list orders confirmed matches first, then known exploitation, severity, availability of a fix, CVSS score and publication date. Open a row to see the sources and attribution. Assessment JSON includes advisory metadata and version intervals under findings[].details. Run `cargo test --locked --test inventory chrome_evidence_and_fix_boundary` to check the signed Chrome fix boundary and Firefox priority on both platform fixtures.

## Optional package manager evidence
The [Mac directory](cask/) contains 4,342 software listings from [Homebrew](https://github.com/Homebrew/homebrew-cask/tree/378cd6be5a59ca27ce816b92bb78bf6182ff36ce) under the [BSD 2-Clause license](cask/LICENSE.txt). Discover and CLI search include Mac listings without requiring Homebrew. Run `patchhandler verify-cask` for counts and `patchhandler cask-versions TOKEN` for per-platform labels. A null label means unknown. Casks may overlap reviewed products. These separate listings confer no installation or vulnerability coverage. Test with `cargo test --locked signed_casks`.

Use `patchhandler refresh-winget` or `patchhandler refresh-cask` for individual sources. F5 in the desktop app checks the reviewed catalog and both directories at one GitHub commit. Each keeps its own saved data on failure. The Mac refresh checks the signature first and skips unchanged downloads when local data verifies. Run `cargo test --locked mac_refresh_keeps` to exercise interruption and repair. Startup and scheduled scans stay local for this directory. Requests use a fixed GitHub commit and reuse files matching the signed hashes. A separate cache slot becomes active only after all 64 history files verify. A changed bundled index resets the selection. CLI, desktop and MCP use the same saved listings. `verify-winget` checks the bundle alone. Directory signatures authenticate a snapshot without proving it is the newest. These listings never grant installation permission. Test with `cargo test --locked refresh_keeps_verified_slot`.

On macOS, choose Updates > Check more apps (F7) or run `patchhandler cask-updates --json`. This offline check compares numeric versions from [Homebrew receipts](https://github.com/Homebrew/brew/blob/main/Library/Homebrew/cask/tab.rb) against the signed Mac directory. It uses the [macOS release tag](https://github.com/Homebrew/brew/blob/main/Library/Homebrew/macos_version.rb) and standard Caskroom prefixes under /opt/homebrew (Apple Silicon) and /usr/local (Intel). Only exact homebrew/cask tokens qualify. Duplicate tokens, alternate taps, missing tags and nonnumeric versions are skipped. When both labels include one numeric comma suffix, the check compares only the release before the comma and displays both complete labels. A build change alone does not qualify. Java major releases, .NET runtime major/minor series and .NET SDK feature bands are kept separate. Preview SDK and runtime tokens are skipped. Run `cargo test --locked cask_versions_preserve -- --nocapture` for examples. Self-updating apps can outpace their receipts. For reviewed app tokens a complete Applications scan must show exactly one mapped bundle with a matching numeric release. Missing, ambiguous or conflicting evidence increases unconfirmed_receipts. JSON marks confirmed versions with bundle_matched. Other tokens remain receipt-only hints. Test with `cargo test --locked stale_cask_receipts`. These hints grant no installation permission and never affect the badge. Custom prefixes are outside coverage. Run `cargo test --locked local_cask_receipts` for fixtures.

In Windows Updates, choose **Check more apps** or press F7 to check additional software. Search by name, package ID or version. Select a result to compare versions. Choose **Why skipped?** to see up to 50 identified apps and the reason each was skipped. The report distinguishes missing installed versions from missing new versions. Ambiguous and explicit-only rows contribute counts only. Excluded targets stay unnamed in the desktop. CLI JSON includes skipped_items with exact directory IDs and reasons, omitting raw skipped version fields. Use **Back to updates** to return. This optional online check respects mapped exclusions and leaves the badge and approval queue unchanged.

On Windows, run `patchhandler winget-updates [--json]` for an optional read-only check. WinGet may contact its source. The report contains local software versions and should stay private. It accepts the English upgrade table, checks exact package IDs and both numeric versions against signed history, and skips ambiguous or unsupported rows. Explicit-only packages are excluded. Unknown versions outside the reported total are not counted. Protected runtime comparisons stay within Python and PHP major/minor series, Java, Node.js and Rust major versions, and .NET SDK feature bands. Why skipped? reports protected branch mismatches separately for comparable numeric versions. Unsupported formats and Python package/version mismatches count as unsupported versions. Candidates are informational and may include protected runtimes. They do not change app mappings, exclusions, installation eligibility or the update badge.

Run `patchhandler winget-matches --json` to see possible matches for unmapped Windows uninstall entries. The app shows these in installed app details. Name and publisher must identify one listing (ASCII case ignored), and the version must occur exactly in its verified history. Duplicate instances remain separate. This local comparison cannot establish installation source or authorize updates.

Run `patchhandler manager-evidence --json` to see local directory counts and possible matches for supported apps. Windows checks conventional WinGet portable package roots and Chocolatey lib. macOS checks Homebrew Caskroom in /opt/homebrew and /usr/local. Each root is limited to 8192 entries. Custom paths, nonportable installs and other aliases may be missed. Leftover directories may cause a warning. No manager is executed or required.

Install and update reviews use these hints only to flag possible conflicts or unavailable evidence. They cannot identify an owner, authorize execution or convert a package to another source. Test with `cargo test --locked aliases_can_only_warn` and `cargo test --locked package_evidence_can_only_restrict`.

## Local inventory
Run from the checkout on Windows or macOS. Add --json last for machine-readable output.

    cargo run --locked -- scan
    cargo run --locked -- check --json
    cargo run --locked -- vulnerabilities
    cargo run --locked -- history

Windows scans registry entries and the current user's Store-signed main MSIX/AppX packages. Frameworks, development registrations and stubs are outside Store coverage. Store package versions and architectures describe the package. They may differ from the embedded app. Store entries remain separate from direct releases and are omitted from direct update plans and portable exports. Use Microsoft Store to manage them. A failed package query increases the unreadable count. Run `cargo test --locked store_` for source isolation and the native Windows smoke test.

macOS scans application bundle metadata. Open History > Installer receipts or run `patchhandler receipts` on macOS to list package IDs. Use `patchhandler receipts PACKAGE_ID --json` to look up one recorded version and Unix installation time. These read-only pkgutil queries run on demand. IDs must start with an ASCII letter or digit and contain only ASCII letters, numbers, periods, underscores, plus signs and hyphens, up to 255 characters. Removed apps can leave receipts behind. They never become update candidates. Run `cargo test --locked inventory::receipts` for fixtures and the macOS native test. Check evaluates exact pilot mappings against local signed files. Assessment positions correspond to inventory.instances. The vulnerabilities text view skips unmapped rows. JSON includes all rows and may contain local paths. A successful command can include incomplete coverage or unavailable shards. Inspect unreadable, status and coverage before acting. No software changes are performed.


## Refresh one product
Run cargo run --locked -- refresh macos mozilla.firefox to request signed metadata at the current public main commit. Replace the platform and ID to select a different known product. Refresh stores verified metadata in the user cache. It does not update the checkout. Older sequences are refused across products, so refresh other IDs as needed when a newer publication becomes available.


## Preview an installation
Run from a current checkout. These commands are read-only with respect to installed software.

    cargo run --locked -- search firefox
    cargo run --locked -- plan windows x64 mozilla.firefox videolan.vlc
    cargo run --locked -- plan macos arm64 videolan.vlc --json

The pilot supports Firefox en-US and VLC metadata for Windows x64 and macOS x64 or arm64. A preview does not download, authorize or launch an installer. Use **Check for updates** or F5 in the desktop to refresh the supported products for this platform. Scans stay local unless you request a refresh. The CLI and desktop cache signed comparison, advisory and installer metadata together. If the bundled catalog falls behind, plans can use the current verified cache. A new product identity still requires client support.
Interactive verify-download PLATFORM ARCH WORKERS BYTES_PER_SECOND ID... checks signed-plan hashes and discards the temporary files. Use 1-8 workers and 0 for unlimited speed or at least 1024 bytes per second. The aggregate average limit is divided across active slots. Downloads and hashing can overlap. Native inspections run one at a time in review order. Waiting files remain temporary and an invalidated approval stops further checks. Approval requires a terminal. This command never installs.



## Side-by-side runtimes
Run cargo run --locked -- runtimes or add --json to see individual installations. All detected copies are protected. Python 3.11 and 3.12 are independent, as are two copies of 3.11 in different directories. The tool does not run interpreters, uninstall older versions, or change PATH or launcher defaults. Runtime installation is currently unsupported.

Node.js detection reads Windows version resources for node.exe in Program Files/nodejs and conventional per-user nvm and Volta folders. On macOS it pairs bin/node with a [release header](https://raw.githubusercontent.com/nodejs/node/v24.13.1/src/node_version.h) under /usr/local, Homebrew Cellars, nvm and Volta. Custom roots, linked installations, pre-release builds and missing metadata can be skipped. Metadata supports inventory only. No runtime is executed. Run `cargo test --locked runtime::node` to exercise side-by-side fixtures.

PHP detection checks PHP directories under Program Files and the system drive php, xampp/php and tools/php folders. On macOS it checks Homebrew PHP and versioned PHP formula directories for paired launchers and version headers. The Windows reader checks [PHP version resources](https://github.com/php/php-src/blob/PHP-8.4/win32/build/template.rc). The macOS parser expects a [release header](https://github.com/php/php-src/blob/php-8.4.1/main/php_version.h). Development versions and conflicting metadata are skipped. Run `cargo test --locked runtime::php` for offline fixtures.

Rust detection checks the toolchains directory in an absolute RUSTUP_HOME or the default .rustup folder. The rustc host component, compiler file and channel manifest distinguish parallel pinned, stable and nightly copies. Extra compilation targets do not create toolchain entries. Linked custom toolchains may be missed. Metadata that cannot establish a compiler version leaves it unknown. Run `cargo test --locked runtime::rustup` for Windows and macOS layouts.

Java detection requires a regular launcher and a bounded release metadata file. Windows checks Java, Microsoft, Eclipse Adoptium, Amazon Corretto, Zulu and BellSoft folders under Program Files. macOS checks system and user Library/Java/JavaVirtualMachines bundles. Both also check the user .jdks directory. Symlinked installations, version managers and custom roots may be missed. Legacy version strings such as 1.8.0_402 appear in inventory, while optional snapshots retain only numeric versions. Run `cargo test --locked java_` to exercise parallel copies, platform layouts and snapshot classification.

Windows reads PythonCore registrations in both registry views. macOS checks Python frameworks under the system and user Library directories. Both inspect standard .NET SDK roots. General scan results can include a runtime registration as well as its separate uninstall entry. Virtual environments, version managers and custom roots may be missing.

## Update exclusions

Use exclusions to list preferences and exclude ID all to ignore all updates for one mapped product. For numeric versions use exclude ID major 162.0.1, exclude ID minor 162.0.1 or exclude ID version 162.0.1. The first matches 162.x, the second 162.0.x, and the third the exact numeric version with optional trailing zeros. Use unexclude with the same arguments to remove a rule. Preferences apply to update assessments only. They do not hide advisories or prevent an explicit installation preview. No automatic updates are enabled.

## Desktop
Run `patchhandler install-plan mozilla.firefox videolan.vlc --json` for a read-only review on the current computer. Discover and retry reviews run the same local checks in the background. Each state corresponds to the same position in plan.items. Checks include exact registrations, potential conflicting editions, exclusions, running processes for supported apps, destination occupancy and incomplete inventory. Windows checks both Program Files roots and consults Windows Installer for related Firefox registrations. macOS checks /Applications and ~/Applications. These checks cannot find every custom path. A similar name can warn of a conflict but never establish identity. No copy detected refers only to checked locations. Verification downloads remain separate and require confirmation. Run `cargo test --locked installation_preflight` for offline decision tests.

The local `install-plan` review ID binds the signed plan, selected registrations, destination roots, transfer limits and preflight decisions. The ID alone grants no permissions. The core recheck consumes the original in-memory review and repeats inventory, process, destination, exclusion and package-manager checks before comparing the catalog checkpoint and expiry. Run `cargo test --locked local_binding_rejects_changed_target`. Live execution remains disabled.

Discover keeps installation warnings in the final file verification results. A verified file can still conflict with an existing app. In `mcp --inventory`, `prepare_local_install` takes an array of exact product IDs in `ids` and returns the signed plan with one local decision and explanation per product. The fingerprint covers the catalog plan only. Local paths and the local review ID stay private. The tool cannot approve, download or install. Run `cargo test --locked --test mcp` and `cargo test --locked local_binding_rejects_changed_target`.

In Discover, select Firefox and choose Review to inspect the source, hash, publisher and transfer limits. Choosing **Download and verify only** starts a temporary transfer. All selected packages must support native publisher checks. Simultaneous download count and speed limits are saved locally. Demo changes stay in memory. Escape cancels the review. Installation is disabled.


On Windows or macOS, run cargo run --locked --manifest-path desktop/Cargo.toml from this checkout. Add -- --demo to exercise example installations without reading installed software or writing history. Both modes read and validate the local catalog. A packaged app will need a catalog directory next to its executable.

Tab and Shift+Tab move through controls. Control-Tab and Control-Shift-Tab cycle the six sections. Press Escape to focus the main view, then type to filter. F5 checks online and rescans. Click a row for details. In Discover select Firefox and VLC to review a batch. This preview cannot launch installers. An unreadable preferences file pauses new desktop downloads. Repair preferences.json, then choose Retry settings to reread it without restarting. If you need defaults, back up the file and move it out of the profile first. Retry never rewrites the file or resumes an earlier approval. Run cargo test --locked preferences:: for storage tests. Windows was exercised locally. Full macOS UI verification, screen-reader support, release packaging and code signing remain open.

## Local MCP preview

Build with `cargo build --locked`. Configure your chosen MCP client to launch the absolute path to target/debug/patchhandler (patchhandler.exe on Windows), with this checkout as working directory and `mcp` as its only argument. Run as your normal user. The server uses newline-delimited JSON-RPC on stdio, accepts frames up to 64 KiB and supports 2025-11-25 and 2025-06-18. Disconnect by closing stdin.

Use `patchhandler catalog-counts --json` or MCP `get_catalog_counts` for the signed revision, scope and distinct app, version and vulnerability counts. No inventory permission is needed. Missing or expired evidence returns an error. Test with `cargo test --locked index_whole_publication` and `cargo test --locked --test mcp`.

CLI search and MCP search_catalog include the original offline identities plus additional apps with current signed listings for this platform. MCP fixes its ID list at session start. Reconnect after refreshing the catalog. Search results alone never establish that a version is current. get_software_details, get_vulnerability_details (selected Firefox and Chrome CVEs) and prepare_install use local signed data. Verification may update the profile checkpoint and cache. Plan fingerprints and expiries are for review only. The server cannot execute, approve, download or change software. Unavailable or expired data can cause tool errors.

Only add a second argument `--inventory` for a trusted client. This enables list_installed_software, check_updates, check_vulnerabilities and get_audit_history. That client may share results with its provider. Results can include app names, versions, scopes, IDs, runtime families and architectures, comparison and exclusion status, findings, timestamps and scan totals. Location and registration identity fields are omitted. Display names may still contain sensitive or untrusted text. No inventory goes to PatchHandler. Missing findings do not establish safety.

With `mcp --inventory`, `explain_update_exclusion` accepts one exact product ID and numeric candidate version, for example `{"id":"mozilla.firefox","version":"162.1"}`. The result includes active matching rules and recent matching changes. Removed rules never decide the outcome. An unexcluded version can still be unavailable or incompatible. Run `cargo test --locked --test mcp` for the permission and isolation checks.

With `mcp --inventory`, `get_download_results` reads up to 100 verification receipts, newest first. It reports app ID, version, platform, architecture, times, outcome and check summary. Pending means no outcome was recorded, even if the process exited. Reading the journal leaves unfinished records untouched. A passed check does not establish installation. Retries require fresh approval.

With `mcp --inventory`, `get_installation_results` shares up to 100 local installer receipts with the connected client, newest first. Each includes product ID, version, platform, architecture, finish and check times, exit code, verification state and restart_report. Windows MSI codes 3010 and 1641 report required and initiated respectively. Other exits have a null restart report. The report describes what the installer said at the time. It cannot determine whether Windows has since restarted. Test with `cargo test --locked restart_report_survives_verification`. These historical results may differ from the current installation.

Only the macOS Firefox pilot with inventory access exposes `prepare_rollback`. Pass `{"id":"mozilla.firefox"}`. It checks the local recovery pair, current installation, publisher, policy, installer receipt and signed advisory data. A successful preview includes the current and previous versions, advisory risks, fingerprint and ten-minute expiry. It cannot execute a restore. The interactive CLI performs its own review and requires separate confirmation.

Run `cargo test --locked --test mcp` and `cargo test --locked --features firefox-pilot --test mcp` for offline protocol and permission tests. On macOS also run `cargo test --locked --features firefox-pilot guarded_handoff` for temporary recovery fixtures.

## Portable software lists

Run from the checkout with the current signed catalog. Export creates a new file and refuses to overwrite an existing one.

```text
patchhandler export selected.txt mozilla.firefox videolan.vlc
patchhandler export installed.txt
patchhandler import selected.txt windows x64 --json
patchhandler import selected.txt macos arm64
```

The Installed view and `patchhandler runtimes --json` show separate .NET, ASP.NET Core and Windows Desktop shared runtime directories in standard system and user .NET roots. Detection checks a version folder, framework dependency manifest and matching library without launching the runtime. These observations do not verify installation health or authorize replacement. Shared runtimes stay out of SDK exports.

Windows package reviews retain the detected .NET SDK and shared framework inventory together. Runtime packages require a matching stable branch from .NET 5 onward. Existing copies of the requested runtime or base runtime in that series prevent handoff. SDK packages also stop if a shared framework in their series could be replaced. Hosting bundles require manual review. After a successful installer exit, the scanner must find one new copy of the requested family and version at a separate path and retain the previous observations. This check detects changes after execution and cannot undo installer side effects.

Use Installed > **Copy with .NET SDKs**, `patchhandler export setup.txt --include-sdks` or inventory-authorized MCP `export_installed_with_sdks` to include stable .NET SDK feature bands. SDKs 8.0.100 and 8.0.112 share one `dotnet.sdk.8.0.1xx` reminder. 8.0.200 gets its own. Preview SDKs are omitted. Imports show `manual_sdk_bands` for manual setup only. Combine both CLI flags to include Python and SDKs.

To include Python, use Installed > **Copy with Python**, `patchhandler export setup.txt --include-python` or inventory-authorized MCP `export_installed_with_python`. Stable numeric Python versions contribute one reminder per detected major.minor series, such as `python.series.3.11`. A reminder omits patch, architecture, location and installation count. The desktop import preview checks for an observed series on this computer. CLI and MCP return `manual_python_series` for the requested target. These reminders never enter a download or installation plan. They neither guarantee target availability nor change existing interpreters or defaults. Older clients report them as unsupported. Run `cargo test --locked portable_python` and `cargo test --locked --manifest-path desktop/Cargo.toml parallel_python`.

Without IDs, export includes all confidently mapped installed products. Without a target, import uses the current OS and process architecture. In the desktop, use Installed > Copy app list for the entire mapped inventory, or select products under Discover and choose Copy list. Discover > Import app list reads clipboard text only on request. The preview separates installed, unavailable and unknown apps. Choose Review imported apps to recheck eligible IDs against this computer without changing your Discover selection. Downloads and installations require separate confirmation. Clipboard contents can be visible to other applications or synced by the OS.

To share exact directory listings, use Discover > Add or Add to list, then Copy list. The CLI equivalent is `patchhandler export setup.txt windows:Git.Git macos:godot@3`. Keep the exact spelling from the signed directory. An exact signed listing from the other platform resolves through a reviewed product mapping when available. For example, importing `windows:Mozilla.Firefox` on a Mac previews the Mac record for `mozilla.firefox`. The preview shows each conversion in `mappings`. An explicit target listing in the same list takes precedence over its aliases, so the product only appears in one review. Other platforms’ listings without a verified mapping stay in `other_platform`. Similar names, artwork and alternate channels never establish a match. Test both directions with `cargo test --locked --test portable reviewed_aliases`. Older clients reject the extended syntax. A directory listing identifies a package only. It does not guarantee an installer for the target architecture. Mac listings require manual setup. On Windows, select **Review Windows installs** for up to five entries. A fresh installer review checks the selected IDs again and requires separate approval. For larger imports choose **Choose Windows group**. Previous and Next show groups of up to five exact package IDs in list preview order. Each group requires a new review and confirmation. Return to Discover > Imported Windows groups to revisit the list. The current group stays selected until you navigate, clear the import, successfully import another list or quit. No installation starts on navigation. Unrelated Discover selections are preserved. Use **Review again** for failed imports independently of the active selection. Mapped app review stays separate. Test with `cargo test --locked portable_` and `cargo test --locked --manifest-path desktop/Cargo.toml imported_windows`.

MCP export_software_list takes selected IDs. import_software_list takes text, platform and architecture. Only mcp --inventory enables export_installed_list. No MCP file paths are accepted.

The UTF-8 file starts with the exact header below, followed by one lowercase canonical ID, Python series reminder or platform listing per line. Blank lines are ignored and duplicates collapse.

```text
# PatchHandler package list v1
mozilla.firefox
videolan.vlc
```

V1 accepts up to 256 distinct IDs within 32 KiB. Default installed export omits paths, versions, unmapped software and protected runtimes. Review the product list before sharing. Imports resolve current stable listings for the target. Unknown IDs and missing installer support are shown separately. Preview never installs, removes or changes defaults. Version pins and alternate channels are unsupported.

Run `cargo test --locked --test portable --test mcp` to check signed cross-platform previews, overwrite protection and the stdio interface.

## Review installed updates

Full update reviews report missing or unverified installed product IDs under `unavailable` and continue with verified entries. Explicit requests still fail as a unit. A running process can block a recommendation but never proves identity or authorizes changes. A staged Chrome replacement is distinct from the active executable and the catalog target. Save work before relaunching Chrome. Test with `cargo test --locked decisions_are_conservative` and `cargo test --locked process_formats`.

Run `patchhandler update-plan --all` or `patchhandler update-plan mozilla.firefox videolan.vlc --json`. In Updates choose Select beside one or more apps and then Review selected. With no selection, Review all covers available updates and Review matches covers the current filter. Excluded apps stay out of the review. Changing the filter, rescanning or changing sections clears selections. Click an app name for details and exclusions. A review makes no changes. Possible second editions, similar Microsoft Store apps and unreadable inventory entries block direct update recommendations. A name match alone never identifies a copy. Test with `cargo test --locked installation_preflight`. MCP clients launched with --inventory can call prepare_update with selected IDs or prepare_all_updates with an empty object for all mapped installations. Both share the CLI JSON preview, including protected and unmapped totals, per-product decisions, guidance and a review fingerprint. The signed targets include their expiry when available. These tools do not accept approval, executable paths or commands. Run `cargo test --locked --test mcp` and `cargo test --locked update_verification_keeps_only_reviewed_targets` for permission and skip checks.

Review rescans the local machine. The signed target list includes skipped products for comparison. Read decisions for each ID before interpreting a target. The JSON fingerprint covers the review, including the signed plan and its expiry when targets exist. It grants no permissions. No installation or download occurs. Missing versions, ambiguous copies, exclusions, unsupported targets and newer local versions do not become update candidates. Protected runtimes are counted separately.

Process checks for Firefox and VLC use local tasklist or ps names. Missing process data blocks their preview. Process names are advisory evidence only. Update previews check the installed binary for Firefox and VLC in standard machine locations. Windows checks x64 PE headers under Program Files. macOS checks the requested slice with lipo in /Applications. Custom paths, missing evidence or unavailable tools produce architecture_unverified. A known incompatible binary produces architecture_mismatch. Real execution still needs fresh checks for running state, architecture, installed identity, publisher signatures, local policy and user consent.

Run `cargo test --locked updates::` for offline decision and process parsing fixtures.

## Review a rollback target

In History, open an observed version increase or a verified installer receipt and choose **Check rollback**. The desktop checks the current inventory again and flags known exploitation. This action never starts an installer. Previous observations require local version history to have been enabled. Run `cargo test --locked --manifest-path desktop/Cargo.toml rollback_actions`.

Use `patchhandler rollback-plan mozilla.firefox 131.0.1 --json` or the inventory-only MCP tool `check_rollback` with id and version. The review covers one numeric target for a mapped app on this machine. It compares the target with the installed copy, checks exclusions, looks for exact versions in local signed metadata and flags confirmed and uncertain risks. The directory can omit historical versions. Coverage is partial. Multiple copies are never selected automatically. Only the Mac Firefox pilot can verify a matching local recovery bundle. This check never installs, uninstalls or restores. Test with `cargo test --locked rollback_never` and `cargo test --locked --test mcp`.

## Publisher verification preview

During approved desktop verification, Downloads shows the number of completed checks, including failures. Each row shows its current stage. Skipped selections stay outside the progress total. Switch tabs without stopping the batch. Choose Downloads or press F6 to reopen progress. If a check finishes in the background, return to a list and choose View download results or press F6. The latest unread summary remains in memory until opened or replaced by a new batch. Check History for transfer receipts. Run `cargo test --locked bounded_queue`, `cargo test --locked ordered_stages` and `cargo test --locked --manifest-path desktop/Cargo.toml progress_preserves`.

For mixed verification batches, the desktop and CLI show which apps lack a download or supported signer before confirmation. Skipped apps are part of the review fingerprint but never transferred. An empty eligible selection cannot be approved. A publisher check never falls back to a hash-only check. History covers attempted transfers. The final summary includes skipped apps separately. Publisher JSON includes `checks`, `outcomes` and `skipped`. Hash-only JSON retains the results array for a fully supported selection and returns `outcomes` and `skipped` for mixed selections. Test with `cargo test --locked approval_scope` and `cargo test --locked code_verification_receipts`.

Run `patchhandler verify-publisher windows x64 1 0 mozilla.firefox` or `patchhandler verify-publisher macos arm64 1 0 mozilla.firefox videolan.vlc` on the matching platform. Review the listed identities, URLs and hashes before typing the requested confirmation. These are live temporary downloads. OS trust checks may contact certificate services. Redirects, unknown publishers and unsupported targets fail closed. On macOS, after the image passes hash and native trust checks, this command temporarily mounts it read-only for app verification. It does not launch the app. Existing verify-download remains digest-only.

Offline fixtures run with `cargo test --locked --lib download::`. For an optional Windows trust check, set PATCHHANDLER_TEST_GH to the absolute path of an installed GitHub CLI signed by GitHub, Inc. and run `cargo test --locked --lib installed_signed_fixture -- --ignored`. This checks the expected signer and a mismatch without executing the fixture.

## Desktop status

While the desktop is running, check the Windows notification area or macOS menu bar. The icon reflects the last scan. Press F5 to refresh. Green means mapped versions match, gray indicates an incomplete comparison, yellow counts apps with updates, and red counts distinct confirmed CVEs. Red takes priority. Click to review. Unmapped software remains outside the comparison and advisory coverage is partial.

Run `cargo test --locked --manifest-path desktop/Cargo.toml badge::` for status tests and `cargo run --locked --manifest-path desktop/Cargo.toml -- --demo` to try the sample inventory.

## Download verification history
Download attempts share the original approval deadline. Connection and transfer timeouts shrink with the remaining time. Automatic retries stop when the delay would leave less than a second to download. Test with `cargo test --locked retries_share_the_original_deadline`.

During mixed update verification, progress counts apps skipped before download as well as unsupported downloads. Results preserve each reason even when verification fails. Skipped apps are outside the approved download set. Test with `cargo test --locked update_verification_keeps_only_reviewed_targets` and `cargo test --locked --manifest-path desktop/Cargo.toml mixed_verification_results`.

When an update review skips running apps, save your work and close them yourself. Choose **Review skipped or failed** to recheck their current state. The button remains available after verification of other selected downloads and includes recoverable download failures. It carries only product IDs into a fresh review. CLI and inventory-enabled MCP update previews expose the running subset as `open_apps`. Test with `cargo test --locked update_verification_keeps_only_reviewed_targets` and `cargo test --locked --manifest-path desktop/Cargo.toml retries_preserve_review_context`.

Choose Review retry after a recoverable download failure or open a failed publisher check in History. Only the app ID carries forward. Review the current version, source and settings before choosing Download and verify only. No previous approval is reused. A batch retry excludes successful checks, identity failures and checksum mismatches. Close the results to defer. Run `cargo test --locked --manifest-path desktop/Cargo.toml retries_require` for the selection rules.

Run `patchhandler verification-history` for newest entries first or `patchhandler verification-history --json` for a chronological export. The desktop History page shows verification entries above scan summaries after a refresh. Search by product ID or result. Passed means the requested checks succeeded. Installation is a separate operation.

An approved batch acquires a per-profile lock and persists pending entries before any transfer. Concurrent batches are rejected. Results are saved together when the batch returns. If completion cannot be recorded, the next history read or batch marks outstanding entries interrupted once the lock is free. Inspect the network and disk before authorizing another check. No automatic repeat occurs. Invalid logs block new checks and are left intact. Back up the profile before recovery.

Run `cargo test --locked --lib download::audit` for offline interruption, concurrent access, invalid history, mixed outcomes and retention tests.

## Manage update exclusions

Select an entry under Updates in the desktop application to exclude the listed version, a numeric prefix or all updates for that product. Settings lists active rules and lets you remove each one. Rules cover all mapped copies of a product. The demo inventory cannot change preferences. Security findings stay visible, including in the status icon. History shows additions and removals. Use `patchhandler exclusion-history --json` for a chronological export.

Major and minor mean one and two leading numeric components respectively. For calendar-style 2026.11.2, minor matches 2026.11.*. For 159.0.8154.113, minor matches 159.0.*. These prefixes make no compatibility claims. Only two to four unsigned decimal components are accepted. Exact comparison pads missing trailing components with zeros. Invalid or nonnumeric targets fail validation. Repeating an equivalent rule has no effect. To change scope remove the prior rule and add a new one.

Run `cargo test --locked exclusions::` for exclusion comparison, migration and retention tests.

## Native scheduled checks

Scheduling is off by default. Use a trusted stable executable location and a directory containing the signed catalog. The generated job references both absolute paths. Moving the checkout or executable breaks the job. Preview output contains local paths and may include your Windows account SID.

- `patchhandler schedule preview 09:30 6 --login` prints a job for 03:30, 09:30, 15:30 and 21:30 local time plus user login.
- `patchhandler schedule enable 09:30 24` asks for interactive confirmation before registering a daily check. Intervals are 4, 6, 8, 12 or 24 hours. Login checking is optional.
- `patchhandler schedule remove` asks before removing the current user's PatchHandler job. Remove before changing schedules. The packaged CLI uses its own executable folder for the job, even if launched elsewhere. Online checks at supported intervals, including optional sign-in triggers, match Settings. For an older job created from another directory, run `patchhandler schedule remove --legacy-cwd` from that original directory using the same executable. Removal still checks ownership and requires confirmation. Standalone development builds use the checkout working directory. Run `python scripts/bundle.py --debug` to preview the packaged job from outside its directory without registering it.
- `patchhandler scheduled-check --json` runs once, returning aggregate counts and recording a local summary. It never registers a job. Review results in History.

Checks run in the signed-in user's context without requiring an open desktop. They use local catalog and cache data by default. They cannot install updates. OS calendar handling governs missed runs. Scheduled scans briefly retry a busy profile before skipping. In a complete desktop bundle, Settings defaults to a daily online check with sign-in checks off. Scheduling stays off until you choose Enable schedule. Click Daily to cycle through 12, 8, 6 and 4 hours, then daily again. The preview lists local run times. At sign-in adds a check when the task or agent loads. On macOS enabling that option can also trigger a check immediately. Use Earlier and Later to adjust the local hour. Change minutes cycles through 00, 15, 30 and 45. Existing CLI schedules retain their exact minutes. Run `cargo test --locked daily` for native definition checks. To change an active schedule, turn it off first. This runs the adjacent CLI with `scheduled-check --refresh` while signed in. GitHub receives platform and supported product IDs. No installed versions are transmitted. Keep the bundle in place while scheduled. Different paths or offline CLI schedules may show as unavailable in Settings. The private operator controls its own collector separately. Standalone development builds without a CLI offer the session-only four-hour timer instead.

Run `cargo test --locked --lib schedule::` for cross-platform job fixtures and overlap tests. Actual OS registration and removal need an approved test profile.

### Scheduled notifications
Run `patchhandler history --json` or open a scheduled event in History to check notification status. The local notification field can be disabled, no_matches, quiet_hours, repeat, requested or unavailable. A future-dated receipt cannot suppress an alert after a clock correction. Test offline with `cargo test --locked notification_outcome` and `cargo test --locked quiet_hours`.

When update or security notifications are on, Settings and `schedule preview` flag checks inside quiet hours. This warning leaves the schedule unchanged. Sign-in and delayed checks use the actual local hour. Test with `cargo test --locked quiet_hours_calendar_preview`.
When another operation holds the profile, `scheduled-check` waits 1, 2 and 4 seconds between attempts. A second scheduled trigger exits immediately during this window or an active scheduled check. After seven seconds of waiting a busy profile skips this run without recording a scan or sending notifications. The next regular schedule remains in effect. This retry applies only before scanning. It never repeats a transfer or installation. Run `cargo test --locked scheduled_contention` for the lock and retry tests.

Enable Updates or Security independently in Settings. Both default to off. Only scheduled checks and the opt-in standalone session timer request automatic notifications. Both share quiet hours, repeat suppression and scheduled History entries. Opening the app, refreshing manually or displaying a completed scheduled check does not request another alert. Test with `cargo test --locked background_history`. Choose Test notification in Settings or run `patchhandler test-notification --json` for one immediate local test, including during quiet hours. The test uses a fixed message and leaves preferences, History and repeat suppression unchanged. The OS can still silence it. Updates count distinct app and target version pairs after exclusions. Security counts distinct CVEs assessed as affected, including for apps with excluded updates. Alerts show counts only. Enable Quiet hours to silence alerts from 22:00 until 08:00 local time by default. Click From or Until to advance either hour. The end hour resumes alerts. Run `cargo test --locked quiet_hours` to check daytime and overnight intervals. Checks still run. A check scheduled entirely within quiet hours will never send alerts.

Only the last requested findings digest and timestamp are saved in last-alert.json. An unchanged digest suppresses repeat requests for 24 hours. The OS may mute or discard requests. No delivery receipt is available. Run `cargo test --locked schedule::alerts` for mock delivery tests.

### Optional scheduled metadata refresh

On macOS, schedule removal accepts only an exact PatchHandler-generated LaunchAgent definition for the current CLI path and working directory. Edited definitions and jobs from another app location require manual review. It checks the stored definition; it does not attest that launchd’s loaded configuration still matches it. `cargo test --locked mac_agent_removal` validates calendar and rejection fixtures without registering or removing a job.

Preview with `patchhandler schedule preview 09:30 6 --refresh`. Use the same flag when enabling to request signed comparison metadata for mapped apps before each scheduled scan. GitHub can infer products from requested paths. The client never sends installed versions or unmapped inventory. The default remains offline. For one run use `patchhandler scheduled-check --refresh --json`. For explicit IDs use `patchhandler refresh-many windows mozilla.firefox videolan.vlc`.

One public commit lookup pins the whole batch. The client verifies the publication signature and reuses individual cached shards only if their hashes match. It verifies every requested entry before writing, then advances the checkpoint last. File replacement is atomic per file. An interrupted batch can require a new refresh. On refresh failure, the scheduled check records a failure, assesses still-valid local data and returns a nonzero exit code. A newer checkpoint can invalidate previews from an older checkout. Keep the checkout current for installer plans.

Run `cargo test --locked --lib immutable_fetch` to reproduce cold and warm request counts, mixed-platform isolation and rejection of damaged responses.

## Local version history

Use Settings or `patchhandler snapshots enable` to opt in. The next complete persisted scan creates a baseline. View changes under History or run `patchhandler snapshots show --json`. Use `patchhandler snapshots disable` to stop recording and retain prior observations. The first scan after re-enabling compares with the last saved baseline. Run `cargo test --locked --lib observations::` for instance and partial-scan fixtures.

Changes describe observed registrations. A changed registration key or path can appear as a disappearance and a new observation. This does not establish that an installation or uninstall succeeded.

On Windows run `cargo test --locked --lib inspect_synthetic_msi` to test a generated metadata-only database, wrong template, version mismatch and unsigned rejection. Firefox verify-publisher checks now include MSI identity after signature validation. A failed batch entry lists the first failed check. The receipt describes requested checks and only a passed result establishes that all completed. Older receipts default to no MSI check.

The desktop library accepts an optional compiled daily scheduling control. The public executable supplies none. It contains no operator backend or dynamic plugin loader. Demo mode disables that control. Run cargo test --locked --manifest-path desktop/Cargo.toml for desktop checks.

## VS Code download evidence
When included in a signed catalog, VS Code metadata identifies the Windows per-user EXE or macOS architecture-specific ZIP. Only the stable Microsoft release URL, matching build ID, exact package name and SHA-256 are accepted. On Windows, Discover or `patchhandler verify-publisher windows x64 1 0 microsoft.visualstudiocode` can check the Microsoft Authenticode signature and the setup version after hash verification. The command needs explicit confirmation for a temporary download. On macOS, publisher verification checks the signed app inside the ZIP using the native trust tools, expected Microsoft team, bundle ID, main executable, version and CPU slice. The ZIP itself has a catalog hash, not a standalone app signature. Test with `cargo test --locked zip_review`. VS Code 1.151.1 arm64 passed live Mac publisher verification and the signed ZIP regression fixture; see [native package evidence](docs/MACOS_PUBLISHER_VALIDATION.md). Other architectures and live installation remain unverified. Standard builds keep VS Code installation disabled. Use its built-in updater for existing copies. Catalog 2026.12.19.8 includes these four records. Test with `cargo test --locked code_updates_bind`.

## Windows VS Code update pilot

On Windows x64, build the CLI with `cargo build --locked --features code-pilot`. The optional `patchhandler update-vscode` command reviews an existing stable Microsoft User Setup installation in the current account. It requires a non-elevated interactive terminal. Press Enter to cancel before download. The exact confirmation shown authorizes a real temporary download and interactive setup. Keep your existing installation folder and settings. Cancel if the wizard asks for elevation, changes to PATH or closing apps. There is no automatic rollback. Check `patchhandler install-history` before retrying. Standard packages keep this action disabled. Build the Windows x64 desktop with `cargo build --locked --manifest-path desktop/Cargo.toml --features code-pilot` to try the same pilot. Select only VS Code under Updates, review the selection, then choose **Review VS Code update**. Only **Update VS Code** on the new confirmation starts a real download and interactive setup. Escape cancels before confirmation. Leaving after approval does not stop setup.

## Desktop installer pilot
Standard desktop builds keep direct installation disabled. The optional `firefox-pilot` desktop feature adds a separate **Review Firefox installation** action in Discover for a single eligible fresh Firefox selection. **Download and verify only** retains its existing behavior. The installation action creates a fresh local review and displays the actual destination, publisher checks, privileges and side effects. Only **Install Firefox** on that screen starts a real installation. Back, Escape, tab changes and rescans discard pending consent. Leaving the screen after approval does not stop the operation. Check the next scan for version confirmation. The desktop pilot supports fresh installations only.

Run `cargo test --manifest-path desktop/Cargo.toml --locked --features firefox-pilot` to test confirmation rules offline. Windows manual check on Titan: select Firefox in Discover, choose Review, then Review Firefox installation. Verify the final action moves from the left to the right. Cancel with Escape or Back to list. Both paths returned to Discover without a transfer. Live installation and macOS desktop interaction remain unverified.

## macOS installer pilot
A macOS CLI built with `firefox-pilot` also exposes `install-firefox`. The CLI requires explicit terminal consent and a writable /Applications folder. No elevation or launch is attempted. The pilot checks the disk image, mounts read-only, checks the signed Firefox bundle, copies with ditto into private staging, detaches and verifies the staged copy before repeating local preflight. An exclusive move fails if another entry occupies /Applications/Firefox.app. Only a completed move creates a pending version receipt. Interrupted copies may leave staging files. Live publisher downloads, installation and rollback are unverified. The native fixture uses a temporary directory only.

### Existing Mac Firefox installations
The current catalog Firefox 162.0.1 DMG matches its digest but has no outer signature, so the existing publisher policy blocks verification and installation. VLC 3.0.24 has the same outer-image limitation. See [live Mac verification](docs/MACOS_PUBLISHER_VALIDATION.md). No trust check was relaxed.

The macOS CLI with `firefox-pilot` also has a separate `update-firefox` command. This is a real, machine-wide operation requiring explicit terminal approval. It checks the old bundle signature, architecture, version, release channel, en-US locale and absence of distribution customizations, then repeats those checks before exchanging bundles. Unknown evidence blocks the update. The current package layout and live upgrade have not been tested.

The original bundle stays in /Applications/.patchhandler-firefox-previous/Firefox.app. An existing recovery folder blocks another update. If interrupted during handoff, verify which version is in each location before taking action. The directory may contain the staged version if exchange failed. Profiles and settings are outside this backup. Restoring an older version can expose vulnerabilities or break compatibility. Run `rollback-plan` in the macOS pilot CLI to inspect eligibility and known CVEs without swapping either bundle. The separate `rollback-firefox` command performs a real exchange only after typed confirmation and a second review. It requires a matching recovery pair, verified current installer result, a current signed advisory feed, no package-manager conflicts or exclusion of the target, and a closed app. No profiles are restored. The newer bundle remains in the recovery folder. The local pair, request and completion records stay there as well. Interrupted or previously used recovery records require investigation, not automatic retries. Live restore is untested.

Run `cargo test --locked --features firefox-pilot guarded_handoff` on macOS to exercise temporary directory swaps, collisions and recovery without touching /Applications.

## Windows x64 installer pilot
The standard build and desktop keep installation disabled. A separate Windows x64 CLI build with the `firefox-pilot` feature exposes `install-firefox`. This is a real machine-wide install command. Live validation and rollback are outstanding. Do not use on a production machine. Existing or ambiguous copies block it. The prompt discloses shortcuts, maintenance service, agent, target, hash, signer, download settings and elevation. A typed, single-review response is required. Download-only consent cannot authorize installation.

The pilot repeats local preflight before transfer and launch. It checks the signed catalog, SHA-256, Authenticode and MSI properties before using the Windows system installer. It holds a write-denying handle until process exit. System consent may still be needed. A new process could start after preflight. An interruption before recording the exit can leave the result unknown. Check installed apps before any retry.

Use `cargo test --locked --features firefox-pilot guarded_handoff` on Windows x64 for a simulated process with synthetic bytes. This test never runs an MSI.

The opt-in Firefox pilot reports named installation stages in the desktop and CLI: review recheck, download, publisher verification, Mac bundle staging and staged verification, installation handoff, result recording, and awaiting a scan. These are operation stages, not byte percentages or proof of version verification. The desktop Check for updates button and F6 reopen live progress while installation is active. Navigating away does not cancel or repeat installation. Final results remain available under View results. An error still requires checking local installation history and installed apps before any retry. Test approval boundaries with `cargo test --locked --features firefox-pilot install_progress`. Full live progress remains untested.

## Installer results
For native installation attempts, `install-history --json` can include verification_issue. A later complete scan distinguishes missing registrations, multiple copies, different versions or scope, and failed executable checks. Incomplete scans keep results pending. A later attempt supersedes an older pending check. Reasons contain no other app names or local paths. Older clients may reject receipts containing this new field. Use matching desktop and CLI builds. Test with `cargo test --locked diagnostics_do_not_promote` and `cargo test --locked --test mcp`.

Desktop History and `patchhandler install-history --json` show up to 100 local installer results. Download verification has a separate history. An empty list is expected unless the separate installer pilot has run.

The Firefox and VS Code pilots save an attempt after approval revalidation and before setup or bundle placement. If the journal cannot be written, installation stops. If PatchHandler closes before saving the outcome, History shows completion unknown. Check installed apps before retrying. Scans cannot promote an unfinished attempt to verified. MCP returns a null finish time for that attempt. Older builds may reject journals with start times. Keep the journal and use the current client.

A successful exit, including an MSI success requesting restart, stays pending until a later complete inventory scan. Verification requires one matching machine installation with the exact target version, expected source, edition and native executable checks. Ambiguous or mismatched scans leave the result unconfirmed. A later attempt supersedes a pending one. Missing exit codes remain unknown. The local journal contains artifact metadata, exit status and timestamps. It provides no authorization and cannot establish which process caused a version change.

Run `cargo test --locked updates::results` for offline Windows and macOS fixtures with simulated native checks.

The Windows and Mac desktop use a single dark theme with the high-contrast sidebar mark. Settings has no theme switch. Run `cargo test --locked --manifest-path desktop/Cargo.toml dark_sidebar`.

Use Control-Tab or Control-Shift-Tab to change sections. Tab and Shift+Tab move between section tabs and buttons; Enter or Space activates the focused control. With the main view focused, type to filter, then use Up and Down, Page Up and Page Down, Home or End to move through the results. Enter opens details. Space on a focused row toggles selection in Updates or Discover. Escape returns from details or clears the filter and update selection. Use Ctrl+Enter on Windows or Cmd+Enter on macOS to open an update or Discover review. Scroll details with arrows, Page Up, Page Down, Home and End. In Settings, newly focused controls scroll into view. Page Up, Page Down, Home and End scroll the page independently until focus moves to another control. Buttons expose accessible names and a visible keyboard focus border. The main view regains focus when a focused control disappears. Installation confirmation still requires the current reviewed plan and its existing consent delay. Test with `cargo test --locked --manifest-path desktop/Cargo.toml keyboard_traverses`.

### macOS VS Code pilot
The Mac desktop built with `--features code-pilot` adds a separate **Review VS Code installation** action for one fresh eligible VS Code selection in Discover. Review the actual user Applications destination, publisher identity, version, hash and transfer limit, then choose **Install VS Code** on the delayed confirmation screen. Download-only approval cannot install. Back, Escape, section changes, rescans and preference changes discard pending pilot consent. Live stages and deferred results use the same desktop view as the Firefox pilot. Existing copies remain blocked; no app is replaced, elevated or launched. The default Mac build keeps this pilot disabled.


Run `cargo test --locked --features code-pilot code_` on macOS for temporary-folder and receipt checks. Range reads of the 1.151.1 x64 and arm64 ZIP directories and link targets showed a single app root and 14 framework links per archive. The offline fixture exercises chained framework links, cycles and broken targets. The full 1.151.1 arm64 archive hash and Apple signature checks passed on the development Mac; live installation and Intel execution remain untested. The macOS CLI built with `--features code-pilot` exposes `install-vscode`; the desktop feature uses the same guarded request API. The command requests explicit terminal approval for a real fresh installation into an existing, user-owned ~/Applications. It checks the signed digest, bundle identity, architecture, version, Apple team and Gatekeeper before an exclusive move. It never replaces an existing app, elevates or launches Code. There is no automatic rollback. The next complete scan checks the installed version. Inventory checks cover the standard Applications folders only.

<details><summary>Reviewed update coverage</summary>

**Catalog 2026.12.19.8 | 15 apps | 20 versions | 15 vulnerabilities**

</details>

### Windows package installation

In Discover, type an app name or package ID and choose Install… to preview a single Windows package. Confirm installation starts a real interactive WinGet handoff. Requires Microsoft App Installer, the default Microsoft community source and English metadata with an HTTPS installer and SHA-256. PatchHandler checks the exact ID and offered version against signed history and repeats the review lookup before handoff. Reviews expire after five minutes. The deadline is checked again after the installed-package lookup. Run `cargo test --locked handoff::workflow` on Windows for simulated approval, skip, failure and version checks. No upgrade, force, hash override or auto-accept switches are requested.

WinGet resolves the installer again and enforces its own manifest hash. PatchHandler cannot pin the underlying binary independently or verify publisher signatures for this external flow. Dependencies, elevation and changes to PATH or defaults are possible. Packages needing additional agreements or unavailable versions may fail. PatchHandler skips existing copies and checks the exact installed version after a successful exit. Version detected means one exact WinGet listing matched. Ambiguous, localized or non-ASCII table output may remain unconfirmed. This observation cannot establish binary identity. History and `patchhandler manager-history --json` show local manager outcomes. The app retains up to 100 entries in manager-actions.jsonl. With inventory access enabled, MCP get_installation_results also returns manager_results without hashes. Each entry includes a summary and optional guidance. The unsigned manager_code comes from Windows for launch and wait errors or WinGet for process exits. Both manager_code and code_source are null when no code was recorded. A wait error leaves the outcome unknown. Check for a running installer before another review. Test with `cargo test --locked exact_version_only`. No automatic or MCP installations. Use `patchhandler review-winget 7zip.7zip` for metadata only and `cargo test --locked exact_install_arguments` on Windows for the offline argument test.

### Parallel runtime protection

On Windows, `patchhandler review-winget Python.Python.3.13` previews the package and lists detected Python versions. A fresh install cannot target an existing Python major/minor series. The handoff compares the runtime inventory again before launch and flags missing or changed previous copies afterward. Review is serialized with other activity. Known Node.js, Rust and Python launcher conflicts are directed to a version manager. Test with `cargo test --locked runtime::parallel`.

These checks cover recognized IDs and detected installations only. An external installer can change PATH, associations, launcher settings or dependencies. Check interactive options carefully. The follow-up check cannot restore removed files or confirm shell defaults.

### Portable apps

Open Settings > Portable apps > Add folder, or use `patchhandler folders add PATH` with an absolute path. List configured paths with `patchhandler folders --json`. Remove one with `patchhandler folders remove PATH`. Removing a folder only changes the local scan list.

The scanner examines the first 256 direct entries per selected folder (up to 12 folders). It skips links, Windows reparse points and nested directories. Windows reads EXE version resources and macOS reads app bundle version metadata. Files are never launched. A name or version alone cannot establish identity, so portable entries receive no update permission. Unavailable folders and truncated scans count as incomplete. Test with `cargo test --locked explicit_roots_only`.

### Command-line tools

The Installed view and `patchhandler scan --json` include path-command entries for known tool names on the process PATH. The scanner checks at most 96 path entries, skips relative paths and does not run discovered programs. Windows checks fixed-drive EXEs, PE architecture and available file version resources. macOS recognizes executable scripts and Mach-O headers. A standard relative link from a Homebrew bin directory into its Cellar can provide a formula release. Other links and unsupported wrappers may be missed. File metadata and formula releases may differ from upstream versions. These entries have no update permissions. Test with `cargo test --locked inventory::commands`.

### Recheck a Windows installation

Use History, Recheck or `patchhandler recheck-winget Git.Git --json` with the exact package ID from `manager-history`. The latest entry for that package must be unresolved, including cases where Windows lost track of the installer. A later match preserves the original wait error and cannot establish process completion. Check for a running installer before another review. PatchHandler checks the signed directory and asks WinGet to list that ID. WinGet may contact its source. No installer runs. One exact version match adds a separate observation and keeps the earlier outcome. This cannot establish which installer placed the files. A runtime preservation warning still requires manual review. WinGet tables with a Source column must identify winget. Unrecognized layouts, partial fields and conflicting rows remain unconfirmed. Test with `cargo test --locked recheck_preserves_original_receipt` and `cargo test --locked manager_version_column_boundaries`.

### Local Mac check

From the public repository on a Mac with Rust stable and Python 3.11+, run `python3 scripts/check_macos.py`. This builds the native CLI, uses a disposable home for four Python versions, three SDKs, four shared framework installations and two JDKs, checks both Mac listing architectures and previews a daily schedule without registering it. The scanner can read system installation folders. No inventory is printed or sent. The first build may fetch dependencies. Run `python3 scripts/bundle.py --debug` to repeat the checks on the packaged CLI. Interactive desktop and platform signing checks remain separate.

### Background checks on battery

Settings > Background checks and notifications > Only refresh when plugged in is off by default. When enabled, the session timer and scheduled CLI skip online metadata refresh on battery or unknown power and still scan locally. The scheduler records scheduled-refresh-deferred. Open the History entry to see why saved data was used. CLI and inventory-authorized MCP history expose the optional refresh_deferred field (battery, power_unknown, network_limited, network_unknown or settings_unavailable). Older entries omit the reason. Unreadable settings also defer unattended network refresh. Manual checks, explicitly approved downloads and the separate private collector are unaffected. A deferred check waits for the next normal run. Use matching CLI and desktop builds because older versions may reject the new preferences or history field. Test with `cargo test --locked background_power_policy`.

Settings > Background checks and notifications > Skip metered networks is off by default. Enable it to require an unrestricted Windows Internet profile or a connected Mac path without the expensive or constrained flags. If cost is unknown, unattended metadata refresh waits until a later check. The app still checks local records. Manual checks and approved downloads can use data. These settings affect the public client, not the private collector. Run `cargo test --locked network_limits_are_opt_in` and `cargo test --locked native_cost_probe -- --nocapture`.

Windows Discover labels mapped installed apps and keeps them out of fresh installation selections. Possible matches based on name, publisher and version remain hints. WinGet review requires an exact package query indicating no existing copy before showing confirmation, then checks again immediately before handoff. The CLI preview can also return Already installed. Test with `cargo test --locked existing_copy_cannot_get_an_install_confirmation` on Windows.

When a scheduled check finishes, the paired desktop refreshes its local view and status icon once idle. The notification does not launch the app, repeat the online check or add a second history record. Both executables need this feature.

Closing the main desktop window hides it while its status icon is available. Click the icon or launch PatchHandler again to reopen. Right-click the Windows notification icon or Mac menu-bar icon for Open and Exit or Quit. Use the last button in Settings or Ctrl+Q on Windows to exit completely. The menu disables quitting during active work, including schedule changes. On Mac, Cmd+W hides the window and Cmd+Q quits. Closing a demo or companion window still exits that window.

Vulnerabilities, `patchhandler vulnerabilities --json` and inventory-authorized MCP `check_vulnerabilities` share distinct CVE counts. In advisory_summary, confirmed_cves counts IDs affected on at least one installation. unverified_only_cves counts the remaining uncertain IDs. The confirmed_kev_cves subset counts distinct affected CVEs listed in CISA KEV. A listing date records catalog inclusion. It cannot establish exploitation of a particular installation. A changed set of confirmed KEV IDs can trigger a new count-only security alert during the repeat window, subject to opt-in and quiet hours. Test with `cargo test --locked opt_in_counts`. New checks store the same aggregate advisory_summary in local History. Open a check in History, run `patchhandler history --json` or use inventory-authorized MCP `get_audit_history`. The affected field counts installations, while confirmed_cves counts distinct vulnerabilities. Older entries and inventory-only scans omit the summary. The totals represent the check before notification preferences are applied. No app names or CVE IDs are added to scan history. Per-copy findings remain available. with_advisories counts installations with partial feed coverage among all observed installations, including unmapped ones in the denominator. Unknown coverage on a mapped app prevents a green check. Unmapped apps do not contribute findings. Run `cargo test --locked --test inventory advisory_counts` for duplicate and mixed-status cases.

Select a finding in Vulnerabilities to read its summary, fix guidance and exploitation status. Show technical details reveals published affected ranges, dates, reporting credit, score vector and original references. In the expanded view, Open publisher advisory and Open CVE record use the default browser for validated HTTPS sources. The browser contacts the chosen site only when you activate a link. PatchHandler adds no local inventory or paths to the URL. A listed fix can require a manual publisher update. Unverified findings retain that label even when a fix is known. Test with `cargo test --locked --manifest-path desktop/Cargo.toml advisory_summary`.

The Vulnerabilities sidebar shows the distinct confirmed count first, a possible count when there are only uncertain findings, and a question mark when no installation has advisory data. Catalog totals, revision and the current list summary are exposed as accessible status text.

The tray icon uses the PatchHandler window frame with a green check for current mapped apps, a red count of distinct confirmed CVEs taking priority over a yellow count of apps with updates, and a gray question mark for incomplete checks. Run `cargo test --locked --manifest-path desktop/Cargo.toml badge` to check status selection and rendering.

In Downloads, choose **Stop downloads** to interrupt active verification transfers and skip waiting downloads. Completed transfers can finish their hash and publisher checks. This control does not stop installers. Stopped items appear in History and require a new review to start again. Run `cargo test --locked stop_` and `cargo test --locked --manifest-path desktop/Cargo.toml stopped_download` for offline checks.

The desktop embeds [reviewed application artwork](icons/) locally. Run `cargo test --locked icon_index_matches_packages` to check package IDs and digests and `cargo test --locked --manifest-path desktop/Cargo.toml exact_icons` for desktop mappings.

Windows repeats the runtime scan after checking for existing packages. Following a successful Python series install it requires every prior interpreter record plus one new PEP 514 registration matching the requested version at a distinct recorded path. Registration checks do not establish binary identity or PATH order. Missing or conflicting evidence requires manual review. Run `cargo test --locked side_by_side_requires_new_registered_target` for offline checks.

History rechecks for Windows .NET SDK and shared runtime installs compare a fresh scan with the original local inventory fingerprint. They require one new target at a separate path and all previously reviewed .NET copies. Bundled shared frameworks in the target series are allowed only when the original review required them to be absent. Missing fingerprints, changed installations or incomplete scans require manual review. Test with `cargo test --locked interrupted_dotnet`.

History rechecks for Python series installs require the exact WinGet version, a separate target registration and a match against the reviewed interpreter set. The local manager receipt stores a SHA-256 fingerprint of that set without individual interpreter paths. Older receipts without a fingerprint and changes to the interpreter set require manual review. This verifies registrations only. Run `cargo test --locked interrupted_python` for recovery fixtures.

### Install several Windows apps

In Discover, use Add on up to five packages, then Review installs. Remove edits the selection. Clear discards it. Install continues to offer a single app when the selection is empty. Unavailable offers appear under Excluded from approval. Only the ready apps can be confirmed. If none are ready, no confirmation is offered. No installation begins during review.

Confirm the displayed set once. Each package is rechecked in selection order under the same activity lock and its own five-minute review deadline. Windows may still prompt for each installer. Failures and expired offers appear in the combined results. The next eligible item can continue. Leaving the view does not cancel installation. Use **View installation results** afterward. History also keeps the most recent combined report available until the next batch result or app exit. Hiding a pending installer review discards it. A confirmed batch continues when hidden. In Discover, **Review again** starts a separate review for preparation skips, installer failures and expired offers from the most recent batch. Only package IDs carry over. The new review needs fresh confirmation and leaves unrelated selections intact. **Dismiss retry** clears this session list. A runtime warning, unknown installer completion or lost result suppresses the shortcut for that batch. Check unconfirmed versions in History first. Runtime warnings require manual review. WinGet manages its own transfers. This workflow is for fresh installations only.

Run `cargo test --locked publication::winget::handoff` on Windows for simulated batches, mixed eligibility and retry selection. No installer is launched by this test.

History and `patchhandler manager-history` show WinGet exit codes or Windows launch and wait errors in decimal and hexadecimal. JSON includes the optional unsigned `manager_code`. The code belongs to WinGet or Windows and may differ from a nested installer result. Older entries have no code. If Windows cannot confirm process completion, runtime preservation cannot be verified, or a result cannot be saved after handoff, PatchHandler skips the remaining apps in that batch. Check for an active installer before starting another review. Run `cargo test --locked publication::winget` for offline diagnostics and interrupted batch fixtures.

### Preview Windows installs from the CLI

Run `patchhandler review-winget 7zip.7zip Notepad++.Notepad++ Git.Git --json` on Windows for a read-only preview of one to five distinct package IDs. WinGet may contact its source for metadata. The command shares Discover's checks, never starts an installer and does not issue approval tokens.

Schema 1 lists eligible offers in selection order under `ready` with their versions, installer types, URLs, SHA-256 values and optional runtime notices. Check `skipped` for IDs and reasons even on exit zero. If no review can be prepared, the command exits nonzero and reports the review error. Omit `--json` for readable output. Offline checks use `cargo test --locked --test winget_review` and `cargo test --locked batch_excludes_unavailable`.

### Confirm a Windows installation in the terminal

`patchhandler install-winget ID... [--json]` can install real software. Use `review-winget` for a preview instead. The install command prepares a new review of one to five package IDs. Check the versions, sources, checksums and any skipped apps. Type the displayed one-time phrase to authorize only the ready offers. Press Enter to cancel. Stdin and stderr must be terminals. JSON changes stdout only. No unattended confirmation is accepted.

Each offer gets a fresh check before its turn. WinGet manages the downloads and may request elevation or display installer prompts. The command exits zero only when every selected version was observed. Other outcomes, including cancellation and partial batches, exit nonzero. Schema 1 returns an error or a result containing individual items, a readable message and IDs eligible for fresh review. Items with no manager state include a detail explaining why. Use manager-history for recorded exit codes.

Test without running an installer with `cargo test --locked requires_exact_fresh_terminal_phrase`, `cargo test --locked --test winget_review` and `cargo test --locked batch_success_requires_every_version_observed`.

### Read package versions through MCP

Call `get_package_versions` with the exact `platform` and `id` returned by `search_catalog` and integer `offset` zero. For example, use `{"platform":"windows","id":"Microsoft.VisualStudioCode","offset":0}`. Each page contains up to 32 entries. Follow `next_offset` until null and restart if the directory revision changes. Windows entries are catalog version labels in directory order. Mac entries carry a platform tag and a version that may be null. The count covers entries, so multiple Mac tags can report the same version. No inventory access is required. A listing does not indicate installability, update priority or vulnerability status. Test with `cargo test --locked --test mcp`.

Windows package review checks running processes for the reviewed app mappings, protected runtime families and 35 additional package IDs including Steam, Spotify, Docker Desktop, Teams, Git, R and Acrobat. The exact image names are listed in MANAGER_IMAGES in src/updates.rs. Shared processes may block multiple editions. A different executable name can go undetected. Review JSON reports process_check coverage. When no check is available the confirmation asks you to close the app first. A detected process or unavailable process list blocks that item before review and again before launch. Reviewed app mappings also check exclusions, incomplete inventory and conflicting copies. No apps are closed. Run `cargo test --locked manager_image_guards`, `cargo test --locked manager_checks_preserve` and `cargo test --locked exclusion_added_during_final_lookup` for offline fixtures.

Before a fresh Windows package handoff, PatchHandler checks standard WinGet package directories and known Chocolatey aliases in addition to the package manager list. Conflicting records or unreadable directories require manual review. Custom source suffixes can cause conservative skips. Directory names stay local and are omitted from manager evidence JSON. These checks cannot prove installation origin or authorize an update. Run `cargo test --locked manager_directory_vetoes` and `cargo test --locked fresh_package_respects` with offline fixtures.
