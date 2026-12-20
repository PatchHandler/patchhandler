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

## Keyboard and accessibility follow-up

The shared desktop now exposes section tabs with selection state, named buttons, result lists and rows, scan summaries, and detail documents through GPUI's AccessKit bridge. Tab/Shift-Tab traverse controls; Enter/Space use the same click handlers as pointer activation. Control-Tab/Control-Shift-Tab switch sections. Escape restores the main-view focus for filtering and list navigation. GPUI's focus-lost callback restores the main view when a focused button disappears.

The Apple silicon demo build passed desktop formatting, Clippy with warnings denied, all 16 desktop tests and the feature-gated installation-consent test. Interactive macOS automation observed the accessible controls and detail text after the first redraw. Tab produced a visible focus border. Enter activated the Installed section; Down/Enter opened an app's details; Shift-Tab/Enter activated Back; Control-Tab still changed sections after Back removed the focused button. An accessibility Pick action on a result opened the corresponding details. Control-Shift-Tab reached Settings and exposed the theme button. No settings were changed and no download or installation was approved during these checks.

This follow-up includes upstream commit 6761e87's shared status-icon mark and separate confirmed-CVE/update counts, and 79f02a0's queued-download cancellation. Their shared desktop tests pass on macOS. The Dock .icns artwork is unchanged by those commits. VoiceOver speech and navigation, high-contrast mode, keyboard scrolling to offscreen Settings controls, Windows execution and clean-machine checks remain unverified. These changes are separate from the already published unsigned preview.

## Preferences recovery and Settings scrolling

Using a separate local profile selected through HOME and LOCALAPPDATA, launch a local development .app with `preferences.json` containing malformed JSON. The desktop must show the paused-download warning and Retry settings. Retrying the invalid file must keep the warning and preserve its exact bytes. Replace only the test file with `{"schema":1,"light":false,"workers":4,"rate_mib":5}`, then retry: the warning must disappear, Settings must show four workers and 5 MiB/s, and the file bytes must remain unchanged. Retry clears pending reviews and never starts a download or installation. It is unavailable while an operation is busy. The native macOS check passed this sequence without restarting the process.

Settings now tracks its own scroll position. Home shows the theme button and keyboard help; End shows the bottom update-exclusion panel. Page Up/Down scroll by a viewport. These keys do not apply when a detail document is open or a modifier is held. The Mac QA session observed Home/End movement and exercised Page Down without changing settings. Selecting a different section resets the Settings scroll position. The follow-up below validates automatic keyboard focus reveal; VoiceOver still needs verification.

## Firefox pilot progress

The shared runner offers `install_with_progress` and eight fixed stages. The Mac publisher verifier reports private staging and staged-bundle verification; Applying installation is reported only after the final local review recheck succeeds. The desktop forwards stage events over a bounded channel, can reopen the live view through F6 or the header button, and retains final results when the user navigates away. It does not treat a finished copy or installer exit as verified installed version evidence.

Run `cargo test --locked --features firefox-pilot install_progress` for an offline signed-catalog fixture that rejects a wrong approval before any progress event and rejects a missing local review before download or profile mutation. Run the full feature-gated root/desktop suites and existing guarded-handoff fixtures for consent, publisher checks, exclusive placement and recovery. No live Firefox download, native installation or rollback was approved for this milestone. The complete live stage sequence and UI timing still require validation with explicit installation approval. The default published preview has the pilot disabled.

## Live publisher package checks

See [the package validation report](MACOS_PUBLISHER_VALIDATION.md) for exact versions, hashes, sizes, commands and outcomes. VS Code 1.151.1 arm64 passed live publisher and bundle verification, including the new explicitly ignored signed_mac_code_zip_fixture's positive check and negative digest/version cases. Firefox 162.0.1 and VLC 3.0.24 matched their catalog digests but their outer DMGs had no code signatures, so existing trust policy rejected them before inner app inspection. The verification CLI returned nonzero for the mixed-result batch. No signature policy was relaxed and no app was installed or launched.

## Automatic Settings focus reveal

Settings buttons now retain focus handles by element ID while rendered. A newly focused control scrolls into view with its padding and focus border; an already focused control does not pull the view back after manual scrolling. Registry entries disappear when their controls leave the rendered view. Geometry tests cover already visible controls, controls above and below the viewport, controls taller than the viewport, and both scroll limits.

In a separate native .app with a disposable LOCALAPPDATA profile, Control-Shift-Tab twice opened Settings from Updates. Shift-Tab focused the last snapshot control and automatically revealed its full focus border near the bottom. Home then returned to the theme button without snapping back. Another Shift-Tab focused the preceding bandwidth control and revealed it. Leaving and reentering Settings preserved keyboard navigation and rebuilt controls for the current Settings view. No setting was activated, no snapshot collection was enabled and no download or install was started.

The first interactive run caught a rendering issue that geometry tests alone did not cover: `Window::refresh` ignores requests during prepaint. The corrected implementation schedules the redraw on the next frame; the native smoke test then passed. VoiceOver speech/navigation, very large custom Settings lists, high contrast and Windows interactive execution remain unverified.

## Guarded VS Code desktop installation pilot

Build the desktop with `cargo build --locked --manifest-path desktop/Cargo.toml --features code-pilot`. For one eligible fresh Code selection in Discover, Review VS Code installation prepares a new request, and only the separate delayed Install VS Code confirmation starts it. The CLI and desktop now use the same request implementation. The default Mac desktop remains unchanged until the feature is explicitly enabled.

Root `cargo test --locked --features code-pilot code_` checks exclusive placement, missing consent, missing local review, changed directory identity and changed permissions with temporary folders. Desktop `cargo test --locked --manifest-path desktop/Cargo.toml --features code-pilot` tests current visible consent and rejects changed summaries, absent text, immediate activation and download-only or Firefox prompts. Combined `firefox-pilot,code-pilot` desktop checks exercise both compilation paths together. The default root suite passed 118 tests; the Code root suite passed 121. Desktop suites passed 17 default, 18 Code-only and 19 combined tests, alongside formatting and Clippy with warnings denied.

A separate native app with a disposable LOCALAPPDATA profile and bundled catalog reviewed the already installed Code copy. It displayed that the copy needs manual review and offered only Download and verify only; Review VS Code installation and Install VS Code were withheld. Escape returned to the list. No download or installation was approved. Positive live fresh installation, replacement recovery and post-install version confirmation remain unverified. No existing app or runtime was changed.

## Packaged icon lookup

The source Dock mark matches current main. A fresh iconset build generated all ten expected PNG dimensions from 16 through 1024 pixels; iconutil created and decoded the .icns successfully. A separate native development .app launched with that icon, and macOS NSWorkspace icon lookup rendered the PatchHandler mark rather than a placeholder. Direct live Dock UI inspection timed out and remains unconfirmed. No icon asset, Dock preference, signing or published release was changed by this check.

## Native Settings entry point

The macOS application menu includes Settings… with Command-comma. Its window action uses the same Settings selection path as section navigation, discards pending reviews, focuses the main view and refreshes read-only schedule status. It does not apply settings or register a schedule. In a separate demo .app with a disposable LOCALAPPDATA profile, Command-comma changed the selected section and heading to Settings. Control-Tab returned to Installed; choosing Settings… from the application menu returned to Settings. The test app was then quit. Desktop formatting, Clippy with warnings denied and all 17 default tests passed.

## Nested Applications inventory

`cargo test --locked inventory::app_paths` verifies separate top-level/nested app paths, no bundled helper traversal, no link cycle, missing roots, invalid roots and entry/folder/depth truncation. `python3 scripts/check_macos.py` now creates two distinct user-scoped Code plist fixtures, one nested two folders deep, plus a bundled helper and a folder link. The real native scan returned exactly the two expected user locations and versions with their existing catalog identity; it omitted the helper and link. The same run passed all nine side-by-side runtime fixtures, platform listings and read-only schedule preview. Fixtures contain metadata only; no app executable is launched or installed.

Traversal is limited per Applications root to four folder levels, 256 folders and 4096 entries. A skipped deeper directory or exceeded bound marks the scan incomplete. Links remain outside the checked locations. This is bounded discovery, not a whole-disk inventory guarantee. Root formatting, Clippy and 121 default tests passed (four native/operator fixtures ignored); the desktop default suite passed all 17 tests.

## Current extracted package smoke test

At source revision 268676e, `PATH="$HOME/.cargo/bin:$PATH" python3 scripts/bundle.py --debug` built a local unsigned arm64 archive. The expanded packager checks the extracted application metadata, CLI and GUI executable permissions, and iconutil decoding of all ten iconset members with exact PNG dimensions. It also passed archive content comparisons, the native runtime/nested-app/daily-preview fixtures, signed catalog and directory checks, tamper rejection, cached advisory fallback, archive release-review fixtures and rejection of disposable test credentials. The final local archive SHA-256 was `285a7105b8fa5e0033cc3ebdb21017d127350e07222d1c2dee14c62afe2079b0`. Build timestamps can change this checksum.

The archive was separately extracted into a temporary directory and its actual .app launched in demo mode with an isolated LOCALAPPDATA profile. Command-comma opened Settings, keyboard section navigation reached History and Discover, and Discover displayed the fifteen verified Mac pilot products plus directory listings from the bundled data. Command-Q closed the app. No catalog refresh, download, install, schedule registration, signing, notarization or publication occurred. This is an Apple silicon development-machine smoke test; clean-machine Gatekeeper behavior, Intel execution, VoiceOver and live Dock rendering remain unverified.

## Visible inventory coverage

Installed now offers Scan coverage after a completed scan. It describes the checked locations, Mac folder/entry/depth limits, link and app-bundle boundaries, and the distinction between discovery and publisher verification. A partial scan retains the observed list but displays a warning across sections and labels the summary count unreadable or skipped. Its coverage text explains that fresh installation requires a complete scan. Opening the view uses ordinary section navigation, so pending approvals are cleared. No scan, refresh or install starts from this view.

A separate native development .app used a disposable LOCALAPPDATA profile with deliberately malformed search-folders.json. The UI showed the partial warning and count, Scan coverage opened the read-only explanation, and Escape returned to Installed. The app was then quit. No private inventory was committed. The model test verifies partial/complete/demo wording and that installation paths, names and identities do not leak into coverage details. Desktop formatting, Clippy with warnings denied and all 18 default tests passed.

## Schedule removal definition check

`cargo test --locked mac_agent_removal` validates all five supported intervals at three boundary/ordinary times, with login and refresh both on/off, including XML-escaped application paths. It rejects changed commands, labels, extra arguments/keys, invalid calendar numbers, changed executable or working directory, trailing edits, oversized definitions and substring-only lookalikes. The CLI reads at most 65537 bytes and accepts at most 65536. Only the complete generated definition for the current CLI path and directory can proceed to the existing launchctl removal.

Root formatting, Clippy with warnings denied and all 122 default tests passed (four existing native/operator fixtures ignored). This is stored-definition validation, not a live launchd configuration attestation or a concurrency guarantee against external edits. No LaunchAgent was registered, unloaded or removed during these checks. Live registration/removal testing still needs explicit approval.

## Optimized local candidate

At client revision 45e9548, `PATH="$HOME/.cargo/bin:$PATH" python3 scripts/bundle.py` passed all extracted-package, metadata, executable, icon, native CLI, catalog/directory, tamper/fallback and disposable release-review checks in release mode. The local archive `target/bundles/PatchHandler-0.1.0-aarch64-apple-darwin-release-unsigned.tar.gz` was 8,830,127 bytes with SHA-256 `8a8bf62f00256d41e700438edbf104f9d3e99e17ee999c3a6ee4aa5716a702d0`. This candidate uses the default read-only Mac feature set. The checksum identifies this build; archive timestamps are not reproducible.

A separate extraction launched with demo inventory and an isolated LOCALAPPDATA profile. The optimized app displayed the bundled catalog comparisons, opened Scan coverage with sample-only wording, and opened Settings via Command-comma. The test process was closed; no patchhandler-desktop process remained afterward. Last-window shutdown was not conclusively observed in this run. No refresh, download, install, signing, notarization or publication occurred. Gatekeeper on a clean machine, Intel execution, live installation/rollback and assistive technology validation remain outstanding.

The extracted-native-package CI step now runs on every Mac push/pull request as well as manual workflows. Windows packaging remains a manual workflow step. No binaries are uploaded or released by this check. YAML parsing passed locally; the new automatic CI condition still requires a completed GitHub run.

## Isolated last-window shutdown and Intel CI

The optimized 45e9548 app was extracted again and given a unique temporary bundle identifier solely for lifecycle QA, avoiding collision with other local PatchHandler bundles. With demo inventory and a disposable LOCALAPPDATA profile, Command-comma opened Settings. Command-W then closed the only window. A read-only process lookup for that unique extraction path returned no process. No subsequent app lookup was made, so the observation did not relaunch the app. This resolves the inconclusive last-window check from the preceding run; no app source change was needed.

Both core and desktop CI matrices now include `macos-15-intel`, listed by [GitHub’s hosted runner reference](https://docs.github.com/en/actions/reference/runners/github-hosted-runners) as an Intel runner. Each asserts `platform.machine() == "x86_64"` before building. The ordinary Mac conditions also run native inventory/schedule fixtures, opt-in pilot checks and extracted-package checks there. YAML parsing and matrix assertions passed locally. Actual Intel build/test/package execution remains pending the first completed run; GUI, Gatekeeper, publisher downloads and live installs on Intel are not established by adding this job.

## Archive architecture labels

The packager now checks the actual Mach-O slices of both extracted executables with lipo. An arm64 archive requires the exact aarch64-apple-darwin compiler host and one arm64 slice in each executable; an Intel archive requires x86_64-apple-darwin and one x86_64 slice. Unsupported hosts or mismatched slices fail before a candidate is accepted. A native debug package passed the complete packaging checks. Separate calls against the extracted bundle accepted the correct host and rejected opposite-CPU and non-Mac host labels. No payload was executed by these architecture checks. See [remaining release gates](MACOS_RELEASE_GATES.md) for the completion audit; this check does not establish Intel execution or clean-machine compatibility.

## Shared artwork integration and Mac listing fix

Merged main through 7fcab73, including Windows protection changes and five new credited images. Root formatting, Clippy and 125 tests passed (four ignored); the initial desktop suite passed 18 tests. The merged debug bundle passed extraction, architecture, metadata, iconset, native fixtures and catalog/fallback checks.

A native dark-theme screenshot exposed that the Windows Inkscape listing used its new icon while the Mac cask listing still used an initial. The fix retains each signed cask token on its listing row and passes a source-typed artwork lookup. Exact Inkscape and Luanti Mac listings now share the corresponding existing SVG handles and white backplates; identities, separate rows and install availability remain unchanged. Pandoc, Neovim and Zola have no matching cask listing in the checked directory, so no speculative alias was added.

After the fix, desktop formatting, Clippy and all 19 tests passed. The new test checks signed directory names, source separation, same image handles/backplates, unknown/variant fallback and absence of cask icons outside Discover or for unknown reviewed identities. Native screenshots of both Inkscape and Luanti confirmed the Mac and Windows rows render the same legible artwork in dark mode. A disposable demo profile was used, then the test app was closed. No download, installation, signing or publication occurred. This checks app-list artwork, not the live Dock icon.

## First completed native Intel CI

[Run 50570679288](https://github.com/PatchHandler/patchhandler/actions/runs/50570679288) at 104a365 completed both Intel jobs successfully. The core and desktop jobs passed their x86_64 runner assertions, locked formatting/Clippy/tests and applicable Mac pilot checks. The core job also passed native runtime/nested-inventory/schedule fixtures; the desktop job passed both-pilot checks and extracted native packaging. This establishes automated execution on the Intel runner for that revision. It does not establish interactive GUI, Gatekeeper, real publisher downloads, installation or rollback on Intel. Subsequent architecture-label and artwork changes still require their own current-branch CI results.

## Normal-theme contrast and light Settings review

The regression test `theme_text_and_keyboard_focus_have_sufficient_contrast` calculates linearized sRGB luminance for both palettes. Text, muted text, accent and warning colors pass 4.5:1 on all four page/panel/selected/hover surfaces; the accent focus border passes 3:1 against each. Black/white and identical-color reference ratios also pass. The existing colors were unchanged. Desktop formatting, Clippy with warnings denied and all 20 default tests passed.

A separate native demo app with a disposable profile switched its own ephemeral theme to light. The normal-size Settings screenshot showed legible labels, keyboard instructions, sidebar counts and branding. No system appearance setting was changed. Attempts to resize through UI automation did not change the window geometry, so minimum-window-size validation remains unverified. The test app was closed. These checks do not establish OS high-contrast support, full visual coverage or VoiceOver usability.

[CI run 50570942126](https://github.com/PatchHandler/patchhandler/actions/runs/50570942126) at 345a71f passed all configured jobs, including both Mac CPU matrices and native extracted-package checks with actual executable architecture validation. Later artwork and test additions still need their own CI results. The live-install/Gatekeeper test-machine selection remains open; the existing development-machine Code copy is not an eligible fresh-install target.

## Refreshed current release candidate and combined pilots

The default release candidate was rebuilt at b7b8022345b7033eb6ab5c8dec873ec2c15304c1, including shared artwork integration and contrast regression checks. The complete native packaging script passed. The archive is 8,834,201 bytes with SHA-256 `1b25e835990f5325b310e8fa7c6074665d7f634edaf6ae2d9f5a0f7361c06341`. It remains a local unsigned arm64 build with direct install pilots disabled. No new publication occurred.

Both projects also passed Clippy with warnings denied and full tests using `--features firefox-pilot,code-pilot`: 135 root tests (125 library plus ten integration, four ignored native/operator fixtures) and 22 desktop tests. These are combined compilation and fixture checks, not live installation evidence. The [staged live plan](MACOS_LIVE_TEST_PLAN.md) records the remaining procedure, prerequisites and approval boundary. No clean/disposable test Mac has been selected.

## Local signing and Gatekeeper assessment of current candidate

The b7b8022 default release archive (SHA-256 `1b25e835990f5325b310e8fa7c6074665d7f634edaf6ae2d9f5a0f7361c06341`) was extracted into a temporary directory without launching it. On the development Mac, `/usr/bin/codesign --verify --deep --strict PatchHandler.app` and `/usr/sbin/spctl --assess --type execute --verbose=4 PatchHandler.app` both exited 1 with `code has no resources but signature indicates they must be present`. Signature display exited 0 and reported identifier `patchhandler_desktop`, arm64 app-bundle format, `flags=0x20002(adhoc,linker-signed)`, `Signature=adhoc` and `TeamIdentifier=not set`.

The unsigned label therefore means no valid Developer ID-signed application bundle or notarized distribution, rather than absence of compiler-generated Mach-O signing metadata. Native trust assessment rejects this candidate. Packaging, checksums and local source launches do not establish Gatekeeper acceptance. No signing command, quarantine modification, security-setting change or app launch was performed by this assessment. Clean-machine distribution checks and an approved signing/notarization process remain separate open gates.

## Minimum-size native follow-up

A disposable isolated checkout changed only the initial WindowBounds from 1050×730 to the existing 780×510 minimum; product defaults were not changed. Native screenshots covered compact Updates, Installed, Vulnerabilities, advisory details, Discover artwork and Settings. Keyboard End revealed the last runtime row and the advisory footer; all six sections remained navigable. Full Settings with a disposable profile and a deliberately invalid folder list also revealed the final snapshot control with its full focus border while the partial-scan warning stayed visible. No preference control was activated in the full-profile check.

This exposed a real sidebar issue: a possible-finding count touched the Vulnerabilities label. The product fix adds horizontal spacing, prevents the two text items from shrinking into each other and permits wrapping to a second line. The corrected compact screenshot showed separate label/count lines and retained all section controls, catalog totals and status text. Desktop formatting, Clippy and all 20 default tests passed. The initial-size fixture validates compact rendering, not interactive window resizing. Private inventory and screenshots were not committed.

## Dark-only desktop and current GitHub sync

Fetched and merged main through 580ac60, including shared update-review behavior, Windows pilot protections, source-aware artwork aliases and sidebar cleanup. At the user’s request, the shared desktop now has one dark palette and no theme switch. This supersedes earlier light-theme QA notes. The light palette and light sidebar image are no longer loaded by the UI. The legacy preference field stays readable for profile compatibility.

A native development .app launched with a disposable valid profile containing `light: true`. Settings had no theme control in its accessibility tree, and its screenshot used the dark palette and dark sidebar mark. The profile file remained byte-identical. No user profile or system appearance setting was changed. The compact sidebar spacing fix is retained.

The merge also exposed stale generated artwork aliases in an incremental test build. The build script now reads the current icon index at execution time and explicitly watches it. Both artwork tests and all 21 default desktop tests then passed; root default tests passed 130 cases. Formatting and Clippy passed for the changed projects. Combined-pilot Clippy and tests also passed: 140 root tests and 23 desktop tests. Final native packaging is recorded separately after completion. No live install, signing or publication was performed.

## Synced Windows dark-only commit and final local bundle

Main subsequently published the same dark-only direction in 9b6644d. Synced through 5536ab8, retaining the Mac sidebar wrapping and build-time icon-index fixes. The current profile field follows main’s private, defaulted legacy representation; there is no public theme action. New shared close-to-tray behavior is separate from the appearance check and still needs a native lifecycle smoke test.

At merge revision 6cd7ead, formatting, Clippy and default tests passed in both projects: 130 root tests and 22 desktop tests. Combined firefox-pilot/code-pilot checks passed 140 root and 24 desktop tests. The two Python package fixtures passed. The optimized native bundle passed extraction, architecture/role, metadata, all ten icon sizes, native inventory/calendar fixtures, catalog/directory and release-review checks. Its size is 8,932,012 bytes and SHA-256 is `c5d9e9454f79ab0b3888868877207aeb9592025df27cc0e7cffe783e8fcee330`.

Native codesign verification and Gatekeeper assessment of this exact archive’s extracted app both returned exit 1 with the same missing-resource-envelope message as the preceding unsigned candidate. No signing or publication occurred. The [live plan](MACOS_LIVE_TEST_PLAN.md) now identifies this dark-only candidate. Historical light-mode checks above do not describe the current UI.

## Resident Mac lifecycle and subsequent GitHub sync

The default release app from 6cd7ead was extracted into a disposable directory, assigned a unique QA bundle identifier and launched with a separate LOCALAPPDATA profile. Command-comma opened Settings. Command-W retained the primary process. Launching the same executable again with the same profile returned exit 0, left exactly the same primary PID and restored the Settings accessibility window. The native application menu exposed Quit PatchHandler; selecting it terminated the unique QA process, confirmed by a later read-only process lookup without another app lookup. No schedule or installation control was activated.

Direct status-icon Open/Quit remains unverified: SystemUIServer inspection timed out, and the hidden backing-window screenshot was not sufficient to establish on-screen visibility after closing. The second-launch and application-menu observations do not substitute for testing those status-icon commands.

Fetched GitHub main through 0450dbb, which already contained the Mac branch and added explicit Settings exit controls, active-work quit protection and offline scheduled-result refresh. The branch fast-forwarded without conflict. Root and desktop formatting and Clippy with warnings denied passed; default tests passed 131 root cases (four ignored) and 25 desktop cases. These checks do not establish live schedule registration or active-install interruption behavior.

The 0450dbb default release package passed extracted architecture, metadata, ten decoded icon sizes, native inventory/calendar fixtures, catalog/directory and archive-review checks. The archive is 8,943,093 bytes, SHA-256 `38d2278fdaffd647a287cc97f3422e84dcd4ca9657dafcaaf60826c1717987a2`. An isolated native QA copy with a legacy light preference opened dark. Command-comma and End revealed the final Settings panel, including the menu-bar lifecycle explanation and fully visible Quit PatchHandler button. Clicking that button terminated the QA process, confirmed by a read-only path-specific process lookup. Active-work quit protection remains unverified in a live operation.

A separate, unmodified extraction of this exact archive still failed codesign verification and Gatekeeper assessment with exit 1 and the missing-resource-envelope message. No signing, security-setting change, live installation, schedule registration or new publication occurred. The live plan now identifies this replacement local candidate.

## Native scheduled-result refresh and hidden-window quit guard

The 0450dbb release executable was launched as a uniquely identified temporary QA app with a disposable LOCALAPPDATA profile. Its sole configured additional search folder held an inert synthetic .app containing only a version plist. Installed, filtered to that fixture, displayed 1.0.0. After changing only the synthetic plist to 2.0.0 and creating/removing a payload-free `checked-` temporary file in that profile's desktop-activation directory, the same native view displayed 2.0.0. The history.json file remained byte-identical with one event; the activation directory was empty. Command-Q terminated the QA process, confirmed by a read-only path-specific process lookup. No schedule was registered or executed, and no real application was modified. This establishes the native local-refresh path, not live launchd registration, hidden-window visibility or review deferral.

Reviewing GPUI 0.3.0's App::dispatch_action exposed a separate quit gap: absent an active window, Quit goes straight to the global handler, bypassing the desktop element's work guard. The Mac global fallback now reads the existing can_quit predicate from every remaining desktop window and exits only when all allow it. Unexpected or unreadable windows fail closed. This shares the existing busy/daily/install/progress decisions rather than introducing another state policy. Desktop formatting, Clippy with warnings denied and all 25 default tests passed. The live active-work interruption case remains unverified; no installation was started to test it.

[CI run 50575751899](https://github.com/PatchHandler/patchhandler/actions/runs/50575751899) at 14a092d completed all seven jobs successfully, including both Mac CPU matrices and extracted packaging. Later scheduled-refresh/quit changes need their own CI results.

The guard change also passed combined-pilot Clippy and all 27 desktop tests. The default optimized bundle at 50af647 passed the complete native packaging checks. It is 8,944,513 bytes with SHA-256 `d22041a12b4f84685f57c87275a95939905df6469e23ec4e7fcf83702168352a`. An unmodified extraction still failed codesign/Gatekeeper assessment with exit 1 and the missing-resource-envelope message. A uniquely identified QA copy opened Settings through Command-comma, exposed the idle Quit control, accepted Command-H followed by Command-Q and then had no remaining process at its exact path. This is an idle native smoke test; automation may activate the app when sending keys, so it does not independently establish the no-active-window dispatch branch or busy interruption behavior. No live install, schedule registration, signing or publication was performed.

## Packaged CLI to native desktop interoperability

The isolated 0450dbb release QA app was restarted with the same disposable profile. Installed displayed the inert version-only fixture at 2.0.0. After changing that fixture to 3.0.0, its bundled CLI ran `scheduled-check --json` with the same LOCALAPPDATA profile, without --refresh. It exited 0 and appended exactly one scheduled-check history event. The already-running native view then displayed 3.0.0. After Command-Q, the CLI-produced history file remained byte-identical, its activation directory was empty, no last-alert.json existed and a path-specific process lookup found no QA app. No real app was modified, no schedule was registered and notifications were disabled by the disposable default preferences. This tests actual CLI/history/native-refresh integration; the earlier test used a synthetic signal only.

The native `scripts/check_macos.py` fixture now also runs the CLI's offline scheduled-check with an absent activation directory and then with a pre-existing empty one. Both runs must preserve prior history, append one scheduled-check event, report no unavailable assessments and leave no signal residue, LaunchAgent folder or alert receipt. It runs under the existing disposable fixture home with notifications off and no metadata refresh. The script passed locally. These checks do not establish live launchd registration/removal, notification delivery or hidden-window visibility.
