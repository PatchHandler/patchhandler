# Unreleased

Catalog 2026.12.30.1 (sequence 11, expires 2027-01-06 22:18 UTC) renews 2026.12.24.1 a day before it expired. It adds OBS Studio 33.1.0 on Windows and Mac and Obsidian 1.16.2 on Windows. Microsoft re-dated all 16 VS Code advisories on 2026-12-30 with no other change, so only their updated times differ; ranges, fixes, severities and scores are unchanged, as are all installer records and checksums. The client verified it offline in a disposable profile (15 apps, 20 versions, 44 vulnerabilities).

CLI: `check` and `vulnerabilities` print "N apps not checked: the signed catalog could not be verified..." under the header when mapped apps could not be compared. Before, an expired catalog showed only `catalog_unavailable | catalog unknown` on each row, which was easy to read past. Checked live on Windows with the release package and the already expired signed catalog 2026.12.20.1 from commit 35e52b6, in a fresh profile: `verify-catalog` and single-app lookups refuse it ("invalid or expired publication"), `check` lists Chrome, Edge, VS Code and Discord as not checked and offers no updates, and the desktop app records 4 unavailable and 0 updates. A profile that still holds an unexpired cached catalog uses that instead ("verified cache"). Test with `cargo test --locked an_unverified_catalog`.

Desktop: the "Folder list unavailable" note is covered by tests without a window. `saved_folders` returns no list for a damaged or empty file (left unchanged) and an empty list when none is saved, and `missing_folders_note` gives the note or "Loading...". Test with `cargo test --locked -- unreadable_folder damaged_folder` in `desktop/`.

CLI: the damaged-file hint now also appears for `folders` and `install-history`, whose parser errors arrive wrapped in an I/O error. A new test (`cargo test --locked a_damaged_list`) checks that a damaged or invalid folder list is refused by both load and add/remove, and is never rewritten; the desktop's "Folder list unavailable" note depends on that.

Desktop: when the saved portable-folder list cannot be read, Settings shows "Folder list unavailable" under Portable apps instead of dropping the panel, matching how Update exclusions already reports an unreadable list. The damaged file is not changed, and the scan still counts it as an unreadable source. On Titan the app stayed open with a `search-folders.json` containing `{not json`; the panel text itself was not checked on screen.

CLI: offline or blocked catalog downloads say "could not download catalog data. Check the internet connection and try again" instead of "failed to fetch bounded catalog response"; an oversized download says it was discarded. When a saved file is damaged, the parser error is followed by a line saying where saved data lives. Damaged files are still refused, never repaired or removed, and the exit code stays 1. On Titan, `refresh-winget` through a dead proxy fails in 2 seconds with the new message, and a `history.json` containing `{not json` is refused and left in place.

Desktop: the decisions behind Open at sign-in are plain functions with a test: only the resident copy started with `--at-sign-in` goes to the tray, a second copy started at sign-in stays out of it, and hiding needs a ready tray icon. Behaviour is unchanged; on Titan the rebuilt app ran with no visible window when started with the flag and showed its window without it. Test with `cargo test --locked sign_in_start` in `desktop/`.

CLI: errors print their message ("Error: Package receipts require macOS") instead of Rust's debug form (`Custom { kind: Unsupported, .. }`, `DeferredReview { .. }`); the exit code stays 1. Empty `history`, `install-history`, `manager-history`, `verification-history`, `exclusion-history` and `folders` say so instead of printing nothing; `--json` output is unchanged. Try `patchhandler receipts` on Windows or `patchhandler install-history` on a new profile.

MCP: the `export_software_list` description says the IDs are the ones `search_catalog` returns and that one unknown ID rejects the whole list. Errors stay a single generic message so local paths and feed text never reach the client. A read-only pass on Titan exercised every MCP tool, CLI search, export, import, install and update plans with an empty profile; nothing was installed. Test with `cargo test --locked`.

Catalog 2026.12.24.1 (sequence 10, expires 2026-12-31 22:17 UTC) renews the signed catalog before 2026.12.20.1 expired. It adds Firefox 162.0.2, Brave 1.101.68, HandBrake 1.12.0 and Zoom 7.3 on Windows and Mac and Obsidian 1.16.2 on Mac; the three Firefox installers match Mozilla's SHA256SUMS. It publishes 13 VS Code advisories fixed in 1.145.3 (44 vulnerabilities in all) and the reviewed upper bounds for Chrome CVE-2026-125350 (CISA known exploited, before 157.0.8103.50) and Firefox CVE-2025-2857 (before 136.0.4). Three VS Code records changed only their update date. Check with `patchhandler verify-catalog` and `patchhandler windows google.chrome 150.0.0.0 --json`. The VLC Windows download still redirects and is not offered directly.

Expired catalog: a supported app whose catalog check fails now says why in its details: the signed catalog could not be verified, for example because it expired, so its latest version and security facts stay unknown. The summary line counts such apps ("15 not checked: catalog unavailable"). A new test confirms that past the catalog's deadline neither the catalog nor a copy cached while it was valid is used. Test with `cargo test --locked --test inventory expired_catalog` and, in desktop, `cargo test --locked unavailable_catalog`.

Linux Flatpak updates (Phase 3 preview): `flatpak-updates [--json]` reviews Flathub app updates in user and system installations, and `update-flatpak ID` runs one after a fresh typed code. It pins the exact commit and refuses other remotes, running apps and excluded versions. Flatpak still asks about permissions and runtimes, and the new commit is checked afterwards. Never run on Linux. Test with `cargo test --locked flatpak`.

Automatic updates now follow the battery and metered-network limits in Settings even when a scheduled check runs without `--refresh`. Before, only the refresh honored them.

Desktop Settings (Windows): an Automatic updates button turns automatic updates on or off for every supported app and shows how many apps are chosen individually. Off by default. Saving a default automatic-update setting now writes schema 1. Not yet checked on screen.

Automatic updates, opt-in (Windows): `automatic-updates on ID | off ID | all on|off | status`. Scheduled checks silently upgrade covered apps from the update allowlist, current-user copies only, five at most, through the same rechecks as a reviewed update. Open apps are skipped, agreements are never accepted and History records every result. Off by default; no desktop control yet; no live run. Test with `cargo test --locked automatic`.

WinGet rollback pilot: with `--features rollback-pilot`, `rollback-winget ID VERSION` replaces one installed copy of an app supported by `update-winget` with an older version from the signed directory. It requires a fresh typed ROLLBACK code and uses the exact pinned installer with `--force`. Exclusions block the target. Leading zeros such as 7-Zip 24.08 order correctly. Standard builds are unchanged. Live downgrades are untested. Test with `cargo test --locked rollback_`.

Linux scheduling and sign-in (Phase 3 preview). `schedule enable` on Linux writes a systemd user service and timer (`~/.config/systemd/user/patchhandler-check.{service,timer}`) with the same local times, an optional run two minutes after sign-in and `Persistent=true` catch-up, then enables the timer with `systemctl --user`. `schedule status` and removal accept only units this installation wrote, byte for byte. Paths with `%`, quotes, `\`, `$` or control characters are refused. Alerts use `notify-send`. Open at sign-in writes `~/.config/autostart/patchhandler.desktop`. The Linux code compiles and is unit-tested in every test build, but no Linux session has run it yet. Reproduce with `cargo test --locked systemd_units` and `cargo test --locked startup`.

Settings can open PatchHandler at sign-in. It is off by default. On Windows it writes a `PatchHandler` value under the current user's `Run` key; on macOS it writes `~/Library/LaunchAgents/com.patchhandler.desktop.plist`, which launchd loads at the next sign-in. Both start this copy of the app with `--at-sign-in`, which puts it straight into the notification area or menu bar; without a tray icon the window stays open. Only an entry written for this exact copy counts as on. An entry for another copy is shown so it can be replaced, and a temporary App Translocation copy is refused. No administrator rights, service or shell command. Unit tests on Windows; the sign-in itself is not yet observed on either platform.

Linux inventory (preview, Phase 3): `scan` on Linux reads Flatpak apps (`flatpak list --app`, with their system or user installation) and the apt or dnf packages someone installed on purpose (`dpkg-query` with `apt-mark showmanual`, or `rpm -qa` with `dnf -C repoquery --userinstalled`). Reading is read-only and bounded in time and size. Entries with empty, oversized or control-character fields count as unreadable. Nothing is mapped to a catalog identity, so every Linux entry reports as unmapped and no update is claimed. Tested with fixtures on Windows only. The Ubuntu CI job builds it natively; no Linux desktop package is built. Reproduce with `cargo test --locked inventory::linux`.

Point Mac users at macos-signed-v0.1.0.4, built from dcfbb24 with the temporary-location schedule fix, signed and notarized for Apple silicon and Intel.

Refuse to preview or enable a daily schedule while macOS runs the app from a temporary App Translocation copy, which would break the schedule later. Settings and the CLI explain how to move the app to Applications. A schedule that already matches can still be turned off. Verified with fixtures, not yet in a translocated app.

Run the Mac running-app test with a copy of the test binary, because macOS 27.2.1 kills copied system utilities at launch.

Publish windows-preview-v0.1.0.4 from 5ebdba5 (Actions run 50722964975) with the schedule registration fix. Its archive SHA-256 ad50b38e727bc4e8562418f42fb0496bc8591255a1fa5ac6e59b813adf769864 equals the runner output. It remains unsigned and was not run on a clean machine. windows-preview-v0.1.0.1 cannot enable daily checks.

Add Developer ID signed and notarized Intel archives to macos-signed-v0.1.0.3 (SHA-256 c64ef72936aeaa288b55afb5867569d6492fb4149b7100c8a5f3d99aff5351b5). Verify live daily-schedule registration, one calendar run with an alert request, and removal with the signed app.

Add `scripts/sign_mac.py` to Developer ID sign, notarize, staple and verify an unsigned Mac archive from `scripts/bundle.py` in one step. Notary credentials stay in a Keychain profile.

Point Mac users at both signed and notarized archives on macos-signed-v0.1.0.3. The Intel build (SHA-256 c64ef72936aeaa288b55afb5867569d6492fb4149b7100c8a5f3d99aff5351b5) was built from 95bb782 under Rosetta and passed `check_mac_release.py --architecture x86_64`. It has not run on Intel hardware. Tell users to move the app into Applications first, because a quarantined copy opened in place runs from an App Translocation path.

Fix daily schedule registration on Windows. PatchHandler kept its temporary task definition open while `schtasks /Create` read it, so Windows refused the file as in use and Settings showed "Schedule unavailable". The CLI `schedule enable` had the same fault. The definition is now closed before registration and still removed afterwards. Run `cargo test --locked --lib task_definition` for the regression check. On Titan (Windows 11 Pro x64), a release bundle with this fix registered the task from Settings, Task Scheduler ran `scheduled-check --refresh` with result 0, History recorded the scheduled check with notification `requested`, and Turn off removed the task. The balloon was not seen because Do Not Disturb was on, so visible notification delivery remains unverified.

Point the macOS download at the Developer ID signed and notarized Apple silicon preview macos-signed-v0.1.0.3, built on a Mac from 95bb782 (archive SHA-256 be83eea801d7d8c7be2c128fa1b1fc347a133d73cfb2f2b47aff5ff681888e94). Clean-machine launch, Gatekeeper on a downloaded copy and Intel signing are not yet verified. The Windows preview stays unsigned.

Move bundled Mac data into `PatchHandler.app/Contents/Resources` so the app can be Developer ID signed and notarized. `Contents/MacOS` now holds only the CLI and desktop executables. Limitation: a daily LaunchAgent enabled from an earlier Mac preview uses `Contents/MacOS` as its working folder and no longer matches the expected registration. Removing and re-enabling it in this build has not been verified.

Add a tag-triggered Windows x64 unsigned-preview workflow that mirrors the macOS one: it checks the shared client and desktop, builds and verifies the release archive on a native runner, confirms it cannot pass the release signature check, then publishes a labeled GitHub prerelease. Tags beginning `windows-preview-v` trigger it.

Point the macOS download at preview v0.1.0.2, built from 101af0d like the current Windows x64 candidate. Its published archive matches the CI build output. It remains unsigned and unnotarized.

Clear restored suggestions immediately when daily package checks are disabled in Settings.

Wrap update review controls in narrow desktop windows.

Show the current PatchHandler license notice in desktop Settings.

Verify that Windows package and macOS offline checks leave daily suggestions untouched.

Expire saved daily suggestions while the desktop stays open and refresh the tray count.

Restore recent opted-in daily package suggestions in Updates on offline reload. Revalidate signed targets and exclusions before display and keep installer approval separate.

Refresh the local platform directory alongside installed records during opted-in online background checks. Reuse verified files and skip package lookups after a refresh failure.

Keep other ready apps when splitting a mixed setup review. Show both eligible Mac setup choices and preserve remaining matches when a deferred update disappears.

Bind Windows History rechecks to the displayed receipt so a newer attempt cannot silently replace the selection.

Recheck one unresolved Windows upgrade during opted-in online daily package checks. Preserve the original result and record a later exact version match separately.

Keep unverified SDK and toolchain replacements out of Windows installer handoff and Windows and Mac update suggestions. Preserve searchable version history.

Run opted-in package checks even without primary matches. Flag incomplete daily results and additional scheduled updates after an offline desktop reload.

Add a separate daily opt-in for eligible Windows and Mac package updates in scheduled history and notifications. Run now shares the same lookup with Updates.

Add an optional broader online desktop check for Windows and macOS. Clear old package suggestions and selections when a scheduled result arrives.

Keep Windows updates available for fresh review when every app is open or a process starts during approval. CLI JSON errors identify retryable process checks.

Windows users can select up to five individual updates with the mouse or Space, then review them together. Retry eligible failures from Updates with fresh approval, or dismiss the reminder.

Keep the desktop tray and Updates sidebar counts in sync after Check more apps. Include supported Windows suggestions and Mac receipt matches verified against installed bundles. Confirmed vulnerabilities retain priority.

Expand Windows interactive update review to 21 packages and veto matching Chocolatey directories. Keep supported Check more apps results in Updates until the next scan, with separate approval for publisher downloads.

Mac VS Code pilot updates now retain a local recovery record. History and inventory-authorized MCP can review the previous bundle. A one-use restore requires fresh terminal approval and preserves the newer copy.

Fix the Mac build of local WinGet history by sharing runtime identification without Windows process or installer code.

Add a separate opt-in VS Code update review for macOS CLI and desktop. Share Firefox’s atomic exchange helper and preserve the prior user bundle. Fresh installations still require an empty destination.

Show the previous and requested versions on Windows update attempts in desktop History, CLI and authorized MCP results. Keep the original version on recheck. Older builds cannot read journals containing the new field.

Windows desktop now offers individual and filtered batch review in Check more apps. Update confirmations, expiry and retries stay separate from Discover installs.

Add Windows CLI review and explicit interactive update approval for nine WinGet IDs. Recheck installed version, scope and installer selection before launch. Fresh installs retain --no-upgrade.

Add `security/`: CVE records from the CVE List and NVD linked to every listed WinGet and Homebrew version, with per-version affected, not affected or unknown status, shared CVE facts by year and a reviewed `products.tsv` for identity. All links are unreviewed. See `security/README.md`.

Add 266 app icons from Simple Icons whose name is unique on its platform and whose publisher or installer host matches the brand.

Check both extracted desktop packages for non-interactive download refusal and recovery of interrupted and cross-platform installer receipts.

Bind the interactive Windows VS Code pilot to fixed setup options requesting no restart, app closure or PATH addition.

Explain per-app unattended installation limits and hold redundant downloads while a previous install awaits verification.

Invalidate stale WinGet confirmations when the selected package has a newer local result.

Prevent repeat direct installations while verification is pending and invalidate approvals after a new attempt for the same product.

Retry an active schedule from Settings without changing the next trigger. Recheck the native registration before using online or local mode.

Keep other apps available for review when one installer record is missing from a mixed update batch. Reject altered records.

Recheck direct installation results from History and discard observations when another attempt replaces the selected receipt during a scan.

Start a separate single-app review from a mixed desktop pilot batch and keep retryable skips in the session.

Recognize 13 additional VS Code advisories, including a Windows-only disclosure. Keep the three previous records on their separate fix boundary.

Merge the explicit-tag unsigned Mac preview workflow without creating a tag or publishing a release.

Validate optional signed version boundaries for two desktop browser CVEs while preserving fix-only results in catalog 9.

Catalog 2026.12.20.1 adds 13 Chrome and three VS Code advisories. Check a sample with `patchhandler windows microsoft.visualstudiocode 1.134.0 --json`. Older Chrome versions with only a known fix remain unverified.

Withhold the green desktop check for mixed inventories and show advisory coverage counts on the gray status icon.

Clarify how Command-W works in the Mac desktop and demo.

Bind asynchronous companion reviews to a single confirmation and discard dismissed results.

Bind each optional companion action to its own single-use confirmation.

Prioritize exact catalog matches and numeric Python branches in Discover, CLI and MCP. Use the same result order for keyboard and pointer selection.

Dismiss pending reviews on Mac Hide and prevent late archive checks from reopening a dismissed review on either desktop.

Clear expired download and direct installation reviews on Windows and Mac using the signed plan deadline.

Show the Windows installation confirmation only during its review window. Recheck expired batches in the original order with fresh consent.

Exercise portable Python discovery and scan folder removal in the extracted Windows and Mac packages.

Recognize selected portable CPython prefixes on Mac and reject ambiguous, mismatched or oversized framework version headers.

Preserve unregistered Python interpreters in selected Windows portable folders and keep them out of patch replacement proposals.

Detect parallel fnm Node installations on Windows and Mac. Flag conflicting folder and runtime versions without executing Node.

Protect detected Node installations when reviewing six Windows version managers. Skip manager-based Node branch suggestions on Windows and Mac.

Test packaged CLI and MCP portable plans across four targets, including denied inventory access and tampered directory signatures.

Export Python series and stable .NET SDK bands together from Installed or inventory-enabled MCP. Runtime entries remain manual reminders.

Suggest an alert-friendly check time for fully muted schedules and list remaining alert times for partially muted schedules.

Reject redirected application release folders and lock files before staging, including Windows reparse points.

Explain failed setup exits in History, CLI and MCP while keeping restart requests and unknown outcomes separate.

Add publisher links for manual recovery in Updates, failed History entries and single-app retry results.

Let users defer failed or skipped downloads and updates until later in the same desktop session. Keep the two review lists separate across later batches.

Add separate Firefox update confirmation to the optional Mac desktop pilot. Block update actions for skipped or mixed selections and keep unsigned disk images blocked.

Explain skipped Mac update suggestions by signed listing, including conflicting receipts, protected branches, affected releases and incomplete installed app evidence.

Highlight matching Mac directory versions in Discover, add a local Mac CLI lookup and open Homebrew listing pages for manual setup.

Check declared minimum macOS versions for the selected architecture before placing staged Firefox and VS Code pilot bundles.

Skip exact installed aliases in desktop import groups and add local inventory comparison for CLI and inventory-authorized MCP imports.

Reject unexpected files beside packaged Windows and Mac executables, linked data directories and unsupported file types in packaged catalog trees before release signature checks.

Check Mac app signatures and bundle identity when verifying direct installer results and rechecking existing receipts.

Retain requested WinGet architecture and scope in local receipts. Require the selected scope for immediate and later version checks while checking both scopes for existing copies.

Show and recheck WinGet architecture and scope filters, interactive setup and potential elevation before a Windows package handoff.

Clear the desktop green check when the signed catalog expires, including when the window is hidden or the scan used a cached record. Preserve existing update and security alerts.

Skip Windows Python package handoffs when a recognized versioned, debug or free-threaded interpreter is open. Check pyenv preservation in Windows and Mac package builds.

Detect and preserve side-by-side pyenv Python installations on Windows and Mac without running interpreters or changing defaults.

Compare direct installer receipts with current inventory from History, CLI and inventory-authorized MCP without changing the original result.

Share scheduled check results across Settings, `schedule last` and inventory-authorized MCP audit history.

Show the latest scheduled result in desktop Settings, including failed or deferred refreshes, partial results and checks older than the current interval.

Verify native Windows and Mac runner targets in CI. Manual checks also validate separate installer-pilot packages.

Allow a desktop host to specify an absolute signed catalog directory at startup. Standard package discovery is unchanged.

Allow separately confirmed recovery of a corrupted staged PatchHandler archive without replacing the original or running an installer.

Keep app names and icons stationary when moving focus between rows.

Keep update icons aligned when selecting rows and explain the separate VS Code review and verification choices in the Windows installer pilot.

Package interactive Firefox and VS Code pilots separately and check the installer command gates on extracted builds.

Skip fresh ChatGPT installs on Windows when the existing desktop package family is present. Check for running ChatGPT, Zed and LibreOffice processes before WinGet handoff.

Show which apps were open at the last check in Updates. A fresh review still checks running processes.

Trim transparent borders from local browser icons so they align with other app artwork.

Show local Chrome and Edge icons when available on Windows and Mac, plus Firefox on Mac.
CLI and MCP update previews now report the next step for each product and explicitly identify that unattended installation is unavailable.

Stop downloads now interrupts network retry waits during verification. Installer retries are unchanged.

Check more apps now counts releases already offered in Updates separately on Windows and Mac. Windows also explains unconfirmed installations in Why skipped?

Windows explains skipped update suggestions when a reviewed app has multiple copies, a pending update or conflicting installation evidence.

Show affected installation counts in scheduled security alerts and recheck repeat suppression when another copy becomes affected.

Read the active Windows or Mac check schedule with `schedule status` or `schedule status --json`. The output omits account identifiers and executable paths.

Choose local-only or online scheduled checks in Settings on Windows and Mac. Existing offline CLI schedules for the same bundle are recognized.

Identify failed manual refreshes by catalog component and skip downloading unchanged Windows directory indexes after signature and local file checks.

Reuse verified bundled product metadata during manual desktop and CLI refreshes, including the first check on a new profile.

Embed Apache NetBeans artwork on Windows and Mac and Apache CouchDB artwork on Mac.

Expose known disk image signature failures to the website exporter through the shared Rust core.

Report known unsigned Mac images in CLI, MCP and desktop installation and update reviews before prompting users to close an app.

Skip two previously verified unsigned Mac disk images before desktop download and explain the failed signature requirement. Keep manual CLI verification available.
Retry failed process checks and incomplete inventory checks alongside open apps in update review. Only confirmed running apps appear in open_apps.

Withhold the green status check when a requested catalog refresh fails or is deferred. Keep confirmed vulnerability and update counts visible.

Show Conda environment names in Installed while keeping setup exports limited to Python series.

Detect and preserve separate Conda Python environments on Windows and macOS without executing interpreters.

Protect existing Python installations during Windows reviews for 15 additional distribution packages and skip ambiguous version suggestions.

Keep Mac receipt suggestions for Flutter, Mono, Julia, R and additional SDKs within their major and minor series. Skip ambiguous Python distribution upgrades.

Recheck a signed application release's validity after hashing the archive and before recording it as the latest offer.

Keep the latest pending main push in CI while the active Windows, Mac and core checks finish.

Skip Windows package handoffs for 26 more apps when their processes are running, including Signal, KeePass and Wireshark.

Keep other Windows and Mac update suggestions visible when excluding one result.

Bound Windows and Mac process queries and Mac metadata, architecture and receipt checks with a shared reader.

Limit Windows package lookups to 45 seconds and 1 MiB each. Installer execution stays independent.

Include failed final Windows package and inventory lookups in Review again when the installer never started.

Check Windows ZIP and Mac tarball members against staging before extracting development packages.

Embed publisher SVGs for the exact Windows Deno and Alacritty listings.

Check a saved PatchHandler update from Settings in builds configured with an independent release key.

Bind saved application archives to the exact reviewed offer and recheck them offline with verify-staged-release.

Verify local exclusion privacy and removal in packaged Windows and Mac import tests.

Explain exact Windows and Mac listing exclusions in inventory-authorized MCP sessions. Share Mac build parsing across desktop, CLI and MCP.

Flag local all-version exclusions in directory imports and skip them when grouping Windows installation reviews.

Exclude individual directory suggestions by exact version or listing on Windows and Mac. Keep runtime branches independent.

Apply exclusions and signed advisory checks to additional Windows and Mac update suggestions before displaying them.

Compare pending Windows Chrome builds against each CVE without clearing findings for the installed copy. Expose blocked release CVEs in MCP update checks.

Keep blocked, excluded and staged releases visible without counting them as available updates. Separate target CVEs from installed findings.

Withhold direct Windows and Mac installer offers for releases inside signed affected ranges.

Check signed advisories for the exact Windows installer version and block published affected ranges before handoff.

Show platform-specific security fixes and searchable CVEs in Discover release details.

Reopen the latest download or direct installation report from History or F6, including after hiding the window.

Keep the latest Windows batch report in History for the session. Closing to the tray dismisses pending installer reviews while approved work continues.

Review skipped, failed or expired Windows installations separately from the Discover selection.

Put scheduling and notifications first in Settings and announce the schedule preview to screen readers.

Choose online check intervals and optional sign-in checks in Settings. Preview local times before enabling a schedule.

Verify existing .NET installations when rechecking interrupted Windows SDK and runtime installs.

Check shared .NET runtimes during Windows package review and verify new SDK and runtime copies after handoff.

Detect side-by-side .NET, ASP.NET Core and Windows Desktop shared runtimes separately from SDKs.

Optionally preserve stable .NET SDK feature bands as separate manual reminders in portable lists.

Check imported and selected app lists in the background. Hiding the window or dismissing the check discards its result.

Exercise portable lists and damaged directory signatures in extracted packages. Check four Python series in the native Mac fixture.

Resolve reviewed Windows and Mac aliases across portable lists and show each conversion before review.

Review large Windows imports in separate groups of up to five without replacing unrelated Discover selections.

Share exact signed Windows and Mac listings in portable app lists and review imported Windows packages separately.

Optionally carry separate Python series in portable app lists as manual setup reminders.

Choose quarter-hour start times in Settings and retain exact minutes when reading existing daily schedules.

Use the desktop bundle directory for CLI schedules on Windows and Mac, with explicit removal support for older working directories.

Keep installation warnings after Discover file checks and expose local installation reviews to inventory-authorized MCP clients.

Keep skipped apps and their reasons in mixed update verification results.

Keep apps skipped while open in update results and offer a fresh review after closing them.

Keep distinct CVE, CISA KEV and advisory coverage counts in local check history.

Surface CISA KEV counts in vulnerability reviews and detect new listings during the alert repeat window.

Apply scheduled alert preferences and record refresh outcomes for the standalone desktop timer.

Retry scheduled checks briefly while the desktop is busy and reject duplicate scheduled triggers.

Check both Mac executable architectures and require a distinct CLI signing identifier during release inspection.

Validate Windows executable roles and architecture again during release signature inspection.

Show embedded Mac icons for exact Homebrew listings under Updates > Check more apps.

Map the credited Rust logo to the three exact Windows Rust toolchains.

Recheck Windows installations after a wait error and keep the original error in History. Show recovery guidance in desktop receipts.

Show Windows and WinGet diagnostics and recovery guidance in inventory-authorized MCP installation history.

Explain download verification outcomes in inventory-authorized MCP sessions without sharing URLs, hashes or plan identifiers.

Review all mapped updates in inventory-authorized MCP sessions and share desktop guidance with CLI JSON.

Open validated publisher advisories and CVE records from expanded vulnerability details.

Show fix status for confirmed vulnerabilities and expand technical evidence on demand.

Expose catalog and list totals to screen readers and count distinct confirmed CVEs in the sidebar.

Align distinct CVE counts across the desktop, tray, CLI and MCP. Show how many installations have advisory data.

Suppress Mac receipt update hints that conflict with reviewed installed app versions.

Compare Mac receipt versions with numeric build suffixes and protect Java and .NET branches.

Compare local Mac cask receipts with signed platform versions in Updates and the CLI.

Explain skipped Windows updates per identified package in the desktop and CLI.

Keep additional Windows update comparisons within protected runtime branches and SDK feature bands.

Skip 33 more Windows package IDs when matching apps are open and warn when running status cannot be checked.

Add R artwork for Windows and Mac and Kiwix artwork for the Mac cask.

Check Mac release signatures, developer team and notarization before distribution.

Add local signed release review and archive staging to Settings for clients with independent release trust configured.

Show why a scheduled refresh used saved data in desktop History, CLI and inventory-authorized MCP history.

Review eligible apps directly from an imported desktop list while keeping manual selections separate.

Stop active verification downloads from Downloads, including stalled connections and single-item checks.

Stop Windows installation batches when runtime preservation is uncertain or saving an installer result fails.

Record Firefox and VS Code installation attempts before handoff so interrupted runs remain visible in History.

Explain unconfirmed native installation results in History, the CLI and inventory-authorized MCP sessions.

Check rollback risks from observed version increases and verified installer receipts in desktop History.

Check numeric rollback targets against installed copies, exclusions, listing history and known exploitation in CLI and inventory-authorized MCP sessions.

Reuse unchanged signed local records across partial refreshes and limit background product requests to installed matches.
Preserve the last committed catalog during interrupted refreshes, and show verified version age in desktop details.
Check all reviewed Chrome desktop findings, descriptions and priority order in both the original and expanded bulletin.
Warn when scheduled times overlap quiet hours in desktop Settings and CLI schedule previews.
Add a one-time native notification test to Settings and the CLI without enabling scheduled alerts.
Explain scheduled notification outcomes in local History and recover repeat alerts after clock rollback.
Restore cross-platform CI compilation for Java inventory and scope Python package matching to Windows and tests.
Use saved history counts for scheduled results, including unreadable exclusions. Exercise offline checks and activity lock contention in extracted Windows packages.
Keep staged Chrome updates visible with the pending version and omit them from desktop installation selections.
Show protected runtime versions, scope and searchable locations in Installed. Restrict Python update suggestions to the installed series.
Skip Windows runtime installs while shared tools are open. Extend Java series preservation to AdoptOpenJDK, IBM Semeru, OpenLogic, SAP SapMachine and ojdkbuild OpenJDK.
Explain whether the listed release covers each fix and whether an exclusion applies in desktop, CLI and MCP findings.
Read short Chrome titles and summaries from verified feeds while retaining built-in descriptions for legacy records.
Exercise offline scheduled CLI checks, local history preservation and desktop activation cleanup in native Mac package fixtures.
Apply the Mac active-work quit guard even when no window is focused, including hidden resident windows.
Recognize 12 additional Chrome desktop advisory IDs from December 17. Exclude Android-only CVE-2026-155255.
Add a full exit control in Settings and Ctrl+Q on Windows. Disable tray exit during scheduled task changes as well as active checks and installations.
Refresh the resident desktop and tray after scheduled checks without opening a window or duplicating network checks and scan history.
Explain active exclusion rules in desktop update details and provide a scoped read-only MCP lookup with recent matching changes.
Check Windows archive signatures in CI and document release signing costs and remaining validation.
Use one dark desktop theme on Windows and macOS, remove the theme switch and ignore legacy light appearance settings.
Read the icon alias index when the build script runs so incremental builds use the current shared Mac/Windows artwork mappings.
Keep long sidebar finding counts separate from section names by allowing a spaced second line.
Guard dark theme text and keyboard-focus contrast with regression checks.
Render the credited Inkscape and Luanti artwork for exact Mac Discover listings, preserving source-specific listing identities and dark-theme backplates.
Add explicit local staging of independently signed application archives, with a second integrity, expiration and rollback check. The pilot has no release trust key.
Check both extracted Windows executable architectures and roles before running package smoke tests on every desktop CI build.
Close the main window to the Windows tray or Mac menu bar. Right-click the status icon to reopen or quit.
Remove the duplicate status line below the sidebar totals. Keep counts beside their tabs and retain the tray tooltip.
Share the optional Windows x64 VS Code User update request across CLI and desktop with separate review and confirmation.
Add an opt-in interactive Windows x64 VS Code User update pilot with signed package checks and immediate receipt verification.
Explain skipped Windows update suggestions and compare padded Bambu Studio and LightBurn versions and Unity final builds.
Add Check more apps in Windows Updates for searchable, read-only package suggestions with local icons and exclusion filtering.
Add an on-demand Windows update report for WinGet candidates with signed version history.
Check the installed Firefox version and Mozilla signature immediately after a zero exit from the Windows pilot. Preserve pending results when evidence is incomplete.
Keep verification receipts readable by earlier desktop and CLI builds while preserving update retries.
Retry failed update checks through a fresh Updates review, including retries from saved verification history.
Verify eligible downloads directly from Updates with a single review, progress, cancellation of queued checks and consolidated results.
Keep Windows and Mac Discover lookups distinct while using one shared artwork index.
Check Windows task ownership and recheck its definition before schedule removal from the CLI or Settings.
Require a valid Microsoft signature on the existing Windows VS Code User executable before offering package verification in an update review.
Hold the Windows staging directory and package against renames during publisher checks and installer handoff.
Share reviewed artwork with 14 exact Mac cask tokens while keeping platform identities separate.
Embed Inkscape, Pandoc, Luanti, Neovim and Zola artwork with dark mode backplates.
Verify the installed executable publisher before confirming direct Windows installation receipts.
Check for conflicting local package manager directories before reviewing and launching Windows installs.
Skip active mapped Windows apps during package review and recheck local exclusions and inventory before launch.
Check actual CLI and desktop Mach-O architectures against native archive labels, and document the remaining Mac Phase 1 release gates.
Add native Intel Mac core and desktop CI jobs with an architecture assertion, pilot checks and extracted-package validation.
Run extracted Mac package validation on every CI push and pull request, retaining manual package checks on Windows.
Require an exact generated Mac LaunchAgent definition for the current executable and working directory before CLI schedule removal; bound the definition read.
Explain checked inventory locations and bounded scan limits in Installed, and keep partial-scan warnings visible without exposing local paths.
Validate extracted Mac application metadata, executable permissions and all ten decoded icon sizes during native packaging.
Find separate macOS app copies in nested Applications folders with bounded traversal; keep bundle helpers and links outside inventory and flag truncated scans as incomplete.
Open desktop Settings from the native macOS application menu or Command-comma; use the existing navigation path to clear pending reviews and restore keyboard focus.
Offer a separately confirmed fresh user-scoped VS Code installation in the opt-in Mac desktop; bind consent to destination directory identities and share progress handling with Firefox.
Reveal newly focused Settings controls automatically while preserving manual scrolling and stable keyboard focus.
Validate the live Mac arm64 VS Code ZIP with negative digest/version cases; record current Firefox and VLC DMG signature rejection as release blockers.
Report named Firefox pilot installation stages in the desktop and CLI; retain results when navigating away without repeating an installation.
Reread repaired preferences without restarting or resuming approvals; add keyboard scrolling for long Settings pages.
Expose desktop section tabs, buttons, results and details to accessibility clients; support keyboard button activation and restore focus after controls disappear.
Generate catalog artwork once in the desktop crate when a companion app reuses launcher branding.
Keep publisher matches in CLI and MCP search and group exact Windows and Mac aliases under reviewed apps.
Read paginated signed Windows versions and Mac platform variants through local MCP.
Add interactive Windows batch installation to the CLI with typed approval and per-package JSON results.
Preview Windows package batches in the CLI with structured offers and skip reasons.
Record WinGet exit codes and Windows launch or wait errors. Skip remaining batch installs when process completion is unknown.
Skip unavailable Windows offers before approval and retain failed or expired batch items for fresh review.
Review up to five Windows package installs in Discover, track sequential progress and see combined outcomes.
Require matching Windows Firefox registry and executable metadata for update compatibility and receipt checks.
Check previous Python registrations during recovery of interrupted Windows installs.
Recheck runtime inventory before Windows handoff and require separate registration of a new Python series.
Check the WinGet source column when present and reject incomplete version fields after installation.
Include GIMP, Debian, OpenBao and Zig artwork and verify visible pixels at desktop icon sizes.
Embed Yarn, Kando and Vivaldi SVG files and keep monochrome icons visible in dark mode.
Add exact Brave, Bitwarden and .NET artwork mappings.
Add local VS Code, Python, Go and Node.js icons and share one artwork index across 40 package IDs.
Set local quiet hours for scheduled alerts in desktop Settings.
Allow stopping queued verification downloads while active checks finish.
Frame tray counts and the all-clear check with the PatchHandler window mark.
Require a matching per-user Windows VS Code installation when checking installer history.
Check installed Windows x64 VS Code User Setup metadata before showing a verification-only update preview.
Show installed Windows apps in Discover and withhold installation confirmation for existing WinGet packages.
Pin the reviewed WinGet installer type and reject changes in the selected installer metadata.
Add optional unmetered-only background checks for the Windows and Mac clients.
Add optional plugged-in-only background metadata refresh in Windows and macOS Settings.
Treat macOS processes inside known app bundles as running even when only a helper is visible.
Refill download slots after ordered verification without waiting for the rest of a batch. Test with `cargo test --locked refill_before_slow_neighbor_completes`.
Add native macOS application and Window menus with Command-Q, Command-H, Option-Command-H, Command-M and Command-W shortcuts.
Show historical Windows MSI restart reports separately from version verification in desktop History, CLI and inventory-enabled MCP.
Exercise macOS side-by-side runtime discovery, Mac version listings and a daily LaunchAgent preview in native checks.
Recheck unresolved WinGet actions from Windows History or the CLI without repeating an installation.
Require native bundles to pass isolated application release review and reject test credentials in the shipped CLI.
Reject replayed older or conflicting application offers using signed per-platform checkpoints.
Add offline application release review with a separate trust boundary. Real releases remain disabled pending key provisioning.
Ask the existing desktop to come forward on repeat launches in the same profile.
Protect installed Java and PHP series during Windows package review, including Zulu and Liberica.
Recognize .NET preview SDKs and guard installed feature bands against replacement during WinGet review.
Retry a failed catalog transfer once after a brief network interruption.
Support three VS Code advisories when present in a verified publication. Test the exact fixed version and exclude Insiders.
Refresh Windows and Mac listings at one GitHub commit on F5 and reuse verified Mac data offline.
Publish 4,342 Mac software listings with separate Intel and Apple silicon versions.
Share canonical app IDs across sources and verify complete package histories for bulk import.
Unify GitHub, desktop, CLI and MCP counts. Previous top-level JSON totals now live under reviewed.
Discover common CLI tools on PATH, preserve separate locations and read metadata without running the tools.
Choose local portable app folders in Settings or the CLI for bounded, read-only Windows and macOS inventory.
Protect installed Python series during Windows package reviews and flag changed runtime inventories after handoff.
Recheck approval expiry after Windows package lookups and exercise installer outcomes offline.
Skip existing Windows packages and report exact version observations in History, CLI and inventory-enabled MCP.
Show local app icons with initials as a fallback. Include icon credits in native packages.
Review individual Windows installs from Discover, recheck metadata and request no upgrade during handoff.
Combine desktop totals across signed directories, deduplicate known aliases and add light and dark GitHub icons.
Read optional signed Homebrew listings in Discover, CLI, MCP and packaged builds.
Move the revision to a small bottom-right label and simplify the counts.
Refresh signed Windows listings on demand, reuse unchanged files and preserve the previous snapshot on failure.
Exercise chained VS Code framework links and reject missing or circular targets in offline ZIP tests.
Add an opt-in macOS CLI pilot for fresh user-scoped VS Code installations with exclusive placement and pending receipts.
Show possible local WinGet matches in Windows inventory details and the CLI.
Include 17,470 Windows package IDs and 213,155 versions in a separate signed WinGet directory in Discover, CLI, MCP and native packages. Load historical versions by shard.
Track per-app download verification stages and reopen progress or unread results with F6.
Review eligible downloads alongside skipped selections and report EXE and ZIP publisher checks accurately in history.
Verify macOS VS Code app identity and signature inside a bounded temporary ZIP extraction. Installation remains disabled.
Verify Windows VS Code setup signatures and version resources without launching the installer. macOS ZIPs remain hash-only.
Use current signed advisory shards after a catalog refresh in CLI and MCP. Check directory counts and advisory fallback in extracted native packages.
Publish signed catalog 2026.12.19.8 with Edge, Brave, HandBrake, Slack and Zoom, four VS Code download records and refreshed advisory checks. Rebuild older clients for the daily revision field.
Keep full update reviews available when installed apps lack signed entries. Report staged Chrome builds and recognize running apps across all fifteen product identities.
Add inventory-only MCP installer results and a read-only macOS Firefox pilot rollback preview.
Share signed expansion identities across CLI search and MCP schemas. Expose verified catalog counts and scope through both interfaces.
Recognize Edge on Windows and five additional macOS bundle IDs. Count supported entries only with a verified comparison.
Show UTC date and daily publication number in desktop catalog totals and CLI verification. Preserve signed sequence checks.
Allow signed catalog expansion in complete Windows/macOS pairs while preserving older catalog totals and Discover results.
Label sidebar totals as catalog coverage and open read-only reviews with Ctrl+Enter or Cmd+Enter. Allow keyboard scrolling in details.
Navigate filtered desktop lists by keyboard across pages, inspect details and select apps for review.
Use a pale frame and mint check for the dark desktop sidebar.
Allow optional fixed host operations after separate confirmation in Settings. No action is supplied by the standard app.
Allow host-provided read-only reports in Settings. The standard build supplies no extra reports.
Add short titles and impact summaries for 15 advisory records in the desktop, CLI and MCP. Explain uncertainty for fix-only findings.
Distinguish staged Windows Chrome updates from the on-disk main executable when assessing advisories.
Show verified catalog totals for apps, versions and vulnerabilities in the sidebar on every desktop screen.
Add opt-in macOS Firefox rollback review with vulnerability warnings, time-limited confirmation and one-use recovery evidence.
Read Firefox macOS channel and locale evidence from signed bundle resources. Reject conflicting overrides and unsupported layouts.
Add a gated macOS CLI Firefox update review and preserve the old bundle during atomic exchange.
Add opt-in scheduled update and security alerts with quiet nights, duplicate suppression and scrollable Settings.
Expose optional daily online checks in bundled desktop Settings. Check native job identity and use the adjacent CLI on Windows and macOS.
Keep Discover counts current after a platform refresh without fetching additional data. Label platform-only totals.
Validate optional signed VS Code per-user Windows and architecture-specific macOS download metadata. Keep installation disabled.
Separate the review and final installation button positions. Clarify the difference between checking a file and installing Firefox.
Add a separate opt-in Firefox installation review to Discover. Standard builds and download-only consent remain unchanged.
Extend the opt-in Firefox pilot to macOS with staged signature checks and exclusive destination creation.
Add a disabled-by-default Windows x64 Firefox fresh-install pilot with distinct interactive consent and offline handoff tests.
Bind local installation reviews to target evidence and recheck changes before any future execution.
Add local installer exit history and verify pending versions on later complete scans. No live installation enabled.
Limit download timeouts and retry delays to the remaining batch approval window.
Check for possible parallel editions, Store conflicts and incomplete scans before recommending direct updates.
Show verified cross-platform catalog counts in Discover and verify-catalog. Hide totals if the full local publication cannot be verified.
Support an optional build-time daily schedule panel with whole-hour selection and explicit on/off controls.
Warn about possible WinGet, Chocolatey and Homebrew conflicts in direct installation and update reviews.
Check Firefox MSI registrations and both platform-specific installation roots during new-copy review.
Add local installation checks to Discover, verification retries and the install-plan CLI. Distinguish conflicts, replacements, occupied destinations and current versions.
Protect PHP installations using Windows file resources and Homebrew version headers. Reuse the Windows version reader across Node.js and PHP.
Protect rustup toolchains independently and keep nightly suffixes in optional version snapshots.
Protect separate Node.js installations identified from Windows file metadata or macOS release headers.
Recognize side-by-side Java installations on Windows and macOS using local release metadata and protect them from general updates.
Browse macOS installer receipts on demand from History or the CLI, separate from installed app scans.
List current-user Microsoft Store packages separately from direct updates on Windows. Show package architecture and management source in Installed.
Separate possible and confirmed vulnerability findings and expose signed evidence, CVSS, discovery credits and fix guidance in the desktop.
Publish signed catalog 7 with Chrome CVE-2026-155242, CVE-2026-155243 and CVE-2026-155244 for Windows and macOS and refreshed Firefox evidence.
Explain verification failures and offer a fresh review for recoverable failures from desktop results or local history.
Serialize native package inspections while retaining concurrent transfers. Recheck approval time and catalog checkpoint before each transfer attempt, inspection and success.
Review individual updates or a filtered group from the desktop. Excluded products stay out of the selection.
Remember desktop theme and transfer limits across launches. Preserve unsupported settings files and pause new desktop downloads on preference errors.
Open on Updates with one Check for updates button, plain-language review guidance and the PatchHandler checkmark in the sidebar and Windows executable.
Check installed Firefox and VLC binary architecture before listing update candidates.
Refresh platform data directly from GitHub in the desktop and use verified cached installer metadata for offline reviews.
Stage unsigned native archives and verify their extracted catalog with the bundled CLI.
Add desktop download review with mandatory publisher checks, session transfer limits and local receipts. Bind CLI and desktop approvals to the requested checks and limits.
Validate inner Firefox and VLC bundles on macOS after disk image trust checks. Record requested bundle verification separately.
Check Firefox MSI properties and architecture after Authenticode and record the requested check in local history.
Add opt-in local version snapshots and registration change history.
Require structured CVE IDs and exact Mozilla bulletin paths.
Read optional signed Chrome advisory data and route MCP evidence by product.
Batch signed metadata refresh for opt-in scheduled checks and explicitly release profile locks after writes.
Add opt-in local calendar scans, session tray refresh and profile activity locking. Explicitly unlock verification history on exit.
Manage exclusions in Updates and Settings, merge equivalent version families and record local changes.
Record approved download checks and their outcomes in local desktop and CLI history with interrupted-job recovery.
Add a scan-driven notification area icon on Windows and menu bar status on macOS.
Add explicit native publisher checks after signed SHA-256 validation, with temporary staging and expiry checks.
Preview local update batches with explicit per-product skip reasons across CLI, desktop and opt-in MCP.
Share versioned software lists across CLI, desktop clipboard and MCP. Import previews use signed target records.
Add a local stdio MCP preview with opt-in inventory access and signed batch previews.
Initial read-only comparison command, schema checks and six development records for three applications.
Added pilot catalog signatures, digest checks and publication sequence controls.
Added stable Firefox advisory contracts and numeric interval checks.
Added two reviewed Firefox advisories to signed pilot publication 2.
Added read-only Windows and macOS inventory and native CI runners.
Added scan, check, vulnerabilities and history with JSON output. Recorded the preferred window and checkmark design direction in docs/DESIGN.md.
Signed pilot sequence 3 covers eight products on each platform. Added five inventory identity mappings and accepted additive signed manifest entries.
Added opt-in single-product refresh using immutable GitHub commit URLs and signed digest reuse.
Added a constrained artifact contract for Firefox en-US and VLC MSI and DMG releases.
Signed sequence 4 includes six artifacts. Added search, batch preview, review fingerprint checks and bounded SHA-256 stream validation.
Added approval-gated temporary download verification with bounded workers, bandwidth and retries.

Added protected Python and .NET SDK inventory, a runtimes command, and tests for parallel series and duplicate versions in separate scopes.
Added whole-publication verification for offline indexing.
Signed publication 5 includes CVE-2026-151049 and CVE-2026-147141.
Publication 6 includes 10 apps on two platforms, 10 dated Windows releases and 12 Firefox advisories.

Added local update exclusions with major, minor, exact and all-version rules. Security advisories stay visible.

Introduced the separate Windows and macOS GPUI desktop preview with six sections, filtering, rescan, themes, history and non-executing batch review.
