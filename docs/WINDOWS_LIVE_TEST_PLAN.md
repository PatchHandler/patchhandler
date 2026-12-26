# Windows installation validation

## Tested on Titan

Windows 11 Pro x64, client source `911dffe`, catalog 2026.12.20.1. Both local debug archives passed extraction, catalog verification, non-interactive command refusal and installer history recovery with the packaging checks in this change. The hashes identify these particular unsigned development archives. They confer no release trust.

| Archive variant | SHA-256 |
| --- | --- |
| Standard | `6ea50ef6c80c2b7d7950550dbefe58f1ad96beac24f3c2d3c23d9de0ab9eaa02` |
| Installer pilot | `524fadf15fcdea97e69d19c0421b0cd85529ae2cc2f0538973d3ba0ca86046ec` |

Run from the public checkout.

```powershell
python -m unittest discover -s scripts
python scripts/bundle.py --debug
python scripts/bundle.py --debug --installer-pilot
```

The tests run the extracted CLI with disposable profiles. Both download commands must reject closed input and captured stderr in text and JSON mode before creating profile state. A synthetic interrupted attempt stays unknown. An observation of a receipt from another platform must leave history byte-identical. A complete scan records a platform mismatch for the pending receipt. An incomplete scan must leave it pending. These tests never start setup.

## Daily check evidence

On Titan, unsigned build `9e10297` ran `scheduled-check --refresh --json` with broader daily checks enabled in a disposable profile. It found eight updates and saved six package suggestions. The command did not register a daily task. The Windows package check on `b2c3156` verified that an offline check neither creates nor overwrites the saved suggestions file.

## Live gates

1. Use a disposable x64 Windows environment with a restorable snapshot. Keep the original account settings, PATH, default interpreters and runtime versions as a private baseline. Windows Sandbox was unavailable on Titan during this check. Do not enable Windows features or change that host for this test.
2. Verify the candidate archive digest against the reviewed build. Run `pwsh -File scripts/check_windows.ps1 -Folder PATH -ExpectUnsigned` for a development package. For a release, use the approved certificate fingerprint and omit the development switch. Check `patchhandler.exe verify-catalog` and stop on failure or expiry.
3. For an approved temporary download test, use `patchhandler.exe verify-publisher windows x64 2 8388608 mozilla.firefox microsoft.visualstudiocode --json`. Review the URLs, IDs, versions and SHA-256 values before confirming in the terminal. Inspect `verification-history --json` for each result. A publisher check never authorizes setup.
4. For a separately approved Firefox installation, start with no Firefox registration or destination folder. For a VS Code update, use a matching older x64 User Setup installation in the standard location and a non-elevated account. Keep the real user profile location for version checks. Use the installer-pilot build only. Check `install-plan PRODUCT_ID --json` before and after opening the target app. A running or conflicting copy must prevent handoff. Check cancellation before any installer starts.
5. Review the specific target and intended changes before authorizing a live attempt. Keep the approval and any elevation decision local to the test machine. Record the result of `install-history --json`, then run `check` and inspect history again. Success requires the matching installation, scope, version and publisher checks. A successful process exit alone can leave verification pending. Do not retry an interrupted attempt while a setup process might still be active.
6. Compare the baseline and retain a redacted pass or failure summary. Confirm no forced closure, reboot, default interpreter change or loss of side-by-side copies. Test recovery on the disposable machine with explicit approval. Restoring a machine snapshot does not demonstrate application rollback.

## Daily schedule check, 2026-12-20

On Titan (Windows 11 Pro x64, catalog 2026.12.20.1) the release bundle from 101af0d failed to enable the schedule from Settings. `schtasks` reported that the definition file was in use because the client still held it open. With the fix in this change, a local release bundle enabled the schedule from Settings with online refresh, daily at 09:00. Task Scheduler listed `patchhandler.exe scheduled-check --refresh` for the current user. `schtasks /Run` finished with result 0. `schedule last --json` reported `scheduled-refreshed`, and History recorded notification `requested`. Settings showed the last scheduled check. Turn off removed the task and `schedule status --json` returned off. Notification preferences were restored afterwards. Do Not Disturb was on, so the balloon itself was not observed. Repeat Test notification with Do Not Disturb off to confirm visible delivery.

Live Windows installation, interruption during real setup and native rollback remain unverified. See the [Mac test plan](MACOS_LIVE_TEST_PLAN.md) for the corresponding Mac gates.

## Open at sign-in and alert banner (not yet observed)

Needs a Windows preview newer than v0.1.0.4, which predates Open at sign-in. On Titan the hidden start was checked by launching with `--at-sign-in` (see the changelog for 880acbe); a real sign-in and an on-screen banner have not been seen.

1. Extract the preview to a per-user folder and open `patchhandler-desktop.exe`. In Settings choose **Open at sign-in: off** so it reads **Open at sign-in: on**.
2. Run `reg query HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v PatchHandler`. Expect the quoted path of this copy followed by `--at-sign-in`. A copy elsewhere shows **set for another copy. Use this one** instead.
3. Sign out and back in. Expect the tray icon and no window, and one `patchhandler-desktop.exe` in Task Manager. Choosing the tray icon shows the window.
4. Start the app again by hand. Expect the running copy's window to come forward and no second process.
5. In Settings turn it off. The `reg query` above reports the value is missing, and after the next sign-in the app does not start.
6. For the banner, turn off Do Not Disturb (Settings > System > Notifications), then run `patchhandler.exe test-notification`. Expect one PatchHandler banner. With Do Not Disturb on, Windows holds it in the notification centre, which is what happened on Titan.
7. Record the date, preview tag and results here.
