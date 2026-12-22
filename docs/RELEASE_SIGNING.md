# Release signing and validation

PatchHandler has unsigned development packages and a locally signed and notarized Apple silicon Mac candidate. No Windows release identity or application update key is configured. This assessment makes no purchase or enrollment.

Release review and staging reject linked source folders, profile roots, application-releases folders and lock files. Windows also rejects reparse points on these entries and release files. Checks apply to the named entries only. They do not cover all ancestors, hard links or concurrent path replacement. Run `cargo test --locked release_guard` and `cargo test --locked signed_archive_review`.

## Cost and eligibility

- Windows. [Microsoft Artifact Signing Basic](https://azure.microsoft.com/en-us/products/artifact-signing/) lists USD 9.99 per month for 5,000 signatures and USD 0.005 per additional signature. Start with Public Trust if eligible. [Microsoft setup and identity verification](https://learn.microsoft.com/en-us/azure/artifact-signing/quickstart) requires an Azure subscription and limits individual developer eligibility to the United States and Canada. Confirm the intended publisher, account type, jurisdiction and verification requirements before enrollment.
- Mac. [Apple Developer Program membership](https://developer.apple.com/help/account/membership/program-enrollment) lists USD 99 per year with local pricing where available. For distribution outside the store, use Developer ID signing and [Apple notarization](https://developer.apple.com/documentation/security/notarizing-macos-software-before-distribution). Verify the actual team identity and test both architectures. See the [Mac test plan](MACOS_LIVE_TEST_PLAN.md).
- Twelve months of Basic plus one annual Apple membership would total USD 218.88 before taxes, overages or regional adjustments. Check existing memberships first. Obtain operator approval before any purchase or identity enrollment.

## Local archive checks

Review checks the time before reading the archive and again under the profile lock just before writing the signed checkpoint. Expiration or a clock change to before issuance leaves the previous checkpoint intact. Run `cargo test --locked --lib signed_archive_review` for Windows and Mac fixtures using disposable keys. This review does not authorize installation.

Before extracting a locally generated ZIP or tar.gz, `scripts/bundle.py` compares every member name, type and file size against staging. Missing, extra, duplicate and linked entries fail the build. After extraction, the script compares file digests before launching a packaged CLI. Run `python -m unittest discover -s scripts -p test_bundle.py` for synthetic archives on either host. This check relies on a trusted staging tree and does not authenticate a downloaded release.

Both extracted-package checks inspect the package layout before invoking signature tools. On Windows, only the two launchers, the three shipped license and credit files and catalog, winget and cask data directories are allowed beside the executables. On macOS, `Contents/MacOS` holds only the two executables, because code signing treats every file there as code. The license and credit files, app icon and the catalog, winget and cask directories live in `Contents/Resources`. Subdirectories are limited to four levels including the data root. Data files must have approved JSON, signature or license names. Links and Windows reparse points are rejected. This layout check does not verify metadata contents, detect all hard links or prove the complete archive is present. Verify the archive digest and signed catalogs independently. Run `python -m unittest discover -s scripts -p test_bundle.py` on Windows and Mac to exercise the platform-specific cases.

## Windows candidate inspection

Run PowerShell 7 on Windows. Point the check at the extracted PatchHandler directory. It reads the two executables without launching them. Windows trust validation may consult certificate services.

```powershell
./scripts/check_windows.ps1 -Folder ./PatchHandler -ExpectUnsigned
./scripts/check_windows.ps1 -Folder ./PatchHandler -ExpectedCertificateSha256 $approvedCertificateDigest
```

The check validates PE32+ headers, the target machine and the CLI console and desktop GUI roles before inspecting each signature. The default target is the Windows host architecture. Pass `-Architecture X64` or `-Architecture Arm64` to check a specific target. Run `python -m unittest discover -s scripts -p test_bundle.py` on Windows for damaged, swapped and wrong-architecture fixtures.

Use the first command only for unsigned development builds. The release check requires a valid embedded Authenticode signature and a timestamp certificate on each executable. Supply the SHA-256 of the approved leaf certificate DER from an independently reviewed signing record. A missing or mismatched digest fails. This check assumes one certificate for both files. When signing certificates rotate, obtain the current approved signing record before validation. Never derive the expected digest from the package being checked.

Titan's x64 candidate from d3b1fcd returned NotSigned on both files. The unsigned check succeeded and the release check rejected it. A positive test with a real approved identity remains outstanding. This script is a packaging diagnostic and grants no installation authority.

## Mac candidate inspection

Sign the CLI first with identifier `com.patchhandler.cli`, then sign the enclosing app with identifier `com.patchhandler.desktop`. Both must use the reviewed Developer ID team. After notarization and stapling, verify each extracted single-architecture package with `python3 scripts/check_mac_release.py PatchHandler.app --team TEAM_ID --version X.Y.Z --architecture arm64` or use `--architecture x86_64` for Intel. The app and CLI must be distinct executable files. Both architecture checks run before signature verification. Run `python -m unittest discover -s scripts -p test_bundle.py` for offline tool simulations. A signed candidate still needs native verification.

`python3 scripts/sign_mac.py target/bundles/PatchHandler-X.Y.Z-ARCH-apple-darwin-release-unsigned.tar.gz --team TEAM_ID --notary-profile PROFILE` runs these steps on a bundle.py archive. It signs the CLI and then the app with the team's single Developer ID Application identity, notarizes with a notarytool Keychain profile, staples the ticket and runs `check_mac_release.py`. It then writes a `-release-signed.tar.gz` archive with a `.sha256` sidecar beside the input and verifies a fresh extraction. It never launches PatchHandler and never prints credentials. Create the profile once with `xcrun notarytool store-credentials PROFILE --team-id TEAM_ID`. Run `python -m unittest discover -s scripts -p test_bundle.py` for offline checks of its archive, signing and notarization handling.

The 0.1.0 Apple silicon candidate was built locally with `python3 scripts/bundle.py` after the Mac data moved to `Contents/Resources`. The unsigned archive passed every packaging check. The CLI and then the app were signed with the team 64N4NXMEE2 Developer ID Application certificate, hardened runtime and a secure timestamp:

```sh
codesign --force --timestamp --options runtime --identifier com.patchhandler.cli --sign "Developer ID Application: … (64N4NXMEE2)" PatchHandler.app/Contents/MacOS/patchhandler
codesign --force --timestamp --options runtime --identifier com.patchhandler.desktop --sign "Developer ID Application: … (64N4NXMEE2)" PatchHandler.app
ditto -c -k --keepParent PatchHandler.app PatchHandler-notarize.zip
xcrun notarytool submit PatchHandler-notarize.zip --keychain-profile PROFILE --wait
xcrun stapler staple PatchHandler.app
```

Apple accepted submission 9d40304d-6e59-4ed1-b0f9-9f45e5248eb4. `spctl` reported a notarized Developer ID source. `check_mac_release.py --team 64N4NXMEE2 --version 0.1.0 --architecture arm64` passed on the stapled app and again on a fresh extraction of the signed tar.gz. The signed CLI verified catalog 2026.12.20.1 in a disposable profile. The archive is not published. Intel signing, clean-machine launch and Gatekeeper prompts on a downloaded copy remain outstanding. Notary credentials stay in the operator's Keychain and are never committed.

The Intel 0.1.0 candidate was built from 95bb782 on the same Apple silicon Mac. It used the `stable-x86_64-apple-darwin` toolchain and an Intel Python 3.12 under Rosetta, so `rustc` reported an x86_64 host and `bundle.py` ran its native packaging checks. `scripts/sign_mac.py` then signed it, Apple accepted submission e414ec1b-25cb-4ba0-86e5-f62a17c2f805, and `check_mac_release.py --architecture x86_64` passed on a fresh extraction. Archive SHA-256: `c64ef72936aeaa288b55afb5867569d6492fb4149b7100c8a5f3d99aff5351b5`. Both archives are published in the [macos-signed-v0.1.0.3](https://github.com/PatchHandler/patchhandler/releases/tag/macos-signed-v0.1.0.3) pre-release. The Intel build has not run on Intel hardware.

The Apple silicon archive was downloaded again from that release. Its checksum matched, and it was given a browser-style quarantine attribute before extraction. `spctl -a -t exec` accepted it as Notarized Developer ID, and `syspolicy_check distribution` and `stapler validate` passed. The quarantined CLI verified the catalog in a disposable profile, and the quarantined desktop app started and stayed running with no policy denial. Opened in place with `open`, the quarantined app ran from an App Translocation path. A daily schedule enabled from that copy would point at a temporary location, so users must move the app into Applications with Finder before enabling schedules. The first-open confirmation from Finder and a clean-machine launch remain unverified.

[macos-signed-v0.1.0.4](https://github.com/PatchHandler/patchhandler/releases/tag/macos-signed-v0.1.0.4) was built from dcfbb24 the same way for both architectures. Apple accepted submissions 5975449d-1ff6-4cf7-b735-487235f62722 (arm64) and 94aa9a72-d715-4ac8-a5f7-9d4797d6a4dc (x86_64). Archive SHA-256: `26ce969a46d5eb7b6bb0f69bb12973abf87ac3313eebc61fb7d08e37cf8eed71` and `78d729b3aff3ffdb6f4ce64114e9c8c906baa2883f8384284f5aac608f94cf92`. Locally quarantined copies of both were accepted by `spctl` and their CLIs ran, the Intel one under Rosetta.

## Before public distribution

1. Sign both native executables before archiving. Keep signing credentials out of source, CI logs and untrusted builds. Check the extracted signatures, architecture and contents of the final archive.
2. Validate first launch, normal close and full quit, update and recovery on clean machines without relaxing platform security. Exercise the Mac Gatekeeper checks and record Windows trust prompts.
3. Bind the final archive digest to independent signed release metadata. The pilot catalog key cannot authorize application releases. Reverify staged content and platform identity before any future replacement step.
4. Keep settings, history and optional schedules intact. Verify restoration from a failed update before enabling unattended replacement. Document unsupported paths and obtain explicit distribution approval.
