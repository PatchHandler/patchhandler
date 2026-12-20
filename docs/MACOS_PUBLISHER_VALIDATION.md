# Live macOS publisher verification

The website exporter can call `download::unsigned_image` on verified catalog artifacts without a native Mac. A match is grounds to withhold the direct link. No match makes no claim about signature validity. Test with `cargo test --locked --lib unsigned_images_only_match_observed_bytes`.

Install and update plans report `unsigned_image` for known unsigned disk images. Closing an app cannot resolve a signature failure, so this state stays out of the retry queue. A current installed version stays current. Run `cargo test --locked --lib unsigned_image_blocks_fresh_and_existing_mac_reviews` to check both review paths without a download.

Desktop batches skip the two unsigned disk image digests below before download. Firefox uses identical bytes on both architectures. The Intel VLC digest differs and has no matching finding. The Firefox installation pilot also stops before downloading those bytes. This does not classify the apps inside the images. A different digest still requires the full publisher checks. For an explicit diagnostic retest, the interactive CLI retains `verify-publisher` and `verify-download`. Run `cargo test --locked --lib unsigned_` for offline fixtures.

Observed on Apple silicon with macOS 27.2.1 on 2026-12-19 using Xcode 27.3 and catalog 2026.12.19.8 (sequence 8). The client code was at 098d2c4. Tests used temporary profiles and package storage. No app was installed, launched, replaced, signed or published.

| Product | Catalog package | Bytes | Result on this Mac |
| --- | --- | --- | --- |
| Firefox 162.0.1 | macOS arm64 DMG | 168,809,807 | Digest matched; unsigned outer image; publisher verification rejected |
| VLC 3.0.24 | macOS arm64 DMG | 56,960,605 | Digest matched; unsigned outer image; publisher verification rejected |
| VS Code 1.151.1 | macOS arm64 ZIP | 356,520,939 | Digest, extracted bundle identity, native signature, Gatekeeper, version and architecture passed |

The signed catalog binds these hashes:

```text
Firefox  f992f44077efb801d011b7930d8767683281653d1b7ca8c17c0e8251c2b65835
VLC      64a89d93cdd30b0e97131743e246373db82d6826ea882d265d46d74b136da2b7
VS Code  c802ae7f615d363eb5c1b7e69618b8abf5d7423be6cf513966054431a018e643
```

Each DMG was downloaded again into temporary storage and matched its catalog digest. `codesign --display --verbose=4` and the production Developer ID/team verification command both exited 1 with `code object is not signed at all`. `spctl -a -vv -t open --context context:primary-signature` exited 3 with `source=no usable signature`. These results describe the outer images. The production verifier stopped before mounting them, so this run establishes nothing about their inner application signatures. The existing DMG signature requirement remains in place. Current Firefox and VLC packages cannot complete publisher verification or the Firefox installation pilot under that policy.

VS Code passed the existing ZIP policy: check the catalog digest, safely extract into private staging, then require Microsoft team UBF8T346G9, com.microsoft.VSCode, the Code executable, exact version, native CPU slice, nested signatures and Gatekeeper. This validates this package on this machine; it grants no install permission or compatibility claim for other systems.

## Reproduction

Build with `cargo build --locked`. In an interactive terminal, set LOCALAPPDATA to a disposable profile directory, then run from the repository root:

```sh
target/debug/patchhandler verify-publisher macos arm64 1 0 mozilla.firefox videolan.vlc microsoft.visualstudiocode --json
```

Read the identities, URLs and hashes, then type the displayed DOWNLOAD confirmation. The command performs temporary downloads and may contact OS certificate services. It never launches an installer. The batch returned `publisher_rejected` for Firefox and VLC, success for VS Code, and a nonzero exit because two checks failed. Each product has an independent outcome. Temporary packages were removed afterward.

For the local VS Code regression fixture, download the native ZIP identified by the current signed catalog into temporary storage and set PATCHHANDLER_TEST_CODE_ZIP to its absolute path:

```sh
cargo test --locked --lib signed_mac_code_zip_fixture -- --ignored
```

This explicitly ignored fixture is excluded from offline CI. It checks the real signed package, rejects an altered digest before native inspection, and rejects an expected-version mismatch without launching the app. It uses the current architecture's committed catalog metadata and accepts no caller-supplied signing identity.

Live installation, upgrade, rollback, Intel execution and clean-machine compatibility remain unverified. Publisher packages satisfying the current DMG trust requirements and broader platform validation are still needed before Phase 1 can be considered complete.
