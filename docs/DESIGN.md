# PatchHandler visual direction

The preferred concept is a rounded software window, a bold checkmark and a teal patch at the upper right. The final mark and colors remain provisional. Keep the check and corner legible at tray size even if window details need to drop out.

## Using the checkmark

Use the same short left stroke and longer rising right stroke for successful states in the desktop app and website. Place a concise visible label beside the symbol. Expose that label to assistive technology and hide the decorative glyph. Use a single dark desktop theme on Windows and macOS, with legible text and visible keyboard focus. Do not expose a theme switch.

- **Catalog verified** follows successful signature, expiry, sequence and digest checks.
- **Version matches catalog** describes a comparison. Keep advisory findings visible independently.
- **Update verified** requires a successful post-install version check.
- **Scan complete** describes a finished scan with no unreadable sources. For partial results show the skipped count and a warning.

Reserve the check for confirmed outcomes. Unknown coverage, unverified identities, stale metadata and pending actions each need an explicit label. A lack of matching advisories cannot earn a safety checkmark.

## Desktop status icon

Show the last completed scan while the desktop is open. A green check means all mapped versions match and there are no unreadable sources or unresolved findings for those apps. It cannot attest to unmapped products or complete vulnerability coverage. Gray means the comparison is incomplete or inconclusive. Amber counts distinct apps with a newer non-excluded version or confirmed lower severity findings. Red takes priority if any confirmed finding is high, critical or listed as exploited. The number always counts the union of affected or updatable product IDs. The tooltip and sidebar provide text. Click to open Vulnerabilities when an affected app exists, Updates for other actionable results, or Installed otherwise. No background service or startup registration.

## Closing and quitting

The primary window hides on close when the tray is available. Settings explains where the app remains and provides a full exit action. The window checks active work again when handling quit. On Mac, the global menu fallback also reads the same guard from every remaining desktop window before exiting, because GPUI dispatches directly to global handlers when no window is active. An unreadable or unexpected window prevents that fallback from quitting. Test Windows modifier and repeat handling with `cargo test --locked --manifest-path desktop/Cargo.toml quit_requires`.

## Palette checks

The desktop uses one dark palette. It is checked for at least 4.5:1 text contrast on page, panel, selected and hover surfaces, and at least 3:1 for the accent keyboard-focus border against those surfaces. The check uses linearized sRGB relative luminance without rounding ratios. See [W3C contrast guidance](https://www.w3.org/WAI/WCAG22/Understanding/non-text-contrast.html). Run `cargo test --locked --manifest-path desktop/Cargo.toml theme_text_and_keyboard_focus`. This checks palette values, not every rendered pixel or accessibility conformance. OS high-contrast behavior and VoiceOver remain separate validation gates.

The list focus marker overlays the row so keyboard focus does not move its contents. In Updates, select one of two available rows and move focus with the arrow keys. The name and icon columns should remain aligned. Escape dismisses a review without approving a download.

A host embedding the desktop can call set_host_catalog once before launching the UI. The location must be an absolute directory. The signed catalog and sibling Windows and Mac directories still go through the regular verification paths. Test with `cargo test --locked --manifest-path desktop/Cargo.toml host_catalog`.
