# Privacy
Version input and comparison stay local. Shell history may retain arguments. No telemetry, inventory upload or resident service. Redact paths and identifiers in reports.
Local cache filenames reveal requested product IDs. No installed versions are stored in this cache.
Local history keeps up to 100 scan summaries with timestamps and aggregate counts under the pilot cache. Scan output may contain private paths and installed versions. Do not attach raw JSON to public issues.
Explicit refresh sends a public commit request and requests for selected catalog paths to GitHub. GitHub can observe the IP address, platform and requested product ID. No installed version, inventory list, path or account token is submitted. Scans remain offline.

Update exclusions stay in exclusions.json under the local pilot cache. They can reveal package IDs and target version preferences.

Download verification history stays in verification.json in the local pilot profile. The 100 most recent product checks include an event number, CLI source, UTC epoch approval and batch completion times, verification mode, worker and rate settings, reviewed plan fingerprint, signed catalog artifact fields (including public URLs, target versions and expected hashes), byte counts or fixed failure categories. No installer payloads, temporary paths, command lines, personal identifiers or installed versions are included. These records can reveal software choices. Treat JSON exports as private. MCP get_audit_history remains limited to scan counts and timestamps.

Exclusion storage schema 2 combines up to 256 active rules and the most recent 100 local changes under one atomic file replacement. Changes include an event number, time, desktop or CLI origin, action and target rule. Removing a rule leaves its record in local history. No device paths, account identifiers or advisory data are stored there. Schema 1 files load without modification and are upgraded on the next effective edit. Equivalent family rules collapse during migration. No past edits are inferred. Older clients cannot read schema 2. The CLI exclusions JSON view retains its schema 1 rules-only format.

An opt-in calendar job stores the selected times, local working directory and executable path in Task Scheduler or a user LaunchAgent. Windows includes the account SID. The scheduled check adds aggregate counts to local history. Preview output may reveal paths and account information. Keep it private.
