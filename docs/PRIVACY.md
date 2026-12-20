# Privacy
Scheduled history stores an optional notification outcome alongside scan counts. It contains no message, application names or CVE identifiers. Requested means the native notification command succeeded. It cannot confirm visibility. Older or interrupted checks may have no outcome.
Version input and comparison stay local. Shell history may retain arguments. No telemetry, inventory upload or resident service. Redact paths and identifiers in reports.
Local cache filenames reveal requested product IDs. Downloaded catalog data contains published versions. Local history and optional snapshots can contain versions associated with this device.
Local history keeps up to 100 scan summaries with timestamps and aggregate counts under the pilot cache. Scan output may contain private paths and installed versions. Do not attach raw JSON to public issues.
The desktop Check for updates button, F5 or optional four-hour check requests the supported product set for this platform independently of inventory. Unchanged files can be skipped. Refresh includes installer metadata without fetching installer binaries. Explicit refresh sends a public commit request and requests for selected catalog paths to GitHub. GitHub can observe the IP address, platform and requested product ID. No installed version, inventory list, path or account token is submitted. Default scans remain offline. With --refresh a scheduled check requests metadata for mapped IDs, so GitHub could infer some installed applications from the requests. No unmapped names or local paths are included.

Update exclusions stay in exclusions.json under the local pilot cache. They can reveal package IDs and target version preferences. With --inventory, explain_update_exclusion exposes active rules and matching entries from the last 100 local changes for one app and version, including timestamps, change source and removal status. No rule can be edited through this tool.

Download verification history stays in verification.json in the local pilot profile. The adjacent verification-updates.json stores up to 100 event numbers and review fingerprints for update retries. Include both files when clearing or backing up this history. The 100 most recent product checks include an event number, CLI or desktop source, UTC epoch approval and batch completion times, verification mode, worker and rate settings, reviewed plan fingerprint, signed catalog artifact fields (including public URLs, target versions and expected hashes), byte counts or fixed failure categories. No installer payloads, temporary paths, command lines, personal identifiers or installed versions are included. These records can reveal software choices. Treat JSON exports as private. MCP get_audit_history remains limited to scan counts and timestamps.

Exclusion storage schema 2 combines up to 256 active rules and the most recent 100 local changes under one atomic file replacement. Changes include an event number, time, desktop or CLI origin, action and target rule. Removing a rule leaves its record in local history. No device paths, account identifiers or advisory data are stored there. Schema 1 files load without modification and are upgraded on the next effective edit. Equivalent family rules collapse during migration. No past edits are inferred. Older clients cannot read schema 2. The CLI exclusions JSON view retains its schema 1 rules-only format.

An opt-in calendar job stores the selected times, local working directory and executable path in Task Scheduler or a user LaunchAgent. Windows includes the account SID. The scheduled check adds aggregate counts to local history. Preview output may reveal paths and account information. Keep it private.

Version snapshots are disabled by default. When enabled, observations.json stores the last complete mapped inventory and protected runtime versions plus up to 200 changes, limited to 4096 registrations and 2 MiB. Numeric versions, product IDs, scope and registration source remain readable locally. Unknown versions remain null. Raw paths, registration tags and unmapped apps are omitted. A random profile key stored in the same file derives opaque HMAC identifiers for comparisons. This is pseudonymization, not encryption. JSON views omit the key and identifiers. Treat exports as private. Unreadable or duplicate identities retain the previous baseline. The file is separate from the catalog cache data and is not exposed through MCP.

Desktop preferences.json stores a schema number, theme, simultaneous download count and aggregate speed limit in the local profile. Four-hour online checks reset to off when the app closes. Demo mode ignores this file.

Windows current-user Store package metadata is part of local inventory. Raw scan JSON can include package identities and installation paths. No Store account lookup is requested. Store items have no catalog ID and are excluded from selective refreshes, portable package lists and local version snapshots.

On macOS, installer receipt IDs, recorded versions and install times may reveal previously installed software. These on-demand queries use local pkgutil and temporary output. They are excluded from snapshots, portable exports, catalog refreshes and MCP.

Manager evidence is computed from local directory entries during reviews. The CLI diagnostic returns aggregate counts and recognized product IDs with possible managers. It excludes raw package paths and unrelated folder names. Inventory-enabled MCP update previews can indicate that the original source needs review.

## Portable apps and command-line tools

Adding a folder saves its full path to search-folders.json in your local profile until you remove it. Scans read immediate entries in those folders and look for known command names on the process PATH. These checks do not launch the programs or send paths to a catalog server. Selecting a mounted or cloud-synced folder can cause its filesystem provider to access remote data. Removing the folder does not delete files or clear earlier reports.

Raw scan output can contain executable locations. The inventory-enabled MCP tool shares names (including portable filenames without extensions), versions and scope with the connected client. It omits executable locations. Leave inventory access disabled if those names are sensitive.

## Windows package reviews

Selecting Install in Discover requests package details from Windows Package Manager. That service may contact Microsoft for package and source information. Confirmation can also contact installer publishers and dependency sources. Local manager-actions.jsonl holds the last 100 actions, including package ID, requested version, reviewed checksum, time and outcome. Inventory-enabled MCP shares the ID, version, time and outcome without the checksum.
