# Privacy
Version input and comparison stay local. Shell history may retain arguments. No telemetry, inventory upload or resident service. Redact paths and identifiers in reports.
Local cache filenames reveal requested product IDs. No installed versions are stored in this cache.
Local history keeps up to 100 scan summaries with timestamps and aggregate counts under the pilot cache. Scan output may contain private paths and installed versions. Do not attach raw JSON to public issues.
Explicit refresh sends a public commit request and requests for selected catalog paths to GitHub. GitHub can observe the IP address, platform and requested product ID. No installed version, inventory list, path or account token is submitted. Scans remain offline.

Update exclusions stay in exclusions.json under the local pilot cache. They can reveal package IDs and target version preferences.
