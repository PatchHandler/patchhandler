# Decisions
Use serde and serde_json for typed JSON and a committed Cargo.lock for reviewable dependency changes. One product per file keeps explicit lookups small. Measure request overhead before scaling. Avoid broad semver assumptions for vendor versions. License selection remains open. No public reuse grant yet.
