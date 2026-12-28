# Roadmap

Proposals for contributors, not features already shipped:

- **Good first issue: summary filters.** Add --type and --severity filters for displayed findings while preserving the whole-file validation and established exit codes. Cover empty selections and invalid filters.
- **Good first issue: settings comparison.** Compare two explicitly supplied settings files and list added/removed handler fingerprints without disclosing raw values. Add tests for reordered object keys and changed scope.
- **Help wanted: local schema coverage.** Add versioned synthetic fixtures for event/handler compatibility and supported common fields documented upstream; unknown future fields must not imply an unsafe configuration simply because they are unfamiliar.
