# Storage and integrations

[Settings](../../src/appsec_remediation_hub/infrastructure/config.py) use
`ARH_` environment variables. The default workspace uses SQLite under
`.arh/`. Use separate directories for experiments and operational records.

The [read-only API](../../docs/operations/api.md) checks a configured
credential for data routes. Without configuration these routes return
HTTP 503. Health remains available. Protect the database and keep the
service local.

[GitHub issue previews](../../docs/operations/github-issues.md) write a
local file. Enabling issue creation sends metadata outside the workspace.
Review the target, proposed issues and access rights first.

Return to the [quickstart](../quickstart.md).
