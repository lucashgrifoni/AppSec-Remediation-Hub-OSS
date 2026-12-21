# Read-Only API

The optional FastAPI interface reads a local SQLite workspace. Initialize the
workspace through the CLI and check `arh db status` before starting the API.
Supply a unique `ARH_API_TOKEN` through the service environment. A missing or
blank setting disables data access and returns HTTP 503. With a configured
credential, missing or incorrect authorization returns HTTP 401.

```bash
uvicorn appsec_remediation_hub.interfaces.api.app:app
```

## Endpoints

- `GET /health`
- `GET /finding-groups`
- `GET /finding-groups/{id}`
- `GET /reports/risk-summary`

Health reports process availability. Data requests require a ready workspace.
They return HTTP 503 when the workspace check fails, including when the database
is missing, empty, busy or needs migration. The API opens the file in read-only
mode. Use the [CLI diagnostics](../quickstart/install.md) to review the state
before changing the database.

All non-health endpoints require `Authorization: Bearer <ARH_API_TOKEN>`. Responses include conservative
security headers and a simple per-client rate limit.
