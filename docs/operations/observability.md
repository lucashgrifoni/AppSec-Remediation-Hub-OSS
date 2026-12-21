# Observability

Audit events are stored locally and logs use structlog with redaction for secret-like fields.

Use `arh doctor` to verify the local Python runtime, SQLite schema, migrations and bundled
sample inputs before running a demo or opening a support issue.
