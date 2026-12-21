# ADR 0009. Application ports and local composition

## Context

The application constructed a SQLAlchemy store, opened files, parsed YAML
and imported integration clients. Even importing a use case loaded drivers.
Tests that needed a different catalog changed a module-level function for
the whole process.

## Decision

The application owns the contracts in `application/ports.py`. The domain
continues to define the entities and business rules. Infrastructure implements
the contracts, including the loaders and clients. The CLI and API call
`bootstrap.build_service` to assemble their dependencies. The API requests
a read-only repository. A query protocol limits the operations exposed to
the interfaces during type checking. The storage adapter enforces read-only
access at runtime.

| Module | Responsibility |
| --- | --- |
| `application/ports.py` | Define the read and write operations, transaction boundaries and adapter signatures. |
| `application/records.py` | Define the normalization counts and catalog responses consumed by use cases. |
| `application/correlation.py` | Resolve group membership and recurrence from supplied observations. |
| `application/reports.py` | Render a snapshot as Markdown, JSON data or CSV rows. |
| `infrastructure/local_files.py` | Read local inputs and policy, compute digests, run local diagnostics and write outputs. |
| `bootstrap.py` | Select concrete adapters and build a service for one workspace. |

Delivery metadata is validated before invoking the reader. Parsing finishes
before the database writer starts. A use case keeps its updates and audit
entry inside the same transaction. Correlation computes memberships before
the service persists them. Reporting reads a consistent snapshot, then
writes the selected output format.

## Compatibility and tradeoffs

`AppService()` and `AppService(settings, read_only=True)` remain valid. The
package binds a lazy default factory for these entry points. No repository,
settings instance or client is shared by default. Explicit adapters take
precedence. The static `AppService.compare_reports` method accepts its own
optional `files` argument because it has no service instance.

For example, a test can provide an offline catalog for one service:

```python
from dataclasses import replace

from appsec_remediation_hub.application.service import AppService
from appsec_remediation_hub.bootstrap import local_adapters

local = local_adapters()
offline = replace(local.integrations, fetch_kev=dict)
hub = AppService(adapters=replace(local, integrations=offline))
```

An empty catalog represents an unavailable observation. Existing measurements
remain in place. The other adapters keep their local defaults.

The service still coordinates multiple use cases. This decision retained
the domain's Pydantic models. [ADR 0010](0010-domain-records.md) records the
subsequent change and the compatibility checks for persisted data.

## Verification and rollback

Run the [isolated suites](../operations/validation.md) with the source tree
and the installed wheel. Check the CLI, the read-only API and repeatable demo
output. For this refactor alone, restoring the prior application build and
its matching dependencies is sufficient. Preserve a consistent workspace
copy before changing versions. Earlier changes to stored decisions and task
states still require the [matching database](0008-manual-regrouping.md).
