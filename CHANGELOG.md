# Changelog

All notable changes to this project will be documented in this file.

The format is based on Keep a Changelog, and this project adheres to Semantic
Versioning for the supported CLI contract.

## [Unreleased]

### Fixed

- Canonical links and sitemap entries now point to the public documentation site.

### Security

- Codecov now runs in a separate job so tests and security checks cannot inherit
  its upload token. Coverage export remains opt-in.
- Container releases now use a fixed digest for the QEMU emulator image.

## [1.0.0] - 2026-12-21

First public release. The CLI and stored records retain the 0.2.0 behavior.
The distribution adds an OpenVEX example, a custom SSVC policy and tested
decision output. See [verification and compatibility](docs/releases/v1.0.0.md).
Earlier entries record development milestones.

## [0.2.0] - 2026-12-21

See the [upgrade and rollback instructions](docs/releases/v0.2.0.md).

### Changed

- The package, CLI and OpenAPI document share
  the same version. Domain records now use Python dataclasses. Python callers
  can catch `DomainValidationError` (a `ValueError`) for rule violations.
  Record copies now check the same rules as constructors. A boolean can no
  longer stand in for a numeric score. See [compatibility and rollback](docs/adr/0010-domain-records.md).

- Application services now accept per-instance adapters for storage, files,
  input formats and integrations. The CLI and API use the same local factory.
  Existing `AppService()` callers keep the local defaults. Delivery metadata is
  checked before parsing. This change requires no database migration.

- The API opens local SQLite files in read-only mode. Analyst requests return
  HTTP 503 when the workspace is unavailable or requires initialization or upgrade.

- Manual merges retain the source group for lookup. Duplicate open tasks become
  `superseded`. They do not count as verified closures. Repeating correlation
  preserves merged memberships and explicit splits. The CLI reports decisions
  that need review if the work changed before correlation.
- CI and the local test runner collect both suites in an isolated working copy.
  API tests use the in-process HTTPX transport without a new dependency.

- A confirmed recurrence creates one successor task with a fresh evidence set.
  Reassigning or rescoring live work preserves its clock and flags manual changes.
- Evidence validation and closure check the current file digest, task, subject and
  cycle. `tasks withdraw-validation` records the reason for replacing a proof set.
- Exception decisions check the target and expiry again at approval. Expiration
  restores eligible work without incrementing the recurrence counter.
- The priority trace retains the effective decision tree, missing inputs and the
  date of the probability estimate. A probability alone cannot establish a public
  demonstration. An unavailable catalog preserves the previous reading.
- Supplier declarations are available through `arh declarations`. Scoped SARIF
  identities retain their location history and isolate ambiguous occurrences.
- Risk reports use a common population. `report compare` checks scope and history.
  `sync preview` compares issue payloads to a supplied observation offline.
- `db status` and `doctor` inspect the workspace without initializing it.
  The wheel includes the synthetic samples required by `arh demo`.

### Added

- Versioned package grouping for new CycloneDX and Trivy observations using
  `packageurl-python`. The read-only `arh groups identity-preview` command
  shows affected groups, tasks, evidence, exceptions and manual overrides.
- Optional delivery identity and observation time for local imports. Replays
  reuse the recorded import and conflicting deliveries remain available for review.
- Repository governance baseline: Code of Conduct, CODEOWNERS, Dependabot,
  pre-commit configuration, and CI workflow.
- Domain entities, lifecycle transitions, explainable scoring and SQLite persistence.
- CLI commands for init, ingest, normalize, correlate, score, route, groups, tasks,
  evidence, exceptions, reports, audit and demo.
- Parsers for Trivy, SARIF/Semgrep/CodeQL, Gitleaks, CSV, CycloneDX and VEX.
- Normalizers for SCA, SAST, secret, manual CSV and VEX findings.
- Ownership routing, remediation tasks, playbooks, evidence validation, governed
  exceptions and reopening behavior.
- EPSS and CISA KEV enrichment clients with offline-safe behavior.
- Markdown, JSON and CSV reports and a local OCSF-style export.
- structlog observability setup, Dockerfile, release workflow, Scorecard workflow
  and MkDocs documentation site.
- `arh doctor`, shell completion support, property-based score tests, report
  snapshot tests, and enforced 80% coverage threshold.
- Read-only FastAPI interface for finding groups and risk summary reports.
- GitHub Issues sync with dry-run review output before external writes.
- 50k synthetic finding benchmark and manual mutation-testing configuration.
- Alembic migration bootstrap with migration-aware `arh init`, `arh db upgrade`,
  `arh db status` and `arh doctor`.
- Persistent manual correlation overrides for `arh groups merge` and `arh groups split`.
- Codecov configuration, Docker multi-arch release publication and SLSA blocking
  provenance checks.
- Threat model (`THREAT_MODEL.md`), third-party license audit (`THIRD_PARTY_LICENSES.md`)
  and an honest competitive comparison docs page.
- Configurable EPSS probability and percentile thresholds in the scoring profile, with the
  EPSS as-of date and model version surfaced in the score explanation.
- Deterministic SSVC decision engine over CISA decision points (Exploitation, Automatable,
  Technical Impact, Mission & Well-being) that derives a Track/Track*/Attend/Act outcome from
  existing signals and surfaces the decision path in the explainable score.
- `arh ssvc explain <group>` to inspect a group's SSVC decision, plus an optional custom SSVC
  decision tree loadable from YAML (`ARH_SSVC_TREE_PATH`) that overrides the built-in mapping per
  decision-point combination.
- Optional risk-factor SLA policy (`ARH_SLA_POLICY=risk-factor`) that derives remediation
  deadlines from the SSVC outcome, tightens them for ransomware-linked KEV (3-day clock), and
  caps them by the CISA KEV due date; the flat-severity policy remains the default. Tasks record
  the SLA basis for explainability.
- CISA KEV ransomware and due-date capture, with a ransomware-linked-KEV Critical Now override.
- Hardened ingestion with input size and JSON-depth limits and safe-failure on malformed or
  hostile scanner reports (`infrastructure/parsers/safety.py`).
- SECURITY.md sections for sensitive-data handling, supply-chain hygiene, and dependency-alert
  triage SLA; README non-goals and scope statement.

### Security

- The API requires an operator-supplied credential for data routes.
- The package requires `pydantic-settings` 2.14.2 or later, including when
  installed into an environment that already contains an older version.
- Updated the runtime and development locks, including `anyio`, `certifi`,
  `pydantic-settings`, `filelock`, `msgpack`, `urllib3`, `uv` and `virtualenv`.
  CI audits the resolved dependencies. Private builds keep coverage, documentation
  and package artifacts within the repository.
- **CSV formula injection (CWE-1236) is neutralized in `arh report risk --format csv`.**
  Finding titles are built from attacker-influenceable scanner fields, so a hostile report
  could place `=cmd|…`, `=HYPERLINK(…)`, `+`, `-` or `@` payloads into the spreadsheet handed
  to stakeholders. Cells beginning with a formula prefix are now written with a leading
  apostrophe. `THREAT_MODEL.md` claimed this control existed; it now does.
- **Markdown structure injection is neutralized in the risk summary.** A newline in a finding
  title terminated the risk table and injected arbitrary Markdown (a forged heading and a fake
  summary bullet); a `|` forged extra columns. Rendered cells now strip C0 controls and Unicode
  bidi overrides, escape `|`/`<`/`>`, and collapse newlines. Sanitizing happens at render time
  only — the stored payload keeps the original bytes for audit.

### Fixed

- Correlation preserves closure until a comparable measurement after closure
  confirms recurrence. Import, normalization and correlation each commit their
  data and audit record together.
- CycloneDX normalization now processes each distinct component relation in
  `affects`. A repeated run can resume a partially processed item. Unresolved
  references remain visible without dropping valid siblings.
- **`normalize` no longer loses every finding behind one malformed record.** A single
  unreadable record aborted the whole run and permanently wedged the workspace, while
  `correlate`, `score` and `report risk` still exited 0 and reported zero risk. Records that
  fail to normalize are now quarantined with the reason recorded on the raw finding, the run
  reports how many were quarantined, and the audit event is `outcome=partial`. A report where
  nothing at all could be normalized still fails loudly.
- **Parsers reject well-formed-but-wrong-shape documents as `IngestInputError`.** Valid JSON
  of the wrong shape (a bare array, a string, a number, `null`, or an array holding
  non-objects) reached `document.get(...)` and surfaced as an `AttributeError` traceback,
  bypassing the declared safe-failure contract. Top-level and per-field shapes are now
  validated in `parsers/safety.py` and used by every JSON parser.
- **CSV ingestion** reads with `utf-8-sig` so a BOM no longer corrupts the first column name,
  rejects rows with more columns than the header instead of crashing inside `stable_hash`,
  and converts read failures into `IngestInputError`.
- **Evidence-gated closure is now enforced for every priority class.** `arh tasks close`
  previously closed any task below `critical-now` with no evidence at all, at exit 0, and
  silently flipped the parent `FindingGroup` to `closed`. Closure now requires the task to be
  `validated` and re-checks the stored `Evidence` verdicts at close time.
- **`arh evidence attach` no longer records a confidence its verdict contradicts.** Attaching
  evidence whose artifact does not exist is stored as `verdict=inconclusive, confidence=low`
  with a warning on stderr, instead of recording the operator-supplied confidence. This closed
  a bypass where `--confidence high --path <nonexistent>` satisfied the Critical Now guard.
- **Lifecycle transitions are enforced instead of declared.** `Lifecycle.transition` was never
  called; status changes wrote directly to the entity, so `open -> closed` on a group (a
  transition the tables forbid) succeeded. Task and group status changes now route through the
  declared tables, and `validated` is the only door into `closed`.

### Added

- `arh evidence list [--task TASK-ID]` to inspect attached evidence, its verdict and its
  confidence without opening the database.
- `Lifecycle.advance_to()` and `shortest_path()`, which walk the shortest declared route
  between two states so callers never hard-code a path the transition tables already describe.

### Changed

- Attaching the first evidence to an `open` task moves it to `in_progress`, making the declared
  state reachable and satisfying the `in_progress -> validated` transition.
- `arh ingest file`, `arh normalize`, `arh tasks validate`, `arh tasks close` and
  `arh evidence attach` report expected domain failures as a clean `Error:` message on stderr
  with exit code 2, instead of a Rich traceback that exposed absolute filesystem paths and
  source lines. Rich exception rendering is disabled on the Typer app.
- `arh ingest file --help` lists the supported `source/format` pairs, and an unsupported pair
  names all valid ones instead of raising an unhandled `ValueError`.
- Scoring exploitability factor now separates the EPSS probability (action threshold) from the
  EPSS percentile (ranking), instead of combining both in a single maximum.
- Scoring now derives the SSVC outcome from the decision engine instead of matching a free-form
  ssvc_decision string, and the exploitability factor reflects Act/Attend/Track* tiers.
- Dependencies: bump starlette to 1.3.1 (clears known starlette advisories) and refresh the sample
  requirements fixture, resolving the open Dependabot alerts ahead of v0.1.0.
- EPSS and KEV enrichment clients now return structured records (score/percentile/as-of and
  ransomware/due-date) instead of bare tuples and a CVE set.
- All GitHub Actions are pinned to commit SHAs across every workflow (the SLSA generator stays
  on its required tag).
- Build backend migrated from setuptools to Hatchling.
- Development workflow documents uv as the preferred environment manager.
- `arh audit list --since` now filters by relative or ISO-8601 time windows.
- README and docs now distinguish sequential group/task IDs from hash-style runtime IDs.

## [0.1.0] - 2026-05-19

### Added

- Bootstrap CLI skeleton with `arh --help` and `arh --version`.
- Initial package metadata, README, security policy, contributing guide, and
  Apache-2.0 license.
