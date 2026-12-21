# AppSec Remediation Hub

[![CI](https://github.com/lucashgrifoni/AppSec-Remediation-Hub-OSS/actions/workflows/ci.yml/badge.svg)](https://github.com/lucashgrifoni/AppSec-Remediation-Hub-OSS/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](./LICENSE)
[![Documentation](https://img.shields.io/badge/docs-user%20guide-08605f)](https://lucashgrifoni.github.io/AppSec-Remediation-Hub-OSS/)

AppSec Remediation Hub (`arh`) turns existing security reports into prioritized work with an owner, a deadline and a reviewable closure history. It runs locally with Python 3.12 or later and SQLite. Scanning, automatic code changes and hosted posture management are outside the project scope.

[Download release](https://github.com/lucashgrifoni/AppSec-Remediation-Hub-OSS/releases/latest) · [User guide](https://lucashgrifoni.github.io/AppSec-Remediation-Hub-OSS/) · [Verification](docs/releases/v1.0.0.md) · [Security reporting](SECURITY.md)

## Try the synthetic workflow

Start with Python 3.12 in a fresh virtual environment. To use a checkout, run

```sh
git clone https://github.com/lucashgrifoni/AppSec-Remediation-Hub-OSS.git
cd AppSec-Remediation-Hub-OSS
```

In an activated virtual environment, choose an editable checkout or a wheel built from this source tree. See [installation and diagnostic exit codes](docs/quickstart/install.md). No public package index release is assumed.

```shell
python -m pip install -e .
arh --version
arh init
arh doctor --strict
arh demo
```

With the bundled samples, the first report contains eight active groups, eight tasks, three Critical Now groups and one supplier declaration for review. Open `reports/risk-summary.md`. The [demo](docs/quickstart/demo.md) uses its own database under `.arh/demo/`. It includes synthetic reports and a supplier declaration. Running the same demo again reuses those deliveries. The main database stays separate.

## Work with a report

Run this example from the checkout. An import without producer metadata is useful for triage. For reliable replay and recurrence decisions, provide the actual [scope, producer run and observation time](docs/concepts/raw-vs-normalized.md).

```shell
arh ingest file --source trivy --format json --path samples/trivy.json
arh normalize --run latest
arh correlate
arh route --ownership samples/ownership.example.yml
arh score
arh tasks create
arh tasks list
arh report risk --format json --out reports/current.json
```

Use the IDs printed by the CLI to inspect a group and its current task. After reviewing the remediation, attach the actual result and validate it before closing. [Evidence and cycles](docs/concepts/evidence.md) explains the binding to a group, a task and a file digest. [Exceptions](docs/concepts/exceptions.md) require a separate time-bound decision.

| Question | Where to look |
| --- | --- |
| Which source records were kept? | `arh ingestion list`, [CycloneDX references](docs/integrations/cyclonedx.md), [SARIF continuity](docs/integrations/sarif.md) |
| How would package identity change? | `arh groups identity-preview` and [grouping decisions](docs/concepts/finding-group.md) |
| What happened to a merged task? | `arh tasks show TASK-002` and `arh groups show FG-002` retain [the earlier IDs](docs/adr/0008-manual-regrouping.md). |
| Why this priority and deadline? | `arh groups explain-score FG-001 --format json`, `arh ssvc explain FG-001`, `arh tasks show TASK-001` and [scoring](docs/concepts/scoring.md) |
| Is a supplier statement authoritative? | `arh declarations` lists [VEX relations for review](docs/integrations/vex.md). |
| Did workload change across comparable periods? | [Reports and comparisons](docs/operations/reports.md) |
| Which actions would a local preview propose? | [GitHub Issues](docs/operations/github-issues.md) |
| How do I inspect the exported fields? | [Local OCSF subset](docs/integrations/ocsf.md) |

The readers accept existing Trivy JSON, Semgrep and CodeQL SARIF, Gitleaks JSON, manual CSV, CycloneDX JSON and VEX JSON. External enrichment and issue creation are separate opt-in operations. Keep raw inputs, local databases, evidence paths and reports private.

## Architecture and development

![The CLI and API enter local use cases. Domain rules govern decisions and adapters handle SQLite, reports and optional issue export.](docs/assets/architecture.svg)

See the [architecture guide](docs/architecture.md) for the boundaries between local data, decision logic and external operations.

The [domain records and rules](docs/adr/0010-domain-records.md) use the Python standard library. They cover lifecycle, grouping, priority and reporting. The application defines the contracts for storage, input files and integrations. [Service composition](docs/adr/0009-application-ports.md) connects those contracts to local adapters. Correlation and report rendering can run without opening a database. The full CLI and API still need the package dependencies.

The CLI and the optional [API for viewing findings](docs/operations/api.md) share this composition. API data requests require an explicit `ARH_API_TOKEN` and an initialized SQLite workspace. A missing configuration or unavailable workspace returns HTTP 503. See the [1.0.0 upgrade and rollback notes](docs/releases/v1.0.0.md).

For a development checkout use `uv sync --frozen --extra dev`. With that environment active, run `python -B teste/run_suite.py` to check the original and regression suites in an [isolated copy](docs/operations/validation.md). Run `mkdocs build --strict` to check the documentation in a working copy. The [design decisions](docs/adr/0007-remediation-cycles.md) describe compatibility and rollback.

## Project policies

- [Apache 2.0 license](LICENSE) and [third-party licenses](THIRD_PARTY_LICENSES.md)
- [Security reporting](SECURITY.md) and [threat model](THREAT_MODEL.md)
- [Contributing](CONTRIBUTING.md), [code of conduct](CODE_OF_CONDUCT.md) and [code owners](CODEOWNERS)
- [Change history](CHANGELOG.md)

## Repository wiki

[Source-linked repository guide](https://github.com/lucashgrifoni/AppSec-Remediation-Hub-OSS/blob/main/openwiki/quickstart.md) · [Reading the source guide](docs/openwiki.md).
