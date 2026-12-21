# AppSec Remediation Hub

Turn scanner reports into assigned tasks and check the evidence behind
each closure. The Hub runs locally with Python and SQLite.

[Install the CLI](quickstart/install.md) · [Download 1.0.0](https://github.com/lucashgrifoni/AppSec-Remediation-Hub-OSS/releases/tag/v1.0.0) · [Verify downloads](releases/v1.0.0.md)

## Run a demo

After installation, run `arh demo` in an empty directory and open
`reports/risk-summary.md`. The synthetic workflow uses a separate database.

| What the first report shows | Count |
| --- | ---: |
| Active groups | 8 |
| Remediation tasks | 8 |
| Critical Now groups | 3 |
| Declarations for review | 1 |

[Inspect the demo](quickstart/demo.md), [trace a decision](concepts/scoring.md)
or [review evidence](concepts/evidence.md).

![Flow of data through the local Hub](assets/architecture.svg)

## Work with your own reports

Start with a sanitized report, record its scope and observation time,
then check [source and normalized records](concepts/raw-vs-normalized.md).
Review [grouping](concepts/finding-group.md) before interpreting a
[change in risk](operations/reports.md). Keep workspaces and reports private.

[Architecture](architecture.md) · [Source guide](openwiki.md) · [Contribute](contributing.md)
