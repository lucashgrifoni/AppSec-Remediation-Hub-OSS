# Contributing to AppSec Remediation Hub

Start with the [code of conduct](CODE_OF_CONDUCT.md). For security concerns,
use the [private reporting process](SECURITY.md). For other bugs, include the
operating system, Python version, CLI version, a synthetic example, and the
expected and actual results. Leave internal paths, reports and credentials out.

## Set up a checkout

Fork this repository, create a branch from `main`, and install Python 3.12
and [uv](https://docs.astral.sh/uv/getting-started/installation/).
On Windows, choose a short checkout path.

```sh
git clone https://github.com/lucashgrifoni/AppSec-Remediation-Hub-OSS.git
cd AppSec-Remediation-Hub-OSS
uv sync --locked --extra dev
uv run --no-sync arh --help
```

Use your fork URL instead of the upstream URL to push a contribution.

## Check a change

```sh
uv run --no-sync ruff check .
uv run --no-sync ruff format --check .
uv run --no-sync mypy
uv run --no-sync python -B teste/run_suite.py
uv run --no-sync mkdocs build --strict
```

The runner copies the original tests and the regression suites from `teste/hNN`
to an isolated workspace under `teste/execucoes/`. Run the complete command to
include both sets. Add regressions under `teste/` and use synthetic inputs.
For behavior changes, also run `arh demo` in a fresh directory. Inspect the
report and check what happens when the command runs twice.

## Design boundaries

Domain records are standard-library dataclasses. Keep the domain independent
of the database, framework and scanner SDKs. The application calls ports for
storage and external operations. Infrastructure implements those ports.
Interfaces parse input and present results. The composition root wires them
together. See [architecture](docs/architecture.md).

## Submit a pull request

State the user impact, include reproduction steps and describe the checks
you ran. Use Conventional Commits. Update the relevant guides and changelog.
Keep your branch current with `main` and resolve review conversations.
The Windows, Ubuntu, package/container and secret checks are required.
Optional pre-commit hooks are available with `uv run pre-commit run --all-files`.

Contributions use the [Apache License 2.0](LICENSE).
