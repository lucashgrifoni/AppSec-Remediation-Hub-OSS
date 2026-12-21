# Local validation

With the development environment active, run `python -B teste/run_suite.py`
from the checkout. It prints a new directory under `teste/execucoes/local/`,
checks the copied suites, then runs pytest with branch coverage and an XML report.
Each run keeps its own input manifest, temporary files and output. The `--ci`
option reserves a fixed path for a fresh CI checkout and refuses to reuse it.

## Manual checks and package tests

Prepare a fresh working copy at `teste/execucoes/<activity>/<run>`. Keep virtual environments, temporary files, caches, synthetic input and logs inside that area. Copy the application, configuration, documentation, samples and original `tests` directory. Copy each `teste/hNN` directory as `hNN` in the working copy. Keep the source suites intact.

In an isolated environment with development dependencies, run these commands from that working copy. For a source test, point the import path to the copy's `src`. For installation tests, install the wheel in a fresh environment and check the import path resolves to its site-packages.

```shell
ruff check src tests h01 h02 h03 h04 h05 h06 h07 h08 h10 h11 h12 h14 h15 h16 h19 h20
ruff format --check src tests h01 h02 h03 h04 h05 h06 h07 h08 h10 h11 h12 h14 h15 h16 h19 h20
python -m mypy src
python -m pytest tests h01 h02 h03 h04 h05 h06 h07 h08 h10 h11 h12 h14 h15 h16 h19 h20 --basetemp=t --cov=appsec_remediation_hub
arh demo
mkdocs build --strict
```

The default pytest configuration selects only `tests`. Collect both sets explicitly. The coverage minimum is 80 percent with branch tracking enabled.

## Check test inputs

The `h12` suite checks dependency direction against the imported package,
including installed wheels. It also checks that loading use cases leaves
database and network drivers unloaded. Other cases substitute individual
adapters, simulate an audit failure and read the selected workspace through
separate CLI invocations. See [application ports](../adr/0009-application-ports.md).

For the [domain boundary](../adr/0010-domain-records.md), a subprocess starts
Python with `-I -B -S`, adds only the package root, imports the domain modules
and the application service, then scores a synthetic group. The suite also
checks rejection of invalid updates, JSON round trips and agreement between
the project version, CLI and OpenAPI document.

Before collection, run `python ../../../prepare_suite.py` from the isolated working copy. The helper compares the Python files in each copied suite with their source counterparts byte for byte and writes `suite-inputs.json`. It rejects changed or missing files and leaves the tests untouched.

Positive exception cases use a future deadline and an active target. Negative cases include missing or closed groups, self-approval and the exact expiration boundary. The public-evidence case supplies an explicit reference. Probability-only cases cover both sides of the scoring threshold.
