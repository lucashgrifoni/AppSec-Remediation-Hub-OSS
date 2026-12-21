# Install

On Windows, choose a short path for the virtual environment and build cache.
Deeply nested paths can exceed Windows limits during wheel creation or when
loading database migrations. If this happens, retry with a shorter path
before making changes to the database.

For a published build, download the wheel and its verification files from
[GitHub Releases](https://github.com/lucashgrifoni/AppSec-Remediation-Hub-OSS/releases/latest).
Follow the [verification steps](../releases/v1.0.0.md) before installing.
For a local build, follow the commands below.

Use Python 3.12 or later and an activated virtual environment. From a source checkout, install the project locally with `python -m pip install -e .`. For a wheel installation, build in the checkout and install the resulting file into a separate environment.

```shell
python -m pip install build
python -m build
python -m pip install dist/appsec_remediation_hub-1.0.0-py3-none-any.whl
arh --version
arh init
arh db status
arh doctor --strict
```

The filename above corresponds to the current project metadata. Build and installation may need a package index. An offline installation needs a complete, platform-specific set of dependencies. Developers can use `uv sync --frozen --extra dev` with the checked-in lockfile.

## Diagnostic results

`arh db status` inspects a local SQLite file without creating a workspace. Exit 0 means `ready`. Exit 1 means the workspace needs attention. The check compares the revision, required tables and column names and runs SQLite's quick check. It does not verify every application record.

| State | Operator action |
| --- | --- |
| `missing` or `empty` | Check the path. Use `arh init` to initialize the intended workspace. |
| `migration_required` | Confirm the file belongs to the Hub. Back it up and review migrations before using `arh db upgrade`. |
| `incompatible` or `unreadable` | Preserve the file. Review its schema, permissions and backup before attempting recovery. |
| `busy` | A journal or write-ahead log is present. Retry after a clean writer shutdown. |
| `unsupported` | Select a file-backed local SQLite workspace for this diagnostic. |

`arh doctor` prints the checks and returns 0 when the diagnostic runs. Use `arh doctor --strict` for exit 1 on a failed check. Use `--samples PATH` to inspect a specific sample directory. Both diagnostics leave the workspace unchanged.
