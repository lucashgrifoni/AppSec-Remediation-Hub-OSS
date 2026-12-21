"""Check the dependency direction in both the checkout and the installed wheel."""

import ast
import inspect
import subprocess
import sys
from pathlib import Path

import pytest

import appsec_remediation_hub
from appsec_remediation_hub.application.service import AppService

PACKAGE = Path(appsec_remediation_hub.__file__).resolve().parent
PREFIX = appsec_remediation_hub.__name__


def imports(path: Path) -> set[str]:
    modules = set()
    for node in ast.walk(ast.parse(path.read_bytes())):
        if isinstance(node, ast.Import):
            modules.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            prefix = node.module or ""
            if node.level:
                parents = path.relative_to(PACKAGE).parts[: -node.level]
                prefix = ".".join(filter(None, (PREFIX, *parents, prefix)))
            if prefix == PREFIX:
                modules.update(f"{prefix}.{alias.name}" for alias in node.names)
            else:
                modules.add(prefix)
    return modules


@pytest.mark.parametrize("layer", ["application", "interfaces"])
def test_dependency_direction(layer: str) -> None:
    paths = list((PACKAGE / layer).rglob("*.py"))
    assert paths
    allowed = {f"{PREFIX}.domain", f"{PREFIX}.application"}
    if layer == "interfaces":
        allowed.update({f"{PREFIX}.interfaces", f"{PREFIX}.bootstrap", f"{PREFIX}.__version__"})
    violations = []
    for path in paths:
        for module in sorted(imports(path)):
            if module.startswith(PREFIX):
                if not any(module == base or module.startswith(base + ".") for base in allowed):
                    violations.append((path.name, module))
            elif layer == "application" and module.split(".")[0] not in sys.stdlib_module_names:
                violations.append((path.name, module))
    assert not violations


def test_loading_use_cases_does_not_load_a_driver(tmp_path: Path) -> None:
    program = """
import sys
sys.path.insert(0, sys.argv[1])
from appsec_remediation_hub.application.service import AppService
print([name for name in sys.modules if name in (
    'appsec_remediation_hub.infrastructure', 'sqlalchemy', 'httpx', 'yaml',
    'appsec_remediation_hub.bootstrap', 'fastapi', 'typer', 'pydantic_settings'
)])
"""
    result = subprocess.run(
        [sys.executable, "-I", "-B", "-c", program, str(PACKAGE.parent)],
        cwd=tmp_path,
        check=True,
        capture_output=True,
        text=True,
    )
    assert result.stdout.strip() == "[]"
    assert not list(tmp_path.iterdir())


def test_adapters_can_be_supplied_per_service() -> None:
    assert "adapters" in inspect.signature(AppService).parameters


def test_application_does_not_open_files_or_manage_directories() -> None:
    operations = {
        "open",
        "read_bytes",
        "read_text",
        "write_text",
        "write_bytes",
        "mkdir",
        "stat",
        "is_file",
        "is_dir",
        "exists",
        "absolute",
        "resolve",
    }
    calls = [
        (path.name, node.lineno, node.func.attr)
        for path in (PACKAGE / "application").rglob("*.py")
        for node in ast.walk(ast.parse(path.read_bytes()))
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr in operations
    ]
    assert not calls


def test_interfaces_only_consume_queries_and_commands() -> None:
    paths = (PACKAGE / "interfaces").rglob("*.py")
    assert not [
        (path.name, node.lineno)
        for path in paths
        for node in ast.walk(ast.parse(path.read_bytes()))
        if isinstance(node, ast.Attribute) and node.attr == "store"
    ]
