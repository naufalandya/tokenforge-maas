"""AST Clean Architecture Boundary Enforcement Tests."""

from __future__ import annotations

import ast
import sys
from pathlib import Path

DOMAIN_DIR = Path(__file__).resolve().parents[1] / "src" / "tokenforge" / "domain"
APPLICATION_DIR = Path(__file__).resolve().parents[1] / "src" / "tokenforge" / "application"

# Stdlib I/O, DB, and network modules explicitly forbidden inside pure domain/
FORBIDDEN_STDLIB_IO = frozenset(
    {
        "sqlite3",
        "os",
        "pathlib",
        "io",
        "socket",
        "subprocess",
        "http",
        "urllib",
        "tempfile",
        "shutil",
        "asyncio",
        "multiprocessing",
        "threading",
        "ssl",
        "ftplib",
        "smtplib",
        "pickle",
        "pickletools",
    }
)

PURE_STDLIB_ALLOWLIST = sys.stdlib_module_names - FORBIDDEN_STDLIB_IO


def _extract_top_level_imports(py_file: Path) -> list[tuple[str, str]]:
    tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
    imports: list[tuple[str, str]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imports.append((alias.name.split(".")[0], alias.name))
        elif isinstance(node, ast.ImportFrom) and node.module:
            imports.append((node.module.split(".")[0], node.module))
    return imports


def test_domain_has_zero_framework_third_party_or_io_imports() -> None:
    domain_files = sorted(DOMAIN_DIR.glob("*.py"))
    assert len(domain_files) >= 4, "Expected domain modules (enums, entities, policies, ports)"

    violations: list[str] = []
    for py_file in domain_files:
        for top_mod, full_mod in _extract_top_level_imports(py_file):
            if full_mod.startswith("tokenforge.domain"):
                continue
            if top_mod == "tokenforge":
                violations.append(f"{py_file.name}: forbidden outward import '{full_mod}'")
            elif top_mod not in PURE_STDLIB_ALLOWLIST:
                violations.append(
                    f"{py_file.name}: forbidden non-pure/IO/framework import '{full_mod}'"
                )

    assert not violations, "Clean Architecture boundary violations:\n" + "\n".join(violations)


def test_application_has_zero_http_framework_imports() -> None:
    app_files = sorted(APPLICATION_DIR.glob("*.py"))
    assert app_files
    forbidden_http = {"fastapi", "starlette", "uvicorn", "pydantic", "httpx"}
    violations: list[str] = []
    for py_file in app_files:
        for top_mod, full_mod in _extract_top_level_imports(py_file):
            if top_mod in forbidden_http or full_mod.startswith("tokenforge.interfaces"):
                violations.append(f"{py_file.name}: forbidden HTTP/interface import '{full_mod}'")
    assert not violations, "\n".join(violations)
