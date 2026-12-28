"""Release scripts in scripts/release/ import only the standard library and sibling scripts.

The security release workflow runs them with the runner's plain Python while the GitHub App's
token is present. A script that imports a third-party package would run that package's code
with the token in reach. That Python is not pinned, so the scripts also parse on 3.11, the
oldest Python the template supports.
"""

from __future__ import annotations

import ast
import sys
from pathlib import Path

import pytest

pytestmark = [pytest.mark.unit, pytest.mark.regression]

SCRIPTS = Path(__file__).resolve().parent.parent / "scripts"
RELEASE = SCRIPTS / "release"


def non_stdlib_imports(source: str, siblings: set[str]) -> set[str]:
    """Return the top-level modules ``source`` imports that are neither stdlib nor siblings."""
    names: set[str] = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            names.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            names.add(node.module.split(".")[0])
    return names - set(sys.stdlib_module_names) - siblings


def test_non_stdlib_imports() -> None:
    source = "import os\nimport requests\nfrom helper import x\n"
    assert non_stdlib_imports(source, {"helper"}) == {"requests"}


def test_release_scripts_use_only_the_standard_library() -> None:
    scripts = sorted(RELEASE.glob("*.py")) if RELEASE.is_dir() else []
    siblings = {path.stem for path in scripts}
    siblings |= {path.stem for path in SCRIPTS.glob("*.py")}
    offenders = {
        path.name: sorted(non_stdlib_imports(path.read_text("utf-8"), siblings)) for path in scripts
    }
    assert {name: mods for name, mods in offenders.items() if mods} == {}


def too_new_for_3_11(release: Path) -> dict[str, str]:
    """Return each script in ``release`` that Python 3.11 cannot parse, with the reason."""
    found: dict[str, str] = {}
    for script in sorted(release.glob("*.py")) if release.is_dir() else []:
        try:
            ast.parse(script.read_text("utf-8"), feature_version=(3, 11))
        except SyntaxError as error:
            found[script.name] = f"line {error.lineno}: {error.msg}"
    return found


def test_too_new_for_3_11(tmp_path: Path) -> None:
    (tmp_path / "build.py").write_text("x: int = 1\n", encoding="utf-8")
    (tmp_path / "post_tag.py").write_text("type Version = str\n", encoding="utf-8")
    assert list(too_new_for_3_11(tmp_path)) == ["post_tag.py"]
    assert too_new_for_3_11(tmp_path / "missing") == {}


def test_release_scripts_parse_on_python_3_11() -> None:
    assert too_new_for_3_11(RELEASE) == {}
