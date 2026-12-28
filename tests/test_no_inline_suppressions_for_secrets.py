"""Block a commit that adds a detect-secrets allowlist pragma.

The ``no-inline-secret-suppressions`` pre-commit hook runs this module as a
script, from the repo root. It reads the staged diff and fails on each added
line that holds a detect-secrets suppression comment (the allowlist pragma and
its variants), with the path and line number. Only added lines are checked, so
a suppression that is already committed is never flagged again, and nothing
scans the whole repo.

Inline suppressions are prohibited by default because they silence a line
permanently, survive edits that change the value underneath them, and leave no
audit trail. Findings belong in ``.secrets.baseline``, where auditing them is
recorded and reviewable.

A project chooses where suppressions are allowed in ``pyproject.toml``::

    [tool.secrets-inline-suppressions]
    allow = ["*.md", "docs/*"]

Each pattern is matched with :func:`fnmatch.fnmatchcase` against the
repo-relative POSIX path. ``*`` also matches ``/``, so ``*.md`` matches a
Markdown file in any folder. With no table or no ``allow`` key, no file is
allowed.

Under pytest, this module tests the check itself.
"""

from __future__ import annotations

import fnmatch
import re
import shutil
import subprocess
import sys
import tomllib
from dataclasses import dataclass
from pathlib import Path

import pytest

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

# Keep identical to _PATTERNS in the no-inline-secret-suppressions steering
# hook, if one is installed. Each entry is (compiled pattern,
# human label used in the failure message).
_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"pragma:\s*(?:allow|white)list[\s-]+(?:nextline[\s-]+)?secret", re.I),
        "detect-secrets allowlist pragma",
    ),
)

# The pyproject.toml table that holds the project's allow list.
_CONFIG_TABLE = "secrets-inline-suppressions"

_GUIDANCE = (
    "Inline suppressions are prohibited here -- they silence the line\n"
    "permanently, survive edits that change the value, and leave no audit trail.\n"
    "Record the finding in the baseline and have the user audit it:\n"
    "  uv run detect-secrets scan --baseline .secrets.baseline\n"
    "To allow suppressions in a file, add a pattern that matches it to\n"
    f"[tool.{_CONFIG_TABLE}] allow in pyproject.toml.\n"
)

# Hunk header of a -U0 diff: "@@ -12,3 +14,2 @@". Group 1 is the first new line.
_HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")

# Variables git exports to hooks that point git at a repository. In a worktree
# GIT_DIR is an absolute path, so an inherited one leads git back to the real
# repo from any folder. Tests that build their own repo drop these.
_GIT_REPO_VARIABLES = ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE")

_THIS_FILE = Path(__file__).resolve()


# ---------------------------------------------------------------------------
# The check
# ---------------------------------------------------------------------------


class GitUnavailableError(RuntimeError):
    """Raised when git cannot produce the staged diff."""


@dataclass(frozen=True)
class Hit:
    """One suppression found in one added line of one file."""

    path: str
    line_number: int
    label: str
    text: str


def _scan_text(text: str) -> list[tuple[int, str, str]]:
    """Return (line number, label, stripped line) for each suppression in text."""
    found: list[tuple[int, str, str]] = []
    for number, line in enumerate(text.splitlines(), start=1):
        for pattern, label in _PATTERNS:
            if pattern.search(line):
                found.append((number, label, line.strip()))
    return found


def _staged_diff(root: Path) -> str:
    """Return the staged changes as a unified diff with no context lines.

    Rename detection is on, so a moved file shows no added lines. The prefixes
    are fixed, so a user's ``diff.noprefix`` or ``diff.mnemonicPrefix`` setting
    cannot change the ``+++ b/<path>`` lines :func:`_added_lines` reads.

    Args:
        root: Repo root directory.

    Returns:
        The output of ``git diff --cached``.

    Raises:
        GitUnavailableError: If git is not on PATH or ``git diff`` fails.
    """
    git = shutil.which("git")
    if git is None:
        raise GitUnavailableError("git is not on PATH")
    result = subprocess.run(  # noqa: S603  (git path resolved via shutil.which)
        [
            git,
            "-c",
            "core.quotePath=false",
            "diff",
            "--cached",
            "-U0",
            "-M",
            "--no-color",
            "--no-ext-diff",
            "--no-textconv",
            "--src-prefix=a/",
            "--dst-prefix=b/",
        ],
        cwd=root,
        capture_output=True,
        check=False,
    )
    if result.returncode != 0:
        detail = result.stderr.decode("utf-8", errors="replace").strip()
        raise GitUnavailableError(f"git diff exited {result.returncode} in {root}: {detail}")
    return result.stdout.decode("utf-8", errors="replace")


def _added_lines(diff: str) -> list[tuple[str, int, str]]:
    """Return (path, line number, text) for each line a ``-U0`` diff adds.

    Args:
        diff: Output of :func:`_staged_diff`.

    Returns:
        Added lines in diff order. Line numbers count in the new file.
    """
    added: list[tuple[str, int, str]] = []
    path: str | None = None
    number = 0
    for line in diff.splitlines():
        if line.startswith("+++ "):
            # git ends the name with a tab when it holds a space.
            target = line[4:].removesuffix("\t")
            path = target[2:] if target.startswith("b/") else None
            continue
        match = _HUNK.match(line)
        if match:
            number = int(match.group(1))
            continue
        if path is not None and line.startswith("+"):
            added.append((path, number, line[1:]))
            number += 1
    return added


def _allow_patterns(root: Path) -> tuple[str, ...]:
    """Return the patterns in ``[tool.secrets-inline-suppressions] allow``.

    Args:
        root: Repo root directory.

    Returns:
        The patterns, or an empty tuple when ``pyproject.toml``, the table or
        the key is missing.
    """
    pyproject = root / "pyproject.toml"
    if not pyproject.is_file():
        return ()
    data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
    allow = data.get("tool", {}).get(_CONFIG_TABLE, {}).get("allow", [])
    return tuple(str(pattern) for pattern in allow)


def _is_allowed(path: str, patterns: tuple[str, ...]) -> bool:
    """Return True when the repo-relative path matches one of the patterns."""
    return any(fnmatch.fnmatchcase(path, pattern) for pattern in patterns)


def _find_hits(diff: str, patterns: tuple[str, ...]) -> list[Hit]:
    """Return a Hit for each added line that holds a suppression, outside allowed files."""
    hits: list[Hit] = []
    for path, number, text in _added_lines(diff):
        if _is_allowed(path, patterns):
            continue
        hits.extend(
            Hit(path=path, line_number=number, label=label, text=line)
            for _, label, line in _scan_text(text)
        )
    return hits


def main(root: Path) -> int:
    """Check the staged changes and report each added suppression.

    Args:
        root: Repo root directory. Its ``pyproject.toml`` holds the allow list,
            and git runs in it.

    Returns:
        0 when no added line holds a suppression, 1 when one does, 2 when git
        cannot produce the staged diff.
    """
    try:
        diff = _staged_diff(root)
    except GitUnavailableError as error:
        print(f"cannot read the staged changes: {error}", file=sys.stderr)
        return 2
    hits = _find_hits(diff, _allow_patterns(root))
    if not hits:
        return 0
    listing = "\n".join(f"  {h.path}:{h.line_number}: {h.label}: {h.text}" for h in hits)
    print(
        f"{len(hits)} secret-scanner suppression(s) added by this commit:\n"
        f"{listing}\n\n{_GUIDANCE}",
        file=sys.stderr,
    )
    return 1


# ---------------------------------------------------------------------------
# Test helpers
# ---------------------------------------------------------------------------

# Split so this source file never contains an intact suppression comment.
PRAGMA = "# pragma: allow" + "list secret"
PRAGMA_NEXTLINE = "# pragma: allow" + "list nextline secret"
PRAGMA_WHITELIST = "# pragma: white" + "list secret"
PRAGMA_UPPER = "# PRAGMA: ALLOW" + "LIST SECRET"
PRAGMA_NO_SPACE = "# pragma:allow" + "list secret"


def _find_root() -> Path:
    """Return the project root: the nearest parent folder holding ``pyproject.toml``.

    Raises:
        RuntimeError: If no parent folder holds ``pyproject.toml``.
    """
    root = _THIS_FILE.parent
    while root != root.parent:
        if (root / "pyproject.toml").exists():
            return root
        root = root.parent
    raise RuntimeError("Could not find project root (no pyproject.toml found)")


def _git(repo: Path, *args: str) -> None:
    """Run git in repo and fail the test if it exits non-zero."""
    git = shutil.which("git")
    assert git is not None
    subprocess.run([git, *args], cwd=repo, check=True, capture_output=True)  # noqa: S603


@pytest.fixture
def clean_git_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Drop the git variables a commit hook inherits, so git finds the test's own repo."""
    if shutil.which("git") is None:
        pytest.skip("git is not installed")
    for name in _GIT_REPO_VARIABLES:
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def repo(tmp_path: Path, clean_git_env: None) -> Path:
    """Return an empty git repo whose pyproject.toml allows ``*.md`` and ``docs/*``."""
    _git(tmp_path, "init", "-q")
    (tmp_path / "pyproject.toml").write_text(
        f'[tool.{_CONFIG_TABLE}]\nallow = ["*.md", "docs/*"]\n', encoding="utf-8"
    )
    return tmp_path


# ---------------------------------------------------------------------------
# The patterns
# ---------------------------------------------------------------------------


@pytest.mark.unit
@pytest.mark.parametrize(
    "suppression",
    [PRAGMA, PRAGMA_NEXTLINE, PRAGMA_WHITELIST, PRAGMA_UPPER, PRAGMA_NO_SPACE],
)
def test_patterns_flag_known_suppressions(suppression: str) -> None:
    assert _scan_text(f'TOKEN = "abc123"  {suppression}\n')


@pytest.mark.unit
@pytest.mark.parametrize(
    "line",
    [
        "import os  # noqa: F401",
        "# this module handles secret rotation",
        "# nosecrets are stored here",
        "TOKEN = os.environ['TOKEN']",
        "",
    ],
)
def test_clean_lines_are_not_flagged(line: str) -> None:
    assert _scan_text(line) == []


@pytest.mark.unit
def test_this_file_contains_no_intact_suppression() -> None:
    # Guards this file itself: with the steering hook wired, an intact literal
    # in this source would make the file unwritable by any agent.
    assert _scan_text(_THIS_FILE.read_text(encoding="utf-8")) == []


# ---------------------------------------------------------------------------
# Reading the diff and the allow list
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_added_lines_reads_paths_and_new_line_numbers() -> None:
    diff = (
        "diff --git a/src/app.py b/src/app.py\n"
        "--- a/src/app.py\n"
        "+++ b/src/app.py\n"
        "@@ -3 +3,2 @@\n"
        "-old\n"
        "+new one\n"
        "+new two\n"
        "@@ -20,0 +22 @@\n"
        "+later\n"
        "diff --git a/a b.md b/a b.md\n"
        "--- /dev/null\n"
        "+++ b/a b.md\t\n"
        "@@ -0,0 +1 @@\n"
        "+x\n"
    )
    assert _added_lines(diff) == [
        ("src/app.py", 3, "new one"),
        ("src/app.py", 4, "new two"),
        ("src/app.py", 22, "later"),
        ("a b.md", 1, "x"),
    ]


@pytest.mark.unit
def test_added_lines_ignores_deleted_files_and_removed_lines() -> None:
    diff = (
        "diff --git a/gone.py b/gone.py\n"
        "--- a/gone.py\n"
        "+++ /dev/null\n"
        "@@ -1 +0,0 @@\n"
        f"-TOKEN = 'x'  {PRAGMA}\n"
    )
    assert _added_lines(diff) == []


@pytest.mark.unit
@pytest.mark.parametrize(
    ("path", "allowed"),
    [
        ("AGENTS.md", True),
        ("docs/guide/setup.md", True),
        ("docs/conf.py", True),
        ("src/docs/config.py", False),
        ("src/config.py", False),
        ("notes.mdx", False),
    ],
)
def test_allow_patterns_match_repo_relative_paths(path: str, allowed: bool) -> None:
    assert _is_allowed(path, ("*.md", "docs/*")) is allowed


@pytest.mark.unit
def test_allow_patterns_are_empty_without_the_table(tmp_path: Path) -> None:
    assert _allow_patterns(tmp_path) == ()
    (tmp_path / "pyproject.toml").write_text("[tool.ruff]\nline-length = 100\n", encoding="utf-8")
    assert _allow_patterns(tmp_path) == ()


@pytest.mark.unit
def test_project_allows_markdown_and_docs_by_default() -> None:
    assert _allow_patterns(_find_root()) == ("*.md", "docs/*")


# ---------------------------------------------------------------------------
# The check, against a real index
# ---------------------------------------------------------------------------


@pytest.mark.integration
@pytest.mark.functional
def test_main_fails_on_a_staged_suppression(repo: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (repo / "src").mkdir()
    (repo / "src" / "config.py").write_text(f"a = 1\nTOKEN = 'x'  {PRAGMA}\n", encoding="utf-8")
    _git(repo, "add", ".")

    assert main(repo) == 1
    assert "src/config.py:2: detect-secrets allowlist pragma" in capsys.readouterr().err


@pytest.mark.integration
@pytest.mark.functional
def test_main_passes_a_suppression_in_an_allowed_file(repo: Path) -> None:
    (repo / "AGENTS.md").write_text(f"never write {PRAGMA}\n", encoding="utf-8")
    (repo / "docs").mkdir()
    (repo / "docs" / "rules.txt").write_text(f"never write {PRAGMA}\n", encoding="utf-8")
    _git(repo, "add", ".")

    assert main(repo) == 0


@pytest.mark.integration
def test_main_ignores_unstaged_changes(repo: Path) -> None:
    (repo / "config.py").write_text(f"TOKEN = 'x'  {PRAGMA}\n", encoding="utf-8")

    assert main(repo) == 0


@pytest.mark.integration
def test_main_fails_loudly_outside_a_repo(
    tmp_path: Path,
    clean_git_env: None,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # A check that passes when it cannot read the diff would let anything
    # through, so it must stop with an error instead.
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path.parent))

    assert main(tmp_path) == 2
    assert "cannot read the staged changes" in capsys.readouterr().err


@pytest.mark.unit
def test_main_fails_loudly_when_git_is_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(shutil, "which", lambda _name: None)

    assert main(tmp_path) == 2
    assert "git is not on PATH" in capsys.readouterr().err


@pytest.mark.integration
def test_script_checks_the_repo_it_runs_in(repo: Path) -> None:
    # Runs the module the way the pre-commit hook does, from the repo root, so
    # the __main__ entry point and its exit code are covered.
    (repo / "config.py").write_text(f"TOKEN = 'x'  {PRAGMA}\n", encoding="utf-8")
    _git(repo, "add", ".")

    result = subprocess.run(  # noqa: S603  (interpreter path from sys.executable)
        [sys.executable, str(_THIS_FILE)],
        cwd=repo,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 1, result.stderr
    assert "config.py:1:" in result.stderr


if __name__ == "__main__":
    sys.exit(main(Path.cwd()))
