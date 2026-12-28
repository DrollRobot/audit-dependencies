"""Tests for the release logic in scripts/security_release.py.

The script is loaded from its file, since scripts/ is not a package.
"""

from __future__ import annotations

import ast
import copy
import dataclasses
import importlib.util
import json
import re
import shlex
import shutil
import subprocess
import sys
from collections.abc import Mapping
from datetime import date
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "security_release.py"


def _load_script() -> ModuleType:
    """Load scripts/security_release.py as a module.

    Returns:
        The loaded module.
    """
    spec = importlib.util.spec_from_file_location("security_release", SCRIPT)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


sr = _load_script()
GITHUB = "github.com"
GHE = "octo.ghe.com"

OLD_LOCK = """\
version = 1

[[package]]
name = "foo"
version = "1.0.0"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "gone"
version = "3.0"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "proj"
version = "1.2.3"
source = { virtual = "." }
dependencies = [
    { name = "foo" },
]

[package.metadata]
requires-dist = [{ name = "foo", specifier = ">=1" }]
"""

NEW_LOCK = OLD_LOCK.replace('name = "foo"\nversion = "1.0.0"', 'name = "foo"\nversion = "2.0.1"')
NEW_LOCK = NEW_LOCK.replace('name = "gone"\nversion = "3.0"', 'name = "fresh"\nversion = "0.1"')

CHANGELOG = """\
# Changelog

Intro.

## [Unreleased]

## [1.2.3] - 2026-11-01 - Older

### Added

- Something.

## [1.2.2] - 2026-10-01 - Oldest

- Else.

[Unreleased]: https://github.com/o/r/compare/v1.2.3...HEAD
[1.2.3]: https://github.com/o/r/compare/v1.2.2...v1.2.3
[1.2.2]: https://github.com/o/r/releases/tag/v1.2.2
"""

AUDIT_JSON = json.dumps(
    {
        "schema": {"version": "preview"},
        "summary": {"audited_packages": 2, "vulnerabilities": 2, "adverse_statuses": 0},
        "vulnerabilities": [
            {
                "dependency": {"name": "foo", "version": "1.0.0"},
                "id": "GHSA-aaaa-bbbb-cccc",
                "display_id": "GHSA-aaaa-bbbb-cccc",
                "aliases": ["CVE-2026-0001"],
                "summary": "bad thing",
                "fix_versions": ["2.0.1"],
            },
            {
                "dependency": {"name": "bar", "version": "0.1"},
                "id": "PYSEC-2026-1",
                "display_id": "",
                "summary": "worse thing",
            },
        ],
    }
)


@pytest.mark.unit
def test_script_parses_on_python_3_11() -> None:
    ast.parse(SCRIPT.read_text(encoding="utf-8"), feature_version=(3, 11))


# --- the workflow's calls of the script match its command line ---------------------------------

WORKFLOW = SCRIPT.parents[1] / ".github" / "workflows" / "security-merge.yml"
# What each environment value the workflow passes looks like on the runner.
WORKFLOW_VALUES = {
    "GITHUB_EVENT_NAME": "push",
    "GITHUB_EVENT_PATH": "/home/runner/work/_temp/_github_workflow/event.json",
    "GITHUB_REPOSITORY": "o/r",
    "GITHUB_SERVER_URL": "https://github.com",
    "GITHUB_RUN_ID": "1",
    "PR": "7",
    "HEAD_SHA": "a" * 40,
    "HEAD_REF": "dependabot/uv/foo-1.1.0",
    "MAIN_SHA": "b" * 40,
    "MAIN_CLEAN": "true",
    "AUTORELEASE_ON": "true",
    "CONTAINER_ON": "false",
    "APP_SLUG": "my-app",
    "STALE_PRS": "5 6",
    "VERSION": "1.2.4",
    "TAG_SHA": "c" * 40,
    "RELEASED": "",
}
_ENV_REFERENCE = re.compile(r"\$\{?(\w+)\}?")


def workflow_calls() -> list[list[str]]:
    """Read every call of the script from the workflow's ``run`` blocks, as argument lists.

    Continued lines (ending in ``\\``) are joined, the line is split as the shell would,
    and each ``$NAME`` is replaced by its value in ``WORKFLOW_VALUES``.
    """
    calls: list[list[str]] = []
    lines = iter(WORKFLOW.read_text(encoding="utf-8").splitlines())
    for line in lines:
        if "scripts/security_release.py" not in line or line.lstrip().startswith("#"):
            continue
        command = line.strip()
        while command.endswith("\\"):
            command = command[:-1] + " " + next(lines).strip()
        words = shlex.split(command)
        calls.append([_ENV_REFERENCE.sub(lambda m: WORKFLOW_VALUES[m.group(1)], w) for w in words])
    return calls


@pytest.mark.unit
def test_the_workflow_calls_every_command_through_mains_copy_of_the_script() -> None:
    calls = workflow_calls()
    assert {call[2] for call in calls} == {
        "select",
        "prepare",
        "publish",
        "refresh",
        "tag",
        "merge-back",
        "notify",
    }
    assert {tuple(call[:2]) for call in calls} == {("python3", "main/scripts/security_release.py")}


_USES = re.compile(r"^\s*(?:- )?uses: (\S+)(.*)$")
_PINNED = re.compile(r"^[\w.-]+/[\w.-]+@[0-9a-f]{40}$")


@pytest.mark.unit
def test_the_workflow_pins_every_action_to_a_commit() -> None:
    # A tag can be moved to other code; a commit cannot. The comment names the version.
    uses = [
        found.groups()
        for line in WORKFLOW.read_text(encoding="utf-8").splitlines()
        if (found := _USES.match(line))
    ]
    assert uses
    loose = [ref for ref, comment in uses if not _PINNED.match(ref) or "# v" not in comment]
    assert loose == []


def _app_token_steps() -> list[dict[str, str]]:
    """Read each App token step's ``with`` inputs from the workflow."""
    steps: list[dict[str, str]] = []
    inputs: dict[str, str] | None = None
    for line in WORKFLOW.read_text(encoding="utf-8").splitlines():
        if "uses: actions/create-github-app-token@" in line:
            inputs = {}
            steps.append(inputs)
        elif inputs is not None:
            key, _, value = line.strip().partition(": ")
            if line.startswith("          ") and key and not key.startswith("#"):
                inputs[key] = value
            elif not line.startswith("        ") or line.strip().startswith("- "):
                inputs = None
    return steps


@pytest.mark.unit
def test_each_app_token_asks_only_for_what_its_job_needs() -> None:
    # Without permission-* inputs the token holds every permission of the App.
    granted = [
        {key: value for key, value in step.items() if key.startswith("permission-")}
        for step in _app_token_steps()
    ]
    write = {"permission-contents": "write", "permission-pull-requests": "write"}
    assert granted == [
        {**write, "permission-checks": "read"},  # publish
        write,  # refresh
        {"permission-contents": "write"},  # tag
        {**write, "permission-checks": "read"},  # merge-back
    ]


@pytest.mark.unit
def test_the_workflows_arguments_parse_with_the_scripts_own_parser(
    capsys: pytest.CaptureFixture[str],
) -> None:
    for call in workflow_calls():
        try:
            sr._parser().parse_args(call[2:])
        except SystemExit:
            pytest.fail(f"{' '.join(call)}: {capsys.readouterr().err}")


@pytest.mark.unit
def test_lock_changes_lists_changed_added_and_removed_but_not_the_project() -> None:
    changes = sr.lock_changes(OLD_LOCK.replace("1.2.3", "1.2.4"), NEW_LOCK, skip="proj")
    assert changes == [
        sr.PackageChange("foo", "1.0.0", "2.0.1"),
        sr.PackageChange("fresh", None, "0.1"),
        sr.PackageChange("gone", "3.0", None),
    ]


@pytest.mark.unit
@pytest.mark.parametrize(
    ("old", "new", "major"),
    [
        ("1.2.3", "1.3.0", False),
        ("1.9", "2.0", True),
        ("0.4.1", "0.4.2", False),
        ("0.4.1", "0.5.0", True),
        ("1.0.0", "1.0.0.post1", False),
    ],
)
def test_is_major(old: str, new: str, major: bool) -> None:
    assert sr.is_major(old, new) is major


@pytest.mark.unit
def test_project_requirements_includes_optional_groups() -> None:
    text = """\
[project]
name = "p"
dependencies = ["foo>=1", "bar"]

[project.optional-dependencies]
x = ["baz>=2"]

[dependency-groups]
dev = ["pytest"]
"""
    assert sr.project_requirements(text) == {
        "": ("foo>=1", "bar"),
        "extra:x": ("baz>=2",),
    }


@pytest.mark.unit
def test_set_project_version_touches_only_that_line() -> None:
    text = '[tool.x]\nversion = "9"\n\n[project]\nname = "p"\nversion = "1.0.0"  # keep\n'
    out = sr.set_project_version(text, "1.0.1")
    assert out == '[tool.x]\nversion = "9"\n\n[project]\nname = "p"\nversion = "1.0.1"  # keep\n'


@pytest.mark.unit
def test_set_project_version_keeps_windows_line_endings() -> None:
    out = sr.set_project_version('[project]\r\nversion = "1.0.0"\r\n', "1.0.1")
    assert out == '[project]\r\nversion = "1.0.1"\r\n'


@pytest.mark.unit
def test_set_project_version_without_a_version_line_raises() -> None:
    with pytest.raises(ValueError, match="version"):
        sr.set_project_version('[project]\nname = "p"\n\n[tool.x]\nversion = "9"\n', "1.0.1")


@pytest.mark.unit
def test_set_lock_version_changes_only_the_project_block() -> None:
    lock = OLD_LOCK.replace('name = "foo"\nversion = "1.0.0"', 'name = "foo"\nversion = "1.2.3"')
    out = sr.set_lock_version(lock, "proj", "1.2.4")
    assert out == lock.replace(
        'name = "proj"\nversion = "1.2.3"', 'name = "proj"\nversion = "1.2.4"'
    )
    assert 'name = "foo"\nversion = "1.2.3"' in out


@pytest.mark.unit
def test_set_lock_version_without_the_project_raises() -> None:
    with pytest.raises(ValueError, match="other"):
        sr.set_lock_version(OLD_LOCK, "other", "1.0.0")


@pytest.mark.integration
def test_set_lock_version_passes_uv_lock_check(tmp_path: Path) -> None:
    pyproject = (
        '[project]\nname = "tiny"\nversion = "0.1.0"\nrequires-python = "==3.14.*"\n'
        "dependencies = []\n"
    )
    (tmp_path / "pyproject.toml").write_text(pyproject, encoding="utf-8")

    def uv(*args: str) -> None:
        subprocess.run(  # noqa: S603  (fixed argv list, no shell)
            ["uv", *args, "--offline", "--no-python-downloads"],  # noqa: S607
            cwd=tmp_path,
            check=True,
            capture_output=True,
        )

    uv("lock")
    lock_path = tmp_path / "uv.lock"
    (tmp_path / "pyproject.toml").write_text(
        sr.set_project_version(pyproject, "0.1.1"), encoding="utf-8"
    )
    lock_path.write_text(
        sr.set_lock_version(lock_path.read_text(encoding="utf-8"), "tiny", "0.1.1"),
        encoding="utf-8",
    )
    uv("lock", "--check")


@pytest.mark.unit
def test_next_patch_adds_one() -> None:
    assert sr.next_patch("v1.2.3") == "1.2.4"
    assert sr.next_patch("v1.2.9") == "1.2.10"


@pytest.mark.unit
@pytest.mark.parametrize("tag", ["1.2.3", "v1.2", "v1.2.3rc1", "release-1", "v1.2.3\n"])
def test_next_patch_rejects(tag: str) -> None:
    with pytest.raises(ValueError, match="release tag"):
        sr.next_patch(tag)


@pytest.mark.unit
def test_parse_audit_reads_each_advisory() -> None:
    assert sr.parse_audit(AUDIT_JSON) == {
        sr.Advisory("GHSA-aaaa-bbbb-cccc", "foo"),
        sr.Advisory("PYSEC-2026-1", "bar"),
    }


@pytest.mark.unit
def test_parse_audit_with_no_vulnerabilities_is_empty() -> None:
    assert sr.parse_audit('{"schema": {"version": "preview"}, "vulnerabilities": []}') == set()


@pytest.mark.unit
def test_parse_audit_rejects_another_schema_version() -> None:
    with pytest.raises(ValueError, match="v2"):
        sr.parse_audit('{"schema": {"version": "v2"}, "vulnerabilities": []}')


ADVISORIES = [
    sr.Advisory("GHSA-aaaa-bbbb-cccc", "foo"),
    sr.Advisory("PYSEC-2026-1", "bar"),
]


TITLE = "Automated release: Dependabot Security update"
FOO_UPDATE = sr.PackageChange("foo", "2.0", "2.0.1")


@pytest.mark.unit
def test_release_section_writes_one_security_entry_per_package() -> None:
    s = sr.release_section(
        "1.2.4",
        date(2026, 12, 12),
        [FOO_UPDATE, sr.PackageChange("bar", "0.1", "0.2")],
        ADVISORIES,
    )
    assert s == (
        f"## [1.2.4] - 2026-12-12 - {TITLE}\n\n### Security\n\n"
        "- Updates bar from 0.1 to 0.2 to fix PYSEC-2026-1.\n"
        "- Updates foo from 2.0 to 2.0.1 to fix GHSA-aaaa-bbbb-cccc.\n"
    )


@pytest.mark.unit
def test_release_section_joins_the_ids_of_one_package() -> None:
    fixed = [
        sr.Advisory("PYSEC-2", "Foo"),
        sr.Advisory("GHSA-aaaa", "foo"),
        sr.Advisory("PYSEC-1", "foo"),
    ]
    s = sr.release_section("1.2.4", date(2026, 12, 12), [FOO_UPDATE], fixed)
    assert "- Updates foo from 2.0 to 2.0.1 to fix GHSA-aaaa, PYSEC-1 and PYSEC-2.\n" in s


@pytest.mark.unit
def test_release_section_names_added_removed_and_unknown_fixes() -> None:
    s = sr.release_section(
        "1.2.4",
        date(2026, 12, 12),
        [
            sr.PackageChange("new", None, "1.0"),
            sr.PackageChange("old", "1.0", None),
            sr.PackageChange("plain", "1.0", "1.1"),
        ],
        [sr.Advisory("CVE-2026-1", "old")],
    )
    assert "- Adds new 1.0.\n" in s
    assert "- Removes old 1.0 to fix CVE-2026-1.\n" in s
    assert "- Updates plain from 1.0 to 1.1.\n" in s


@pytest.mark.unit
def test_release_section_names_a_requirement_whose_lock_did_not_change() -> None:
    s = sr.release_section(
        "1.2.4",
        date(2026, 12, 12),
        [FOO_UPDATE],
        [],
        [("Req_A>=1", "Req_A>=2"), ("", "new>=1"), ("old>=1", "")],
    )
    assert s.endswith(
        "- Updates foo from 2.0 to 2.0.1.\n"
        "- Adds the requirement `new>=1`.\n"
        "- Removes the requirement `old>=1`.\n"
        "- Updates the req-a requirement from `Req_A>=1` to `Req_A>=2`.\n"
    )


@pytest.mark.unit
def test_release_section_with_nothing_to_list_still_has_an_entry() -> None:
    s = sr.release_section("1.2.4", date(2026, 12, 12), [], [])
    assert s == (
        f"## [1.2.4] - 2026-12-12 - {TITLE}\n\n### Security\n\n"
        "- Updates dependencies to apply a Dependabot security update.\n"
    )


@pytest.mark.unit
def test_release_section_refuses_a_fix_without_a_version_change() -> None:
    with pytest.raises(ValueError, match="bar"):
        sr.release_section("1.2.4", date(2026, 12, 12), [FOO_UPDATE], ADVISORIES)


@pytest.mark.unit
def test_add_release_goes_below_an_empty_unreleased_and_updates_links() -> None:
    section = sr.release_section("1.2.4", date(2026, 12, 12), [FOO_UPDATE], [])
    out = sr.add_release(CHANGELOG, section, "1.2.4", "1.2.3", "o/r", GITHUB)
    assert f"## [Unreleased]\n\n## [1.2.4] - 2026-12-12 - {TITLE}\n\n### Security" in out
    assert "- Updates foo from 2.0 to 2.0.1.\n\n## [1.2.3] - 2026-11-01 - Older" in out
    assert "[Unreleased]: https://github.com/o/r/compare/v1.2.4...HEAD\n" in out
    assert (
        "[1.2.4]: https://github.com/o/r/compare/v1.2.3...v1.2.4\n"
        "[1.2.3]: https://github.com/o/r/compare/v1.2.2...v1.2.3\n"
    ) in out
    assert out.endswith("releases/tag/v1.2.2\n")


@pytest.mark.unit
def test_add_release_replaces_a_first_release_unreleased_link() -> None:
    text = (
        "# Changelog\n\n## [Unreleased]\n\n## [1.0.0] - 2026-01-01 - First\n\n- x.\n\n"
        "[Unreleased]: https://github.com/o/r/commits/HEAD\n"
        "[1.0.0]: https://github.com/o/r/releases/tag/v1.0.0\n"
    )
    out = sr.add_release(
        text, f"## [1.0.1] - 2026-12-12 - {TITLE}\n", "1.0.1", "1.0.0", "o/r", GITHUB
    )
    assert "[Unreleased]: https://github.com/o/r/compare/v1.0.1...HEAD\n" in out
    assert "[1.0.1]: https://github.com/o/r/compare/v1.0.0...v1.0.1\n" in out
    assert "commits/HEAD" not in out


@pytest.mark.unit
def test_add_release_refuses_a_non_empty_unreleased() -> None:
    text = CHANGELOG.replace("## [Unreleased]\n", "## [Unreleased]\n\n### Added\n\n- New.\n")
    with pytest.raises(ValueError, match="empty"):
        sr.add_release(text, "## [1.2.4] - x\n", "1.2.4", "1.2.3", "o/r", GITHUB)


def _released_main() -> str:
    section = sr.release_section("1.2.4", date(2026, 12, 12), [FOO_UPDATE], [])
    return str(sr.add_release(CHANGELOG, section, "1.2.4", "1.2.3", "o/r", GITHUB))


@pytest.mark.unit
def test_merge_changelogs_keeps_develop_entries_above_the_new_release() -> None:
    develop = CHANGELOG.replace("## [Unreleased]\n", "## [Unreleased]\n\n### Added\n\n- New.\n")
    out = sr.merge_changelogs(develop, _released_main(), CHANGELOG)
    order = [
        out.index("## [Unreleased]"),
        out.index("- New."),
        out.index("## [1.2.4]"),
        out.index("## [1.2.3]"),
        out.index("## [1.2.2]"),
    ]
    assert order == sorted(order)
    assert "[Unreleased]: https://github.com/o/r/compare/v1.2.4...HEAD\n" in out
    assert "[1.2.4]: https://github.com/o/r/compare/v1.2.3...v1.2.4\n" in out
    assert "[1.2.2]: https://github.com/o/r/releases/tag/v1.2.2\n" in out
    assert out.count("[1.2.3]: ") == 1
    assert out.count("## [1.2.4]") == 1


@pytest.mark.unit
def test_merge_changelogs_is_main_when_develop_has_no_entries() -> None:
    main = _released_main()
    assert sr.merge_changelogs(CHANGELOG, main, CHANGELOG) == main


# --- select: which pull request, and what else main needs -------------------------------------

GIT = shutil.which("git") or "git"
REPO = "o/r"
BOT = {"login": "dependabot[bot]"}
HEAD_SHA = "a" * 40
_TEST_GIT_ENV = {
    "GIT_AUTHOR_NAME": "release-test",
    "GIT_AUTHOR_EMAIL": "release-test@example.invalid",
    "GIT_COMMITTER_NAME": "release-test",
    "GIT_COMMITTER_EMAIL": "release-test@example.invalid",
    "GIT_CONFIG_NOSYSTEM": "1",
}
# Set when pytest runs inside a git hook; they would point git at this repo.
_GIT_HOOK_VARS = (
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_COMMON_DIR",
    "GIT_PREFIX",
)


@pytest.fixture(autouse=True)
def _isolated_git(
    monkeypatch: pytest.MonkeyPatch, tmp_path_factory: pytest.TempPathFactory
) -> None:
    for key, value in _TEST_GIT_ENV.items():
        monkeypatch.setenv(key, value)
    for key in _GIT_HOOK_VARS:
        monkeypatch.delenv(key, raising=False)
    gitconfig = tmp_path_factory.mktemp("home") / "gitconfig"
    gitconfig.write_text("")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(gitconfig))


def sh(cwd: Path, *args: str) -> str:
    proc = subprocess.run(  # noqa: S603  (fixed argv list, no shell)
        [GIT, *args], cwd=cwd, check=True, capture_output=True, text=True
    )
    return proc.stdout.strip()


def a_lock(foo: str, proj: str = "1.2.3", *, extra: str = "") -> str:
    return (
        "version = 1\n\n"
        f'[[package]]\nname = "foo"\nversion = "{foo}"\n'
        'source = { registry = "https://pypi.org/simple" }\n\n'
        f"{extra}"
        f'[[package]]\nname = "my-proj"\nversion = "{proj}"\nsource = {{ virtual = "." }}\n'
    )


def a_pyproject(version: str) -> str:
    return f'[project]\nname = "My_Proj"\nversion = "{version}"\n'


def commit_release(git_dir: Path, version: str, foo: str) -> str:
    """Commit a version and lock on main, and return the new commit's sha."""
    (git_dir / "pyproject.toml").write_text(a_pyproject(version), encoding="utf-8")
    (git_dir / "uv.lock").write_text(a_lock(foo, version), encoding="utf-8")
    sh(git_dir, "add", "-A")
    sh(git_dir, "commit", "-m", f"release {version}")
    return sh(git_dir, "rev-parse", "HEAD")


@pytest.fixture
def main_repo(tmp_path: Path) -> Path:
    """A checkout of main at the released v1.2.3."""
    git_dir = tmp_path / "main"
    git_dir.mkdir()
    sh(git_dir, "init", "-b", "main")
    commit_release(git_dir, "1.2.3", "1.0.0")
    sh(git_dir, "tag", "-a", "v1.2.3", "-m", "v1.2.3")
    return git_dir


def merged_dependabot_pr(number: int = 7) -> dict[str, Any]:
    return {
        "number": number,
        "user": BOT,
        "base": {"ref": "main"},
        "merged_at": "2026-12-12T00:00:00Z",
    }


# GitHub's lists of pull requests (``/pulls?...`` and ``/commits/{sha}/pulls``) lack these.
_PULL_LIST = re.compile(r"/pulls(\?|$)")
_PR_DETAIL = frozenset(
    {"commits", "changed_files", "additions", "deletions", "mergeable", "merged", "comments"}
)


class FakeGh:
    """Answers the calls the script makes from a table of paths.

    A route is keyed by ``"METHOD path"`` or by the path alone. Its value is the
    reply, an exception to raise, or a function of the request body. A list of
    pull requests comes back in the list's shape, without ``_PR_DETAIL``.
    """

    def __init__(self) -> None:
        self.host = GITHUB
        self.routes: dict[str, Any] = {}
        self.files: dict[str, str] = {}
        self.calls: list[str] = []
        self.bodies: list[tuple[str, str, Mapping[str, Any] | None]] = []
        self.graphql_replies: list[Any] = []
        self.graphql_calls: list[tuple[str, dict[str, Any]]] = []

    def api(self, method: str, path: str, body: Mapping[str, Any] | None = None) -> Any:
        self.calls.append(f"{method} {path}")
        self.bodies.append((method, path, body))
        if "/compare/" in path and path not in self.routes:
            return {"behind_by": 0}
        reply = self.routes[f"{method} {path}" if f"{method} {path}" in self.routes else path]
        if isinstance(reply, Exception):
            raise reply
        return reply(body) if callable(reply) else reply

    def body_of(self, method: str, path: str) -> Mapping[str, Any] | None:
        """Return the body of the last call of that method and path."""
        return [body for m, p, body in self.bodies if (m, p) == (method, path)][-1]

    def api_list(self, path: str, key: str | None = None) -> list[Any]:
        self.calls.append(f"LIST {path}")
        if path.endswith("/pulls") and "/commits/" in path and path not in self.routes:
            return []  # a commit no pull request holds, unless a test says otherwise
        reply = self.routes[path]
        items = list(reply() if callable(reply) else reply)
        if _PULL_LIST.search(path):
            # A list of pull requests leaves out the fields only one pull request's reply has.
            return [{k: v for k, v in item.items() if k not in _PR_DETAIL} for item in items]
        return items

    def raw(self, path: str) -> str:
        self.calls.append(f"RAW {path}")
        return self.files[path]

    def graphql(self, query: str, variables: Mapping[str, Any]) -> Any:
        if not self.graphql_replies:
            raise AssertionError("no graphql reply is queued")
        self.calls.append("GRAPHQL")
        self.graphql_calls.append((query, dict(variables)))
        return self.graphql_replies.pop(0)


def a_pr(number: int = 7, **changes: Any) -> dict[str, Any]:
    """An open Dependabot pull request into main; top-level keys in ``changes`` replace."""
    pr: dict[str, Any] = {
        "number": number,
        "state": "open",
        "user": BOT,
        "base": {"ref": "main"},
        "head": {"ref": "dependabot/uv/foo-1.1.0", "sha": f"{number:x}" * 40},
        "draft": False,
        "commits": 1,
        "changed_files": 2,
        "merged_at": None,
    }
    for key, value in changes.items():
        if isinstance(value, dict) and isinstance(pr.get(key), dict):
            pr[key] = {**pr[key], **value}
        else:
            pr[key] = value
    return pr


def serve_pr(
    gh: FakeGh,
    pr: Mapping[str, Any],
    head_lock: str | None = None,
    touched: tuple[str, ...] = ("pyproject.toml", "uv.lock"),
) -> None:
    """Teach the fake the pull request itself, its commits and its lockfile."""
    number, sha = pr["number"], pr["head"]["sha"]
    gh.routes[f"/repos/{REPO}/pulls/{number}"] = copy.deepcopy(dict(pr))
    gh.routes[f"/repos/{REPO}/pulls/{number}/commits"] = [{"sha": sha, "author": BOT}]
    gh.routes[f"/repos/{REPO}/commits/{sha}"] = {"files": [{"filename": n} for n in touched]}
    gh.files[f"/repos/{REPO}/contents/uv.lock?ref={sha}"] = head_lock or a_lock("1.1.0")


@pytest.mark.unit
def test_why_not_accepts_a_dependabot_security_update(main_repo: Path) -> None:
    gh, pr = FakeGh(), a_pr()
    serve_pr(gh, pr)
    assert sr.why_not(gh, REPO, pr, main_repo, "my-proj") is None


@pytest.mark.unit
@pytest.mark.parametrize(
    ("change", "reason"),
    [
        ({"user": {"login": "someone"}}, "not opened by Dependabot"),
        ({"base": {"ref": "develop"}}, "does not target main"),
        ({"head": {"ref": "dependabot/github_actions/x"}}, "GitHub Actions updates wait"),
        ({"draft": True}, "draft"),
    ],
)
def test_why_not_refuses(main_repo: Path, change: dict[str, Any], reason: str) -> None:
    gh, pr = FakeGh(), a_pr(**change)
    serve_pr(gh, pr)
    assert reason in str(sr.why_not(gh, REPO, pr, main_repo, "my-proj"))


@pytest.mark.unit
def test_why_not_refuses_a_dependabot_commit_outside_the_two_files(main_repo: Path) -> None:
    gh, pr = FakeGh(), a_pr()
    serve_pr(gh, pr, touched=("uv.lock", "src/x.py"))
    reason = sr.why_not(gh, REPO, pr, main_repo, "my-proj")
    assert reason is not None
    assert "src/x.py" in reason


@pytest.mark.unit
def test_why_not_ignores_commits_by_others(main_repo: Path) -> None:
    gh, pr = FakeGh(), a_pr(commits=2)
    serve_pr(gh, pr)
    gh.routes[f"/repos/{REPO}/pulls/7/commits"].append(
        {"sha": "b" * 40, "author": {"login": "app[bot]"}}
    )
    assert sr.why_not(gh, REPO, pr, main_repo, "my-proj") is None


@pytest.mark.unit
@pytest.mark.parametrize(
    ("author", "named"), [({"login": "someone"}, "someone"), (None, "unknown")]
)
def test_why_not_waits_for_a_commit_a_person_pushed(
    main_repo: Path, author: dict[str, str] | None, named: str
) -> None:
    gh, pr = FakeGh(), a_pr(commits=2)
    serve_pr(gh, pr)
    gh.routes[f"/repos/{REPO}/pulls/7/commits"].append({"sha": "b" * 40, "author": author})
    reason = sr.why_not(gh, REPO, pr, main_repo, "my-proj")
    assert reason is not None
    assert "person" in reason
    assert named in reason


@pytest.mark.unit
def test_why_not_refuses_a_major_update(main_repo: Path) -> None:
    gh, pr = FakeGh(), a_pr()
    serve_pr(gh, pr, head_lock=a_lock("2.0.0"))
    reason = sr.why_not(gh, REPO, pr, main_repo, "my-proj")
    assert reason is not None
    assert "major" in reason
    assert "foo" in reason


@pytest.mark.unit
@pytest.mark.parametrize(
    ("new", "reason"),
    [("0.4.1", "a person reviews every version of: pytest-timing"), ("0.4.0", None)],
)
def test_why_not_waits_for_a_package_a_person_reviews(
    main_repo: Path, new: str, reason: str | None
) -> None:
    def timing(version: str) -> str:
        return f'[[package]]\nname = "pytest-timing"\nversion = "{version}"\n\n'

    (main_repo / "uv.lock").write_text(a_lock("1.0.0", extra=timing("0.4.0")), encoding="utf-8")
    sh(main_repo, "commit", "-qam", "timing")
    gh, pr = FakeGh(), a_pr()
    serve_pr(gh, pr, head_lock=a_lock("1.0.1", extra=timing(new)))
    assert sr.why_not(gh, REPO, pr, main_repo, "my-proj") == reason


@pytest.mark.unit
def test_lock_version_sets_collects_every_entry_of_a_name() -> None:
    lock = a_lock("1.0.0", extra='[[package]]\nname = "foo"\nversion = "2.0.0"\n\n')
    assert sr.lock_version_sets(lock)["foo"] == frozenset({"1.0.0", "2.0.0"})


@pytest.mark.unit
def test_why_not_refuses_a_changed_package_listed_twice(main_repo: Path) -> None:
    gh, pr = FakeGh(), a_pr()
    old = '[[package]]\nname = "numpy"\nversion = "1.26.0"\n\n'
    new = '[[package]]\nname = "numpy"\nversion = "2.0.0"\n\n'
    (main_repo / "uv.lock").write_text(a_lock("1.0.0", extra=old + new), encoding="utf-8")
    sh(main_repo, "commit", "-qam", "dup")
    # the first entry jumps a major version; the last entry stays the same
    serve_pr(gh, pr, head_lock=a_lock("1.0.0", extra=new + new))
    reason = sr.why_not(gh, REPO, pr, main_repo, "my-proj")
    assert reason is not None
    assert "numpy" in reason


@pytest.mark.unit
def test_why_not_allows_a_duplicated_package_that_did_not_change(main_repo: Path) -> None:
    gh, pr = FakeGh(), a_pr()
    dup = '[[package]]\nname = "numpy"\nversion = "1.26.0"\n\n'
    dup2 = '[[package]]\nname = "numpy"\nversion = "2.0.0"\n\n'
    (main_repo / "uv.lock").write_text(a_lock("1.0.0", extra=dup + dup2), encoding="utf-8")
    sh(main_repo, "commit", "-qam", "dup")
    serve_pr(gh, pr, head_lock=a_lock("1.0.1", extra=dup + dup2))
    assert sr.why_not(gh, REPO, pr, main_repo, "my-proj") is None


@pytest.mark.unit
@pytest.mark.parametrize("claimed", [2, 250])
def test_why_not_waits_when_the_commit_list_is_incomplete(main_repo: Path, claimed: int) -> None:
    gh, pr = FakeGh(), a_pr(commits=claimed)
    serve_pr(gh, pr)
    reason = sr.why_not(gh, REPO, pr, main_repo, "my-proj")
    assert reason is not None
    assert "cut short" in reason


@pytest.mark.unit
def test_why_not_allows_a_new_transitive_package(main_repo: Path) -> None:
    gh, pr = FakeGh(), a_pr()
    extra = '[[package]]\nname = "newdep"\nversion = "5.0"\n\n'
    serve_pr(gh, pr, head_lock=a_lock("1.0.1", extra=extra))
    assert sr.why_not(gh, REPO, pr, main_repo, "my-proj") is None


@pytest.mark.unit
def test_why_not_ignores_the_projects_own_version_change(main_repo: Path) -> None:
    gh, pr = FakeGh(), a_pr()
    serve_pr(gh, pr, head_lock=a_lock("1.0.1", proj="9.0.0"))
    assert sr.why_not(gh, REPO, pr, main_repo, "my-proj") is None


@pytest.mark.unit
def test_why_not_reads_files_through_the_api_at_the_head_sha(main_repo: Path) -> None:
    gh, pr = FakeGh(), a_pr()
    serve_pr(gh, pr)
    sr.why_not(gh, REPO, pr, main_repo, "my-proj")
    assert f"RAW /repos/{REPO}/contents/uv.lock?ref={pr['head']['sha']}" in gh.calls


@pytest.mark.unit
def test_dependabot_pr_for_uses_github_not_the_author_name() -> None:
    gh = FakeGh()
    gh.routes[f"/repos/{REPO}/commits/{HEAD_SHA}/pulls"] = []
    assert sr.dependabot_pr_for(gh, REPO, HEAD_SHA) is None


@pytest.mark.unit
@pytest.mark.parametrize(
    "change",
    [
        {"user": {"login": "someone"}},
        {"base": {"ref": "develop"}},
        {"merged_at": None},
    ],
)
def test_dependabot_pr_for_needs_a_merged_dependabot_pr_into_main(
    change: dict[str, Any],
) -> None:
    gh = FakeGh()
    pr = copy.deepcopy(merged_dependabot_pr())
    pr.update(change)
    gh.routes[f"/repos/{REPO}/commits/{HEAD_SHA}/pulls"] = [pr]
    assert sr.dependabot_pr_for(gh, REPO, HEAD_SHA) is None


@pytest.mark.unit
def test_dependabot_pr_for_returns_the_number() -> None:
    gh = FakeGh()
    gh.routes[f"/repos/{REPO}/commits/{HEAD_SHA}/pulls"] = [merged_dependabot_pr(12)]
    assert sr.dependabot_pr_for(gh, REPO, HEAD_SHA) == 12


@pytest.mark.unit
def test_main_clean_since_every_commit_from_a_dependabot_pr(main_repo: Path) -> None:
    gh = FakeGh()
    for version in ("1.2.4", "1.2.5"):
        sha = commit_release(main_repo, version, "1.0.1")
        gh.routes[f"/repos/{REPO}/commits/{sha}/pulls"] = [merged_dependabot_pr()]
    assert sr.main_clean_since(gh, REPO, "v1.2.3", sha, main_repo) is True


@pytest.mark.unit
def test_main_clean_since_a_direct_push_is_not_clean(main_repo: Path) -> None:
    gh = FakeGh()
    first = commit_release(main_repo, "1.2.4", "1.0.1")
    second = commit_release(main_repo, "1.2.5", "1.0.1")
    gh.routes[f"/repos/{REPO}/commits/{first}/pulls"] = [merged_dependabot_pr()]
    gh.routes[f"/repos/{REPO}/commits/{second}/pulls"] = []
    assert sr.main_clean_since(gh, REPO, "v1.2.3", second, main_repo) is False


@pytest.mark.unit
def test_main_clean_since_without_a_tag_is_not_clean(main_repo: Path) -> None:
    sha = sh(main_repo, "rev-parse", "HEAD")
    assert sr.main_clean_since(FakeGh(), REPO, None, sha, main_repo) is False


@pytest.mark.unit
def test_main_clean_since_a_tagged_head_is_clean(main_repo: Path) -> None:
    sha = sh(main_repo, "rev-parse", "HEAD")
    assert sr.main_clean_since(FakeGh(), REPO, "v1.2.3", sha, main_repo) is True


OPEN_MAIN = f"/repos/{REPO}/pulls?base=main&state=open&sort=created&direction=asc"
OPEN_DEVELOP = f"/repos/{REPO}/pulls?base=develop&state=open"


def push_world(main_repo: Path, *, from_dependabot: bool, version: str = "1.2.4") -> FakeGh:
    """Put a release-looking commit on main, and a fake that knows where it came from."""
    gh = FakeGh()
    sha = commit_release(main_repo, version, "1.0.1")
    gh.routes[f"/repos/{REPO}/commits/{sha}/pulls"] = (
        [merged_dependabot_pr()] if from_dependabot else []
    )
    gh.routes[OPEN_MAIN] = []
    gh.routes[OPEN_DEVELOP] = []
    return gh


@pytest.mark.unit
def test_select_on_pull_request_target_takes_that_pr(main_repo: Path) -> None:
    gh, pr = FakeGh(), a_pr()
    serve_pr(gh, pr)
    chosen = sr.select(gh, REPO, "pull_request_target", {"pull_request": pr}, main_repo)
    assert chosen.pr == 7
    assert chosen.head_sha == pr["head"]["sha"]
    assert chosen.head_ref == "dependabot/uv/foo-1.1.0"
    assert chosen.main_sha == sh(main_repo, "rev-parse", "HEAD")
    assert chosen.tag_version is None
    assert chosen.merge_back is False
    assert chosen.main_clean is True


@pytest.mark.unit
def test_select_on_pull_request_target_reports_why_it_waits(main_repo: Path) -> None:
    gh, pr = FakeGh(), a_pr(draft=True)
    serve_pr(gh, pr)
    chosen = sr.select(gh, REPO, "pull_request_target", {"pull_request": pr}, main_repo)
    assert chosen.pr is None
    assert "draft" in chosen.reason


@pytest.mark.unit
def test_select_on_push_takes_the_oldest_qualifying_pr(main_repo: Path) -> None:
    gh = FakeGh()
    gh.routes[f"/repos/{REPO}/commits/{sh(main_repo, 'rev-parse', 'HEAD')}/pulls"] = []
    skipped, first, second = a_pr(3, user={"login": "someone"}), a_pr(5), a_pr(6)
    gh.routes[OPEN_MAIN] = [skipped, first, second]
    for pr in (skipped, first, second):
        serve_pr(gh, pr)
    chosen = sr.select(gh, REPO, "push", {}, main_repo)
    assert chosen.pr == 5
    assert chosen.head_sha == first["head"]["sha"]


@pytest.mark.unit
@pytest.mark.parametrize("event_name", ["push", "workflow_dispatch"])
def test_select_reads_each_listed_pull_request_in_full(main_repo: Path, event_name: str) -> None:
    # The list reply has no commit count; only the pull request's own reply has it.
    gh = FakeGh()
    gh.routes[f"/repos/{REPO}/commits/{sh(main_repo, 'rev-parse', 'HEAD')}/pulls"] = []
    first, second = a_pr(5), a_pr(6)
    gh.routes[OPEN_MAIN] = [first, second]
    for pr in (first, second):
        serve_pr(gh, pr)
    chosen = sr.select(gh, REPO, event_name, {}, main_repo)
    assert chosen.pr == 5
    assert f"GET /repos/{REPO}/pulls/5" in gh.calls
    assert f"GET /repos/{REPO}/pulls/6" in gh.calls


@pytest.mark.unit
@pytest.mark.parametrize(
    ("now", "reason"), [({"draft": True}, "draft"), ({"state": "closed"}, "not open")]
)
def test_select_on_pull_request_target_reads_the_pull_request_again(
    main_repo: Path, now: dict[str, Any], reason: str
) -> None:
    gh, pr = FakeGh(), a_pr()
    serve_pr(gh, a_pr(**now))
    chosen = sr.select(gh, REPO, "pull_request_target", {"pull_request": pr}, main_repo)
    assert chosen.pr is None
    assert reason in chosen.reason


@pytest.mark.unit
def test_select_on_push_with_nothing_qualifying(main_repo: Path) -> None:
    gh = FakeGh()
    gh.routes[f"/repos/{REPO}/commits/{sh(main_repo, 'rev-parse', 'HEAD')}/pulls"] = []
    gh.routes[OPEN_MAIN] = [a_pr(3, user={"login": "someone"})]
    serve_pr(gh, gh.routes[OPEN_MAIN][0])
    chosen = sr.select(gh, REPO, "workflow_dispatch", {}, main_repo)
    assert chosen.pr is None
    assert chosen.head_sha is None
    assert "#3" in chosen.reason


@pytest.mark.unit
def test_select_on_push_finds_an_untagged_release(main_repo: Path) -> None:
    gh = push_world(main_repo, from_dependabot=True)
    chosen = sr.select(gh, REPO, "push", {}, main_repo)
    assert chosen.tag_version == "1.2.4"
    assert chosen.main_clean is True


@pytest.mark.unit
def test_select_no_tag_when_the_tag_exists(main_repo: Path) -> None:
    gh = push_world(main_repo, from_dependabot=True)
    sh(main_repo, "tag", "v1.2.4")
    assert sr.select(gh, REPO, "push", {}, main_repo).tag_version is None


@pytest.mark.unit
def test_select_no_tag_for_a_merge_without_a_release(main_repo: Path) -> None:
    gh = push_world(main_repo, from_dependabot=True, version="1.2.3")
    assert sr.select(gh, REPO, "push", {}, main_repo).tag_version is None


@pytest.mark.unit
def test_select_no_tag_for_a_manual_release(main_repo: Path) -> None:
    gh = push_world(main_repo, from_dependabot=False)
    chosen = sr.select(gh, REPO, "push", {}, main_repo)
    assert chosen.tag_version is None
    assert chosen.main_clean is False


@pytest.mark.unit
def test_select_tags_the_release_commit_at_main(main_repo: Path) -> None:
    gh = push_world(main_repo, from_dependabot=True)
    chosen = sr.select(gh, REPO, "push", {}, main_repo)
    assert chosen.tag_sha == sh(main_repo, "rev-parse", "HEAD")
    assert chosen.outputs()["tag_sha"] == chosen.tag_sha


@pytest.mark.unit
@pytest.mark.parametrize("event_name", ["push", "workflow_dispatch", "pull_request_target"])
def test_select_reports_a_workflow_release_at_main_on_every_event(
    main_repo: Path, event_name: str
) -> None:
    gh, pr = push_world(main_repo, from_dependabot=True), a_pr()
    serve_pr(gh, pr)
    gh.routes[OPEN_MAIN] = [pr]
    chosen = sr.select(gh, REPO, event_name, {"pull_request": pr}, main_repo)
    assert chosen.released == "1.2.4"
    assert chosen.outputs()["released"] == "1.2.4"
    # Only push and manual runs tag.
    assert chosen.tag_version == (None if event_name == "pull_request_target" else "1.2.4")


@pytest.mark.unit
@pytest.mark.parametrize(("from_dependabot", "version"), [(False, "1.2.4"), (True, "1.2.3")])
def test_select_reports_no_release_at_main_for_a_manual_release_or_none(
    main_repo: Path, from_dependabot: bool, version: str
) -> None:
    gh = push_world(main_repo, from_dependabot=from_dependabot, version=version)
    assert sr.select(gh, REPO, "push", {}, main_repo).released is None


@pytest.mark.unit
def test_select_retries_a_tag_missed_before_main_moved(main_repo: Path) -> None:
    gh = push_world(main_repo, from_dependabot=True)
    release = sh(main_repo, "rev-parse", "HEAD")
    later = commit_release(main_repo, "1.2.4", "1.0.2")
    gh.routes[f"/repos/{REPO}/commits/{later}/pulls"] = [merged_dependabot_pr(9)]
    chosen = sr.select(gh, REPO, "push", {}, main_repo)
    assert (chosen.tag_version, chosen.tag_sha) == ("1.2.4", release)
    assert chosen.released is None


@pytest.mark.unit
@pytest.mark.parametrize("newer", ["tagged", "manual"])
def test_select_does_not_retry_behind_a_newer_release(main_repo: Path, newer: str) -> None:
    gh = push_world(main_repo, from_dependabot=True)
    later = commit_release(main_repo, "1.2.5", "1.0.2")
    gh.routes[f"/repos/{REPO}/commits/{later}/pulls"] = []
    if newer == "tagged":
        gh.routes[f"/repos/{REPO}/commits/{later}/pulls"] = [merged_dependabot_pr(9)]
        sh(main_repo, "tag", "-a", "v1.2.5", "-m", "v1.2.5")
    chosen = sr.select(gh, REPO, "push", {}, main_repo)
    assert (chosen.tag_version, chosen.tag_sha) == (None, None)


@pytest.mark.unit
def test_select_on_push_wants_a_merge_back_after_a_dependabot_merge(main_repo: Path) -> None:
    gh = push_world(main_repo, from_dependabot=True)
    first = sh(main_repo, "rev-parse", "HEAD~1")
    sh(main_repo, "update-ref", "refs/remotes/origin/develop", first)
    assert sr.select(gh, REPO, "push", {}, main_repo).merge_back is True


@pytest.mark.unit
def test_select_wants_a_merge_back_when_develop_is_missing(main_repo: Path) -> None:
    gh = push_world(main_repo, from_dependabot=True)
    assert sr.select(gh, REPO, "push", {}, main_repo).merge_back is True


@pytest.mark.unit
def test_select_no_merge_back_when_develop_has_main(main_repo: Path) -> None:
    gh = push_world(main_repo, from_dependabot=True)
    sh(main_repo, "update-ref", "refs/remotes/origin/develop", "HEAD")
    assert sr.select(gh, REPO, "push", {}, main_repo).merge_back is False


@pytest.mark.unit
def test_select_no_merge_back_after_a_manual_release(main_repo: Path) -> None:
    gh = push_world(main_repo, from_dependabot=False)
    assert sr.select(gh, REPO, "push", {}, main_repo).merge_back is False


@pytest.mark.unit
def test_select_no_merge_back_while_one_is_open(main_repo: Path) -> None:
    gh = push_world(main_repo, from_dependabot=True)
    gh.routes[OPEN_DEVELOP] = [
        {"head": {"ref": "security-merge-back/1.2.4", "repo": {"full_name": REPO}}}
    ]
    assert sr.select(gh, REPO, "push", {}, main_repo).merge_back is False


@pytest.mark.unit
def test_select_a_fork_cannot_block_the_merge_back(main_repo: Path) -> None:
    gh = push_world(main_repo, from_dependabot=True)
    gh.routes[OPEN_DEVELOP] = [
        {"head": {"ref": "security-merge-back/1.2.4", "repo": {"full_name": "someone/r"}}},
        {"head": {"ref": "security-merge-back/1.2.5", "repo": None}},
    ]
    assert sr.select(gh, REPO, "push", {}, main_repo).merge_back is True


@pytest.mark.unit
def test_select_a_git_error_is_not_read_as_develop_lacking_main(main_repo: Path) -> None:
    gh = push_world(main_repo, from_dependabot=True)
    # develop points at a commit whose object is gone, so merge-base fails with 128
    (main_repo / ".git" / "refs" / "remotes" / "origin").mkdir(parents=True, exist_ok=True)
    (main_repo / ".git" / "refs" / "remotes" / "origin" / "develop").write_text(
        "b" * 40 + "\n", encoding="utf-8"
    )
    with pytest.raises(subprocess.CalledProcessError):
        sr.select(gh, REPO, "push", {}, main_repo)


@pytest.mark.unit
def test_select_on_push_lists_stale_prs_and_takes_a_current_one(main_repo: Path) -> None:
    gh = FakeGh()
    main_sha = sh(main_repo, "rev-parse", "HEAD")
    gh.routes[f"/repos/{REPO}/commits/{main_sha}/pulls"] = []
    stale, current, other = a_pr(5), a_pr(6), a_pr(8)
    gh.routes[OPEN_MAIN] = [stale, current, other]
    for pr in (stale, current, other):
        serve_pr(gh, pr)
    gh.routes[f"/repos/{REPO}/compare/{main_sha}...{stale['head']['sha']}"] = {"behind_by": 2}
    chosen = sr.select(gh, REPO, "push", {}, main_repo)
    assert chosen.stale_prs == (5,)
    assert chosen.pr == 6
    assert chosen.outputs()["stale_prs"] == "5"


@pytest.mark.unit
def test_select_on_push_with_only_stale_prs_picks_none(main_repo: Path) -> None:
    gh = FakeGh()
    main_sha = sh(main_repo, "rev-parse", "HEAD")
    gh.routes[f"/repos/{REPO}/commits/{main_sha}/pulls"] = []
    first, second = a_pr(5), a_pr(6)
    gh.routes[OPEN_MAIN] = [first, second]
    for pr in (first, second):
        serve_pr(gh, pr)
        gh.routes[f"/repos/{REPO}/compare/{main_sha}...{pr['head']['sha']}"] = {"behind_by": 1}
    chosen = sr.select(gh, REPO, "push", {}, main_repo)
    assert chosen.pr is None
    assert chosen.stale_prs == (5, 6)
    assert chosen.outputs()["stale_prs"] == "5 6"


@pytest.mark.unit
def test_select_on_pull_request_target_has_no_stale_prs(main_repo: Path) -> None:
    gh, pr = FakeGh(), a_pr()
    serve_pr(gh, pr)
    main_sha = sh(main_repo, "rev-parse", "HEAD")
    gh.routes[f"/repos/{REPO}/compare/{main_sha}...{pr['head']['sha']}"] = {"behind_by": 3}
    chosen = sr.select(gh, REPO, "pull_request_target", {"pull_request": pr}, main_repo)
    assert chosen.pr == 7
    assert chosen.stale_prs == ()
    assert chosen.outputs()["stale_prs"] == ""


@pytest.mark.unit
def test_select_ignores_other_open_pull_requests_into_develop(main_repo: Path) -> None:
    gh = push_world(main_repo, from_dependabot=True)
    gh.routes[OPEN_DEVELOP] = [{"head": {"ref": "feature/x", "repo": {"full_name": REPO}}}]
    assert sr.select(gh, REPO, "push", {}, main_repo).merge_back is True


@pytest.mark.unit
def test_select_rejects_an_unknown_event(main_repo: Path) -> None:
    with pytest.raises(ValueError, match="schedule"):
        sr.select(FakeGh(), REPO, "schedule", {}, main_repo)


@pytest.mark.unit
def test_selection_outputs_are_strings() -> None:
    chosen = sr.Selection(
        pr=7,
        head_sha="abc",
        head_ref="dependabot/uv/x",
        main_sha="def",
        main_clean=True,
        tag_version=None,
        merge_back=False,
        reason="line one\nline two",
    )
    assert chosen.outputs() == {
        "pr": "7",
        "head_sha": "abc",
        "head_ref": "dependabot/uv/x",
        "main_sha": "def",
        "main_clean": "true",
        "tag_version": "",
        "merge_back": "false",
        "reason": "line one line two",
        "stale_prs": "",
        "tag_sha": "",
        "released": "",
    }


@pytest.mark.unit
def test_write_outputs_appends_key_value_lines(tmp_path: Path) -> None:
    out = tmp_path / "out"
    out.write_text("old=1\n", encoding="utf-8")
    sr.write_outputs({"a": "1", "b": ""}, str(out))
    assert out.read_text(encoding="utf-8") == "old=1\na=1\nb=\n"


@pytest.mark.unit
def test_write_outputs_prints_without_a_file(capsys: pytest.CaptureFixture[str]) -> None:
    sr.write_outputs({"a": "1"}, None)
    assert capsys.readouterr().out == "a=1\n"


@pytest.mark.unit
def test_write_outputs_refuses_a_newline(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="newline"):
        sr.write_outputs({"a": "x\ny=1"}, str(tmp_path / "out"))


@pytest.mark.unit
def test_main_select_writes_outputs_and_prints_the_reason(
    main_repo: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    gh, pr = FakeGh(), a_pr()
    serve_pr(gh, pr)
    event = tmp_path / "event.json"
    event.write_text(json.dumps({"pull_request": pr}), encoding="utf-8")
    out = tmp_path / "github_output"
    monkeypatch.setenv("GITHUB_OUTPUT", str(out))
    monkeypatch.setattr(sr, "find_gh", lambda: gh)
    code = sr.main(
        [
            "select",
            "--event-name",
            "pull_request_target",
            "--event-path",
            str(event),
            "--repo",
            REPO,
            "--git-dir",
            str(main_repo),
        ]
    )
    assert code == 0
    assert "pr=7\n" in out.read_text(encoding="utf-8")
    assert "#7" in capsys.readouterr().out


class _Proc:
    def __init__(self, stdout: str = "", returncode: int = 0, stderr: str = "") -> None:
        self.stdout, self.returncode, self.stderr = stdout, returncode, stderr


@pytest.fixture
def gh_calls(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    """Replace the subprocess call; each call is recorded, and the reply is in ``_REPLY``."""
    calls: list[dict[str, Any]] = []

    def fake_run(argv: list[str], **kwargs: Any) -> _Proc:
        calls.append({"argv": argv, **kwargs})
        return _Proc(_REPLY["text"])

    _REPLY["text"] = ""
    monkeypatch.setattr(sr.subprocess, "run", fake_run)
    return calls


_REPLY = {"text": ""}


@pytest.mark.unit
def test_gh_graphql_sends_the_body_on_stdin(gh_calls: list[dict[str, Any]]) -> None:
    _REPLY["text"] = '{"data": {"x": 1}}'
    result = sr.Gh("gh", GITHUB).graphql("query { x }", {"a": 1})
    assert result == {"data": {"x": 1}}
    assert gh_calls[0]["argv"] == ["gh", "api", "--hostname", GITHUB, "graphql", "--input", "-"]
    assert json.loads(gh_calls[0]["input"]) == {"query": "query { x }", "variables": {"a": 1}}


@pytest.mark.unit
def test_gh_api_list_flattens_pages_and_wrapped_lists(gh_calls: list[dict[str, Any]]) -> None:
    _REPLY["text"] = "[[1, 2], [3]]"
    assert sr.Gh("gh", GITHUB).api_list("/x?state=open") == [1, 2, 3]
    assert gh_calls[0]["argv"][4:6] == ["--paginate", "--slurp"]
    assert gh_calls[0]["argv"][6] == "/x?state=open&per_page=100"
    _REPLY["text"] = '[{"runs": [1]}, {"runs": [2]}]'
    assert sr.Gh("gh", GITHUB).api_list("/y", key="runs") == [1, 2]
    assert gh_calls[1]["argv"][6] == "/y?per_page=100"


@pytest.mark.unit
def test_gh_raw_asks_for_the_raw_body(gh_calls: list[dict[str, Any]]) -> None:
    _REPLY["text"] = "file body"
    assert sr.Gh("gh", GITHUB).raw("/repos/o/r/contents/uv.lock?ref=abc") == "file body"
    argv = gh_calls[0]["argv"]
    assert argv[-1] == "/repos/o/r/contents/uv.lock?ref=abc"
    assert "Accept: application/vnd.github.raw+json" in argv


@pytest.mark.unit
def test_every_gh_api_call_names_the_host(gh_calls: list[dict[str, Any]]) -> None:
    gh = sr.Gh("gh", GHE)
    _REPLY["text"] = "[]"
    gh.api("GET", "/x")
    gh.graphql("query { x }", {})
    gh.api_list("/x")
    gh.raw("/x")
    assert [call["argv"][:4] for call in gh_calls] == [["gh", "api", "--hostname", GHE]] * 4


@pytest.mark.unit
@pytest.mark.parametrize(
    ("environ", "host"),
    [
        ({}, GITHUB),
        ({"GITHUB_SERVER_URL": "https://github.com"}, GITHUB),
        ({"GITHUB_SERVER_URL": "https://octo.ghe.com"}, GHE),
        ({"GITHUB_SERVER_URL": "https://Octo.ghe.com/"}, GHE),
    ],
)
def test_server_host_comes_from_the_runner(environ: dict[str, str], host: str) -> None:
    assert sr.server_host(environ) == host


@pytest.mark.unit
@pytest.mark.parametrize(
    "url",
    [
        "https://git.example.com",
        "https://api.octo.ghe.com",
        "https://octo.ghe.com.example.net",
        "http://github.com",
        "github.com",
    ],
)
def test_server_host_refuses_any_other_server(url: str) -> None:
    with pytest.raises(sr.ReleaseError, match="GITHUB_SERVER_URL"):
        sr.server_host({"GITHUB_SERVER_URL": url})


@pytest.mark.unit
def test_find_gh_uses_the_runners_host(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sr.shutil, "which", lambda name: "/bin/gh")
    monkeypatch.setenv("GITHUB_SERVER_URL", "https://octo.ghe.com")
    assert sr.find_gh().host == GHE


@pytest.mark.unit
@pytest.mark.parametrize("host", [GITHUB, GHE])
def test_bot_identity_uses_the_hosts_noreply_address(host: str) -> None:
    gh = FakeGh()
    gh.host = host
    gh.routes["/users/app%5Bbot%5D"] = {"id": 42}
    options = sr._bot_identity(gh, "app")
    assert options[-1] == f"user.email=42+app[bot]@users.noreply.{host}"


@pytest.mark.unit
def test_add_release_links_to_the_host() -> None:
    out = sr.add_release(CHANGELOG, "## [1.2.4] - x\n", "1.2.4", "1.2.3", "o/r", GHE)
    assert "[Unreleased]: https://octo.ghe.com/o/r/compare/v1.2.4...HEAD\n" in out
    assert "[1.2.4]: https://octo.ghe.com/o/r/compare/v1.2.3...v1.2.4\n" in out


@pytest.mark.unit
def test_gh_failure_carries_the_http_status(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_run(argv: list[str], **kwargs: Any) -> _Proc:
        return _Proc(returncode=1, stderr="gh: Not Found (HTTP 404)")

    monkeypatch.setattr(sr.subprocess, "run", fake_run)
    with pytest.raises(sr.GhError) as raised:
        sr.Gh("gh", GITHUB).api("GET", "/x")
    assert raised.value.status == 404


# --- publish, tag, merge back, notices ------------------------------------------------------

MAIN_SHA = "b" * 40
DEP_OID = "c" * 40
APP_OID = "d" * 40
PR_PATH = f"/repos/{REPO}/pulls/7"
MAIN_REF = f"/repos/{REPO}/git/ref/heads/main"
RUNS = f"/repos/{REPO}/commits/{HEAD_SHA}/check-runs?check_name=CI%20summary"
COMMENTS = f"/repos/{REPO}/issues/7/comments"
MERGES = f"/repos/{REPO}/merges"


def a_plan(**changes: Any) -> Any:
    plan = sr.Plan(
        pr=7,
        head_sha=HEAD_SHA,
        main_sha=MAIN_SHA,
        head_ref="dependabot/uv/foo",
        action="merge",
        release=False,
        version=None,
        reason="why",
    )
    return dataclasses.replace(plan, **changes)


def a_commit_node(
    oid: str, login: str = "dependabot[bot]", *, signed: bool = True, valid: bool = True
) -> dict[str, Any]:
    signature = {"isValid": valid, "wasSignedByGitHub": signed}
    # GraphQL shows no author user for a bot; the login is kept apart for the REST list.
    return {"commit": {"oid": oid, "signature": signature}, "login": login}


def rest_commits(*nodes: dict[str, Any]) -> list[dict[str, Any]]:
    """Write what the REST commit list shows for GraphQL nodes."""
    return [{"sha": n["commit"]["oid"], "author": {"login": n["login"]}} for n in nodes]


def commits_reply(
    *nodes: dict[str, Any], total: int | None = None, after: str | None = None
) -> Any:
    commits = {
        "totalCount": len(nodes) if total is None else total,
        "pageInfo": {"hasNextPage": after is not None, "endCursor": after},
        "nodes": [{"commit": node["commit"]} for node in nodes],
    }
    return {"data": {"repository": {"pullRequest": {"commits": commits}}}}


def a_run(conclusion: str | None = "success", status: str = "completed") -> dict[str, Any]:
    app = {"slug": "github-actions"}
    return {"name": "CI summary", "status": status, "conclusion": conclusion, "app": app}


# The commits the stubbed ``git rev-list`` reports; serve_publish sets them.
RANGE: set[str] = {DEP_OID}
# The heads the stubbed checkout check was asked about; a non-empty CHECKOUT_BAD makes it refuse.
CHECKOUTS: list[str] = []
CHECKOUT_BAD: list[bool] = []


@pytest.fixture(autouse=True)
def _stub_checkout(monkeypatch: pytest.MonkeyPatch) -> None:
    """Stand in for the two git reads of a pull request checkout.

    The tests of the real reads are in the integration module.
    """
    RANGE.clear()
    RANGE.add(DEP_OID)
    monkeypatch.setattr(sr, "_range_oids", lambda pr_dir, main_sha, head_sha: set(RANGE))

    def require_checkout(pr_dir: Path, head_sha: str) -> None:
        CHECKOUTS.append(head_sha)
        if CHECKOUT_BAD:
            raise sr.ReleaseError("not at the head")

    CHECKOUTS.clear()
    CHECKOUT_BAD.clear()
    monkeypatch.setattr(sr, "_require_checkout", require_checkout)


def verify(gh: FakeGh) -> None:
    """Run verify_commits for pull request 7 with a plan-shaped range."""
    sr.verify_commits(gh, REPO, 7, "my-app", Path("."), MAIN_SHA, HEAD_SHA)


def serve_publish(gh: FakeGh, plan: Any, *commits: dict[str, Any], main_at: str = MAIN_SHA) -> None:
    """Teach the fake a pull request at the plan's head that passes every check."""
    head = {"sha": plan.head_sha, "ref": plan.head_ref, "repo": {"full_name": REPO}}
    gh.routes[f"/repos/{REPO}/pulls/{plan.pr}"] = {
        "state": "open",
        "user": BOT,
        "base": {"ref": "main"},
        "head": head,
    }
    gh.routes[MAIN_REF] = {"object": {"sha": main_at}}
    gh.routes[f"/repos/{REPO}/commits/{plan.head_sha}/check-runs?check_name=CI%20summary"] = [
        a_run()
    ]
    gh.routes[COMMENTS] = []
    gh.routes[f"POST {COMMENTS}"] = {}
    for oid in (DEP_OID, APP_OID):
        gh.routes[f"/repos/{REPO}/commits/{oid}"] = {"files": [{"filename": "uv.lock"}]}
    nodes = commits or (a_commit_node(DEP_OID),)
    gh.routes[f"/repos/{REPO}/pulls/{plan.pr}/commits"] = rest_commits(*nodes)
    RANGE.clear()
    RANGE.update(node["commit"]["oid"] for node in nodes)
    gh.graphql_replies.append(commits_reply(*nodes))


class Clock:
    """A fake clock whose sleep moves it forward."""

    def __init__(self) -> None:
        self.now = 0.0
        self.slept: list[float] = []

    def time(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        self.now += seconds


@pytest.mark.unit
def test_wait_for_check_passes_when_every_summary_run_passed() -> None:
    gh = FakeGh()
    gh.routes[RUNS] = [a_run(), a_run()]
    clock = Clock()
    sr.wait_for_check(gh, REPO, HEAD_SHA, clock=clock.time, sleep=clock.sleep)
    assert clock.slept == []


@pytest.mark.unit
def test_wait_for_check_fails_on_a_failed_run() -> None:
    gh = FakeGh()
    gh.routes[RUNS] = [a_run(), a_run("failure")]
    clock = Clock()
    with pytest.raises(sr.ReleaseError, match="failure"):
        sr.wait_for_check(gh, REPO, HEAD_SHA, clock=clock.time, sleep=clock.sleep)


@pytest.mark.unit
def test_wait_for_check_waits_for_a_run_to_appear_then_times_out() -> None:
    gh = FakeGh()
    gh.routes[RUNS] = []
    clock = Clock()

    def appear(seconds: float) -> None:
        clock.sleep(seconds)
        if len(clock.slept) == 2:
            gh.routes[RUNS] = [a_run(None, "in_progress")]
        if len(clock.slept) == 3:
            gh.routes[RUNS] = [a_run()]

    sr.wait_for_check(gh, REPO, HEAD_SHA, interval=10, clock=clock.time, sleep=appear)
    assert clock.slept == [10, 10, 10]
    gh.routes[RUNS] = []
    clock2 = Clock()
    with pytest.raises(sr.ReleaseError, match="Timed out"):
        sr.wait_for_check(
            gh, REPO, HEAD_SHA, timeout=25, interval=10, clock=clock2.time, sleep=clock2.sleep
        )
    assert clock2.slept == [10, 10, 10]


@pytest.mark.unit
def test_verify_commits_accepts_dependabot_and_app_commits_signed_by_github() -> None:
    gh = FakeGh()
    serve_publish(gh, a_plan(), a_commit_node(DEP_OID), a_commit_node(APP_OID, "my-app[bot]"))
    verify(gh)
    query, variables = gh.graphql_calls[0]
    assert "wasSignedByGitHub" in query
    assert "author" not in query
    assert variables["number"] == 7
    assert (variables["owner"], variables["name"]) == ("o", "r")
    assert f"GET /repos/{REPO}/commits/{DEP_OID}" in gh.calls
    assert f"GET /repos/{REPO}/commits/{APP_OID}" not in gh.calls


@pytest.mark.unit
def test_verify_commits_follows_pages() -> None:
    gh = FakeGh()
    serve_publish(gh, a_plan())
    first, second = a_commit_node(DEP_OID), a_commit_node(APP_OID, "my-app[bot]")
    RANGE.add(APP_OID)
    gh.routes[f"/repos/{REPO}/pulls/7/commits"] = rest_commits(first, second)
    gh.graphql_replies[:] = [
        commits_reply(first, total=2, after="cur"),
        commits_reply(second, total=2),
    ]
    verify(gh)
    assert [variables["after"] for _, variables in gh.graphql_calls] == [None, "cur"]


@pytest.mark.unit
def test_verify_commits_refuses_a_human_commit() -> None:
    gh = FakeGh()
    serve_publish(gh, a_plan(), a_commit_node(DEP_OID), a_commit_node(APP_OID, "someone"))
    with pytest.raises(sr.ReleaseError, match=APP_OID):
        verify(gh)


@pytest.mark.unit
@pytest.mark.parametrize(("signed", "valid"), [(False, True), (True, False)])
def test_verify_commits_refuses_an_unsigned_commit_claiming_dependabot(
    signed: bool, valid: bool
) -> None:
    gh = FakeGh()
    serve_publish(gh, a_plan(), a_commit_node(DEP_OID, signed=signed, valid=valid))
    with pytest.raises(sr.ReleaseError, match=DEP_OID):
        verify(gh)


@pytest.mark.unit
def test_verify_commits_refuses_a_commit_the_rest_list_shows_no_author_for() -> None:
    gh = FakeGh()
    serve_publish(gh, a_plan())
    gh.routes[f"/repos/{REPO}/pulls/7/commits"] = [{"sha": DEP_OID, "author": None}]
    with pytest.raises(sr.ReleaseError, match=DEP_OID):
        verify(gh)


@pytest.mark.unit
@pytest.mark.parametrize("rest_oid", ["e" * 40, None])
def test_verify_commits_refuses_lists_that_differ(rest_oid: str | None) -> None:
    gh = FakeGh()
    serve_publish(gh, a_plan())
    listed = [{"sha": rest_oid or DEP_OID, "author": {"login": "dependabot[bot]"}}]
    if rest_oid is None:
        listed.append({"sha": APP_OID, "author": {"login": "dependabot[bot]"}})
    gh.routes[f"/repos/{REPO}/pulls/7/commits"] = listed
    with pytest.raises(sr.ReleaseError, match="differ"):
        verify(gh)


@pytest.mark.unit
def test_verify_commits_refuses_a_commit_with_no_signature() -> None:
    gh = FakeGh()
    node = a_commit_node(DEP_OID)
    node["commit"]["signature"] = None
    serve_publish(gh, a_plan(), node)
    with pytest.raises(sr.ReleaseError, match=DEP_OID):
        verify(gh)


@pytest.mark.unit
def test_verify_commits_refuses_a_dependabot_commit_outside_the_two_files() -> None:
    gh = FakeGh()
    serve_publish(gh, a_plan())
    gh.routes[f"/repos/{REPO}/commits/{DEP_OID}"] = {"files": [{"filename": "run.sh"}]}
    with pytest.raises(sr.ReleaseError, match=r"run\.sh"):
        verify(gh)


@pytest.mark.unit
@pytest.mark.parametrize("total", [250, 3])
def test_verify_commits_refuses_a_cut_short_or_miscounted_list(total: int) -> None:
    gh = FakeGh()
    serve_publish(gh, a_plan())
    gh.graphql_replies[:] = [commits_reply(a_commit_node(DEP_OID), total=total)]
    with pytest.raises(sr.ReleaseError, match="commits"):
        verify(gh)


@pytest.mark.unit
def test_comment_once_skips_a_second_comment() -> None:
    gh = FakeGh()
    gh.routes[COMMENTS] = []
    gh.routes[f"POST {COMMENTS}"] = {}
    assert sr.comment_once(gh, REPO, 7, "wait", "Waiting.", author="my-app[bot]") is True
    body = gh.body_of("POST", COMMENTS)
    assert body is not None
    assert body["body"].endswith("<!-- security-merge:wait -->")
    gh.routes[COMMENTS] = [{"body": body["body"], "user": {"login": "my-app[bot]"}}]
    assert sr.comment_once(gh, REPO, 7, "wait", "Waiting.", author="my-app[bot]") is False
    assert gh.calls.count(f"POST {COMMENTS}") == 1


@pytest.mark.unit
def test_comment_once_ignores_a_marker_posted_by_someone_else() -> None:
    gh = FakeGh()
    marker = "<!-- security-merge:wait -->"
    gh.routes[COMMENTS] = [{"body": f"hi\n{marker}", "user": {"login": "someone"}}]
    gh.routes[f"POST {COMMENTS}"] = {}
    assert sr.comment_once(gh, REPO, 7, "wait", "Waiting.", author="my-app[bot]") is True
    assert gh.calls.count(f"POST {COMMENTS}") == 1


@pytest.mark.unit
def test_publish_merge_main_uses_the_merges_api(tmp_path: Path) -> None:
    gh = FakeGh()
    plan = a_plan(action="merge_main")
    serve_publish(gh, plan)
    gh.routes[f"POST {MERGES}"] = {"sha": "x"}
    sr.publish(gh, REPO, plan, tmp_path, tmp_path, "my-app")
    assert gh.body_of("POST", MERGES) == {
        "base": "dependabot/uv/foo",
        "head": "main",
        "commit_message": "Merge main into dependabot/uv/foo",
    }


@pytest.mark.unit
def test_publish_merge_main_conflict_comments_and_raises(tmp_path: Path) -> None:
    gh = FakeGh()
    plan = a_plan(action="merge_main")
    serve_publish(gh, plan)
    gh.routes[f"POST {MERGES}"] = sr.GhError("conflict (HTTP 409)", 409)
    with pytest.raises(sr.ReleaseError, match="conflict"):
        sr.publish(gh, REPO, plan, tmp_path, tmp_path, "my-app")
    body = gh.body_of("POST", COMMENTS)
    assert body is not None
    assert "<!-- security-merge:conflict -->" in body["body"]


@pytest.mark.unit
def test_publish_refuses_a_pull_request_that_moved_on(tmp_path: Path) -> None:
    gh = FakeGh()
    plan = a_plan()
    serve_publish(gh, plan)
    gh.routes[PR_PATH]["head"]["sha"] = "e" * 40
    with pytest.raises(sr.ReleaseError, match="head"):
        sr.publish(gh, REPO, plan, tmp_path, tmp_path, "my-app")
    assert "GRAPHQL" not in gh.calls


@pytest.mark.unit
def test_publish_wait_comments_once(tmp_path: Path) -> None:
    gh = FakeGh()
    plan = a_plan(action="wait", reason="main is ahead")
    serve_publish(gh, plan)
    sr.publish(gh, REPO, plan, tmp_path, tmp_path, "my-app")
    body = gh.body_of("POST", COMMENTS)
    assert body is not None
    assert "main is ahead" in body["body"]
    assert "<!-- security-merge:wait -->" in body["body"]


def _release_script(root: Path, name: str, text: str) -> None:
    """Write ``scripts/release/<name>.py`` under a directory."""
    path = root / "scripts" / "release" / f"{name}.py"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


_MARKER_SCRIPT = (
    "import argparse, os, pathlib\n"
    "parser = argparse.ArgumentParser()\n"
    "parser.add_argument('--version', required=True)\n"
    "args = parser.parse_args()\n"
    "token = os.environ.get('GH_TOKEN', 'none') + os.environ.get('GITHUB_TOKEN', 'none')\n"
    "pathlib.Path('pre_tag.ran').write_text(args.version + token)\n"
)


@pytest.mark.unit
def test_publish_merge_waits_verifies_runs_pre_tag_then_squashes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GH_TOKEN", "secret-a")
    monkeypatch.setenv("GITHUB_TOKEN", "secret-b")
    _release_script(tmp_path, "pre_tag", _MARKER_SCRIPT)
    gh = FakeGh()
    plan = a_plan(release=True, version="1.2.4")
    serve_publish(gh, plan)
    put = f"/repos/{REPO}/pulls/7/merge"

    def merged(body: Mapping[str, Any] | None) -> dict[str, bool]:
        assert (tmp_path / "pre_tag.ran").exists()
        return {"merged": True}

    gh.routes[f"PUT {put}"] = merged
    sr.publish(gh, REPO, plan, tmp_path, tmp_path, "my-app")
    assert gh.body_of("PUT", put) == {
        "merge_method": "squash",
        "sha": HEAD_SHA,
        "commit_title": "Release v1.2.4 (#7)",
    }
    runs = f"LIST {RUNS}"
    assert gh.calls.index(runs) < gh.calls.index("GRAPHQL") < gh.calls.index(f"PUT {put}")
    assert (tmp_path / "pre_tag.ran").read_text(encoding="utf-8") == "1.2.4nonenone"


@pytest.mark.unit
def test_publish_merge_without_release_keeps_the_default_title(tmp_path: Path) -> None:
    _release_script(tmp_path, "pre_tag", "raise SystemExit('must not run')\n")
    gh = FakeGh()
    plan = a_plan()
    serve_publish(gh, plan)
    put = f"/repos/{REPO}/pulls/7/merge"
    gh.routes[f"PUT {put}"] = {"merged": True}
    sr.publish(gh, REPO, plan, tmp_path, tmp_path, "my-app")
    assert gh.body_of("PUT", put) == {"merge_method": "squash", "sha": HEAD_SHA}
    assert gh.calls.index(f"GET {MAIN_REF}") < gh.calls.index(f"PUT {put}")


@pytest.mark.unit
def test_publish_release_merge_refuses_when_main_moved(tmp_path: Path) -> None:
    gh = FakeGh()
    plan = a_plan(release=True, version="1.2.4")
    serve_publish(gh, plan, main_at="f" * 40)
    with pytest.raises(sr.ReleaseError, match="main moved"):
        sr.publish(gh, REPO, plan, tmp_path, tmp_path, "my-app")
    assert not any(call.startswith("PUT") for call in gh.calls)


@pytest.mark.unit
def test_publish_stops_before_the_release_script_when_verification_fails(tmp_path: Path) -> None:
    _release_script(tmp_path, "pre_tag", _MARKER_SCRIPT)
    gh = FakeGh()
    plan = a_plan(release=True, version="1.2.4")
    serve_publish(gh, plan, a_commit_node(DEP_OID, "someone"))
    with pytest.raises(sr.ReleaseError, match=DEP_OID):
        sr.publish(gh, REPO, plan, tmp_path, tmp_path, "my-app")
    assert not (tmp_path / "pre_tag.ran").exists()


@pytest.mark.unit
def test_run_release_script_reports_a_failing_script(tmp_path: Path) -> None:
    _release_script(tmp_path, "post_tag", "raise SystemExit(3)\n")
    with pytest.raises(sr.ReleaseError, match="post_tag"):
        sr.run_release_script(tmp_path, "post_tag", "1.2.4")
    sr.run_release_script(tmp_path, "build", "1.2.4")


# --- refresh stale pull requests ---


def serve_stale(gh: FakeGh, number: int, **changes: Any) -> None:
    sha = f"{number:x}" * 40
    pr: dict[str, Any] = {
        "state": "open",
        "user": BOT,
        "base": {"ref": "main"},
        "head": {"ref": f"dependabot/uv/p{number}", "sha": sha, "repo": {"full_name": REPO}},
    }
    for key, value in changes.items():
        pr[key] = {**pr[key], **value} if isinstance(value, dict) else value
    gh.routes[f"/repos/{REPO}/pulls/{number}"] = pr
    gh.routes[f"/repos/{REPO}/pulls/{number}/commits"] = [
        {"sha": sha, "author": BOT, "commit": {"message": "Bump foo"}}
    ]
    gh.routes[f"/repos/{REPO}/issues/{number}/comments"] = []
    gh.routes[f"POST /repos/{REPO}/issues/{number}/comments"] = {}


def an_app_commit(sha: str, message: str, login: str = "my-app[bot]") -> dict[str, Any]:
    return {"sha": sha, "author": {"login": login}, "commit": {"message": message}}


@pytest.mark.unit
def test_changed_paths_takes_tracked_files_only(tmp_path: Path) -> None:
    # As new_release.py does: a file a build leaves behind is not part of the release.
    sh(tmp_path, "init", "-q")
    (tmp_path / "pyproject.toml").write_text("old\n", encoding="utf-8")
    (tmp_path / "gone.txt").write_text("x\n", encoding="utf-8")
    sh(tmp_path, "add", "-A")
    sh(tmp_path, "commit", "-q", "-m", "start")
    (tmp_path / "pyproject.toml").write_text("new\n", encoding="utf-8")
    (tmp_path / "gone.txt").unlink()
    (tmp_path / "dist").mkdir()
    (tmp_path / "dist" / "build-output.whl").write_text("x\n", encoding="utf-8")
    assert sr._changed_paths(tmp_path) == (["pyproject.toml"], ["gone.txt"])


@pytest.mark.unit
def test_release_to_undo_finds_the_apps_release_commit() -> None:
    gh = FakeGh()
    gh.routes[f"/repos/{REPO}/pulls/7/commits"] = [
        {"sha": DEP_OID, "author": BOT, "commit": {"message": "Bump foo"}},
        an_app_commit(APP_OID, "Release v1.2.4 (#7)"),
    ]
    assert sr._release_to_undo(gh, REPO, 7, "my-app") == (APP_OID, "Release v1.2.4 (#7)")


@pytest.mark.unit
@pytest.mark.parametrize(
    "commits",
    [
        # Someone else's commit with the App's subject is not the App's release commit.
        [an_app_commit(APP_OID, "Release v1.2.4 (#7)", login="someone")],
        # The App's revert already undid it.
        [
            an_app_commit(APP_OID, "Release v1.2.4 (#7)"),
            an_app_commit(
                "e" * 40, f'Revert "Release v1.2.4 (#7)"\n\nThis reverts commit {APP_OID}.'
            ),
        ],
        [an_app_commit(APP_OID, "Merge main into dependabot/uv/foo")],
    ],
)
def test_release_to_undo_finds_nothing_to_undo(commits: list[dict[str, Any]]) -> None:
    gh = FakeGh()
    gh.routes[f"/repos/{REPO}/pulls/7/commits"] = commits
    assert sr._release_to_undo(gh, REPO, 7, "my-app") is None


@pytest.mark.unit
def test_release_to_undo_refuses_two_release_commits_left() -> None:
    gh = FakeGh()
    gh.routes[f"/repos/{REPO}/pulls/7/commits"] = [
        an_app_commit(APP_OID, "Release v1.2.4 (#7)"),
        an_app_commit("e" * 40, "Release v1.2.5 (#7)"),
    ]
    with pytest.raises(sr.ReleaseError, match="release commits"):
        sr._release_to_undo(gh, REPO, 7, "my-app")


@pytest.mark.unit
def test_refresh_merges_main_into_each_branch() -> None:
    gh = FakeGh()
    serve_stale(gh, 5)
    serve_stale(gh, 6)
    gh.routes[f"POST {MERGES}"] = None
    sr.refresh(gh, REPO, [5, 6], "my-app", Path("."))
    bases = [body["base"] for method, path, body in gh.bodies if path == MERGES and body]
    assert bases == ["dependabot/uv/p5", "dependabot/uv/p6"]


@pytest.mark.unit
@pytest.mark.parametrize(
    "change",
    [
        {"state": "closed"},
        {"user": {"login": "someone"}},
        {"base": {"ref": "develop"}},
        {"head": {"repo": {"full_name": "fork/r"}}},
    ],
)
def test_refresh_skips_what_it_must_not_touch(change: dict[str, Any]) -> None:
    gh = FakeGh()
    serve_stale(gh, 5, **change)
    sr.refresh(gh, REPO, [5], "my-app", Path("."))
    assert f"POST {MERGES}" not in gh.calls


@pytest.mark.unit
def test_refresh_carries_on_after_a_conflict_then_raises() -> None:
    gh = FakeGh()
    serve_stale(gh, 5)
    serve_stale(gh, 6)

    def merge(body: Mapping[str, Any] | None) -> None:
        if body and body["base"].endswith("p5"):
            raise sr.GhError("conflict (HTTP 409)", 409)

    gh.routes[f"POST {MERGES}"] = merge
    with pytest.raises(sr.ReleaseError, match="#5"):
        sr.refresh(gh, REPO, [5, 6], "my-app", Path("."))
    assert gh.calls.count(f"POST {MERGES}") == 2
    comment = gh.body_of("POST", f"/repos/{REPO}/issues/5/comments")
    assert comment is not None
    assert "security-merge:conflict" in comment["body"]


# --- failure notice ---

ISSUES = f"/repos/{REPO}/issues?state=open"


@pytest.mark.unit
@pytest.mark.parametrize(("kind", "assignees"), [("User", ["o"]), ("Organization", [])])
def test_notify_failure_opens_an_issue(kind: str, assignees: list[str]) -> None:
    gh = FakeGh()
    gh.routes[ISSUES] = [{"number": 3, "title": "Other", "pull_request": {}}]
    gh.routes[f"/repos/{REPO}"] = {"owner": {"login": "o", "type": kind}}
    gh.routes[f"POST /repos/{REPO}/issues"] = {"number": 4}
    sr.notify_failure(gh, REPO, "https://github.com/o/r/actions/runs/9")
    body = gh.body_of("POST", f"/repos/{REPO}/issues")
    assert body is not None
    assert body["title"] == "Security auto-merge failed"
    assert body["assignees"] == assignees
    assert "https://github.com/o/r/actions/runs/9" in body["body"]


@pytest.mark.unit
def test_notify_failure_comments_on_the_open_issue() -> None:
    gh = FakeGh()
    ours = {"login": "github-actions[bot]"}
    gh.routes[ISSUES] = [
        {"number": 3, "title": "Security auto-merge failed", "user": ours},
        {"number": 5, "title": "Security auto-merge failed", "user": ours, "pull_request": {}},
    ]
    gh.routes[f"POST /repos/{REPO}/issues/3/comments"] = {}
    sr.notify_failure(gh, REPO, "https://github.com/o/r/actions/runs/10")
    body = gh.body_of("POST", f"/repos/{REPO}/issues/3/comments")
    assert body is not None
    assert "https://github.com/o/r/actions/runs/10" in body["body"]
    assert f"POST /repos/{REPO}/issues" not in gh.calls


# --- fix round: trust only what the workflow itself wrote or checked ---


@pytest.mark.unit
def test_wait_for_check_ignores_a_run_from_another_app() -> None:
    gh = FakeGh()
    forged = {**a_run(), "app": {"slug": "evil-app"}}
    gh.routes[RUNS] = [forged]
    clock = Clock()
    with pytest.raises(sr.ReleaseError, match="Timed out"):
        sr.wait_for_check(
            gh, REPO, HEAD_SHA, timeout=20, interval=10, clock=clock.time, sleep=clock.sleep
        )
    gh.routes[RUNS] = [forged, a_run()]
    sr.wait_for_check(gh, REPO, HEAD_SHA, clock=clock.time, sleep=clock.sleep)


@pytest.mark.unit
def test_verify_commits_refuses_when_the_range_differs_from_the_lists() -> None:
    gh = FakeGh()
    serve_publish(gh, a_plan())
    RANGE.add(APP_OID)
    with pytest.raises(sr.ReleaseError, match="differ"):
        verify(gh)
    RANGE.clear()
    gh.graphql_replies.append(commits_reply(a_commit_node(DEP_OID)))
    with pytest.raises(sr.ReleaseError, match="differ"):
        verify(gh)


@pytest.mark.unit
def test_verify_commits_refuses_a_rename_from_a_forbidden_path() -> None:
    gh = FakeGh()
    serve_publish(gh, a_plan())
    renamed = {"filename": "uv.lock", "previous_filename": "run.sh"}
    gh.routes[f"/repos/{REPO}/commits/{DEP_OID}"] = {"files": [renamed]}
    with pytest.raises(sr.ReleaseError, match=r"run\.sh"):
        verify(gh)


@pytest.mark.unit
@pytest.mark.parametrize(
    "change",
    [
        {"state": "closed"},
        {"user": {"login": "someone"}},
        {"base": {"ref": "develop"}},
        {"head": {"repo": {"full_name": "fork/r"}}},
    ],
)
def test_publish_refuses_a_pull_request_that_is_not_ours_to_merge(
    tmp_path: Path, change: dict[str, Any]
) -> None:
    gh = FakeGh()
    plan = a_plan()
    serve_publish(gh, plan)
    for key, value in change.items():
        if isinstance(value, dict):
            gh.routes[PR_PATH][key] = {**gh.routes[PR_PATH][key], **value}
        else:
            gh.routes[PR_PATH][key] = value
    with pytest.raises(sr.ReleaseError):
        sr.publish(gh, REPO, plan, tmp_path, tmp_path, "my-app")
    assert "GRAPHQL" not in gh.calls
    assert not any(call.startswith("PUT") for call in gh.calls)


@pytest.mark.unit
@pytest.mark.parametrize("field", ["base", "head"])
def test_publish_looks_at_the_pull_request_again_before_the_merge(
    tmp_path: Path, field: str
) -> None:
    gh = FakeGh()
    plan = a_plan()
    serve_publish(gh, plan)
    first: dict[str, Any] = gh.routes[PR_PATH]
    seen = []

    def changing(body: Mapping[str, Any] | None) -> dict[str, Any]:
        seen.append(1)
        if len(seen) < 2:
            return first
        if field == "base":
            return {**first, "base": {"ref": "develop"}}
        return {**first, "head": {**first["head"], "sha": "e" * 40}}

    gh.routes[PR_PATH] = changing
    with pytest.raises(sr.ReleaseError):
        sr.publish(gh, REPO, plan, tmp_path, tmp_path, "my-app")
    assert not any(call.startswith("PUT") for call in gh.calls)


@pytest.mark.unit
def test_publish_merge_without_release_refuses_when_main_moved(tmp_path: Path) -> None:
    gh = FakeGh()
    plan = a_plan()
    serve_publish(gh, plan, main_at="f" * 40)
    with pytest.raises(sr.MainMoved):
        sr.publish(gh, REPO, plan, tmp_path, tmp_path, "my-app")
    assert not any(call.startswith("PUT") for call in gh.calls)
    assert issubclass(sr.MainMoved, sr.ReleaseError)


@pytest.mark.unit
def test_publish_release_merge_refuses_when_main_moves_during_pre_tag(tmp_path: Path) -> None:
    _release_script(tmp_path, "pre_tag", _MARKER_SCRIPT)
    gh = FakeGh()
    plan = a_plan(release=True, version="1.2.4")
    serve_publish(gh, plan)
    looks = []

    def main_ref(body: Mapping[str, Any] | None) -> dict[str, Any]:
        looks.append(1)
        return {"object": {"sha": MAIN_SHA if len(looks) < 2 else "f" * 40}}

    gh.routes[MAIN_REF] = main_ref
    with pytest.raises(sr.MainMoved):
        sr.publish(gh, REPO, plan, tmp_path, tmp_path, "my-app")
    assert (tmp_path / "pre_tag.ran").exists()
    assert not any(call.startswith("PUT") for call in gh.calls)


@pytest.mark.unit
def test_publish_command_exits_zero_when_main_moved(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "plan.json").write_text(a_plan().to_json(), encoding="utf-8")

    def moved(*args: Any) -> None:
        raise sr.MainMoved("main moved to x")

    monkeypatch.setattr(sr, "find_gh", lambda: FakeGh())
    monkeypatch.setattr(sr, "publish", moved)
    argv = ["publish", "--repo", REPO, "--plan-dir", str(tmp_path), "--pr-dir", "x"]
    assert sr.main([*argv, "--app-slug", "my-app"]) == 0
    assert "main moved" in capsys.readouterr().out

    def refused(*args: Any) -> None:
        raise sr.ReleaseError("no")

    monkeypatch.setattr(sr, "publish", refused)
    assert sr.main([*argv, "--app-slug", "my-app"]) == 1


def _cancelled_check(gh: FakeGh, *, moves_head: bool) -> None:
    """Make the check run end cancelled, and move the pull request's head if asked."""

    def cancelled() -> list[dict[str, Any]]:
        if moves_head:
            gh.routes[PR_PATH]["head"] = {**gh.routes[PR_PATH]["head"], "sha": "e" * 40}
        return [a_run("cancelled")]

    gh.routes[RUNS] = cancelled


@pytest.mark.unit
def test_publish_treats_a_failed_check_on_a_moved_head_as_superseded(tmp_path: Path) -> None:
    gh = FakeGh()
    plan = a_plan()
    serve_publish(gh, plan)
    _cancelled_check(gh, moves_head=True)
    with pytest.raises(sr.HeadMoved) as raised:
        sr.publish(gh, REPO, plan, tmp_path, tmp_path, "my-app")
    assert isinstance(raised.value, sr.Superseded)
    assert isinstance(raised.value.__cause__, sr.ReleaseError)
    assert not any(call.startswith("PUT") for call in gh.calls)


@pytest.mark.unit
def test_publish_keeps_a_failed_check_on_an_unmoved_head_an_error(tmp_path: Path) -> None:
    gh = FakeGh()
    plan = a_plan()
    serve_publish(gh, plan)
    _cancelled_check(gh, moves_head=False)
    with pytest.raises(sr.ReleaseError, match="cancelled") as raised:
        sr.publish(gh, REPO, plan, tmp_path, tmp_path, "my-app")
    assert not isinstance(raised.value, sr.Superseded)


@pytest.mark.unit
def test_publish_command_exits_zero_when_the_head_moved(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    gh = FakeGh()
    plan = a_plan()
    serve_publish(gh, plan)
    _cancelled_check(gh, moves_head=True)
    (tmp_path / "plan.json").write_text(plan.to_json(), encoding="utf-8")
    monkeypatch.setattr(sr, "find_gh", lambda: gh)
    argv = ["publish", "--repo", REPO, "--plan-dir", str(tmp_path), "--pr-dir", str(tmp_path)]
    assert sr.main([*argv, "--app-slug", "my-app"]) == 0
    assert "head" in capsys.readouterr().out
    assert not any(call.startswith("PUT") for call in gh.calls)


@pytest.mark.unit
@pytest.mark.parametrize("merged", [True, False])
def test_publish_command_exits_zero_when_the_pull_request_is_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    merged: bool,
) -> None:
    gh = FakeGh()
    plan = a_plan()
    serve_publish(gh, plan)
    gh.routes[PR_PATH]["state"] = "closed"
    gh.routes[PR_PATH]["merged_at"] = "2026-12-12T00:00:00Z" if merged else None
    (tmp_path / "plan.json").write_text(plan.to_json(), encoding="utf-8")
    monkeypatch.setattr(sr, "find_gh", lambda: gh)
    argv = ["publish", "--repo", REPO, "--plan-dir", str(tmp_path), "--pr-dir", str(tmp_path)]
    assert sr.main([*argv, "--app-slug", "my-app"]) == 0
    assert "#7" in capsys.readouterr().out
    assert issubclass(sr.PullRequestClosed, sr.Superseded)
    assert not any(call.split()[0] in {"POST", "PUT", "PATCH", "GRAPHQL"} for call in gh.calls)


@pytest.mark.unit
def test_refresh_records_every_failure_and_names_each() -> None:
    gh = FakeGh()
    for number in (5, 6, 7):
        serve_stale(gh, number)
    gh.routes[f"/repos/{REPO}/pulls/5"] = sr.GhError("boom (HTTP 500)", 500)

    def merge(body: Mapping[str, Any] | None) -> None:
        if body and body["base"].endswith("p6"):
            raise sr.GhError("conflict (HTTP 409)", 409)

    gh.routes[f"POST {MERGES}"] = merge
    with pytest.raises(sr.ReleaseError) as raised:
        sr.refresh(gh, REPO, [5, 6, 7], "my-app", Path("."))
    assert "#5" in str(raised.value)
    assert "boom" in str(raised.value)
    assert "#6" in str(raised.value)
    assert "#7" not in str(raised.value)
    assert gh.calls.count(f"POST {MERGES}") == 2


@pytest.mark.unit
def test_refresh_comments_as_the_app_only() -> None:
    gh = FakeGh()
    serve_stale(gh, 5)
    gh.routes[f"POST {MERGES}"] = sr.GhError("conflict (HTTP 409)", 409)
    marker = "<!-- security-merge:conflict -->"
    gh.routes[f"/repos/{REPO}/issues/5/comments"] = [{"body": marker, "user": {"login": "someone"}}]
    with pytest.raises(sr.ReleaseError):
        sr.refresh(gh, REPO, [5], "my-app", Path("."))
    assert f"POST /repos/{REPO}/issues/5/comments" in gh.calls


@pytest.mark.unit
@pytest.mark.parametrize(
    "issue",
    [
        {"number": 3, "user": {"login": "someone"}},
        {"number": 3, "user": {"login": "github-actions[bot]"}, "pull_request": {}},
    ],
)
def test_notify_failure_does_not_reuse_an_issue_it_did_not_open(issue: dict[str, Any]) -> None:
    gh = FakeGh()
    gh.routes[ISSUES] = [{"title": "Security auto-merge failed", **issue}]
    gh.routes[f"/repos/{REPO}"] = {"owner": {"login": "o", "type": "User"}}
    gh.routes[f"POST /repos/{REPO}/issues"] = {"number": 4}
    sr.notify_failure(gh, REPO, "https://github.com/o/r/actions/runs/9")
    assert f"POST /repos/{REPO}/issues/3/comments" not in gh.calls
    assert f"POST /repos/{REPO}/issues" in gh.calls


@pytest.mark.unit
def test_why_not_refuses_a_rename_from_outside_the_two_files(main_repo: Path) -> None:
    gh, pr = FakeGh(), a_pr()
    serve_pr(gh, pr)
    renamed = {"filename": "uv.lock", "previous_filename": "run.sh"}
    gh.routes[f"/repos/{REPO}/commits/{pr['head']['sha']}"] = {"files": [renamed]}
    reason = sr.why_not(gh, REPO, pr, main_repo, "my-proj")
    assert reason is not None
    assert "run.sh" in reason


@pytest.mark.unit
def test_publish_release_merge_checks_the_checkout_before_pre_tag(tmp_path: Path) -> None:
    _release_script(tmp_path, "pre_tag", _MARKER_SCRIPT)
    gh = FakeGh()
    plan = a_plan(release=True, version="1.2.4")
    serve_publish(gh, plan)
    CHECKOUT_BAD.append(True)
    with pytest.raises(sr.ReleaseError, match="not at the head"):
        sr.publish(gh, REPO, plan, tmp_path, tmp_path, "my-app")
    assert CHECKOUTS == [HEAD_SHA]
    assert not (tmp_path / "pre_tag.ran").exists()
    assert not any(call.startswith("PUT") for call in gh.calls)
