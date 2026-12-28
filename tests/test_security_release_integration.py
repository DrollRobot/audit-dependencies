"""Tests for the prepare step of scripts/security_release.py.

Each test builds a throwaway git repo with ``main`` and a worktree for the pull
request head. ``uv audit`` is replaced by a fake that reads the lockfile, so
nothing here uses the network. Tests that run ``uv export`` use the real ``uv``,
which reads a hand-written lockfile without resolving anything.
"""

from __future__ import annotations

import base64
import dataclasses
import importlib.util
import json
import shutil
import subprocess
import sys
from collections.abc import Callable
from datetime import date
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "security_release.py"
GIT = shutil.which("git") or "git"

_TEST_GIT_ENV = {
    "GIT_AUTHOR_NAME": "security-release-test",
    "GIT_AUTHOR_EMAIL": "security-release-test@example.invalid",
    "GIT_COMMITTER_NAME": "security-release-test",
    "GIT_COMMITTER_EMAIL": "security-release-test@example.invalid",
    "GIT_CONFIG_NOSYSTEM": "1",
}
_GIT_HOOK_VARS = (
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_COMMON_DIR",
    "GIT_PREFIX",
)


def _load_script() -> ModuleType:
    spec = importlib.util.spec_from_file_location("security_release", SCRIPT)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


sr = _load_script()

PYPROJECT = """\
[project]
name = "proj"
version = "1.2.3"

requires-python = "==3.14.*"

dependencies = ["foo>=1"]

[dependency-groups]
dev = ["devtool>=1"]
"""

_HASH = "0" * 64


def _lock(foo: str = "1.0.0", devtool: str = "1.0.0", version: str = "1.2.3") -> str:
    return f"""\
version = 1
revision = 3
requires-python = "==3.14.*"

[[package]]
name = "devtool"
version = "{devtool}"
source = {{ registry = "https://pypi.org/simple" }}
sdist = {{ url = "https://example.invalid/devtool.tar.gz", hash = "sha256:{_HASH}", size = 1 }}

[[package]]
name = "foo"
version = "{foo}"
source = {{ registry = "https://pypi.org/simple" }}
sdist = {{ url = "https://example.invalid/foo.tar.gz", hash = "sha256:{_HASH}", size = 1 }}

[[package]]
name = "proj"
version = "{version}"
source = {{ virtual = "." }}
dependencies = [
    {{ name = "foo" }},
]

[package.dev-dependencies]
dev = [
    {{ name = "devtool" }},
]

[package.metadata]
requires-dist = [{{ name = "foo", specifier = ">=1" }}]

[package.metadata.requires-dev]
dev = [{{ name = "devtool", specifier = ">=1" }}]
"""


CHANGELOG = """\
# Changelog

## [Unreleased]

## [1.2.3] - 2026-11-01 - Older

- Something.

[Unreleased]: https://github.com/o/r/compare/v1.2.3...HEAD
[1.2.3]: https://github.com/o/r/releases/tag/v1.2.3
"""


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
    return proc.stdout


def commit(cwd: Path, message: str, **files: str) -> str:
    """Write files (keyword names use ``_`` for ``.``) and commit; return the new sha."""
    for name, text in files.items():
        (cwd / name.replace("_", ".")).write_text(text, encoding="utf-8", newline="\n")
    sh(cwd, "add", "-A")
    sh(cwd, "commit", "-q", "-m", message)
    return sh(cwd, "rev-parse", "HEAD").strip()


def fake_audit(project_dir: Path) -> str:
    """Report one vulnerability in foo 1.0.0, read from the lockfile."""
    lock = (project_dir / "uv.lock").read_text(encoding="utf-8")
    found = []
    if 'name = "foo"\nversion = "1.0.0"' in lock:
        found.append(
            {
                "dependency": {"name": "foo", "version": "1.0.0"},
                "id": "GHSA-aaaa-bbbb-cccc",
                "display_id": "GHSA-aaaa-bbbb-cccc",
                "summary": "bad thing",
            }
        )
    return json.dumps({"schema": {"version": "preview"}, "vulnerabilities": found})


class Repo:
    """A repo with ``main`` and a worktree holding the pull request head."""

    def __init__(self, root: Path, *, tag: bool = True) -> None:
        self.main = root / "main"
        self.pr = root / "pr"
        self.out = root / "out"
        self.main.mkdir()
        sh(self.main, "init", "-q", "-b", "main")
        commit(
            self.main,
            "first",
            pyproject_toml=PYPROJECT,
            uv_lock=_lock(),
            CHANGELOG_md=CHANGELOG,
        )
        if tag:
            sh(self.main, "tag", "-a", "-m", "v1.2.3", "v1.2.3")
        sh(self.main, "worktree", "add", "-q", "-b", "dependabot/uv/foo-2", str(self.pr), "main")

    def update_head(self, *, foo: str = "2.0.1", devtool: str = "1.0.0", req: str = "") -> str:
        """Commit a Dependabot-like update on the head; return its sha."""
        files = {"uv_lock": _lock(foo=foo, devtool=devtool)}
        if req:
            files["pyproject_toml"] = PYPROJECT.replace("foo>=1", req)
        return commit(self.pr, "bump", **files)

    def merge_main(self) -> str:
        """Merge ``main`` into the head; return the head's sha."""
        sh(self.pr, "merge", "-q", "--no-edit", "main")
        return sh(self.pr, "rev-parse", "HEAD").strip()

    def head(self) -> str:
        return sh(self.pr, "rev-parse", "HEAD").strip()

    def main_sha(self) -> str:
        return sh(self.main, "rev-parse", "HEAD").strip()

    def release_on_main(self, version: str) -> None:
        """Make a release commit and tag on ``main``."""
        commit(
            self.main,
            f"Release v{version}",
            pyproject_toml=PYPROJECT.replace("1.2.3", version),
            uv_lock=_lock(version=version),
        )
        sh(self.main, "tag", "-a", "-m", f"v{version}", f"v{version}")


@pytest.fixture
def repo(tmp_path: Path) -> Repo:
    return Repo(tmp_path)


def run(
    repo: Repo,
    *,
    main_clean: bool = True,
    autorelease: bool = True,
    container: bool = False,
    today: date = date(2026, 12, 12),
    audit: Callable[[Path], str] = fake_audit,
    main_sha: str = "",
    head_sha: str = "",
    released: str | None = None,
) -> Any:
    return sr.prepare(
        repo.main,
        repo.pr,
        repo.out,
        pr=7,
        head_sha=head_sha or repo.head(),
        main_sha=main_sha or repo.main_sha(),
        head_ref="dependabot/uv/foo-2",
        main_clean=main_clean,
        autorelease=autorelease,
        container=container,
        repo="o/r",
        host="github.com",
        today=today,
        run_audit=audit,
        released=released,
    )


@pytest.mark.integration
def test_prepare_counts_a_release_whose_tag_is_not_made_yet(repo: Repo) -> None:
    repo.update_head(req="foo>=2")
    repo.release_on_main("1.2.4")
    sh(repo.main, "tag", "-d", "v1.2.4")
    repo.merge_main()
    assert run(repo).action == "wait"
    plan = run(repo, released="1.2.4")
    assert (plan.action, plan.version) == ("commit_release", "1.2.5")
    changelog = (repo.out / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "[1.2.5]: https://github.com/o/r/compare/v1.2.4...v1.2.5" in changelog


@pytest.mark.integration
@pytest.mark.parametrize("released", ["1.2", "v1.2.4", "1.2.4\n"])
def test_prepare_refuses_a_badly_formed_release(repo: Repo, released: str) -> None:
    repo.update_head(req="foo>=2")
    with pytest.raises(ValueError, match="release"):
        run(repo, released=released)


@pytest.mark.integration
def test_prepare_after_main_moved_asks_to_merge_main(repo: Repo) -> None:
    repo.update_head(req="foo>=2")
    commit(repo.main, "manual change", README_md="hi\n")
    plan = run(repo)
    assert plan.action == "merge_main"
    assert plan.release is False
    assert (repo.out / "plan.json").is_file()


@pytest.mark.integration
def test_prepare_after_merging_main_uses_the_next_version(repo: Repo) -> None:
    repo.update_head(req="foo>=2")
    repo.release_on_main("1.2.4")
    repo.merge_main()
    plan = run(repo)
    assert plan.action == "commit_release"
    assert plan.version == "1.2.5"
    assert 'version = "1.2.5"' in (repo.out / "pyproject.toml").read_text(encoding="utf-8")


@pytest.mark.integration
def test_prepare_without_autorelease_merges_without_a_release(repo: Repo) -> None:
    repo.update_head(req="foo>=2")
    plan = run(repo, autorelease=False)
    assert plan.action == "merge"
    assert plan.release is False
    assert plan.version is None


@pytest.mark.integration
def test_prepare_library_releases_when_a_requirement_changes(repo: Repo) -> None:
    repo.update_head(req="foo>=2")
    plan = run(repo)
    assert plan.release is True
    assert plan.action == "commit_release"
    assert plan.version == "1.2.4"


@pytest.mark.integration
def test_prepare_releases_a_requirement_change_whose_lock_did_not_change(repo: Repo) -> None:
    repo.update_head(foo="1.0.0", req="foo>=1.0.0")
    plan = run(repo)
    assert (plan.action, plan.version) == ("commit_release", "1.2.4")
    changelog = (repo.out / "CHANGELOG.md").read_text(encoding="utf-8")
    assert (
        "### Security\n\n- Updates the foo requirement from `foo>=1` to `foo>=1.0.0`.\n\n## [1.2.3]"
    ) in changelog


@pytest.mark.integration
def test_prepare_library_no_release_for_a_lock_only_change(repo: Repo) -> None:
    repo.update_head()
    plan = run(repo)
    assert plan.release is False
    assert plan.action == "merge"


@pytest.mark.integration
def test_prepare_container_releases_when_an_image_package_changes(repo: Repo) -> None:
    repo.update_head()
    plan = run(repo, container=True)
    assert plan.release is True
    assert plan.action == "commit_release"


@pytest.mark.integration
def test_prepare_container_lists_the_changed_image_packages(repo: Repo) -> None:
    repo.update_head(devtool="2.0.0")

    def no_advisories(project_dir: Path) -> str:
        return json.dumps({"schema": {"version": "preview"}, "vulnerabilities": []})

    run(repo, container=True, audit=no_advisories)
    changelog = (repo.out / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "### Security\n\n- Updates foo from 1.0.0 to 2.0.1.\n\n## [1.2.3]" in changelog


@pytest.mark.integration
def test_prepare_container_no_release_for_a_dev_only_change(repo: Repo) -> None:
    repo.update_head(foo="1.0.0", devtool="2.0.0")
    plan = run(repo, container=True)
    assert plan.release is False
    assert plan.action == "merge"


@pytest.mark.integration
def test_prepare_writes_the_desired_files(repo: Repo) -> None:
    repo.update_head(req="foo>=2", devtool="2.0.0")
    run(repo)
    pyproject = (repo.out / "pyproject.toml").read_text(encoding="utf-8")
    assert 'version = "1.2.4"' in pyproject
    assert 'dependencies = ["foo>=2"]' in pyproject
    lock = sr.lock_versions((repo.out / "uv.lock").read_text(encoding="utf-8"))
    assert lock["proj"] == "1.2.4"
    assert lock["foo"] == "2.0.1"
    changelog = (repo.out / "CHANGELOG.md").read_text(encoding="utf-8")
    assert (
        "## [1.2.4] - 2026-12-12 - Automated release: Dependabot Security update\n\n"
        "### Security\n\n"
        "- Updates foo from 1.0.0 to 2.0.1 to fix GHSA-aaaa-bbbb-cccc.\n\n"
        "## [1.2.3]"
    ) in changelog
    assert "[Unreleased]: https://github.com/o/r/compare/v1.2.4...HEAD" in changelog
    plan = json.loads((repo.out / "plan.json").read_text(encoding="utf-8"))
    assert plan["action"] == "commit_release"
    assert plan["head_sha"] == repo.head()


@pytest.mark.integration
def test_prepare_merge_once_the_release_commit_is_in(repo: Repo, tmp_path: Path) -> None:
    repo.update_head(req="foo>=2")
    first = run(repo)
    assert first.action == "commit_release"
    files = {
        name.replace(".", "_"): (repo.out / name).read_text(encoding="utf-8")
        for name in sr.RELEASE_FILES
    }
    commit(repo.pr, "Release v1.2.4 (#7)", **files)
    again = run(repo, today=date(2026, 12, 13))
    assert again.action == "merge"
    assert again.release is True
    assert again.version == "1.2.4"


@pytest.mark.integration
def test_prepare_waits_when_main_is_not_clean(repo: Repo) -> None:
    repo.update_head(req="foo>=2")
    plan = run(repo, main_clean=False)
    assert plan.action == "wait"
    assert "by hand" in plan.reason
    assert "\n" not in plan.reason


@pytest.mark.integration
def test_prepare_waits_without_a_tag(tmp_path: Path) -> None:
    repo = Repo(tmp_path, tag=False)
    repo.update_head(req="foo>=2")
    plan = run(repo)
    assert plan.action == "wait"
    assert "no release tag" in plan.reason


@pytest.mark.integration
def test_prepare_waits_when_main_version_is_not_the_last_tag(repo: Repo) -> None:
    repo.update_head(req="foo>=2")
    commit(repo.main, "bump by hand", pyproject_toml=PYPROJECT.replace("1.2.3", "1.2.9"))
    repo.merge_main()
    plan = run(repo)
    assert plan.action == "wait"
    assert "1.2.9" in plan.reason


@pytest.mark.integration
def test_prepare_fails_naming_a_fixed_package_with_no_new_version(repo: Repo) -> None:
    repo.update_head(req="foo>=2")

    def audit(project_dir: Path) -> str:
        if project_dir == repo.pr:
            return json.dumps({"schema": {"version": "preview"}, "vulnerabilities": []})
        return json.dumps(
            {
                "schema": {"version": "preview"},
                "vulnerabilities": [
                    {
                        "dependency": {"name": "Zed_Pkg", "version": "1"},
                        "id": "GHSA-zzzz",
                        "summary": "s",
                    }
                ],
            }
        )

    with pytest.raises(ValueError, match="Zed_Pkg"):
        run(repo, audit=audit)


@pytest.mark.integration
def test_prepare_command_writes_the_plan_and_outputs(
    repo: Repo, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    repo.update_head(req="foo>=2")
    github_output = tmp_path / "github_output"
    monkeypatch.setenv("GITHUB_OUTPUT", str(github_output))
    monkeypatch.setenv("GITHUB_SERVER_URL", "https://octo.ghe.com")
    monkeypatch.setattr(sr, "uv_audit", fake_audit)
    code = sr.main(
        [
            "prepare",
            "--main-dir", str(repo.main),
            "--pr-dir", str(repo.pr),
            "--out-dir", str(repo.out),
            "--pr", "7",
            "--head-sha", repo.head(),
            "--main-sha", repo.main_sha(),
            "--head-ref", "dependabot/uv/foo-2",
            "--main-clean", "true",
            "--autorelease", "true",
            "--container", "false",
            "--repo", "o/r",
        ]
    )  # fmt: skip
    assert code == 0
    lines = github_output.read_text(encoding="utf-8").splitlines()
    assert "action=commit_release" in lines
    assert "release=true" in lines
    changelog = (repo.out / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "[1.2.4]: https://octo.ghe.com/o/r/compare/v1.2.3...v1.2.4\n" in changelog
    plan = sr.Plan.from_json((repo.out / "plan.json").read_text(encoding="utf-8"))
    assert plan.version == "1.2.4"


SHA = "a" * 40


def _plan(**changes: object) -> dict[str, object]:
    fields: dict[str, object] = {
        "pr": 7,
        "head_sha": SHA,
        "main_sha": "b" * 40,
        "head_ref": "dependabot/uv/foo-2",
        "action": "commit_release",
        "release": True,
        "version": "1.2.4",
        "reason": "ok",
    }
    fields.update(changes)
    return fields


@pytest.mark.unit
def test_plan_round_trips_through_json() -> None:
    plan = sr.Plan(**_plan())
    assert sr.Plan.from_json(plan.to_json()) == plan


@pytest.mark.unit
@pytest.mark.parametrize(
    "changes",
    [
        {"action": "explode"},
        {"version": "1.2"},
        {"version": "v1.2.3"},
        {"version": None},
        {"head_sha": "abc"},
        {"head_sha": "g" * 40},
        {"pr": 0},
        {"pr": "7"},
        {"pr": True},
        {"head_ref": "a b"},
        {"head_ref": "a/../b"},
        {"head_ref": ""},
        {"head_ref": "-x"},
        {"head_ref": "a:b"},
        {"head_ref": "a\nb"},
        {"head_ref": "a\x00b"},
        {"version": "\N{ARABIC-INDIC DIGIT ONE}.2.3"},
        {"main_sha": "abc"},
        {"main_sha": "B" * 40},
        {"main_sha": None},
        {"release": False},
        {"action": "merge", "release": False},
        {"action": "wait"},
        {"action": "merge_main"},
        {"action": "commit_release", "release": False, "version": None},
    ],
)
def test_plan_from_json_rejects_bad_fields(changes: dict[str, object]) -> None:
    with pytest.raises(ValueError, match=r"Bad|Unknown|needs a version"):
        sr.Plan.from_json(json.dumps(_plan(**changes)))


@pytest.mark.unit
def test_plan_from_json_allows_no_version_without_a_release() -> None:
    plan = sr.Plan.from_json(json.dumps(_plan(action="merge", release=False, version=None)))
    assert plan.version is None


@pytest.mark.unit
def test_plan_from_json_rejects_bad_json_shape() -> None:
    with pytest.raises(ValueError, match="JSON object"):
        sr.Plan.from_json("[1, 2]")


@pytest.mark.unit
def test_changed_requirements_pairs_by_normalized_name() -> None:
    old = """\
[project]
dependencies = ["Foo_Bar>=1", "same>=1", "gone>=1"]
[project.optional-dependencies]
x = ["extra-one>=1"]
"""
    new = """\
[project]
dependencies = ["foo-bar>=2", "same>=1", "fresh>=3"]
[project.optional-dependencies]
x = ["extra-one>=1"]
y = ["added>=1"]
"""
    assert sr.changed_requirements(old, new) == [
        ("", "Foo_Bar>=1", "foo-bar>=2"),
        ("", "", "fresh>=3"),
        ("", "gone>=1", ""),
        ("extra:y", "", "added>=1"),
    ]


@pytest.mark.integration
def test_prepare_records_both_commits_in_the_plan(repo: Repo) -> None:
    repo.update_head(req="foo>=2")
    plan = run(repo)
    assert plan.main_sha == repo.main_sha()
    assert plan.head_sha == repo.head()
    saved = sr.Plan.from_json((repo.out / "plan.json").read_text(encoding="utf-8"))
    assert saved == plan


@pytest.mark.integration
def test_prepare_refuses_when_main_is_not_at_the_selected_commit(repo: Repo) -> None:
    repo.update_head(req="foo>=2")
    with pytest.raises(ValueError, match="main checkout"):
        run(repo, main_sha="c" * 40)


@pytest.mark.integration
def test_prepare_refuses_when_the_checkout_is_not_at_the_head_sha(repo: Repo) -> None:
    repo.update_head(req="foo>=2")
    with pytest.raises(ValueError, match="pull request checkout"):
        run(repo, head_sha="c" * 40)


@pytest.mark.integration
@pytest.mark.parametrize("autorelease", [True, False])
def test_prepare_waits_when_the_head_carries_a_version_bump_without_a_release(
    repo: Repo, autorelease: bool
) -> None:
    repo.update_head()
    commit(repo.pr, "stray bump", pyproject_toml=PYPROJECT.replace("1.2.3", "1.2.4"))
    plan = run(repo, autorelease=autorelease)
    assert plan.action == "wait"
    assert "version bump" in plan.reason
    assert plan.release is False


@pytest.mark.integration
def test_last_tag_accepts_only_release_tags(repo: Repo) -> None:
    commit(repo.main, "more", README_md="x\n")
    sh(repo.main, "tag", "-a", "-m", "p", "v2-preview")
    assert sr._last_tag(repo.main, "HEAD") == "v1.2.3"
    commit(repo.main, "more again", README_md="y\n")
    sh(repo.main, "tag", "-a", "-m", "rc", "v1.2.4-rc1")
    assert sr._last_tag(repo.main, "HEAD") is None


@pytest.mark.integration
def test_prepare_lists_a_removed_package_as_removed(repo: Repo) -> None:
    lock = _lock()
    blocks = lock.split("[[package]]\n")
    without_foo = blocks[0] + "".join(
        "[[package]]\n" + b for b in blocks[1:] if not b.startswith('name = "foo"\n')
    )
    commit(
        repo.pr,
        "drop foo",
        uv_lock=without_foo,
        pyproject_toml=PYPROJECT.replace('"foo>=1"', '"bar>=1"'),
    )
    run(repo)
    changelog = (repo.out / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "- Removes foo 1.0.0 to fix GHSA-aaaa-bbbb-cccc.\n" in changelog


@pytest.mark.integration
def test_prepare_clears_files_left_in_the_out_dir(repo: Repo) -> None:
    repo.update_head(req="foo>=2")
    assert run(repo).action == "commit_release"
    repo.update_head(foo="2.0.1", req="foo>=1")
    plan = run(repo)
    assert plan.action == "merge"
    assert not (repo.out / "uv.lock").exists()
    assert not (repo.out / "CHANGELOG.md").exists()
    assert (repo.out / "plan.json").is_file()


@pytest.mark.integration
def test_prepare_container_merges_once_the_release_commit_is_in(repo: Repo) -> None:
    repo.update_head()
    assert run(repo, container=True).action == "commit_release"
    files = {
        name.replace(".", "_"): (repo.out / name).read_text(encoding="utf-8")
        for name in sr.RELEASE_FILES
    }
    commit(repo.pr, "Release v1.2.4 (#7)", **files)
    again = run(repo, container=True, today=date(2026, 12, 14))
    assert again.action == "merge"
    assert again.release is True
    assert again.version == "1.2.4"


@pytest.mark.integration
def test_prepare_raises_when_the_ancestor_check_fails(
    repo: Repo, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo.update_head(req="foo>=2")
    real = sr._git

    def fake(git_dir: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
        if "merge-base" in args:
            return subprocess.CompletedProcess(["git", *args], 128, "", "fatal")
        done: subprocess.CompletedProcess[str] = real(git_dir, *args, check=check)
        return done

    monkeypatch.setattr(sr, "_git", fake)
    with pytest.raises(subprocess.CalledProcessError):
        run(repo)


@pytest.mark.unit
@pytest.mark.parametrize("code", [0, 1])
def test_uv_audit_treats_exit_0_and_1_as_normal(
    code: int, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    seen: list[tuple[str, ...]] = []

    def fake(project_dir: Path, *args: str) -> subprocess.CompletedProcess[str]:
        seen.append(args)
        return subprocess.CompletedProcess(args, code, "{}", "")

    monkeypatch.setattr(sr, "_run_uv", fake)
    assert sr.uv_audit(tmp_path) == "{}"
    assert "--frozen" in seen[0]
    assert "--no-build" in seen[0]


@pytest.mark.unit
def test_uv_audit_raises_on_another_exit_code(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    def fake(project_dir: Path, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(args, 2, "", "boom")

    monkeypatch.setattr(sr, "_run_uv", fake)
    with pytest.raises(RuntimeError, match="boom"):
        sr.uv_audit(tmp_path)


@pytest.mark.unit
def test_image_export_does_not_build(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    seen: list[tuple[str, ...]] = []

    def fake(project_dir: Path, *args: str) -> subprocess.CompletedProcess[str]:
        seen.append(args)
        return subprocess.CompletedProcess(args, 0, "", "")

    monkeypatch.setattr(sr, "_run_uv", fake)
    sr._image_packages(tmp_path)
    assert "--no-build" in seen[0]


# --- publish, tag and merge back, against throwaway repos ---------------------------------------

REPO_NAME = "o/r"
APP = "my-app"
MAIN_SHA = "b" * 40
DEP_OID = "c" * 40
HEAD_SHA = "a" * 40
TAG_REF = f"GET /repos/{REPO_NAME}/git/ref/tags/v1.2.4"


class RecordingGh:
    """A stand-in for ``Gh`` that records what the script sends.

    A route is keyed by ``"METHOD path"``; a value that is a function is called with the body.
    """

    def __init__(self) -> None:
        self.host = "github.com"
        self.routes: dict[str, Any] = {}
        self.calls: list[str] = []
        self.bodies: list[tuple[str, str, Any]] = []
        self.graphql_calls: list[dict[str, Any]] = []
        self.lists: dict[str, list[Any]] = {}
        self.commit_oid = DEP_OID
        self.pr_base = "develop"
        self.after_checks: Callable[[], None] | None = None

    def api(self, method: str, path: str, body: Any = None) -> Any:
        self.calls.append(f"{method} {path}")
        self.bodies.append((method, path, body))
        reply = self.routes[f"{method} {path}"]
        if isinstance(reply, Exception):
            raise reply
        return reply(body) if callable(reply) else reply

    def body_of(self, method: str, path: str) -> Any:
        return [body for m, p, body in self.bodies if (m, p) == (method, path)][-1]

    def api_list(self, path: str, key: str | None = None) -> list[Any]:
        self.calls.append(f"LIST {path}")
        if "/check-runs" in path:
            if self.after_checks is not None:
                self.after_checks()
            run = {"name": "CI summary", "status": "completed", "conclusion": "success"}
            return [{**run, "app": {"slug": "github-actions"}}]
        if path.endswith("/pulls/7/commits"):
            return [{"sha": self.commit_oid, "author": {"login": "dependabot[bot]"}}]
        return list(self.lists.get(path, []))

    def graphql(self, query: str, variables: Any) -> Any:
        self.calls.append("GRAPHQL")
        if "createCommitOnBranch" in query:
            self.graphql_calls.append(dict(variables))
            return {"data": {"createCommitOnBranch": {"commit": {"oid": "9" * 40}}}}
        commit = {
            "commit": {
                "oid": self.commit_oid,
                "signature": {"isValid": True, "wasSignedByGitHub": True},
            }
        }
        commits = {
            "totalCount": 1,
            "pageInfo": {"hasNextPage": False, "endCursor": None},
            "nodes": [commit],
        }
        return {"data": {"repository": {"pullRequest": {"commits": commits}}}}


def release_world(root: Path, *, build: str) -> tuple[Path, Path, str]:
    """Make a pull request checkout with a build script, and a plan directory.

    ``main`` holds the base commit, and the branch has one Dependabot-like commit on it.

    Returns:
        The checkout, the plan directory and the checkout's head commit.
    """
    pr_dir, plan_dir = root / "pr", root / "plan"
    pr_dir.mkdir()
    plan_dir.mkdir()
    sh(pr_dir, "init", "-q", "-b", "main")
    script = pr_dir / "scripts" / "release" / "build.py"
    script.parent.mkdir(parents=True)
    script.write_text(build, encoding="utf-8")
    workflow = pr_dir / ".github" / "wf.yml"
    workflow.parent.mkdir()
    workflow.write_text("on: push\n", encoding="utf-8")
    base = commit(
        pr_dir,
        "base",
        pyproject_toml=PYPROJECT,
        uv_lock=_lock(),
        CHANGELOG_md=CHANGELOG,
        old_txt="old\n",
        dist_txt="stale\n",
    )
    sh(pr_dir, "switch", "-q", "-c", "dependabot/uv/foo")
    head = commit(pr_dir, "bump", uv_lock=_lock(foo="2.0.1"))
    new_files = {
        "pyproject.toml": PYPROJECT.replace("1.2.3", "1.2.4"),
        "uv.lock": _lock(foo="2.0.1", version="1.2.4"),
        "CHANGELOG.md": CHANGELOG.replace("## [Unreleased]", "## [Unreleased]\n\n## [1.2.4] - x"),
    }
    for name, text in new_files.items():
        (plan_dir / name).write_text(text, encoding="utf-8", newline="\n")
    plan = sr.Plan(
        pr=7,
        head_sha=head,
        main_sha=base,
        head_ref="dependabot/uv/foo",
        action="commit_release",
        release=True,
        version="1.2.4",
        reason="r",
    )
    (plan_dir / "plan.json").write_text(plan.to_json(), encoding="utf-8")
    return pr_dir, plan_dir, head


def serve_release(gh: RecordingGh, head: str, pr_dir: Path | None = None) -> None:
    """Teach the fake a pull request at ``head`` whose main is the checkout's base commit."""
    gh.commit_oid = head
    base = sh(pr_dir, "rev-parse", "main").strip() if pr_dir else MAIN_SHA
    gh.routes[f"GET /repos/{REPO_NAME}/pulls/7"] = {
        "state": "open",
        "user": {"login": "dependabot[bot]"},
        "base": {"ref": "main"},
        "head": {"sha": head, "ref": "dependabot/uv/foo", "repo": {"full_name": REPO_NAME}},
    }
    gh.routes[f"GET /repos/{REPO_NAME}/git/ref/heads/main"] = {"object": {"sha": base}}
    gh.routes[f"GET /repos/{REPO_NAME}/commits/{head}"] = {"files": [{"filename": "uv.lock"}]}


def run_publish(gh: RecordingGh, pr_dir: Path, plan_dir: Path) -> None:
    plan = sr.Plan.from_json((plan_dir / "plan.json").read_text(encoding="utf-8"))
    sr.publish(gh, REPO_NAME, plan, plan_dir, pr_dir, APP)


@pytest.mark.integration
def test_publish_commit_release_sends_one_commit_with_build_output(tmp_path: Path) -> None:
    # A tracked file the build changes goes in; a file it leaves behind does not.
    build = (
        "import pathlib\n"
        "pathlib.Path('dist.txt').write_bytes(b'built\\n')\n"
        "pathlib.Path('build.log').write_text('scratch\\n')\n"
    )
    pr_dir, plan_dir, head = release_world(tmp_path, build=build)
    gh = RecordingGh()
    serve_release(gh, head, pr_dir)
    run_publish(gh, pr_dir, plan_dir)
    (sent,) = gh.graphql_calls
    given = sent["input"]
    assert given["expectedHeadOid"] == head
    assert given["message"]["headline"] == "Release v1.2.4 (#7)"
    assert given["branch"] == {
        "repositoryNameWithOwner": REPO_NAME,
        "branchName": "dependabot/uv/foo",
    }
    additions = {item["path"]: item["contents"] for item in given["fileChanges"]["additions"]}
    assert set(additions) == {"pyproject.toml", "uv.lock", "CHANGELOG.md", "dist.txt"}
    assert base64.b64decode(additions["dist.txt"]) == b"built\n"
    assert base64.b64decode(additions["uv.lock"]) == (plan_dir / "uv.lock").read_bytes()
    assert not given["fileChanges"].get("deletions")
    assert not any(call.startswith(("PUT", "POST")) for call in gh.calls)


@pytest.mark.integration
def test_publish_commit_release_refuses_build_changes_under_github(tmp_path: Path) -> None:
    build = "import pathlib\npathlib.Path('.github/wf.yml').write_text('on: pull_request\\n')\n"
    pr_dir, plan_dir, head = release_world(tmp_path, build=build)
    gh = RecordingGh()
    serve_release(gh, head, pr_dir)
    with pytest.raises(sr.ReleaseError, match=r"\.github"):
        run_publish(gh, pr_dir, plan_dir)
    assert gh.graphql_calls == []


@pytest.mark.integration
def test_publish_refuses_a_plan_for_another_head(tmp_path: Path) -> None:
    pr_dir, plan_dir, _head = release_world(tmp_path, build="")
    gh = RecordingGh()
    serve_release(gh, "e" * 40, pr_dir)
    with pytest.raises(sr.ReleaseError, match="head"):
        run_publish(gh, pr_dir, plan_dir)
    assert gh.graphql_calls == []


@pytest.mark.integration
def test_publish_commit_release_refuses_when_main_moved(tmp_path: Path) -> None:
    pr_dir, plan_dir, head = release_world(tmp_path, build="")
    gh = RecordingGh()
    serve_release(gh, head, pr_dir)
    gh.routes[f"GET /repos/{REPO_NAME}/git/ref/heads/main"] = {"object": {"sha": "f" * 40}}
    with pytest.raises(sr.ReleaseError, match="main moved"):
        run_publish(gh, pr_dir, plan_dir)
    assert gh.graphql_calls == []


@pytest.mark.integration
def test_publish_commit_release_refuses_a_symlinked_plan_file(tmp_path: Path) -> None:
    pr_dir, plan_dir, head = release_world(tmp_path, build="")
    target = tmp_path / "elsewhere.txt"
    target.write_text("x", encoding="utf-8")
    (plan_dir / "uv.lock").unlink()
    try:
        (plan_dir / "uv.lock").symlink_to(target)
    except OSError:
        pytest.skip("symlinks are not available here")
    gh = RecordingGh()
    serve_release(gh, head, pr_dir)
    with pytest.raises(sr.ReleaseError, match=r"uv\.lock"):
        run_publish(gh, pr_dir, plan_dir)
    assert gh.graphql_calls == []


@pytest.mark.integration
def test_tag_release_creates_an_annotated_tag_then_runs_post_tag(tmp_path: Path) -> None:
    script = tmp_path / "scripts" / "release" / "post_tag.py"
    script.parent.mkdir(parents=True)
    script.write_text(
        "import pathlib, sys\npathlib.Path('post_tag.ran').write_text(sys.argv[2])\n",
        encoding="utf-8",
    )
    sha, tag_sha = "d" * 40, "e" * 40
    gh = RecordingGh()
    gh.routes[TAG_REF] = sr.GhError("Not Found (HTTP 404)", 404)
    gh.routes[f"POST /repos/{REPO_NAME}/git/tags"] = {"sha": tag_sha}

    def made(body: Any) -> dict[str, str]:
        assert not (tmp_path / "post_tag.ran").exists()
        return {}

    gh.routes[f"POST /repos/{REPO_NAME}/git/refs"] = made
    sr.tag_release(gh, REPO_NAME, tmp_path, "1.2.4", sha)
    assert gh.body_of("POST", f"/repos/{REPO_NAME}/git/tags") == {
        "tag": "v1.2.4",
        "message": "Release 1.2.4",
        "object": sha,
        "type": "commit",
    }
    assert gh.body_of("POST", f"/repos/{REPO_NAME}/git/refs") == {
        "ref": "refs/tags/v1.2.4",
        "sha": tag_sha,
    }
    assert (tmp_path / "post_tag.ran").read_text(encoding="utf-8") == "1.2.4"


@pytest.mark.integration
@pytest.mark.parametrize("annotated", [True, False])
def test_tag_release_is_done_when_the_tag_names_the_commit(tmp_path: Path, annotated: bool) -> None:
    script = tmp_path / "scripts" / "release" / "post_tag.py"
    script.parent.mkdir(parents=True)
    script.write_text("import pathlib\npathlib.Path('post_tag.ran').write_text('x')\n")
    sha, tag_sha = "d" * 40, "e" * 40
    gh = RecordingGh()
    if annotated:
        gh.routes[TAG_REF] = {"object": {"type": "tag", "sha": tag_sha}}
        gh.routes[f"GET /repos/{REPO_NAME}/git/tags/{tag_sha}"] = {
            "object": {"type": "commit", "sha": sha}
        }
    else:
        gh.routes[TAG_REF] = {"object": {"type": "commit", "sha": sha}}
    sr.tag_release(gh, REPO_NAME, tmp_path, "1.2.4", sha)
    assert not any(call.startswith("POST") for call in gh.calls)
    assert not (tmp_path / "post_tag.ran").exists()


@pytest.mark.integration
def test_tag_release_refuses_a_tag_on_another_commit(tmp_path: Path) -> None:
    gh = RecordingGh()
    gh.routes[TAG_REF] = {"object": {"type": "commit", "sha": "f" * 40}}
    with pytest.raises(sr.ReleaseError, match="another commit"):
        sr.tag_release(gh, REPO_NAME, tmp_path, "1.2.4", "d" * 40)
    assert not any(call.startswith("POST") for call in gh.calls)


@pytest.mark.integration
@pytest.mark.parametrize("version", ["1.2", "v1.2.4", "1.2.4; rm"])
def test_tag_release_refuses_a_bad_version(tmp_path: Path, version: str) -> None:
    with pytest.raises(sr.ReleaseError, match="version"):
        sr.tag_release(RecordingGh(), REPO_NAME, tmp_path, version, "d" * 40)


# --- the command line, run from a workspace with relative directories, as the workflow does ---


@pytest.mark.integration
def test_publish_command_runs_the_build_script_from_relative_directories(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    build = "import pathlib\npathlib.Path('dist.txt').write_bytes(b'built\\n')\n"
    pr_dir, _plan_dir, head = release_world(tmp_path, build=build)
    gh = RecordingGh()
    serve_release(gh, head, pr_dir)
    monkeypatch.setattr(sr, "find_gh", lambda: gh)
    monkeypatch.chdir(tmp_path)
    argv = ["publish", "--repo", REPO_NAME, "--plan-dir", "plan", "--pr-dir", "pr"]
    assert sr.main([*argv, "--app-slug", APP]) == 0
    (sent,) = gh.graphql_calls
    paths = {item["path"] for item in sent["input"]["fileChanges"]["additions"]}
    assert "dist.txt" in paths


@pytest.mark.integration
def test_tag_command_runs_post_tag_from_a_relative_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    main_dir = tmp_path / "main"
    script = main_dir / "scripts" / "release" / "post_tag.py"
    script.parent.mkdir(parents=True)
    script.write_text("import pathlib\npathlib.Path('post_tag.ran').write_text('ok')\n")
    gh = RecordingGh()
    gh.routes[TAG_REF] = sr.GhError("Not Found (HTTP 404)", 404)
    gh.routes[f"POST /repos/{REPO_NAME}/git/tags"] = {"sha": "e" * 40}
    gh.routes[f"POST /repos/{REPO_NAME}/git/refs"] = {}
    monkeypatch.setattr(sr, "find_gh", lambda: gh)
    monkeypatch.chdir(tmp_path)
    argv = ["tag", "--repo", REPO_NAME, "--main-dir", "main", "--version", "1.2.4"]
    assert sr.main([*argv, "--sha", "d" * 40]) == 0
    assert (main_dir / "post_tag.ran").read_text(encoding="utf-8") == "ok"


@pytest.mark.integration
def test_prepare_command_reads_relative_directories(
    repo: Repo, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    repo.update_head(req="foo>=2")
    monkeypatch.setenv("GITHUB_OUTPUT", str(tmp_path / "github_output"))
    monkeypatch.setattr(sr, "uv_audit", fake_audit)
    monkeypatch.chdir(tmp_path)
    code = sr.main(
        [
            "prepare",
            "--main-dir", "main",
            "--pr-dir", "pr",
            "--out-dir", "out",
            "--pr", "7",
            "--head-sha", repo.head(),
            "--main-sha", repo.main_sha(),
            "--head-ref", "dependabot/uv/foo-2",
            "--main-clean", "true",
            "--autorelease", "true",
            "--container", "false",
            "--repo", "o/r",
        ]
    )  # fmt: skip
    assert code == 0
    assert sr.Plan.from_json((repo.out / "plan.json").read_text(encoding="utf-8")).version


@pytest.mark.unit
def test_command_line_directories_are_absolute(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    args = sr._parser().parse_args(
        ["merge-back", "--repo", REPO_NAME, "--work-dir", "work", "--main-sha", "b" * 40,
         "--app-slug", APP]
    )  # fmt: skip
    assert args.work_dir == (tmp_path / "work").resolve()


# --- merge back ---


class World:
    """A bare ``origin`` with ``main`` and ``develop``, and a clone of it."""

    def __init__(self, root: Path) -> None:
        self.origin = root / "origin.git"
        self.seed = root / "seed"
        self.work = root / "work"
        self.origin.mkdir()
        sh(self.origin, "init", "-q", "--bare", "-b", "main")
        self.seed.mkdir()
        sh(self.seed, "init", "-q", "-b", "main")
        sh(self.seed, "remote", "add", "origin", str(self.origin))
        commit(self.seed, "first", CHANGELOG_md=CHANGELOG, a_txt="one\n")
        sh(self.seed, "push", "-q", "origin", "main")

    def add_develop(self, **files: str) -> None:
        sh(self.seed, "switch", "-q", "-c", "develop")
        commit(self.seed, "develop work", **files)
        sh(self.seed, "push", "-q", "origin", "develop")
        sh(self.seed, "switch", "-q", "main")

    def release_main(self, **files: str) -> str:
        update = sr.PackageChange("foo", "1.0.0", "2.0.1")
        section = sr.release_section("1.2.4", date(2026, 12, 12), [update], [])
        changelog = sr.add_release(CHANGELOG, section, "1.2.4", "1.2.3", REPO_NAME, "github.com")
        commit(self.seed, "Release v1.2.4", CHANGELOG_md=changelog, **files)
        sh(self.seed, "push", "-q", "origin", "main")
        return sh(self.seed, "rev-parse", "HEAD").strip()

    def push_foreign(self, branch: str) -> str:
        """Push a branch of that name that holds a commit nobody here checked."""
        sh(self.seed, "switch", "-q", "-c", "foreign", "develop")
        foreign = commit(self.seed, "evil", evil_txt="x\n")
        sh(self.seed, "push", "-q", "origin", f"foreign:refs/heads/{branch}")
        sh(self.seed, "switch", "-q", "main")
        return foreign

    def clone(self) -> Path:
        sh(self.origin.parent, "clone", "-q", str(self.origin), str(self.work))
        return self.work


def serve_merge_back(gh: RecordingGh, branch: str, origin: Path | None = None) -> None:
    """Teach the fake the merge-back calls; pull request 12 is read from ``origin``'s branch."""

    def pull_request(body: Any) -> dict[str, Any]:
        assert origin is not None
        head = {"sha": sh(origin, "rev-parse", branch).strip(), "ref": branch}
        head["repo"] = {"full_name": REPO_NAME}  # type: ignore[assignment]
        return {"state": "open", "base": {"ref": gh.pr_base}, "head": head}

    gh.routes[f"GET /repos/{REPO_NAME}/pulls/12"] = pull_request
    gh.routes[f"GET /users/{APP}%5Bbot%5D"] = {"id": 42}
    gh.routes[f"POST /repos/{REPO_NAME}/pulls"] = {"number": 12}
    gh.routes[f"PUT /repos/{REPO_NAME}/pulls/12/merge"] = {"merged": True}
    gh.routes[f"DELETE /repos/{REPO_NAME}/git/refs/heads/{branch}"] = None


def open_prs_path(branch: str) -> str:
    return f"/repos/{REPO_NAME}/pulls?base=develop&state=open&head=o:{branch}"


@pytest.mark.integration
def test_merge_back_without_develop_is_a_notice(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    world = World(tmp_path)
    main_sha = world.release_main()
    work = world.clone()
    sr.merge_back(RecordingGh(), REPO_NAME, work, main_sha, APP)
    assert "no develop branch" in capsys.readouterr().out


@pytest.mark.integration
def test_merge_back_resolves_a_changelog_only_conflict(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    world = World(tmp_path)
    world.add_develop(
        CHANGELOG_md=CHANGELOG.replace("## [Unreleased]\n", "## [Unreleased]\n\n- Mine.\n")
    )
    main_sha = world.release_main()
    work = world.clone()
    branch = f"security-merge-back/{main_sha[:12]}"
    gh = RecordingGh()
    serve_merge_back(gh, branch, world.origin)
    for name in (
        "GIT_AUTHOR_NAME",
        "GIT_AUTHOR_EMAIL",
        "GIT_COMMITTER_NAME",
        "GIT_COMMITTER_EMAIL",
    ):
        monkeypatch.delenv(name)
    sr.merge_back(gh, REPO_NAME, work, main_sha, APP)
    # The branch was deleted through the API, so read what was pushed from the call record.
    pushed = gh.body_of("PUT", f"/repos/{REPO_NAME}/pulls/12/merge")["sha"]
    parents = sh(world.origin, "rev-list", "--parents", "-n", "1", pushed).split()
    assert parents[1:] == [sh(world.origin, "rev-parse", "develop").strip(), main_sha]
    changelog = sh(world.origin, "show", f"{pushed}:CHANGELOG.md")
    assert "- Mine." in changelog
    assert changelog.index("- Mine.") < changelog.index("## [1.2.4]")
    assert "<<<<<<<" not in changelog
    assert sh(world.origin, "log", "-1", "--format=%an <%ae>", pushed).strip() == (
        f"{APP}[bot] <42+{APP}[bot]@users.noreply.github.com>"
    )
    assert (
        subprocess.run(  # noqa: S603
            [GIT, "-C", str(work), "config", "--get", "user.name"], capture_output=True, check=False
        ).returncode
        != 0
    )


@pytest.mark.integration
def test_merge_back_opens_waits_and_merges_with_a_merge_commit(tmp_path: Path) -> None:
    world = World(tmp_path)
    world.add_develop(a_txt="one\ntwo\n")
    main_sha = world.release_main()
    work = world.clone()
    branch = f"security-merge-back/{main_sha[:12]}"
    gh = RecordingGh()
    serve_merge_back(gh, branch, world.origin)
    sr.merge_back(gh, REPO_NAME, work, main_sha, APP)
    opened = gh.body_of("POST", f"/repos/{REPO_NAME}/pulls")
    assert (opened["head"], opened["base"]) == (branch, "develop")
    merge = gh.body_of("PUT", f"/repos/{REPO_NAME}/pulls/12/merge")
    assert merge["merge_method"] == "merge"
    assert len(merge["sha"]) == 40
    runs = next(c for c in gh.calls if "/check-runs" in c)
    assert merge["sha"] in runs
    assert gh.calls[-1] == f"DELETE /repos/{REPO_NAME}/git/refs/heads/{branch}"


@pytest.mark.integration
def test_merge_back_other_conflict_raises_and_pushes_nothing(tmp_path: Path) -> None:
    world = World(tmp_path)
    world.add_develop(a_txt="develop\n")
    main_sha = world.release_main(a_txt="main\n")
    work = world.clone()
    gh = RecordingGh()
    serve_merge_back(gh, "x")
    with pytest.raises(sr.ReleaseError, match=r"a\.txt"):
        sr.merge_back(gh, REPO_NAME, work, main_sha, APP)
    heads = sh(world.origin, "for-each-ref", "--format=%(refname:short)", "refs/heads")
    assert heads.split() == ["develop", "main"]
    assert sh(work, "status", "--porcelain") == ""
    assert not any(call.startswith(("POST", "PUT")) for call in gh.calls)


@pytest.mark.integration
def test_merge_back_does_nothing_when_develop_has_main(tmp_path: Path) -> None:
    world = World(tmp_path)
    main_sha = world.release_main()
    sh(world.seed, "push", "-q", "origin", "main:develop")
    work = world.clone()
    gh = RecordingGh()
    sr.merge_back(gh, REPO_NAME, work, main_sha, APP)
    assert gh.calls == []


def _is_ancestor(git_dir: Path, older: str, newer: str) -> bool:
    proc = subprocess.run(  # noqa: S603  (fixed argv list, no shell)
        [GIT, "-C", str(git_dir), "merge-base", "--is-ancestor", older, newer],
        capture_output=True,
        check=False,
    )
    return proc.returncode == 0


@pytest.mark.integration
def test_merge_back_never_merges_the_head_of_an_open_pull_request_it_did_not_build(
    tmp_path: Path,
) -> None:
    world = World(tmp_path)
    world.add_develop(a_txt="one\ntwo\n")
    main_sha = world.release_main()
    branch = f"security-merge-back/{main_sha[:12]}"
    foreign = world.push_foreign(branch)
    work = world.clone()
    gh = RecordingGh()
    serve_merge_back(gh, branch, world.origin)
    head = {"sha": foreign, "ref": branch, "repo": {"full_name": "o/r"}}
    open_pr = {"number": 12, "base": {"ref": "develop"}, "head": head}
    gh.lists[open_prs_path(branch)] = [open_pr]
    sr.merge_back(gh, REPO_NAME, work, main_sha, APP)
    built = sh(world.origin, "rev-parse", branch).strip()
    merge = gh.body_of("PUT", f"/repos/{REPO_NAME}/pulls/12/merge")
    assert merge["sha"] == built != foreign
    assert not _is_ancestor(world.origin, foreign, built)
    assert _is_ancestor(world.origin, main_sha, built)
    assert f"POST /repos/{REPO_NAME}/pulls" not in gh.calls
    assert not any(foreign in call for call in gh.calls)


@pytest.mark.integration
def test_merge_back_replaces_an_existing_branch_it_did_not_build(tmp_path: Path) -> None:
    world = World(tmp_path)
    world.add_develop(a_txt="one\ntwo\n")
    main_sha = world.release_main()
    branch = f"security-merge-back/{main_sha[:12]}"
    foreign = world.push_foreign(branch)
    work = world.clone()
    gh = RecordingGh()
    serve_merge_back(gh, branch, world.origin)
    sr.merge_back(gh, REPO_NAME, work, main_sha, APP)
    built = sh(world.origin, "rev-parse", branch).strip()
    merge = gh.body_of("PUT", f"/repos/{REPO_NAME}/pulls/12/merge")
    assert merge["sha"] == built != foreign
    assert not _is_ancestor(world.origin, foreign, built)
    assert f"POST /repos/{REPO_NAME}/pulls" in gh.calls
    assert not any(foreign in call for call in gh.calls)


@pytest.mark.integration
def test_merge_back_ignores_an_open_pull_request_from_a_fork(tmp_path: Path) -> None:
    world = World(tmp_path)
    world.add_develop(a_txt="one\ntwo\n")
    main_sha = world.release_main()
    branch = f"security-merge-back/{main_sha[:12]}"
    work = world.clone()
    gh = RecordingGh()
    serve_merge_back(gh, branch, world.origin)
    fork_pr = {"number": 99, "head": {"sha": "e" * 40, "ref": branch, "repo": {"full_name": "x/r"}}}
    gh.lists[open_prs_path(branch)] = [fork_pr]
    sr.merge_back(gh, REPO_NAME, work, main_sha, APP)
    assert f"POST /repos/{REPO_NAME}/pulls" in gh.calls
    assert f"PUT /repos/{REPO_NAME}/pulls/99/merge" not in gh.calls


@pytest.mark.integration
@pytest.mark.parametrize("status", [404, 422])
def test_merge_back_accepts_a_branch_that_github_already_deleted(
    tmp_path: Path, status: int
) -> None:
    world = World(tmp_path)
    world.add_develop(a_txt="one\ntwo\n")
    main_sha = world.release_main()
    branch = f"security-merge-back/{main_sha[:12]}"
    work = world.clone()
    gh = RecordingGh()
    serve_merge_back(gh, branch, world.origin)
    gh.routes[f"DELETE /repos/{REPO_NAME}/git/refs/heads/{branch}"] = sr.GhError("gone", status)
    sr.merge_back(gh, REPO_NAME, work, main_sha, APP)


@pytest.mark.integration
def test_merge_back_raises_on_another_delete_failure(tmp_path: Path) -> None:
    world = World(tmp_path)
    world.add_develop(a_txt="one\ntwo\n")
    main_sha = world.release_main()
    branch = f"security-merge-back/{main_sha[:12]}"
    work = world.clone()
    gh = RecordingGh()
    serve_merge_back(gh, branch, world.origin)
    gh.routes[f"DELETE /repos/{REPO_NAME}/git/refs/heads/{branch}"] = sr.GhError("boom", 500)
    with pytest.raises(sr.GhError):
        sr.merge_back(gh, REPO_NAME, work, main_sha, APP)


# --- publish: what the checkout must hold ---


@pytest.mark.integration
def test_range_oids_lists_the_commits_the_plan_covers(tmp_path: Path) -> None:
    pr_dir, plan_dir, head = release_world(tmp_path, build="")
    plan = sr.Plan.from_json((plan_dir / "plan.json").read_text(encoding="utf-8"))
    assert sr._range_oids(pr_dir, plan.main_sha, head) == {head}
    with pytest.raises(sr.ReleaseError):
        sr._range_oids(pr_dir, "f" * 40, head)


@pytest.mark.integration
def test_publish_refuses_a_checkout_that_is_not_at_the_plan_head(tmp_path: Path) -> None:
    build = "import pathlib\npathlib.Path('ran.txt').write_text('x')\n"
    pr_dir, plan_dir, head = release_world(tmp_path, build=build)
    commit(pr_dir, "later", later_txt="x\n")
    gh = RecordingGh()
    serve_release(gh, head, pr_dir)
    with pytest.raises(sr.ReleaseError, match="checkout"):
        run_publish(gh, pr_dir, plan_dir)
    assert not (pr_dir / "ran.txt").exists()
    assert gh.graphql_calls == []


@pytest.mark.integration
def test_publish_refuses_a_release_file_that_is_a_symlink_in_the_checkout(tmp_path: Path) -> None:
    pr_dir, plan_dir, _head = release_world(tmp_path, build="")
    target = tmp_path / "outside.txt"
    target.write_text("keep", encoding="utf-8")
    (pr_dir / "uv.lock").unlink()
    try:
        (pr_dir / "uv.lock").symlink_to(target)
    except OSError:
        pytest.skip("symlinks are not available here")
    sh(pr_dir, "add", "-A")
    sh(pr_dir, "commit", "-q", "--amend", "--no-edit")
    new_head = sh(pr_dir, "rev-parse", "HEAD").strip()
    plan = sr.Plan.from_json((plan_dir / "plan.json").read_text(encoding="utf-8"))
    (plan_dir / "plan.json").write_text(
        dataclasses.replace(plan, head_sha=new_head).to_json(), encoding="utf-8"
    )
    gh = RecordingGh()
    serve_release(gh, new_head, pr_dir)
    with pytest.raises(sr.ReleaseError, match=r"uv\.lock"):
        run_publish(gh, pr_dir, plan_dir)
    assert target.read_text(encoding="utf-8") == "keep"


@pytest.mark.integration
def test_publish_commit_release_sends_a_deletion_the_build_made(tmp_path: Path) -> None:
    build = "import os\nos.remove('old.txt')\n"
    pr_dir, plan_dir, head = release_world(tmp_path, build=build)
    gh = RecordingGh()
    serve_release(gh, head, pr_dir)
    run_publish(gh, pr_dir, plan_dir)
    (sent,) = gh.graphql_calls
    assert sent["input"]["fileChanges"]["deletions"] == [{"path": "old.txt"}]


@pytest.mark.integration
def test_publish_commit_release_refuses_a_deletion_under_github(tmp_path: Path) -> None:
    build = "import os\nos.remove('.github/wf.yml')\n"
    pr_dir, plan_dir, head = release_world(tmp_path, build=build)
    gh = RecordingGh()
    serve_release(gh, head, pr_dir)
    with pytest.raises(sr.ReleaseError, match=r"\.github"):
        run_publish(gh, pr_dir, plan_dir)
    assert gh.graphql_calls == []


@pytest.mark.integration
def test_merge_back_does_not_reuse_a_pull_request_whose_base_is_not_develop(
    tmp_path: Path,
) -> None:
    world = World(tmp_path)
    world.add_develop(a_txt="one\ntwo\n")
    main_sha = world.release_main()
    branch = f"security-merge-back/{main_sha[:12]}"
    work = world.clone()
    gh = RecordingGh()
    serve_merge_back(gh, branch, world.origin)
    head = {"sha": "e" * 40, "ref": branch, "repo": {"full_name": REPO_NAME}}
    gh.lists[open_prs_path(branch)] = [{"number": 99, "base": {"ref": "main"}, "head": head}]
    sr.merge_back(gh, REPO_NAME, work, main_sha, APP)
    assert f"POST /repos/{REPO_NAME}/pulls" in gh.calls
    assert f"PUT /repos/{REPO_NAME}/pulls/99/merge" not in gh.calls


@pytest.mark.integration
def test_merge_back_does_not_merge_when_the_base_changes_during_the_wait(tmp_path: Path) -> None:
    world = World(tmp_path)
    world.add_develop(a_txt="one\ntwo\n")
    main_sha = world.release_main()
    branch = f"security-merge-back/{main_sha[:12]}"
    work = world.clone()
    gh = RecordingGh()
    serve_merge_back(gh, branch, world.origin)

    def switch_base() -> None:
        gh.pr_base = "main"

    gh.after_checks = switch_base
    with pytest.raises(sr.ReleaseError, match="12"):
        sr.merge_back(gh, REPO_NAME, work, main_sha, APP)
    assert f"PUT /repos/{REPO_NAME}/pulls/12/merge" not in gh.calls
    assert not any(call.startswith("DELETE") for call in gh.calls)


@pytest.mark.integration
def test_merge_back_refuses_to_overwrite_a_branch_that_moved_after_the_fetch(
    tmp_path: Path,
) -> None:
    world = World(tmp_path)
    world.add_develop(a_txt="one\ntwo\n")
    main_sha = world.release_main()
    branch = f"security-merge-back/{main_sha[:12]}"
    world.push_foreign(branch)
    work = world.clone()
    sh(world.seed, "switch", "-q", "foreign")
    moved = commit(world.seed, "pushed after the fetch", late_txt="x\n")
    sh(world.seed, "push", "-q", "origin", f"foreign:refs/heads/{branch}")
    sh(world.seed, "switch", "-q", "main")
    gh = RecordingGh()
    serve_merge_back(gh, branch, world.origin)
    with pytest.raises(sr.ReleaseError, match="push"):
        sr.merge_back(gh, REPO_NAME, work, main_sha, APP)
    assert sh(world.origin, "rev-parse", branch).strip() == moved
    assert not any(call.startswith(("POST", "PUT")) for call in gh.calls)


@pytest.mark.integration
@pytest.mark.parametrize("field", ["base", "head"])
def test_publish_commit_release_looks_at_the_pull_request_again_before_it_commits(
    tmp_path: Path, field: str
) -> None:
    pr_dir, plan_dir, head = release_world(tmp_path, build="")
    gh = RecordingGh()
    serve_release(gh, head, pr_dir)
    first = gh.routes[f"GET /repos/{REPO_NAME}/pulls/7"]
    looks: list[int] = []

    def changing(body: Any) -> dict[str, Any]:
        looks.append(1)
        if len(looks) < 2:
            return dict(first)
        if field == "base":
            return {**first, "base": {"ref": "develop"}}
        return {**first, "head": {**first["head"], "sha": "e" * 40}}

    gh.routes[f"GET /repos/{REPO_NAME}/pulls/7"] = changing
    with pytest.raises(sr.HeadMoved if field == "head" else sr.ReleaseError):
        run_publish(gh, pr_dir, plan_dir)
    assert gh.graphql_calls == []
    # The start, the look before the commit, and the look that tells a moved head.
    assert len(looks) == 3


# --- two release pull requests: the first merges, the second is undone and released again ---

TWO_PYPROJECT = PYPROJECT.replace(
    "[dependency-groups]",
    '[project.optional-dependencies]\ncli = ["bar>=1"]\n\n[dependency-groups]',
)


def _two_lock(foo: str = "1.0.0", bar: str = "1.0.0", version: str = "1.2.3") -> str:
    bar_block = (
        f'[[package]]\nname = "bar"\nversion = "{bar}"\n'
        'source = { registry = "https://pypi.org/simple" }\n\n'
    )
    return _lock(foo=foo, version=version).replace("[[package]]", bar_block + "[[package]]", 1)


TWO_BRANCHES = {7: "dependabot/uv/foo-2", 8: "dependabot/uv/bar-2"}


class TwoPulls:
    """``main`` at v1.2.3 and two Dependabot branches, each in its own worktree.

    Pull request 7 updates ``foo`` and pull request 8 updates ``bar``; both
    change a ``[project]`` requirement, so both need a release.
    """

    def __init__(self, root: Path) -> None:
        self.root = root
        self.main = root / "main"
        self.main.mkdir()
        sh(self.main, "init", "-q", "-b", "main")
        commit(
            self.main,
            "first",
            pyproject_toml=TWO_PYPROJECT,
            uv_lock=_two_lock(),
            CHANGELOG_md=CHANGELOG,
        )
        sh(self.main, "tag", "-a", "-m", "v1.2.3", "v1.2.3")
        self.dirs = {number: root / f"pr{number}" for number in TWO_BRANCHES}
        for number, branch in TWO_BRANCHES.items():
            sh(self.main, "worktree", "add", "-q", "-b", branch, str(self.dirs[number]), "main")
        commit(
            self.dirs[7],
            "Bump foo",
            pyproject_toml=TWO_PYPROJECT.replace("foo>=1", "foo>=2"),
            uv_lock=_two_lock(foo="2.0.1"),
        )
        commit(
            self.dirs[8],
            "Bump bar",
            pyproject_toml=TWO_PYPROJECT.replace("bar>=1", "bar>=2"),
            uv_lock=_two_lock(bar="2.0.1"),
        )

    def head(self, number: int) -> str:
        return sh(self.dirs[number], "rev-parse", "HEAD").strip()

    def prepare(self, number: int) -> Any:
        """Run prepare for a pull request against main's current commit."""
        return sr.prepare(
            self.main,
            self.dirs[number],
            self.root / "out",
            pr=number,
            head_sha=self.head(number),
            main_sha=sh(self.main, "rev-parse", "HEAD").strip(),
            head_ref=TWO_BRANCHES[number],
            main_clean=True,
            autorelease=True,
            container=False,
            repo=REPO_NAME,
            host="github.com",
            today=date(2026, 12, 12),
            run_audit=fake_audit,
        )

    def commit_release(self, number: int, version: str) -> None:
        """Commit prepare's release files on the branch, as the App's release commit."""
        files = {
            name.replace(".", "_"): (self.root / "out" / name).read_text(encoding="utf-8")
            for name in sr.RELEASE_FILES
        }
        commit(self.dirs[number], f"Release v{version} (#{number})", **files)

    def squash_into_main(self, number: int, version: str) -> None:
        """Squash-merge a branch into main and tag it, as GitHub and the tag job do."""
        sh(self.main, "merge", "-q", "--squash", TWO_BRANCHES[number])
        sh(self.main, "commit", "-q", "-m", f"Release v{version} (#{number})")
        sh(self.main, "tag", "-a", "-m", f"v{version}", f"v{version}")


class GitHubOverGit(RecordingGh):
    """Answers the calls for one pull request by reading and writing its worktree.

    The App's commits are those whose subject starts with ``Release v``, ``Revert``
    or ``Merge main``; Dependabot wrote the rest.
    """

    def __init__(self, world: TwoPulls, number: int) -> None:
        super().__init__()
        self.world, self.number = world, number
        self.checkout = world.dirs[number]
        self.writes: list[str] = []

    def _pull_request(self, body: Any) -> dict[str, Any]:
        head = {
            "sha": self.world.head(self.number),
            "ref": TWO_BRANCHES[self.number],
            "repo": {"full_name": REPO_NAME},
        }
        user = {"login": "dependabot[bot]"}
        return {"state": "open", "user": user, "base": {"ref": "main"}, "head": head}

    def api(self, method: str, path: str, body: Any = None) -> Any:
        if (method, path) == ("GET", f"/repos/{REPO_NAME}/pulls/{self.number}"):
            self.calls.append(f"{method} {path}")
            return self._pull_request(body)
        if (method, path) == ("POST", f"/repos/{REPO_NAME}/merges"):
            self.calls.append(f"{method} {path}")
            assert body["base"] == TWO_BRANCHES[self.number]
            merged = subprocess.run(  # noqa: S603  (fixed argv list, no shell)
                [GIT, "-C", str(self.checkout), "merge", "-q", "--no-edit", "main"],
                capture_output=True,
                text=True,
                check=False,
            )
            if merged.returncode != 0:
                sh(self.checkout, "merge", "--abort")
                raise sr.GhError("Merge conflict (HTTP 409)", 409)
            self.writes.append("merge")
            return {"sha": self.world.head(self.number)}
        return super().api(method, path, body)

    def api_list(self, path: str, key: str | None = None) -> list[Any]:
        if path != f"/repos/{REPO_NAME}/pulls/{self.number}/commits":
            return super().api_list(path, key)
        self.calls.append(f"LIST {path}")
        log = sh(self.checkout, "log", "--reverse", "--format=%H%x00%B%x01", "main..HEAD")
        items = []
        for entry in log.split("\x01"):
            if not entry.strip():
                continue
            sha, message = entry.strip().split("\x00", 1)
            app = message.startswith(("Release v", "Revert", "Merge main"))
            login = f"{APP}[bot]" if app else "dependabot[bot]"
            items.append({"sha": sha, "author": {"login": login}, "commit": {"message": message}})
        return items

    def graphql(self, query: str, variables: Any) -> Any:
        assert "createCommitOnBranch" in query
        given = variables["input"]
        assert given["expectedHeadOid"] == self.world.head(self.number)
        assert sh(self.checkout, "status", "--porcelain") == ""
        for item in given["fileChanges"].get("additions", []):
            target = self.checkout / item["path"]
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(base64.b64decode(item["contents"]))
        for item in given["fileChanges"].get("deletions", []):
            (self.checkout / item["path"]).unlink()
        message = given["message"]["headline"] + "\n\n" + given["message"].get("body", "")
        sh(self.checkout, "add", "-A")
        sh(self.checkout, "commit", "-q", "-m", message)
        self.writes.append(given["message"]["headline"])
        self.graphql_calls.append(dict(variables))
        return {"data": {"createCommitOnBranch": {"commit": {"oid": self.world.head(self.number)}}}}


def _two_releases_then_the_first_merges(root: Path) -> TwoPulls:
    """Give both pull requests a release commit for v1.2.4, then merge the first."""
    world = TwoPulls(root)
    for number in (7, 8):
        plan = world.prepare(number)
        assert (plan.action, plan.version) == ("commit_release", "1.2.4")
        world.commit_release(number, "1.2.4")
    world.squash_into_main(7, "1.2.4")
    return world


def _assert_released_again(world: TwoPulls, gh: GitHubOverGit) -> None:
    """Check that the second pull request was undone, merged with main and can release 1.2.5."""
    release = sh(world.dirs[8], "log", "--format=%H", "--grep=^Release v1.2.4 (#8)").split()
    assert gh.writes == ['Revert "Release v1.2.4 (#8)"', "merge"]
    reverted = sh(world.dirs[8], "log", "-1", "--format=%B", "HEAD^1")
    assert f"This reverts commit {release[0]}." in reverted
    assert _is_ancestor(world.dirs[8], sh(world.main, "rev-parse", "HEAD").strip(), "HEAD")
    plan = world.prepare(8)
    assert (plan.action, plan.version) == ("commit_release", "1.2.5")
    changelog = (world.root / "out" / "CHANGELOG.md").read_text(encoding="utf-8")
    assert (
        changelog.index("## [1.2.5]")
        < changelog.index("- Updates bar from 1.0.0 to 2.0.1.")
        < (changelog.index("## [1.2.4]"))
    )
    world.commit_release(8, "1.2.5")
    assert world.prepare(8).action == "merge"


@pytest.mark.integration
def test_publish_undoes_the_release_commit_before_it_merges_main(tmp_path: Path) -> None:
    world = _two_releases_then_the_first_merges(tmp_path)
    plan = world.prepare(8)
    assert plan.action == "merge_main"
    gh = GitHubOverGit(world, 8)
    sr.publish(gh, REPO_NAME, plan, tmp_path / "out", world.dirs[8], APP)
    _assert_released_again(world, gh)


@pytest.mark.integration
def test_refresh_undoes_the_release_commit_before_it_merges_main(tmp_path: Path) -> None:
    world = _two_releases_then_the_first_merges(tmp_path)
    work = tmp_path / "work"
    sh(tmp_path, "clone", "-q", str(world.main), str(work))
    gh = GitHubOverGit(world, 8)
    sr.refresh(gh, REPO_NAME, [8], APP, work)
    _assert_released_again(world, gh)


@pytest.mark.integration
def test_a_release_commit_already_undone_is_not_undone_again(tmp_path: Path) -> None:
    world = _two_releases_then_the_first_merges(tmp_path)
    gh = GitHubOverGit(world, 8)
    sr.publish(gh, REPO_NAME, world.prepare(8), tmp_path / "out", world.dirs[8], APP)
    world.prepare(8)
    world.commit_release(8, "1.2.5")
    commit(world.main, "manual change", README_md="hi\n")
    plan = world.prepare(8)
    assert plan.action == "merge_main"
    gh = GitHubOverGit(world, 8)
    sr.publish(gh, REPO_NAME, plan, tmp_path / "out", world.dirs[8], APP)
    assert gh.writes == ['Revert "Release v1.2.5 (#8)"', "merge"]


@pytest.mark.integration
def test_an_undo_that_conflicts_needs_the_maintainer(tmp_path: Path) -> None:
    world = _two_releases_then_the_first_merges(tmp_path)
    # A later commit on the branch changes the lines the release commit wrote.
    changelog = (world.dirs[8] / "CHANGELOG.md").read_text(encoding="utf-8")
    commit(
        world.dirs[8], "Bump bar again", CHANGELOG_md=changelog.replace("to 2.0.1.", "to 2.0.2.")
    )
    plan = world.prepare(8)
    gh = GitHubOverGit(world, 8)
    gh.routes[f"GET /repos/{REPO_NAME}/issues/8/comments"] = []
    gh.routes[f"POST /repos/{REPO_NAME}/issues/8/comments"] = {}
    gh.lists[f"/repos/{REPO_NAME}/issues/8/comments"] = []
    with pytest.raises(sr.ReleaseError, match="conflicts"):
        sr.publish(gh, REPO_NAME, plan, tmp_path / "out", world.dirs[8], APP)
    assert gh.writes == []
    assert f"POST /repos/{REPO_NAME}/issues/8/comments" in gh.calls
    assert sh(world.dirs[8], "status", "--porcelain") == ""
