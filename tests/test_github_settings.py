"""Tests for scripts/github_settings.py.

GitHub is replaced by a fake that records every call and answers from a table. Nothing runs
``gh`` and nothing reaches the network. The ``receive_code`` tests are integration tests: they
run its server on 127.0.0.1 and play the browser's and GitHub's part over real HTTP.
"""

from __future__ import annotations

import ast
import base64
import html
import importlib.util
import json
import re
import shutil
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterator
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "github_settings.py"
GIT = shutil.which("git") or "git"


def _load_script() -> ModuleType:
    """Load scripts/github_settings.py as a module.

    Returns:
        The loaded module.
    """
    spec = importlib.util.spec_from_file_location("github_settings", SCRIPT)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    # Before Python 3.12, dataclasses read the module from sys.modules to resolve
    # string annotations, so it must be registered before it runs.
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


gs = _load_script()

Key = tuple[str, str]
RULESETS_URL = "/repos/o/r/rulesets?per_page=100&page=1"
VARIABLES = "/repos/o/r/actions/variables/"
GITHUB = "github.com"
GHE = "octo.ghe.com"


class FakeGh:
    """Stands in for ``Gh``: records calls, answers from a table, raises for listed keys."""

    def __init__(
        self,
        responses: dict[Key, Any] | None = None,
        errors: dict[Key, int] | None = None,
        host: str = "github.com",
    ) -> None:
        self.host = host
        self.responses = responses or {}
        self.errors = errors or {}
        self.calls: list[tuple[str, str, Any]] = []
        self.runs: list[tuple[tuple[str, ...], str | None]] = []
        self.events: list[str] = []
        self.run_error: Exception | None = None

    def run(self, *args: str, stdin: str | None = None) -> str:
        self.events.append("run " + " ".join(args[:2]))
        self.runs.append((args, stdin))
        if self.run_error is not None:
            raise self.run_error
        return ""

    def api(self, method: str, path: str, body: Any = None, *, quiet: bool = False) -> Any:
        self.calls.append((method, path, body))
        self.events.append(f"api {method} {path}")
        key = (method, path)
        if key in self.errors:
            raise gs.GhError(f"gh: failed (HTTP {self.errors[key]})", status=self.errors[key])
        return self.responses.get(key)

    def body_of(self, method: str, path: str) -> Any:
        for call_method, call_path, body in self.calls:
            if (call_method, call_path) == (method, path):
                return body
        raise AssertionError(f"no {method} {path} call")

    def count(self, method: str, path: str) -> int:
        return sum(1 for call in self.calls if call[:2] == (method, path))


@pytest.fixture(autouse=True)
def _answer_yes() -> Iterator[None]:
    """Answer every y/n prompt with 'y' and start each test with no recorded changes."""
    gs.set_assume_yes(True)
    gs._applied.clear()
    yield
    gs.set_assume_yes(False)
    gs._applied.clear()


def answers(monkeypatch: pytest.MonkeyPatch, *replies: str) -> list[str]:
    """Ask the prompts for real, and answer them with ``replies`` in order.

    Returns:
        The list each prompt shown is appended to.
    """
    gs.set_assume_yes(False)
    queue = list(replies)
    prompts: list[str] = []

    def fake_input(prompt: str) -> str:
        prompts.append(prompt)
        if not queue:
            raise EOFError
        return queue.pop(0)

    monkeypatch.setattr("builtins.input", fake_input)
    return prompts


@pytest.fixture(autouse=True)
def _isolated_git(
    monkeypatch: pytest.MonkeyPatch, tmp_path_factory: pytest.TempPathFactory
) -> None:
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    for key in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR", "GIT_PREFIX"):
        monkeypatch.delenv(key, raising=False)
    gitconfig = tmp_path_factory.mktemp("home") / "gitconfig"
    gitconfig.write_text("")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(gitconfig))


def make_repo(path: Path, origin: str | None) -> Path:
    """A git repo at ``path`` with the given origin URL, or none."""
    subprocess.run([GIT, "init", "-q", str(path)], check=True)  # noqa: S603
    if origin is not None:
        subprocess.run(  # noqa: S603
            [GIT, "-C", str(path), "remote", "add", "origin", origin], check=True
        )
    return path


def a_repo(**overrides: Any) -> Any:
    """A ``Repo`` for o/r, public by default."""
    values: dict[str, Any] = {
        "host": "github.com",
        "full_name": "o/r",
        "owner": "o",
        "owner_type": "User",
        "private": False,
        "plan_has_rulesets": True,
    }
    values.update(overrides)
    return gs.Repo(**values)


def by_name(rulesets: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Index rulesets by name."""
    return {ruleset["name"]: ruleset for ruleset in rulesets}


def all_rulesets(app_id: int | None = 7) -> list[dict[str, Any]]:
    """Every ruleset the script owns, with a release App by default."""
    return [*gs.shared_rulesets(), gs.tag_create_ruleset(app_id)]


def required_contexts(ruleset: dict[str, Any]) -> list[str]:
    """The status check names a ruleset requires."""
    for rule in ruleset["rules"]:
        if rule["type"] == "required_status_checks":
            checks = rule["parameters"]["required_status_checks"]
            return [check["context"] for check in checks]
    return []


@pytest.mark.unit
def test_find_gh_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(gs.shutil, "which", lambda name: None)
    with pytest.raises(gs.SettingsError, match="not installed"):
        gs.find_gh(GITHUB)


@pytest.mark.unit
def test_find_gh_not_logged_in(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(gs.shutil, "which", lambda name: "/bin/gh")

    def fake_run(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(args, 1, "", "not logged in")

    monkeypatch.setattr(gs.subprocess, "run", fake_run)
    with pytest.raises(gs.SettingsError, match="gh auth login"):
        gs.find_gh(GITHUB)


@pytest.mark.unit
def test_find_gh_ready(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(gs.shutil, "which", lambda name: "/bin/gh")

    def fake_run(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(args, 0, "ok", "")

    monkeypatch.setattr(gs.subprocess, "run", fake_run)
    assert isinstance(gs.find_gh(GITHUB), gs.Gh)


@pytest.mark.unit
def test_find_gh_not_logged_in_to_ghe_com_names_the_host(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(gs.shutil, "which", lambda name: "/bin/gh")

    def fake_run(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(args, 1, "", "not logged in")

    monkeypatch.setattr(gs.subprocess, "run", fake_run)
    with pytest.raises(gs.SettingsError, match=r"gh auth login --hostname octo\.ghe\.com"):
        gs.find_gh(GHE)


@pytest.mark.parametrize("host", [GITHUB, GHE])
@pytest.mark.unit
def test_find_gh_asks_only_about_the_repos_host(monkeypatch: pytest.MonkeyPatch, host: str) -> None:
    # A logged-out login on another host must not stop the script.
    seen: list[list[str]] = []
    monkeypatch.setattr(gs.shutil, "which", lambda name: "/bin/gh")

    def fake_run(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        seen.append(args)
        return subprocess.CompletedProcess(args, 0, "ok", "")

    monkeypatch.setattr(gs.subprocess, "run", fake_run)
    gh = gs.find_gh(host)
    assert gh.host == host
    assert seen == [["/bin/gh", "auth", "status", "--hostname", host]]


@pytest.mark.unit
def test_gh_api_sends_body_and_parses_reply(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, Any] = {}

    def fake_run(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        seen["args"] = args
        seen["input"] = kwargs.get("input")
        return subprocess.CompletedProcess(args, 0, '{"a": 1}', "")

    monkeypatch.setattr(gs.subprocess, "run", fake_run)
    result = gs.Gh("gh", GITHUB).api("PATCH", "/repos/o/r", {"x": True})
    assert result == {"a": 1}
    command = ["gh", "api", "--hostname", GITHUB, "-X", "PATCH", "/repos/o/r", "--input", "-"]
    assert seen["args"] == command
    assert seen["input"] == '{"x": true}'


@pytest.mark.unit
def test_gh_api_names_a_ghe_com_host(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[list[str]] = []

    def fake_run(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        seen.append(args)
        return subprocess.CompletedProcess(args, 0, "{}", "")

    monkeypatch.setattr(gs.subprocess, "run", fake_run)
    gs.Gh("gh", GHE).api("GET", "/repos/o/r")
    assert seen == [["gh", "api", "--hostname", GHE, "-X", "GET", "/repos/o/r"]]


@pytest.mark.unit
def test_gh_api_empty_reply_is_none(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_run(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(args, 0, "", "")

    monkeypatch.setattr(gs.subprocess, "run", fake_run)
    assert gs.Gh("gh", GITHUB).api("PUT", "/repos/o/r/vulnerability-alerts") is None


@pytest.mark.unit
def test_gh_api_error_carries_status(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_run(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(args, 1, "", "gh: Not Found (HTTP 404)\n")

    monkeypatch.setattr(gs.subprocess, "run", fake_run)
    with pytest.raises(gs.GhError) as info:
        gs.Gh("gh", GITHUB).api("GET", "/repos/o/r")
    assert info.value.status == 404


@pytest.mark.parametrize(
    ("name", "host"),
    [
        ("GitHub.com", "github.com"),
        ("octo-corp.ghe.com", "octo-corp.ghe.com"),
        ("Octo.GHE.com", "octo.ghe.com"),
        ("ghe.com", None),
        ("-x.ghe.com", None),
        ("api.octo.ghe.com", None),
        ("octo.ghe.com.example.net", None),
        ("notgithub.com", None),
        ("github.com\n", None),
    ],
)
@pytest.mark.unit
def test_github_host_accepts_only_github_com_and_ghe_com(name: str, host: str | None) -> None:
    assert gs.github_host(name) == host


@pytest.mark.parametrize(
    ("url", "host"),
    [
        ("git@github.com:o/r.git", GITHUB),
        ("https://github.com/o/r", GITHUB),
        ("https://github.com/o/r.git", GITHUB),
        ("https://GitHub.com/o/r.git", GITHUB),
        ("ssh://git@github.com:22/o/r.git", GITHUB),
        ("octo@octo.ghe.com:o/r.git", GHE),
        ("https://octo.ghe.com/o/r", GHE),
        ("ssh://octo@octo.ghe.com/o/r.git", GHE),
    ],
)
@pytest.mark.unit
def test_resolve_repo_reads_origin(tmp_path: Path, url: str, host: str) -> None:
    repo = make_repo(tmp_path / "repo", url)
    assert gs.resolve_repo(repo) == (host, "o/r")


@pytest.mark.parametrize("url", ["git@work:o/r.git", "work:o/r.git", "ssh://git@work/o/r"])
@pytest.mark.parametrize("resolved", [GITHUB, GHE])
@pytest.mark.unit
def test_resolve_repo_follows_an_ssh_alias(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, url: str, resolved: str
) -> None:
    asked: list[str] = []

    def ssh_hostname(name: str) -> str:
        asked.append(name)
        return resolved

    monkeypatch.setattr(gs, "_ssh_hostname", ssh_hostname)
    assert gs.resolve_repo(make_repo(tmp_path / "repo", url)) == (resolved, "o/r")
    assert asked == ["work"]


@pytest.mark.unit
def test_a_host_that_looks_like_an_option_never_reaches_ssh(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def no_ssh(host: str) -> str:
        raise AssertionError("ssh was run")

    monkeypatch.setattr(gs, "_ssh_hostname", no_ssh)
    repo = make_repo(tmp_path / "repo", "ssh://-oProxyCommand=x/o/r.git")
    with pytest.raises(gs.SettingsError, match=r"ghe\.com"):
        gs.resolve_repo(repo)


@pytest.mark.integration
def test_ssh_hostname_runs_the_real_ssh() -> None:
    # A host no ssh config names resolves to itself. ssh -G does not connect.
    if shutil.which("ssh") is None:
        pytest.skip("ssh is not installed")
    assert gs._ssh_hostname("settings-test.invalid") == "settings-test.invalid"


@pytest.mark.unit
def test_ssh_hostname_is_none_without_ssh(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(gs.shutil, "which", lambda name: None)
    assert gs._ssh_hostname("work") is None


@pytest.mark.unit
def test_resolve_repo_refuses_other_hosts_without_the_url(tmp_path: Path) -> None:
    repo = make_repo(tmp_path / "repo", "https://git.example.com/secret-team/secret-repo.git")
    with pytest.raises(gs.SettingsError) as info:
        gs.resolve_repo(repo)
    assert "github.com" in str(info.value)
    assert "secret" not in str(info.value)
    assert "example.com" not in str(info.value)


@pytest.mark.unit
def test_resolve_repo_refuses_missing_origin(tmp_path: Path) -> None:
    repo = make_repo(tmp_path / "repo", None)
    with pytest.raises(gs.SettingsError, match="origin"):
        gs.resolve_repo(repo)


@pytest.mark.unit
def test_read_repo_not_found_says_push_first() -> None:
    gh = FakeGh(errors={("GET", "/repos/o/r"): 404})
    with pytest.raises(gs.SettingsError, match="Push the repo first"):
        gs.read_repo(gh, "o/r")


@pytest.mark.unit
def test_read_repo_refuses_without_admin() -> None:
    body = {"private": False, "owner": {"login": "o", "type": "User"}, "permissions": {}}
    gh = FakeGh({("GET", "/repos/o/r"): body})
    with pytest.raises(gs.SettingsError, match="admin"):
        gs.read_repo(gh, "o/r")


@pytest.mark.unit
def test_read_repo_private_free_has_no_rulesets() -> None:
    body = {
        "private": True,
        "owner": {"login": "o", "type": "User"},
        "permissions": {"admin": True},
    }
    gh = FakeGh({("GET", "/repos/o/r"): body, ("GET", "/users/o"): {"plan": {"name": "free"}}})
    repo = gs.read_repo(gh, "o/r")
    assert repo.private is True
    assert repo.plan_has_rulesets is False


@pytest.mark.unit
def test_read_repo_private_paid_org_has_rulesets() -> None:
    body = {
        "private": True,
        "owner": {"login": "o", "type": "Organization"},
        "permissions": {"admin": True},
    }
    gh = FakeGh({("GET", "/repos/o/r"): body, ("GET", "/orgs/o"): {"plan": {"name": "team"}}})
    assert gs.read_repo(gh, "o/r").plan_has_rulesets is True


@pytest.mark.unit
def test_read_repo_public_has_rulesets_without_plan_lookup() -> None:
    body = {
        "private": False,
        "owner": {"login": "o", "type": "User"},
        "permissions": {"admin": True},
    }
    gh = FakeGh({("GET", "/repos/o/r"): body})
    repo = gs.read_repo(gh, "o/r")
    assert repo.plan_has_rulesets is True
    assert repo.owner_type == "User"


@pytest.mark.unit
def test_a_missing_origin_is_its_own_error(tmp_path: Path) -> None:
    # Only the plain run may skip on it, so it must be told apart from other errors.
    with pytest.raises(gs.NoOrigin):
        gs.resolve_repo(make_repo(tmp_path / "r", None))


@pytest.mark.unit
def test_checkout_root_from_a_subfolder(tmp_path: Path) -> None:
    root = make_repo(tmp_path / "r", None)
    (root / "sub").mkdir()
    assert gs.checkout_root(root / "sub").samefile(root)


@pytest.mark.unit
def test_checkout_root_outside_a_checkout(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path.parent))
    with pytest.raises(gs.SettingsError, match="not in a git checkout"):
        gs.checkout_root(tmp_path)


@pytest.mark.unit
@pytest.mark.parametrize("where", [".template.toml", ".local/.template.toml"])
def test_read_features_lists_the_ones_that_are_on(tmp_path: Path, where: str) -> None:
    (tmp_path / where).parent.mkdir(exist_ok=True)
    (tmp_path / where).write_text("[features]\nsecurity_policy = true\nlogging = false\n")
    assert gs.read_features(tmp_path) == frozenset({"security_policy"})


@pytest.mark.unit
@pytest.mark.parametrize(("mkdocs", "on"), [("true", {"github_pages", "mkdocs"}), ("false", set())])
def test_github_pages_needs_mkdocs(tmp_path: Path, mkdocs: str, on: set[str]) -> None:
    text = f"[features]\ngithub_pages = true\nmkdocs = {mkdocs}\n"
    (tmp_path / ".template.toml").write_text(text)
    assert gs.read_features(tmp_path) == on


@pytest.mark.unit
def test_no_project_config_is_none(tmp_path: Path) -> None:
    assert gs.read_features(tmp_path) is None


@pytest.mark.unit
@pytest.mark.parametrize(
    "text", ["[features\n", "features = 3\n", '[features]\nsecurity_automerge = "true"\n']
)
def test_a_broken_project_config_is_an_error(tmp_path: Path, text: str) -> None:
    (tmp_path / ".template.toml").write_text(text)
    with pytest.raises(gs.SettingsError, match=r"\.template\.toml"):
        gs.read_features(tmp_path)


BASE_SETTINGS = ["security_updates", "Rulesets"]


@pytest.mark.unit
@pytest.mark.parametrize(
    ("features", "expected"),
    [
        (None, [*BASE_SETTINGS, "Release tags"]),
        (frozenset(), [*BASE_SETTINGS, "Release tags"]),
        (
            frozenset({"security_automerge"}),
            [*BASE_SETTINGS, "merge_methods", "issues", "app", "Release tags"],
        ),
        (frozenset({"github_pages"}), [*BASE_SETTINGS, "pages", "Release tags"]),
        (frozenset({"security_policy"}), [*BASE_SETTINGS, "private_reporting", "Release tags"]),
    ],
)
def test_apply_settings_by_feature(
    monkeypatch: pytest.MonkeyPatch, features: frozenset[str] | None, expected: list[str]
) -> None:
    ran: list[str] = []
    for name in ("security_updates", "merge_methods", "issues", "pages", "private_reporting"):
        monkeypatch.setattr(gs, f"ensure_{name}", lambda gh, repo, name=name: ran.append(name))
    monkeypatch.setattr(gs, "ensure_rulesets", lambda gh, repo, title, wanted: ran.append(title))

    def ensure_app(gh: Any, repo: Any) -> tuple[list[str], str | None]:
        ran.append("app")
        return [], None

    monkeypatch.setattr(gs, "ensure_app", ensure_app)
    on = features is not None and "security_automerge" in features
    gh = FakeGh({("GET", VARIABLES + "RELEASE_APP_ID"): {"value": "7"}} if on else {})
    assert gs.apply_settings(gh, a_repo(), features) == ([], None)
    assert ran == expected


PAGES = "/repos/o/r/pages"


@pytest.mark.unit
@pytest.mark.parametrize(
    ("current", "method"), [(None, "POST"), ("legacy", "PUT"), ("workflow", None)]
)
def test_pages_are_built_by_github_actions(current: str | None, method: str | None) -> None:
    if current is None:
        gh = FakeGh(errors={("GET", PAGES): 404})
    else:
        gh = FakeGh({("GET", PAGES): {"build_type": current}})
    lines = gs.ensure_pages(gh, a_repo())
    changes = [(verb, path, body) for verb, path, body in gh.calls if verb != "GET"]
    if method is None:
        assert (lines, changes) == ([], [])
    else:
        assert changes == [(method, PAGES, {"build_type": "workflow"})]
        assert len(lines) == 1


@pytest.mark.unit
def test_the_pages_prompt_says_the_site_is_public(monkeypatch: pytest.MonkeyPatch) -> None:
    prompts = answers(monkeypatch, "y")
    gs.ensure_pages(FakeGh(errors={("GET", PAGES): 404}), a_repo(private=True))
    assert "public on the internet, even if the repo is private" in prompts[0]


@pytest.mark.unit
def test_pages_are_skipped_on_a_plan_without_them(capsys: pytest.CaptureFixture[str]) -> None:
    gh = FakeGh()
    assert gs.ensure_pages(gh, a_repo(private=True, plan_has_rulesets=False)) == []
    assert gh.calls == []
    assert "Skipped" in capsys.readouterr().out


REPORTING = "/repos/o/r/private-vulnerability-reporting"


@pytest.mark.unit
@pytest.mark.parametrize("enabled", [True, False])
def test_private_reporting_is_turned_on(enabled: bool) -> None:
    gh = FakeGh({("GET", REPORTING): {"enabled": enabled}})
    lines = gs.ensure_private_reporting(gh, a_repo())
    assert gh.count("PUT", REPORTING) == (0 if enabled else 1)
    assert len(lines) == (0 if enabled else 1)


@pytest.mark.unit
def test_private_reporting_is_skipped_on_a_private_repo(
    capsys: pytest.CaptureFixture[str],
) -> None:
    gh = FakeGh()
    assert gs.ensure_private_reporting(gh, a_repo(private=True)) == []
    assert gh.calls == []
    assert "Skipped" in capsys.readouterr().out


@pytest.mark.unit
def test_main_skips_a_repo_with_no_origin(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(make_repo(tmp_path / "r", None))
    monkeypatch.setattr(gs, "find_gh", lambda host: pytest.fail("looked for gh"))
    assert gs.main([]) == 0
    assert "Skipped" in capsys.readouterr().out


@pytest.mark.unit
@pytest.mark.parametrize(
    ("config", "argv", "code"),
    [
        # A project that says it has no GitHub repo is skipped, as one with no origin is.
        ('[values]\ngithub_host = "none"\n', [], 0),
        ('[values]\ngithub_host = "none"\n', ["share-library"], 1),
        ('[values]\ngithub_host = "github.com"\n', [], 1),
        (None, [], 1),
    ],
)
def test_main_with_an_origin_on_another_host(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    config: str | None,
    argv: list[str],
    code: int,
) -> None:
    root = make_repo(tmp_path / "r", "https://gitlab.com/o/r.git")
    if config is not None:
        (root / ".template.toml").write_text(config)
    monkeypatch.chdir(root)
    monkeypatch.setattr(gs, "find_gh", lambda host: pytest.fail("looked for gh"))
    assert gs.main(argv) == code


@pytest.mark.unit
def test_main_reads_the_config_before_any_change(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    root = make_repo(tmp_path / "r", "https://github.com/o/r.git")
    (root / ".template.toml").write_text("[features\n")
    monkeypatch.chdir(root)
    gh = FakeGh()
    monkeypatch.setattr(gs, "find_gh", lambda host: gh)
    monkeypatch.setattr(gs, "read_repo", lambda gh, name: a_repo())
    assert gs.main([]) == 1
    assert [verb for verb, _, _ in gh.calls if verb != "GET"] == []
    assert ".template.toml" in capsys.readouterr().err


@pytest.mark.unit
def test_ensure_security_updates_turns_both_on() -> None:
    gh = FakeGh(
        errors={
            ("GET", "/repos/o/r/vulnerability-alerts"): 404,
            ("GET", "/repos/o/r/automated-security-fixes"): 404,
        }
    )
    lines = gs.ensure_security_updates(gh, a_repo())
    assert len(lines) == 2
    assert ("PUT", "/repos/o/r/vulnerability-alerts", None) in gh.calls
    assert ("PUT", "/repos/o/r/automated-security-fixes", None) in gh.calls
    puts = [call[1] for call in gh.calls if call[0] == "PUT"]
    assert puts == ["/repos/o/r/vulnerability-alerts", "/repos/o/r/automated-security-fixes"]


@pytest.mark.unit
def test_ensure_security_updates_changes_nothing_when_on() -> None:
    gh = FakeGh({("GET", "/repos/o/r/automated-security-fixes"): {"enabled": True}})
    assert gs.ensure_security_updates(gh, a_repo()) == []
    assert not [call for call in gh.calls if call[0] == "PUT"]


@pytest.mark.unit
def test_ensure_security_updates_turns_on_fixes_reported_disabled() -> None:
    gh = FakeGh({("GET", "/repos/o/r/automated-security-fixes"): {"enabled": False}})
    lines = gs.ensure_security_updates(gh, a_repo())
    assert len(lines) == 1
    assert gh.count("PUT", "/repos/o/r/automated-security-fixes") == 1


@pytest.mark.unit
def test_ensure_security_updates_passes_other_errors_up() -> None:
    gh = FakeGh(errors={("GET", "/repos/o/r/vulnerability-alerts"): 500})
    with pytest.raises(gs.GhError):
        gs.ensure_security_updates(gh, a_repo())


@pytest.mark.unit
def test_ensure_merge_methods_allows_squash_and_merge_commits() -> None:
    gh = FakeGh({("GET", "/repos/o/r"): {"allow_squash_merge": False, "allow_merge_commit": True}})
    lines = gs.ensure_merge_methods(gh, a_repo())
    assert len(lines) == 1
    assert gh.body_of("PATCH", "/repos/o/r") == {
        "allow_squash_merge": True,
        "allow_merge_commit": True,
    }


@pytest.mark.unit
def test_ensure_issues_turns_issues_on() -> None:
    gh = FakeGh({("GET", "/repos/o/r"): {"has_issues": False}})
    assert gs.ensure_issues(gh, a_repo()) == ["turned on Issues, where failure notices go"]
    assert gh.body_of("PATCH", "/repos/o/r") == {"has_issues": True}


@pytest.mark.unit
def test_ensure_issues_changes_nothing_when_on() -> None:
    gh = FakeGh({("GET", "/repos/o/r"): {"has_issues": True}})
    assert gs.ensure_issues(gh, a_repo()) == []
    assert gh.count("PATCH", "/repos/o/r") == 0


@pytest.mark.unit
def test_ensure_merge_methods_changes_nothing_when_allowed() -> None:
    gh = FakeGh({("GET", "/repos/o/r"): {"allow_squash_merge": True, "allow_merge_commit": True}})
    assert gs.ensure_merge_methods(gh, a_repo()) == []
    assert gh.count("PATCH", "/repos/o/r") == 0


@pytest.mark.unit
def test_shared_rulesets_are_the_ones_that_need_no_app() -> None:
    names = [r["name"] for r in gs.shared_rulesets()]
    assert names == ["template: main", "template: develop", "template: tag protect"]


@pytest.mark.unit
def test_tag_create_without_an_app_exempts_only_admins() -> None:
    assert gs.tag_create_ruleset(None)["bypass_actors"] == [
        {"actor_type": "RepositoryRole", "actor_id": 5, "bypass_mode": "always"}
    ]


@pytest.mark.unit
def test_desired_rulesets_branch_rules() -> None:
    rulesets = by_name(all_rulesets())
    for branch in ("main", "develop"):
        ruleset = rulesets[f"template: {branch}"]
        assert ruleset["target"] == "branch"
        assert ruleset["enforcement"] == "active"
        assert ruleset["conditions"]["ref_name"]["include"] == [f"refs/heads/{branch}"]
        assert ruleset["bypass_actors"] == [
            {"actor_type": "RepositoryRole", "actor_id": 5, "bypass_mode": "always"}
        ]
        assert {r["type"] for r in ruleset["rules"]} == {"pull_request", "required_status_checks"}
        assert required_contexts(ruleset) == ["CI summary"]
        pull = next(r for r in ruleset["rules"] if r["type"] == "pull_request")
        assert pull["parameters"]["required_approving_review_count"] == 0
        checks = next(r for r in ruleset["rules"] if r["type"] == "required_status_checks")
        # Only GitHub Actions may report the check, so no other app can fake a pass.
        assert checks["parameters"]["required_status_checks"] == [
            {"context": "CI summary", "integration_id": 15368}
        ]
        # main takes a change only once it is tested on top of main.
        strict = checks["parameters"]["strict_required_status_checks_policy"]
        assert strict is (branch == "main")


@pytest.mark.unit
def test_desired_rulesets_tags() -> None:
    rulesets = by_name(all_rulesets())
    create = rulesets["template: tag create"]
    assert create["target"] == "tag"
    assert create["conditions"]["ref_name"]["include"] == ["refs/tags/v*"]
    assert {(a["actor_type"], a["actor_id"]) for a in create["bypass_actors"]} == {
        ("RepositoryRole", 5),
        ("Integration", 7),
    }
    assert {r["type"] for r in create["rules"]} == {"creation"}
    protect = rulesets["template: tag protect"]
    assert protect["conditions"]["ref_name"]["include"] == ["refs/tags/v*"]
    assert {r["type"] for r in protect["rules"]} == {"update", "deletion"}
    assert protect["bypass_actors"] == []


def serve_rulesets(
    rulesets: list[dict[str, Any]], **extra: Any
) -> tuple[list[dict[str, Any]], dict[Key, Any]]:
    """The list GitHub gives for these rulesets, and the routes for each one's details.

    The list holds no rules, conditions or bypass list; GitHub adds fields of its own to the
    details, which ``extra`` stands for.
    """
    listed, routes = [], {}
    for number, ruleset in enumerate(rulesets, start=1):
        listed.append({"id": number, "name": ruleset["name"], "source_type": "Repository"})
        routes[("GET", f"/repos/o/r/rulesets/{number}")] = {"id": number, **ruleset, **extra}
    return listed, routes


@pytest.mark.unit
def test_ensure_rulesets_creates_only_missing_and_leaves_others() -> None:
    main = by_name(all_rulesets())["template: main"]
    other = {"name": "someone else's", "bypass_actors": []}
    existing, details = serve_rulesets([main, other])
    gh = FakeGh({("GET", RULESETS_URL): existing, **details})
    lines = gs.ensure_rulesets(gh, a_repo(), "Rulesets", all_rulesets())
    posted = [body["name"] for method, _, body in gh.calls if method == "POST"]
    assert posted == ["template: develop", "template: tag protect", "template: tag create"]
    assert len(lines) == 3
    assert not [call for call in gh.calls if call[0] in ("PUT", "DELETE", "PATCH")]


@pytest.mark.unit
def test_ensure_rulesets_changes_nothing_when_all_exist() -> None:
    # GitHub fills in fields and defaults of its own; those are no reason to update.
    existing, details = serve_rulesets(
        all_rulesets(), source="o/r", current_user_can_bypass="always"
    )
    pull = details[("GET", "/repos/o/r/rulesets/1")]["rules"][0]["parameters"]
    pull["allowed_merge_methods"] = ["merge", "squash", "rebase"]
    gh = FakeGh({("GET", RULESETS_URL): existing, **details})
    assert gs.ensure_rulesets(gh, a_repo(), "Rulesets", all_rulesets()) == []
    assert not [call for call in gh.calls if call[0] != "GET"]


@pytest.mark.unit
def test_ensure_rulesets_updates_an_owned_ruleset_that_differs() -> None:
    wanted = all_rulesets()
    old = [json.loads(json.dumps(ruleset)) for ruleset in wanted]
    # An older App in the tag create bypass list, and main from before it was strict.
    old[3]["bypass_actors"][1]["actor_id"] = 3
    old[0]["rules"][1]["parameters"]["strict_required_status_checks_policy"] = False
    existing, details = serve_rulesets(old)
    gh = FakeGh({("GET", RULESETS_URL): existing, **details})
    lines = gs.ensure_rulesets(gh, a_repo(), "Rulesets", wanted)
    puts = [(path, body) for method, path, body in gh.calls if method == "PUT"]
    assert puts == [("/repos/o/r/rulesets/1", wanted[0]), ("/repos/o/r/rulesets/4", wanted[3])]
    assert lines == [
        "updated ruleset 'template: main'",
        "updated ruleset 'template: tag create'",
    ]
    assert not [call for call in gh.calls if call[0] == "POST"]


@pytest.mark.unit
def test_an_old_ruleset_is_renamed_in_place() -> None:
    main = gs.shared_rulesets()[0]
    existing, details = serve_rulesets([{**main, "name": "security-automerge: main"}])
    gh = FakeGh({("GET", RULESETS_URL): existing, **details})
    lines = gs.ensure_rulesets(gh, a_repo(), "Rulesets", [main])
    assert gh.body_of("PUT", "/repos/o/r/rulesets/1") == main
    assert gh.count("POST", "/repos/o/r/rulesets") == 0
    assert lines == ["renamed ruleset 'security-automerge: main' to 'template: main'"]


@pytest.mark.unit
def test_both_ruleset_names_updates_the_new_one_and_warns(
    capsys: pytest.CaptureFixture[str],
) -> None:
    main = gs.shared_rulesets()[0]
    existing, details = serve_rulesets([{**main, "name": "security-automerge: main"}, main])
    gh = FakeGh({("GET", RULESETS_URL): existing, **details})
    assert gs.ensure_rulesets(gh, a_repo(), "Rulesets", [main]) == []
    assert "'security-automerge: main'" in capsys.readouterr().err
    assert [method for method, _, _ in gh.calls if method != "GET"] == []


@pytest.mark.unit
@pytest.mark.parametrize(
    ("features", "stored", "app_id", "manage", "warns"),
    [
        # The feature is off: only admins are exempt, even if an App is left over.
        (frozenset(), {"RELEASE_APP_ID": "7"}, None, True, False),
        (frozenset({"security_automerge"}), {"RELEASE_APP_ID": "7"}, 7, True, False),
        (frozenset({"security_automerge"}), {}, None, False, True),
        # No project config in this checkout: never take an App's exemption away.
        (None, {"RELEASE_APP_ID": "7"}, None, False, False),
        (None, {"RELEASE_APP_CLIENT_ID": "Iv1"}, None, False, False),
        (None, {}, None, True, False),
    ],
)
def test_tag_create_plan(
    features: frozenset[str] | None,
    stored: dict[str, str],
    app_id: int | None,
    manage: bool,
    warns: bool,
) -> None:
    names = ("RELEASE_APP_ID", "RELEASE_APP_CLIENT_ID")
    gh = FakeGh(
        {("GET", VARIABLES + name): {"value": value} for name, value in stored.items()},
        {("GET", VARIABLES + name): 404 for name in names if name not in stored},
    )
    plan = gs.tag_create_plan(gh, a_repo(), features)
    assert (plan.app_id, plan.manage, plan.warning is not None) == (app_id, manage, warns)


@pytest.mark.unit
def test_ensure_rulesets_never_reads_or_changes_other_rulesets() -> None:
    existing, details = serve_rulesets([*all_rulesets(), {"name": "someone else's"}])
    gh = FakeGh({("GET", RULESETS_URL): existing, **details})
    assert gs.ensure_rulesets(gh, a_repo(), "Rulesets", all_rulesets()) == []
    assert gh.count("GET", f"/repos/o/r/rulesets/{len(existing)}") == 0


@pytest.mark.unit
def test_ensure_rulesets_skips_without_rulesets_and_says_so(
    capsys: pytest.CaptureFixture[str],
) -> None:
    gh = FakeGh()
    repo = a_repo(private=True, plan_has_rulesets=False, plan="free")
    assert gs.ensure_rulesets(gh, repo, "Rulesets", gs.shared_rulesets()) == []
    assert "private repos on GitHub Free have no rulesets" in capsys.readouterr().out
    assert gh.calls == []


@pytest.mark.unit
def test_main_prints_a_loud_error_and_exits_1(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def refuse(host: str) -> Any:
        raise gs.SettingsError("gh is not installed")

    # A new project has no origin remote yet, and its tests must pass there too.
    monkeypatch.setattr(gs, "checkout_root", lambda cwd: cwd)
    monkeypatch.setattr(gs, "resolve_repo", lambda cwd: (GITHUB, "o/r"))
    monkeypatch.setattr(gs, "find_gh", refuse)
    assert gs.main([]) == 1
    assert capsys.readouterr().err.startswith("ERROR: GitHub settings not applied:")


@pytest.mark.unit
def test_main_prints_each_change_and_counts_them(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _main_setup(monkeypatch, False, [])
    monkeypatch.setattr(gs, "ensure_issues", lambda gh, repo: [gs.applied("turned on Issues")])
    assert gs.main([]) == 0
    out = capsys.readouterr().out
    assert "Done: turned on alerts." in out
    assert "Done: turned on Issues." in out
    assert "Done: created ruleset x." in out
    assert "Made 3 change(s)." in out


@pytest.mark.unit
def test_main_says_when_nothing_changed(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(gs, "read_features", lambda root: frozenset())
    monkeypatch.setattr(gs, "find_gh", lambda host: FakeGh())
    # The tests must pass from a copy of the files that is not a git checkout too.
    monkeypatch.setattr(gs, "checkout_root", lambda cwd: cwd)
    monkeypatch.setattr(gs, "resolve_repo", lambda cwd: (GITHUB, "o/r"))
    monkeypatch.setattr(gs, "read_repo", lambda gh, name: a_repo())
    monkeypatch.setattr(gs, "ensure_security_updates", lambda gh, repo: [])
    monkeypatch.setattr(gs, "ensure_merge_methods", lambda gh, repo: [])
    monkeypatch.setattr(gs, "ensure_issues", lambda gh, repo: [])
    monkeypatch.setattr(gs, "app_missing", lambda gh, repo: [])
    monkeypatch.setattr(gs, "ensure_rulesets", lambda gh, repo, title, wanted: [])
    assert gs.main([]) == 0
    assert "GitHub settings already match" in capsys.readouterr().out


@pytest.mark.unit
def test_gh_api_bad_json_error_does_not_echo_the_reply(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_run(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(args, 0, "pem-secret-text {", "")

    monkeypatch.setattr(gs.subprocess, "run", fake_run)
    with pytest.raises(gs.GhError) as info:
        gs.Gh("gh", GITHUB).api("GET", "/x")
    assert "pem-secret-text" not in str(info.value)


@pytest.mark.unit
def test_read_repo_plan_error_other_than_404_is_raised() -> None:
    body = {
        "private": True,
        "owner": {"login": "o", "type": "User"},
        "permissions": {"admin": True},
    }
    gh = FakeGh({("GET", "/repos/o/r"): body}, {("GET", "/users/o"): 500})
    with pytest.raises(gs.GhError):
        gs.read_repo(gh, "o/r")


@pytest.mark.unit
def test_read_repo_unknown_plan_skips_rulesets_but_is_not_called_free(
    capsys: pytest.CaptureFixture[str],
) -> None:
    body = {
        "private": True,
        "owner": {"login": "o", "type": "User"},
        "permissions": {"admin": True},
    }
    gh = FakeGh({("GET", "/repos/o/r"): body}, {("GET", "/users/o"): 404})
    repo = gs.read_repo(gh, "o/r")
    assert repo.plan_has_rulesets is False
    assert gs.ensure_rulesets(FakeGh(), repo, "Rulesets", gs.shared_rulesets()) == []
    out = capsys.readouterr().out
    assert "plan not confirmed" in out
    assert "Free" not in out


@pytest.mark.unit
def test_ensure_rulesets_reads_every_page_of_existing_rulesets() -> None:
    wanted = by_name(gs.shared_rulesets())
    first = [{"id": 1000 + i, "name": f"other {i}"} for i in range(99)]
    first.append({"id": 1, "name": "template: main"})
    gh = FakeGh(
        {
            ("GET", RULESETS_URL): first,
            ("GET", "/repos/o/r/rulesets?per_page=100&page=2"): [
                {"id": 2, "name": "template: develop"}
            ],
            ("GET", "/repos/o/r/rulesets/1"): wanted["template: main"],
            ("GET", "/repos/o/r/rulesets/2"): wanted["template: develop"],
        }
    )
    gs.ensure_rulesets(gh, a_repo(), "Rulesets", gs.shared_rulesets())
    posted = [body["name"] for method, _, body in gh.calls if method == "POST"]
    assert posted == ["template: tag protect"]


@pytest.mark.unit
def test_app_name_is_short_and_clean() -> None:
    name = gs.app_name("my_very_long_repository_name_x", "release", "a1b2c3")
    assert name == "my-very-long-reposi-release-a1b2c3"
    assert len(name) <= 34
    assert re.fullmatch(r"[A-Za-z0-9-]+", name)


@pytest.mark.unit
def test_app_manifest_permissions() -> None:
    manifest = gs.app_manifest(a_repo(), "http://127.0.0.1:5/done", "n", gs.RELEASE_APP.permissions)
    assert manifest["default_permissions"] == {
        "contents": "write",
        "pull_requests": "write",
        "issues": "write",
        "checks": "read",
        "statuses": "read",
    }
    assert "workflows" not in manifest["default_permissions"]
    # GitHub refuses a manifest whose hook_attributes has no url, even with the hook off.
    assert manifest["hook_attributes"] == {"url": "https://github.com/o/r", "active": False}
    assert manifest["public"] is False
    assert manifest["redirect_url"] == "http://127.0.0.1:5/done"


@pytest.mark.unit
def test_app_missing_names_what_is_absent() -> None:
    gh = FakeGh(
        {("GET", "/repos/o/r/actions/secrets/RELEASE_APP_PRIVATE_KEY"): {"name": "x"}},
        {("GET", "/repos/o/r/actions/variables/RELEASE_APP_CLIENT_ID"): 404},
    )
    assert gs.app_missing(gh, a_repo()) == ["RELEASE_APP_CLIENT_ID"]


@pytest.mark.unit
def test_app_missing_names_both_and_none() -> None:
    gh = FakeGh(
        errors={
            ("GET", "/repos/o/r/actions/variables/RELEASE_APP_CLIENT_ID"): 404,
            ("GET", "/repos/o/r/actions/secrets/RELEASE_APP_PRIVATE_KEY"): 404,
        }
    )
    assert gs.app_missing(gh, a_repo()) == ["RELEASE_APP_CLIENT_ID", "RELEASE_APP_PRIVATE_KEY"]
    gh = FakeGh(
        {
            ("GET", "/repos/o/r/actions/variables/RELEASE_APP_CLIENT_ID"): {"value": "Iv1"},
            ("GET", "/repos/o/r/actions/secrets/RELEASE_APP_PRIVATE_KEY"): {"name": "x"},
        }
    )
    assert gs.app_missing(gh, a_repo()) == []


@pytest.mark.unit
def test_find_app_matches_the_client_id_across_pages() -> None:
    filler = [{"app_id": i, "app_slug": f"a{i}", "client_id": f"c{i}"} for i in range(100)]
    wanted = {"app_id": 7, "app_slug": "mine", "client_id": "Iv1"}
    gh = FakeGh(
        {
            ("GET", "/user/installations?per_page=100&page=1"): {"installations": filler},
            ("GET", "/user/installations?per_page=100&page=2"): {"installations": [wanted]},
        }
    )
    assert gs.find_app(gh, a_repo(), "Iv1") == gs.AppInfo(7, "mine", "Iv1")


@pytest.mark.unit
def test_find_app_uses_the_org_endpoint_for_org_repos() -> None:
    gh = FakeGh({("GET", "/orgs/o/installations?per_page=100&page=1"): {"installations": []}})
    assert gs.find_app(gh, a_repo(owner_type="Organization"), "Iv1") is None


@pytest.mark.unit
def test_find_app_falls_back_to_the_stored_app_id_without_a_client_id() -> None:
    install = {"app_id": 42, "app_slug": "mine"}
    gh = FakeGh(
        {
            ("GET", "/user/installations?per_page=100&page=1"): {"installations": [install]},
            ("GET", "/repos/o/r/actions/variables/RELEASE_APP_ID"): {"value": "42"},
        }
    )
    assert gs.find_app(gh, a_repo(), "Iv1") == gs.AppInfo(42, "mine", "Iv1")
    other = FakeGh(
        {
            ("GET", "/user/installations?per_page=100&page=1"): {"installations": [install]},
            ("GET", "/repos/o/r/actions/variables/RELEASE_APP_ID"): {"value": "43"},
        }
    )
    assert gs.find_app(other, a_repo(), "Iv1") is None
    none_stored = FakeGh(
        {("GET", "/user/installations?per_page=100&page=1"): {"installations": [install]}},
        {("GET", "/repos/o/r/actions/variables/RELEASE_APP_ID"): 404},
    )
    assert gs.find_app(none_stored, a_repo(), "Iv1") is None


def _fetch(url: str | urllib.request.Request) -> tuple[int, str]:
    """GET a URL; return the status and body, also for error statuses."""
    try:
        with urllib.request.urlopen(url, timeout=5) as reply:  # noqa: S310
            return reply.status, reply.read().decode()
    except urllib.error.HTTPError as err:
        try:
            return err.code, err.read().decode()
        finally:
            err.close()


class StopAsking(Exception):
    """Raised by a fake page prompt to end a test that would otherwise ask again."""


def _github(
    state_for: Callable[[str], str], seen: dict[str, Any], times: int = 1
) -> Callable[[str, str], None]:
    """A ``visit_page`` that plays the browser's and GitHub's part, then answers done.

    It loads the local page, reads the form, then sends the browser back to ``redirect_url``
    with a state chosen by ``state_for``. Past ``times`` calls it raises ``StopAsking``.
    """

    def visit_page(url: str, task: str) -> None:
        seen["visits"] = seen.get("visits", 0) + 1
        if seen["visits"] > times:
            raise StopAsking
        seen["task"] = task
        _, page = _fetch(url)
        action = html.unescape(re.search(r'action="([^"]*)"', page).group(1))  # type: ignore[union-attr]
        raw = re.search(r'name="manifest" value="([^"]*)"', page).group(1)  # type: ignore[union-attr]
        manifest = json.loads(html.unescape(raw))
        state = urllib.parse.parse_qs(urllib.parse.urlsplit(action).query)["state"][0]
        seen.update(action=action, manifest=manifest, page=page)
        back = f"{manifest['redirect_url']}?code=THECODE&state={state_for(state)}"
        seen["status"], _ = _fetch(back)

    return visit_page


@pytest.mark.integration
def test_receive_code_returns_the_code_for_the_right_state() -> None:
    seen: dict[str, Any] = {}
    manifest = {"name": 'x"y<z', "redirect_url": "http://placeholder/"}
    code = gs.receive_code(
        _github(lambda state: state, seen), "https://github.com/settings/apps/new", manifest, 5
    )
    assert code == "THECODE"
    assert seen["visits"] == 1
    assert 'click "Create"' in seen["task"]
    assert seen["status"] == 200
    assert seen["action"].startswith("https://github.com/settings/apps/new?state=")
    assert seen["manifest"]["name"] == 'x"y<z'
    assert seen["manifest"]["redirect_url"].startswith("http://127.0.0.1:")
    assert seen["manifest"]["redirect_url"].endswith("/done")
    assert 'x"y<z' not in seen["page"]


@pytest.mark.integration
def test_receive_code_ignores_a_wrong_state_and_asks_again(
    capsys: pytest.CaptureFixture[str],
) -> None:
    seen: dict[str, Any] = {}
    with pytest.raises(StopAsking):
        gs.receive_code(
            _github(lambda state: "wrong", seen), "https://github.com/x", {"name": "n"}, 0.3
        )
    assert seen["status"] == 404
    assert seen["visits"] == 2
    assert "has not sent the new App back yet" in capsys.readouterr().err


@pytest.mark.integration
def test_receive_code_asks_again_until_the_code_comes() -> None:
    seen: dict[str, Any] = {}
    play = _github(lambda state: state, seen, times=2)
    calls: list[str] = []

    def visit_page(url: str, task: str) -> None:
        calls.append(url)
        if len(calls) == 2:  # the first answer of done comes before "Create" is clicked
            play(url, task)

    assert gs.receive_code(visit_page, "https://github.com/x", {"name": "n"}, 0.3) == "THECODE"
    assert len(calls) == 2


def _host_check(seen: dict[str, Any]) -> Callable[[str, str], None]:
    """A ``visit_page`` that sends the right state, but under another ``Host`` name.

    That is what a web page does when it points its own domain name at 127.0.0.1. Its second
    call raises ``StopAsking``.
    """

    def visit_page(url: str, task: str) -> None:
        if "start_status" in seen:
            raise StopAsking
        port = urllib.parse.urlsplit(url).port
        other = urllib.request.Request(  # noqa: S310  (the test server's own http URL)
            url, headers={"Host": f"attacker.example:{port}"}
        )
        seen["start_status"], seen["start_page"] = _fetch(other)
        _, page = _fetch(url)
        action = html.unescape(re.search(r'action="([^"]*)"', page).group(1))  # type: ignore[union-attr]
        state = urllib.parse.parse_qs(urllib.parse.urlsplit(action).query)["state"][0]
        done = f"http://127.0.0.1:{port}/done?code=THECODE&state={state}"
        seen["status"], _ = _fetch(urllib.request.Request(done, headers={"Host": "localhost"}))

    return visit_page


@pytest.mark.integration
def test_receive_code_answers_only_its_own_host_name() -> None:
    seen: dict[str, Any] = {}
    with pytest.raises(StopAsking):
        gs.receive_code(_host_check(seen), "https://github.com/x", {"name": "n"}, 0.3)
    assert seen["start_status"] == 400
    assert "manifest" not in seen["start_page"]
    assert seen["status"] == 400


@pytest.mark.integration
def test_receive_code_stops_its_server(capsys: pytest.CaptureFixture[str]) -> None:
    seen: dict[str, Any] = {}
    gs.receive_code(_github(lambda state: state, seen), "https://github.com/x", {"name": "n"}, 5)
    with pytest.raises(urllib.error.URLError):
        _fetch(seen["manifest"]["redirect_url"])
    # The request line holds the code, so the server logs nothing.
    assert "THECODE" not in capsys.readouterr().err


@pytest.mark.unit
def test_visit_opens_the_page_on_o_and_returns_on_d(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    opened: list[str] = []
    monkeypatch.setattr(gs.webbrowser, "open", opened.append)
    prompts = answers(monkeypatch, "x", "o", "d")
    gs.visit("https://example.test/page", "Do the thing.")
    assert opened == ["https://example.test/page"]
    assert prompts == ["[o]pen in browser / [d]one: "] * 3
    out = capsys.readouterr().out
    assert "Do the thing." in out
    assert "https://example.test/page" in out
    assert "Please answer 'o' or 'd'." in out


@pytest.mark.unit
def test_visit_is_asked_even_with_yes(monkeypatch: pytest.MonkeyPatch) -> None:
    asked: list[str] = []

    def fake_input(prompt: str) -> str:
        asked.append(prompt)
        return "d"

    monkeypatch.setattr("builtins.input", fake_input)
    gs.set_assume_yes(True)
    gs.visit("https://example.test/page", "Do the thing.")
    assert len(asked) == 1


@pytest.mark.unit
def test_a_closed_stdin_is_a_clear_error(monkeypatch: pytest.MonkeyPatch) -> None:
    answers(monkeypatch)
    with pytest.raises(gs.SettingsError, match="Run this in a terminal, or pass -y"):
        gs.confirm("Go on?")
    with pytest.raises(gs.SettingsError, match="Run this in a terminal"):
        gs.visit("https://example.test/page", "Do the thing.")


@pytest.mark.unit
def test_no_stops_before_the_change_and_keeps_earlier_ones(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    gh = FakeGh(
        errors={
            ("GET", "/repos/o/r/vulnerability-alerts"): 404,
            ("GET", "/repos/o/r/automated-security-fixes"): 404,
        }
    )
    prompts = answers(monkeypatch, "y", "n")
    with pytest.raises(gs.Aborted):
        gs.ensure_security_updates(gh, a_repo())
    assert prompts == [
        "Turn on Dependabot alerts? [y/n] ",
        "Turn on Dependabot security updates? [y/n] ",
    ]
    assert gh.count("PUT", "/repos/o/r/vulnerability-alerts") == 1
    assert gh.count("PUT", "/repos/o/r/automated-security-fixes") == 0
    assert gs._applied == ["turned on Dependabot alerts"]


@pytest.mark.unit
def test_gh_api_shows_each_change_but_not_reads_or_quiet_calls(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def fake_run(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(args, 0, "{}", "")

    monkeypatch.setattr(gs.subprocess, "run", fake_run)
    gh = gs.Gh("/bin/gh", GITHUB)
    gh.api("GET", "/repos/o/r")
    gh.api("PATCH", "/repos/o/r", {"has_issues": True})
    gh.api("POST", "/app-manifests/SECRETCODE/conversions", quiet=True)
    out = capsys.readouterr().out
    assert "> gh api --hostname github.com -X PATCH /repos/o/r --input -" in out
    assert "GET" not in out
    assert "SECRETCODE" not in out


CONVERSION = {
    "id": 7,
    "slug": "my-app",
    "client_id": "Iv1",
    "pem": "PEMSECRET",
    "client_secret": "CLIENT-SECRET",
    "webhook_secret": "WEBHOOK-SECRET",
}
INSTALLATIONS = ("GET", "/user/installations?per_page=100&page=1")
INSTALLED = {"installations": [{"app_id": 7, "app_slug": "my-app", "client_id": "Iv1"}]}


def _create(
    monkeypatch: pytest.MonkeyPatch,
    gh: FakeGh,
    repo: Any = None,
    installed: bool = True,
) -> tuple[Any, list[str], dict[str, Any]]:
    """Run ``create_app`` with GitHub's part and the page prompts faked.

    The install page is answered done; when ``installed`` is False the App shows up as
    installed only from the second answer on.
    """
    got: dict[str, Any] = {}

    def fake_receive(visit_page: Any, post_url: str, manifest: Any, wait: float) -> str:
        got.update(post_url=post_url, manifest=manifest)
        return "CODE"

    monkeypatch.setattr(gs, "receive_code", fake_receive)
    gh.responses[("POST", "/app-manifests/CODE/conversions")] = dict(CONVERSION)
    if installed:
        gh.responses[INSTALLATIONS] = INSTALLED
    opened: list[str] = []

    def visit_page(url: str, task: str) -> None:
        gh.events.append("visit")
        opened.append(url)
        got["install_task"] = task
        if len(opened) == 2 and INSTALLATIONS not in gh.errors:
            gh.responses[INSTALLATIONS] = INSTALLED

    app = gs.create_app(gh, repo or a_repo(), visit_page=visit_page, wait=0)
    return app, opened, got


@pytest.mark.unit
def test_create_app_posts_to_the_user_or_org_page(monkeypatch: pytest.MonkeyPatch) -> None:
    _, _, got = _create(monkeypatch, FakeGh())
    assert got["post_url"] == "https://github.com/settings/apps/new"
    assert got["manifest"]["name"].startswith("r-release-")
    gh = FakeGh({("GET", "/orgs/octo-org/installations?per_page=100&page=1"): INSTALLED})
    _, _, got = _create(monkeypatch, gh, a_repo(owner="octo-org", owner_type="Organization"))
    assert got["post_url"] == "https://github.com/organizations/octo-org/settings/apps/new"


@pytest.mark.unit
def test_create_app_uses_the_repos_host(monkeypatch: pytest.MonkeyPatch) -> None:
    listed = ("GET", "/orgs/octo-org/installations?per_page=100&page=1")
    gh = FakeGh({listed: INSTALLED}, host=GHE)
    repo = a_repo(host=GHE, owner="octo-org", owner_type="Organization")
    _, opened, got = _create(monkeypatch, gh, repo)
    assert got["post_url"] == "https://octo.ghe.com/organizations/octo-org/settings/apps/new"
    assert got["manifest"]["url"] == "https://octo.ghe.com/o/r"
    assert got["manifest"]["hook_attributes"]["url"] == "https://octo.ghe.com/o/r"
    assert opened == ["https://octo.ghe.com/apps/my-app/installations/new"]
    targets = [args[args.index("--repo") + 1] for args, _ in gh.runs]
    assert targets == ["octo.ghe.com/o/r"] * 3


@pytest.mark.unit
def test_rulesets_on_ghe_com_name_that_hosts_actions_app() -> None:
    # The Actions app has another id on each host. Only its checks may count.
    gh = FakeGh({("GET", "/apps/github-actions"): {"id": 42}}, host=GHE)
    main = gs.shared_rulesets(gs.actions_app_id(gh))[0]
    checks = next(r for r in main["rules"] if r["type"] == "required_status_checks")
    assert checks["parameters"]["required_status_checks"] == [
        {"context": "CI summary", "integration_id": 42}
    ]


@pytest.mark.unit
@pytest.mark.parametrize("reply", [None, {}, {"id": None}, {"id": "x"}, []])
def test_an_actions_app_reply_without_an_id_is_a_settings_error(reply: object) -> None:
    gh = FakeGh({("GET", "/apps/github-actions"): reply}, host=GHE)
    with pytest.raises(gs.SettingsError, match=r"octo\.ghe\.com.*GitHub Actions app"):
        gs.actions_app_id(gh)


@pytest.mark.unit
def test_create_app_stores_the_key_as_a_secret_and_never_on_disk(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    gh = FakeGh()
    app, _, _ = _create(monkeypatch, gh)
    assert app == gs.AppInfo(7, "my-app", "Iv1")
    assert gh.runs[0] == (
        ("secret", "set", "RELEASE_APP_PRIVATE_KEY", "--repo", "github.com/o/r"),
        "PEMSECRET",
    )
    assert gh.runs[1] == (
        ("variable", "set", "RELEASE_APP_CLIENT_ID", "--repo", "github.com/o/r", "--body", "Iv1"),
        None,
    )
    assert gh.runs[2] == (
        ("variable", "set", "RELEASE_APP_ID", "--repo", "github.com/o/r", "--body", "7"),
        None,
    )
    for path in tmp_path.rglob("*"):
        if path.is_file():
            assert "PEMSECRET" not in path.read_text(errors="ignore")
    shown = capsys.readouterr()
    for text in (shown.out, shown.err):
        for secret in ("PEMSECRET", "CLIENT-SECRET", "WEBHOOK-SECRET"):
            assert secret not in text


@pytest.mark.parametrize("code", ["abc/../../user", "abc?x=1", "", "abc def", "ab%2F"])
@pytest.mark.unit
def test_create_app_refuses_a_code_that_is_not_letters_and_digits(
    monkeypatch: pytest.MonkeyPatch, code: str
) -> None:
    # The code goes into an API path that gh calls with the maintainer's admin login.
    monkeypatch.setattr(gs, "receive_code", lambda *args: code)
    gh = FakeGh()
    with pytest.raises(gs.SettingsError, match="code"):
        gs.create_app(gh, a_repo(), visit_page=lambda url, task: None)
    assert gh.calls == []


@pytest.mark.unit
def test_create_app_errors_never_echo_the_key(monkeypatch: pytest.MonkeyPatch) -> None:
    gh = FakeGh()
    gh.run_error = gs.GhError("gh: forbidden KEY (HTTP 403)", 403)
    with pytest.raises(gs.SettingsError) as info:
        _create(monkeypatch, gh)
    assert "forbidden" not in str(info.value)
    assert info.value.__cause__ is None


@pytest.mark.unit
def test_create_app_opens_the_install_page_and_checks_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    gh = FakeGh()
    _, opened, _ = _create(monkeypatch, gh)
    assert opened == ["https://github.com/apps/my-app/installations/new"]
    check = gh.events.index("api GET /user/installations?per_page=100&page=1")
    assert gh.events.index("visit") < check


@pytest.mark.unit
def test_create_app_asks_again_until_the_app_is_installed(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    app, opened, got = _create(monkeypatch, FakeGh(), installed=False)
    assert app.slug == "my-app"
    assert opened == ["https://github.com/apps/my-app/installations/new"] * 2
    assert 'choose o/r, and click "Install"' in got["install_task"]
    shown = capsys.readouterr()
    assert "WARNING: the App is not installed on o/r yet" in shown.err
    assert "The App is installed on o/r." in shown.out


@pytest.mark.unit
def test_create_app_shows_each_command_without_the_key_or_code(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _create(monkeypatch, FakeGh())
    out = capsys.readouterr().out
    assert "> gh api --hostname github.com -X POST /app-manifests/<code>/conversions" in out
    assert "> gh secret set RELEASE_APP_PRIVATE_KEY --repo github.com/o/r (value on stdin)" in out
    assert "> gh variable set RELEASE_APP_CLIENT_ID --repo github.com/o/r --body Iv1" in out
    assert "/app-manifests/CODE/" not in out


def _main_setup(monkeypatch: pytest.MonkeyPatch, tty: bool, missing: list[str]) -> list[Any]:
    """Fake everything ``main`` touches; return the list that records ``create_app`` calls."""
    created: list[Any] = []
    monkeypatch.setattr(gs, "read_features", lambda root: frozenset({"security_automerge"}))
    monkeypatch.setattr(gs, "find_gh", lambda host: FakeGh())
    # The tests must pass from a copy of the files that is not a git checkout too.
    monkeypatch.setattr(gs, "checkout_root", lambda cwd: cwd)
    monkeypatch.setattr(gs, "resolve_repo", lambda cwd: (GITHUB, "o/r"))
    monkeypatch.setattr(gs, "read_repo", lambda gh, name: a_repo())
    monkeypatch.setattr(
        gs, "ensure_security_updates", lambda gh, repo: [gs.applied("turned on alerts")]
    )
    monkeypatch.setattr(gs, "ensure_merge_methods", lambda gh, repo: [])
    monkeypatch.setattr(gs, "ensure_issues", lambda gh, repo: [])
    monkeypatch.setattr(gs, "app_missing", lambda gh, repo: missing)
    monkeypatch.setattr(
        gs,
        "ensure_rulesets",
        lambda gh, repo, title, wanted: [gs.applied("created ruleset x")],
    )
    monkeypatch.setattr(gs, "create_app", lambda gh, repo: created.append(repo))
    monkeypatch.setattr(gs.sys, "stdin", type("Stdin", (), {"isatty": lambda self: tty})())
    return created


@pytest.mark.unit
def test_main_without_a_terminal_skips_the_app_and_exits_1(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    created = _main_setup(monkeypatch, False, ["RELEASE_APP_CLIENT_ID"])
    assert gs.main([]) == 1
    shown = capsys.readouterr()
    assert created == []
    assert "turned on alerts" in shown.out
    assert "created ruleset x" in shown.out
    assert "GitHub App missing (RELEASE_APP_CLIENT_ID)" in shown.err
    assert shown.err.startswith("ERROR:")


@pytest.mark.unit
def test_main_asks_before_creating_the_app(monkeypatch: pytest.MonkeyPatch) -> None:
    created = _main_setup(monkeypatch, True, ["RELEASE_APP_CLIENT_ID"])
    prompts = answers(monkeypatch, "y")
    assert gs.main([]) == 0
    assert len(created) == 1
    assert prompts[0].startswith("Register a GitHub App for o/r?")


@pytest.mark.unit
def test_main_no_at_the_app_stops_and_lists_what_was_done(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    created = _main_setup(monkeypatch, True, ["RELEASE_APP_CLIENT_ID"])
    answers(monkeypatch, "n")
    assert gs.main([]) == 1
    shown = capsys.readouterr()
    assert created == []
    assert "Aborted by user." in shown.err
    assert "NOT undone:\n  - turned on alerts\n" in shown.out
    # Nothing after the stop runs: only the first group of rulesets was made.
    assert shown.out.count("  - created ruleset x") == 1


@pytest.mark.unit
def test_main_yes_flag_answers_the_prompts(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    created = _main_setup(monkeypatch, True, ["RELEASE_APP_CLIENT_ID"])
    gs.set_assume_yes(False)
    monkeypatch.setattr("builtins.input", lambda prompt: pytest.fail("prompted"))
    assert gs.main(["-y"]) == 0
    assert len(created) == 1
    assert "(auto: --yes)" in capsys.readouterr().out


@pytest.mark.unit
def test_main_ctrl_c_exits_130_and_lists_what_was_done(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _main_setup(monkeypatch, False, [])

    def interrupt(gh: Any, repo: Any) -> list[str]:
        raise KeyboardInterrupt

    monkeypatch.setattr(gs, "ensure_merge_methods", interrupt)
    assert gs.main([]) == 130
    shown = capsys.readouterr()
    assert "Stopped by Ctrl+C." in shown.err
    assert "  - turned on alerts" in shown.out


@pytest.mark.unit
def test_main_error_lists_what_was_done(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _main_setup(monkeypatch, False, [])

    def fail(gh: Any, repo: Any) -> list[str]:
        raise gs.SettingsError("boom")

    monkeypatch.setattr(gs, "ensure_merge_methods", fail)
    assert gs.main([]) == 1
    shown = capsys.readouterr()
    assert "ERROR: GitHub settings not applied: boom" in shown.err
    assert "  - turned on alerts" in shown.out


@pytest.mark.unit
def test_main_gives_the_rulesets_the_app_id_from_the_variable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: list[Any] = []
    gh = FakeGh({("GET", "/repos/o/r/actions/variables/RELEASE_APP_ID"): {"value": "7"}})
    _main_setup(monkeypatch, False, [])
    monkeypatch.setattr(gs, "find_gh", lambda host: gh)

    def fake_rulesets(g: Any, repo: Any, title: str, wanted: Any) -> list[str]:
        seen.append((title, wanted))
        return []

    monkeypatch.setattr(gs, "ensure_rulesets", fake_rulesets)
    assert gs.main([]) == 0
    assert [title for title, _ in seen] == ["Rulesets", "Release tags"]
    assert seen[1][1] == [gs.tag_create_ruleset(7)]
    assert not [call for call in gh.calls if "installations" in call[1]]


@pytest.mark.unit
def test_main_warns_and_exits_0_when_the_installations_list_is_refused(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    seen: list[Any] = []
    gh = FakeGh(
        {("GET", "/repos/o/r/actions/variables/RELEASE_APP_CLIENT_ID"): {"value": "Iv1"}},
        {
            ("GET", "/repos/o/r/actions/variables/RELEASE_APP_ID"): 404,
            INSTALLATIONS: 403,
        },
    )
    _main_setup(monkeypatch, False, [])
    monkeypatch.setattr(gs, "find_gh", lambda host: gh)

    def fake_rulesets(g: Any, repo: Any, title: str, wanted: Any) -> list[str]:
        seen.append((title, wanted))
        return []

    monkeypatch.setattr(gs, "ensure_rulesets", fake_rulesets)
    assert gs.main([]) == 0
    shown = capsys.readouterr()
    # Without the App's id the tag create ruleset is left alone.
    assert [title for title, _ in seen] == ["Rulesets"]
    assert "turned on alerts" in shown.out
    assert "App id unknown, 'tag create' ruleset left alone" in shown.err


CLIENT_ID = ("GET", "/repos/o/r/actions/variables/RELEASE_APP_CLIENT_ID")
APP_ID = ("GET", "/repos/o/r/actions/variables/RELEASE_APP_ID")


@pytest.mark.unit
def test_main_warns_when_the_app_is_registered_but_not_installed(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # The App was uninstalled or deleted; its variable and secret are still there.
    gh = FakeGh({CLIENT_ID: {"value": "Iv1"}, APP_ID: {"value": "7"}, INSTALLATIONS: {}})
    _main_setup(monkeypatch, False, [])
    monkeypatch.setattr(gs, "find_gh", lambda host: gh)
    assert gs.main([]) == 0
    err = capsys.readouterr().err
    assert err.startswith("WARNING: the GitHub App (RELEASE_APP_CLIENT_ID) is not installed on o/r")
    assert "delete the RELEASE_APP_CLIENT_ID variable" in err


@pytest.mark.unit
def test_main_says_nothing_about_an_installed_app(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    gh = FakeGh({CLIENT_ID: {"value": "Iv1"}, APP_ID: {"value": "7"}, INSTALLATIONS: INSTALLED})
    _main_setup(monkeypatch, False, [])
    monkeypatch.setattr(gs, "find_gh", lambda host: gh)
    assert gs.main([]) == 0
    assert capsys.readouterr().err == ""


@pytest.mark.unit
def test_main_install_check_is_best_effort(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # The list needs token scopes that gh's login may lack: no warning, no failure.
    gh = FakeGh({CLIENT_ID: {"value": "Iv1"}, APP_ID: {"value": "7"}}, {INSTALLATIONS: 403})
    _main_setup(monkeypatch, False, [])
    monkeypatch.setattr(gs, "find_gh", lambda host: gh)
    assert gs.main([]) == 0
    assert capsys.readouterr().err == ""


@pytest.mark.unit
def test_create_app_warns_when_the_install_check_is_refused(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    gh = FakeGh(errors={INSTALLATIONS: 403})
    app, _, _ = _create(monkeypatch, gh, installed=False)
    assert app == gs.AppInfo(7, "my-app", "Iv1")
    err = capsys.readouterr().err
    assert "could not confirm the App install" in err
    assert "https://github.com/apps/my-app/installations/new" in err


# --- libraries -----------------------------------------------------------------------

OPENSSL = shutil.which("openssl")
VARIABLES_PAGE = "/repos/o/r/actions/variables?per_page=30&page={}"
PAT_SECRET = ("GET", "/repos/o/r/dependabot/secrets/DEPENDABOT_PAT_OCTO")
DEPS_ON = frozenset({"private_repo_deps"})


def terminal(monkeypatch: pytest.MonkeyPatch, tty: bool = True) -> None:
    """Make standard input a terminal, or not."""
    monkeypatch.setattr(gs.sys, "stdin", type("Stdin", (), {"isatty": lambda self: tty})())


def pem(body: bytes, label: str = "RSA PRIVATE KEY") -> str:
    """A PEM file with this content and label."""
    return f"-----BEGIN {label}-----\n{base64.b64encode(body).decode()}\n-----END {label}-----\n"


# SEQUENCE { version 0, modulus 0x00c1, exponent 65537 }: the start of a real key's content.
KEY = pem(bytes.fromhex("300c 020100 020200c1 0203010001"))


@pytest.mark.unit
@pytest.mark.parametrize(
    ("text", "names"),
    [
        (
            "octo-org/my-lib",
            (
                "LIB_OCTO_ORG_MY_LIB_CLIENT_ID",
                "LIB_OCTO_ORG_MY_LIB_APP_KEY",
                "LIB_OCTO_ORG_MY_LIB_KEY_FINGERPRINT",
                "DEPENDABOT_PAT_OCTO_ORG",
            ),
        ),
        (
            "acme.ghe.com/team/lib.x",
            (
                "LIB_ACME_TEAM_LIB_X_CLIENT_ID",
                "LIB_ACME_TEAM_LIB_X_APP_KEY",
                "LIB_ACME_TEAM_LIB_X_KEY_FINGERPRINT",
                "DEPENDABOT_PAT_ACME_TEAM",
            ),
        ),
    ],
)
def test_library_names(text: str, names: tuple[str, ...]) -> None:
    got = gs.library_names(gs.parse_library(text))
    assert (got.client_id, got.key, got.fingerprint, got.pat) == names


@pytest.mark.unit
@pytest.mark.parametrize(
    "text",
    [
        "lib",
        "o/.git",
        "gitlab.com/o/r",
        "a/b/c/d",
        "o/",
        "o/r x",
        "https://github.com/o/r",
        "-x/r",
        "o/..",
    ],
)
def test_parse_library_refuses(text: str) -> None:
    with pytest.raises(gs.SettingsError, match=r"\[HOST/\]OWNER/LIBRARY"):
        gs.parse_library(text)


@pytest.mark.unit
def test_library_address_always_names_the_host() -> None:
    assert gs.parse_library("o/r").address == "github.com/o/r"
    assert gs.parse_library("Acme.ghe.com/o/r").address == "acme.ghe.com/o/r"
    # As in a clone address. GitHub allows no repo name that ends in .git.
    assert gs.parse_library("o/r.git").address == "github.com/o/r"


@pytest.mark.unit
@pytest.mark.parametrize("owner", ["octo-org", "a" * 39])
def test_pat_form_url_fills_in_the_form(owner: str) -> None:
    url = urllib.parse.urlsplit(gs.pat_form_url("github.com", owner))
    query = dict(urllib.parse.parse_qsl(url.query))
    assert (url.netloc, url.path) == ("github.com", "/settings/personal-access-tokens/new")
    assert (query["target_name"], query["expires_in"], query["contents"]) == (owner, "366", "read")
    assert len(query["name"]) <= 40


@pytest.mark.unit
def test_api_url() -> None:
    assert gs.api_url("github.com") == "https://api.github.com"
    assert gs.api_url("acme.ghe.com") == "https://api.acme.ghe.com"


@pytest.mark.integration
@pytest.mark.skipif(OPENSSL is None, reason="needs openssl")
def test_key_fingerprint_matches_openssl(tmp_path: Path) -> None:
    assert OPENSSL is not None
    path = tmp_path / "key.pem"

    def openssl(*args: str, stdin: bytes | None = None) -> bytes:
        done = subprocess.run(  # noqa: S603
            [str(OPENSSL), *args], input=stdin, capture_output=True, check=True
        )
        return done.stdout

    try:
        openssl("genrsa", "-traditional", "-out", str(path), "2048")
    except subprocess.CalledProcessError:
        pytest.skip("this openssl has no genrsa -traditional")
    der = openssl("rsa", "-in", str(path), "-pubout", "-outform", "DER")
    digest = openssl("sha256", "-binary", stdin=der)
    assert gs.key_fingerprint(gs.read_key(path)) == f"SHA256:{base64.b64encode(digest).decode()}"


@pytest.mark.unit
@pytest.mark.parametrize(
    "content",
    [
        None,
        "",
        pem(b"HIDDEN", "PUBLIC KEY"),
        pem(b"HIDDEN", "PRIVATE KEY"),
        pem(b"HIDDEN"),
        KEY.replace("MAwC", "HIDDEN!"),
        # Cut short, as by a download that stopped.
        pem(bytes.fromhex("300c 020100 020200c1 0203")),
    ],
    ids=["missing", "empty", "public", "pkcs8", "not-der", "not-base64", "cut-short"],
)
def test_read_key_refuses_other_files(tmp_path: Path, content: str | None) -> None:
    path = tmp_path / "key.pem"
    if content is not None:
        path.write_text(content)
    with pytest.raises(gs.SettingsError, match=r"key\.pem") as caught:
        gs.read_key(path)
    for part in ("HIDDEN", base64.b64encode(b"HIDDEN").decode()):
        assert part not in str(caught.value)


def _share(
    monkeypatch: pytest.MonkeyPatch, gh: FakeGh, repo: Any = None, key: str = "PEMSECRET"
) -> tuple[list[str], dict[str, Any]]:
    """Run ``share_library`` with GitHub's part faked; return the pages shown and the manifest.

    The task shown with the last page is added to the manifest's dict as ``task``.
    """
    got: dict[str, Any] = {}

    def fake_receive(visit_page: Any, post_url: str, manifest: Any, wait: float) -> str:
        got.update(post_url=post_url, manifest=manifest)
        return "CODE"

    monkeypatch.setattr(gs, "receive_code", fake_receive)
    gh.responses[("POST", "/app-manifests/CODE/conversions")] = {**CONVERSION, "pem": key}
    gh.responses.setdefault(INSTALLATIONS, INSTALLED)
    opened: list[str] = []
    tasks: list[str] = []

    def visit_page(url: str, task: str) -> None:
        opened.append(url)
        tasks.append(task)

    gs.share_library(gh, repo or a_repo(private=True), visit_page=visit_page)
    got["task"] = tasks[-1]
    return opened, got


@pytest.mark.unit
def test_share_library_asks_to_delete_the_key_nobody_has(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # GitHub makes a key with each new App. It refuses to delete an App's only key, so the
    # project's key has to come first.
    terminal(monkeypatch)
    _, got = _share(monkeypatch, FakeGh(), key=KEY)
    task = got["task"]
    assert gs.key_fingerprint(KEY) in task
    assert task.index("Generate a private key") < task.index("delete the key")
    shown = capsys.readouterr()
    assert KEY.splitlines()[1] not in shown.out + shown.err + task


@pytest.mark.unit
def test_share_library_later_runs_ask_to_delete_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    terminal(monkeypatch)
    _, got = _share(monkeypatch, FakeGh(dict(REGISTERED)))
    assert "delete" not in got["task"]


REGISTERED = {
    ("GET", VARIABLES + "LIBRARY_APP_CLIENT_ID"): {"value": "Iv1"},
    ("GET", VARIABLES + "LIBRARY_APP_ID"): {"value": "7"},
    ("GET", VARIABLES + "LIBRARY_APP_SLUG"): {"value": "my-app"},
}


@pytest.mark.unit
def test_share_library_registers_a_read_only_app(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    terminal(monkeypatch)
    gh = FakeGh()
    opened, got = _share(monkeypatch, gh)
    assert got["manifest"]["default_permissions"] == {"contents": "read"}
    assert got["manifest"]["public"] is False
    assert got["manifest"]["name"].startswith("r-read-")
    assert opened == [
        "https://github.com/apps/my-app/installations/new",
        "https://github.com/settings/apps/my-app",
    ]
    stored = {args[2]: args[-1] for args, _ in gh.runs}
    assert stored == {
        "LIBRARY_APP_CLIENT_ID": "Iv1",
        "LIBRARY_APP_ID": "7",
        "LIBRARY_APP_SLUG": "my-app",
    }
    assert {args[0] for args, _ in gh.runs} == {"variable"}
    shown = capsys.readouterr()
    assert "PEMSECRET" not in shown.out + shown.err


@pytest.mark.unit
@pytest.mark.parametrize(
    ("overrides", "page", "address"),
    [
        ({}, "https://github.com/settings/apps/my-app", "o/r"),
        (
            {"owner_type": "Organization", "host": GHE},
            "https://octo.ghe.com/organizations/o/settings/apps/my-app",
            "octo.ghe.com/o/r",
        ),
    ],
)
def test_share_library_with_an_app_only_makes_a_key(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    overrides: dict[str, Any],
    page: str,
    address: str,
) -> None:
    terminal(monkeypatch)
    org_list = ("GET", "/orgs/o/installations?per_page=100&page=1")
    gh = FakeGh({**REGISTERED, org_list: INSTALLED})
    opened, got = _share(monkeypatch, gh, a_repo(private=True, **overrides))
    assert opened == [page]
    assert "manifest" not in got
    assert gh.runs == []
    out = capsys.readouterr().out
    assert gs.pat_form_url(overrides.get("host", GITHUB), "o") in out
    assert out.rstrip().endswith(
        f"uv run scripts/github_settings.py add-library {address} --client-id Iv1 --key-file <path>"
    )


@pytest.mark.unit
def test_share_library_installs_an_app_that_was_left_uninstalled(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # An earlier run stopped after it registered the App.
    terminal(monkeypatch)
    gh = FakeGh({**REGISTERED, INSTALLATIONS: {}})
    opened: list[str] = []

    def visit_page(url: str, task: str) -> None:
        opened.append(url)
        gh.responses[INSTALLATIONS] = INSTALLED

    gs.share_library(gh, a_repo(private=True), visit_page=visit_page)
    assert opened[0] == "https://github.com/apps/my-app/installations/new"
    # The App may be gone. Then the install page never works, so say how to start over.
    assert "delete the LIBRARY_APP_CLIENT_ID variable" in capsys.readouterr().err


@pytest.mark.unit
def test_share_library_refuses_a_public_repo(monkeypatch: pytest.MonkeyPatch) -> None:
    terminal(monkeypatch)
    gh = FakeGh()
    with pytest.raises(gs.SettingsError, match="public"):
        gs.share_library(gh, a_repo())
    assert gh.events == []


@pytest.mark.unit
def test_share_library_needs_a_terminal(monkeypatch: pytest.MonkeyPatch) -> None:
    terminal(monkeypatch, tty=False)
    gh = FakeGh()
    with pytest.raises(gs.SettingsError, match="terminal"):
        gs.share_library(gh, a_repo(private=True))
    assert gh.runs == []


def _add(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    gh: FakeGh,
    pat: str | None = "",
    library: str = "octo/lib",
    features: frozenset[str] | None = DEPS_ON,
    repo: Any = None,
    tty: bool = True,
) -> tuple[Path, list[str]]:
    """Run ``add_library``, with ``pat`` pasted, or a closed input when None.

    Returns:
        The key file's path and the pages shown.
    """
    terminal(monkeypatch, tty)

    def fake_getpass(prompt: str) -> str:
        if pat is None:
            raise EOFError
        return pat

    monkeypatch.setattr("getpass.getpass", fake_getpass)
    key_file = tmp_path / "key.pem"
    key_file.write_text(KEY)
    opened: list[str] = []
    gs.add_library(
        gh,
        repo or a_repo(),
        gs.parse_library(library),
        "Iv9",
        key_file,
        features,
        visit_page=lambda url, task: opened.append(url),
    )
    return key_file, opened


@pytest.mark.unit
def test_add_library_stores_the_key_and_ids(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    gh = FakeGh(errors={PAT_SECRET: 404})
    key_file, opened = _add(monkeypatch, tmp_path, gh, pat=" PATVALUE\n")
    to_repo = ("--repo", "github.com/o/r")
    fingerprint = f"github.com/octo/lib {gs.key_fingerprint(KEY)}"
    assert gh.runs == [
        (("secret", "set", "LIB_OCTO_LIB_APP_KEY", *to_repo), KEY),
        (("secret", "set", "LIB_OCTO_LIB_APP_KEY", *to_repo, "--app", "dependabot"), KEY),
        (("variable", "set", "LIB_OCTO_LIB_CLIENT_ID", *to_repo, "--body", "Iv9"), None),
        (
            ("variable", "set", "LIB_OCTO_LIB_KEY_FINGERPRINT", *to_repo, "--body", fingerprint),
            None,
        ),
        (("secret", "set", "DEPENDABOT_PAT_OCTO", "--app", "dependabot", *to_repo), "PATVALUE"),
    ]
    assert opened == [gs.pat_form_url(GITHUB, "octo")]
    assert not key_file.exists()
    shown = capsys.readouterr()
    for secret in ("PATVALUE", KEY.splitlines()[1]):
        assert secret not in shown.out + shown.err
    replace = "gh secret set DEPENDABOT_PAT_OCTO --app dependabot --repo github.com/o/r"
    after_storing = shown.out.split("stored the PAT", 1)[1]
    assert replace in after_storing


@pytest.mark.unit
def test_add_library_can_keep_the_key_file(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    prompts = answers(monkeypatch, "y", "n")
    gh = FakeGh(errors={PAT_SECRET: 404})
    key_file, _ = _add(monkeypatch, tmp_path, gh, pat="PATVALUE")
    assert key_file.read_text() == KEY
    assert "key.pem" in prompts[1]
    assert gh.runs[-1][1] == "PATVALUE"


@pytest.mark.unit
def test_add_library_goes_on_when_the_input_closes_at_the_key_file(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    answers(monkeypatch, "y")  # then the input is closed
    gh = FakeGh(errors={PAT_SECRET: 404})
    key_file, _ = _add(monkeypatch, tmp_path, gh, pat=None)
    assert key_file.exists()
    assert "client-id: ${{ vars.LIB_OCTO_LIB_CLIENT_ID }}" in capsys.readouterr().out


@pytest.mark.unit
def test_add_library_goes_on_when_the_input_closes_at_the_pat_page(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    terminal(monkeypatch)
    answers(monkeypatch, "y", "n")  # then the real page prompt finds the input closed
    monkeypatch.setattr("getpass.getpass", lambda prompt: pytest.fail("asked for the PAT"))
    key_file = tmp_path / "key.pem"
    key_file.write_text(KEY)
    gh = FakeGh(errors={PAT_SECRET: 404})
    gs.add_library(gh, a_repo(), gs.parse_library("octo/lib"), "Iv9", key_file, DEPS_ON)
    assert len(gh.runs) == 4
    assert "no PAT stored" in capsys.readouterr().err


@pytest.mark.unit
@pytest.mark.parametrize("client_id", ["", "<id>", "Iv1 x", "-x", "SHA256:abc="])
def test_add_library_refuses_text_that_is_no_client_id(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, client_id: str
) -> None:
    key_file = tmp_path / "key.pem"
    key_file.write_text(KEY)
    gh = FakeGh()
    with pytest.raises(gs.SettingsError, match="client id"):
        gs.add_library(gh, a_repo(), gs.parse_library("o/lib"), client_id, key_file, DEPS_ON)
    assert gh.events == []


@pytest.mark.unit
def test_add_library_no_stops_before_anything_is_stored(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    answers(monkeypatch, "n")
    gh = FakeGh()
    with pytest.raises(gs.Aborted):
        _add(monkeypatch, tmp_path, gh)
    assert gh.runs == []
    assert (tmp_path / "key.pem").exists()


@pytest.mark.unit
def test_add_library_with_a_stored_pat_asks_for_none(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    gh = FakeGh({PAT_SECRET: {"name": "DEPENDABOT_PAT_OCTO"}})
    _, opened = _add(monkeypatch, tmp_path, gh, pat="UNUSED")
    assert opened == []
    assert len(gh.runs) == 4
    out = capsys.readouterr().out
    assert "The person who created the PAT must add octo/lib to it" in out


@pytest.mark.unit
@pytest.mark.parametrize("pat", ["", "  ", None])
def test_add_library_goes_on_without_a_pat(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    pat: str | None,
) -> None:
    gh = FakeGh(errors={PAT_SECRET: 404})
    _add(monkeypatch, tmp_path, gh, pat=pat)
    assert len(gh.runs) == 4
    shown = capsys.readouterr()
    assert "Dependabot cannot update the project's Python dependencies" in shown.err
    later = "gh secret set DEPENDABOT_PAT_OCTO --app dependabot --repo github.com/o/r"
    assert later in shown.out


@pytest.mark.unit
def test_add_library_without_a_terminal_skips_the_pat(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    gh = FakeGh(errors={PAT_SECRET: 404})
    _, opened = _add(monkeypatch, tmp_path, gh, pat="UNUSED", tty=False)
    assert opened == []
    assert len(gh.runs) == 4
    assert "Dependabot cannot update" in capsys.readouterr().err


@pytest.mark.unit
@pytest.mark.parametrize(
    ("library", "stored"),
    [
        # Two names that differ only in characters a secret's name cannot hold.
        ("octo/lib.x", "github.com/octo/lib-x"),
        # Two accounts whose PATs would get one name.
        ("acme.ghe.com/team/a", "github.com/acme-team/b"),
    ],
)
def test_add_library_refuses_names_another_library_uses(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, library: str, stored: str
) -> None:
    names = gs.library_names(gs.parse_library(stored))
    first = [{"name": f"V{i}", "value": "x"} for i in range(30)]
    second = [{"name": names.fingerprint, "value": f"{stored} SHA256:x"}]
    gh = FakeGh(
        {
            ("GET", VARIABLES_PAGE.format(1)): {"variables": first},
            ("GET", VARIABLES_PAGE.format(2)): {"variables": second},
        }
    )
    with pytest.raises(gs.SettingsError) as caught:
        _add(monkeypatch, tmp_path, gh, library=library)
    assert gs.parse_library(library).address in str(caught.value)
    assert stored in str(caught.value)
    assert gh.runs == []


@pytest.mark.unit
def test_add_library_again_replaces_what_is_stored(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # GitHub ignores case in owner and repo names, so this is the same library.
    stored = [
        {"name": "LIB_OCTO_LIB_KEY_FINGERPRINT", "value": "github.com/Octo/Lib SHA256:old"},
        {"name": "LIB_OCTO_OTHER_KEY_FINGERPRINT", "value": "github.com/octo/other SHA256:x"},
        {"name": "LIB_BROKEN_KEY_FINGERPRINT", "value": "nonsense"},
    ]
    gh = FakeGh(
        {
            ("GET", VARIABLES_PAGE.format(1)): {"variables": stored},
            PAT_SECRET: {"name": "DEPENDABOT_PAT_OCTO"},
        }
    )
    _add(monkeypatch, tmp_path, gh)
    assert len(gh.runs) == 4


@pytest.mark.unit
def test_add_library_with_a_bad_key_file_stores_nothing(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    terminal(monkeypatch)
    key_file = tmp_path / "key.pem"
    key_file.write_text(pem(b"x", "PUBLIC KEY"))
    gh = FakeGh()
    library = gs.parse_library("octo/lib")
    with pytest.raises(gs.SettingsError, match=r"key\.pem"):
        gs.add_library(gh, a_repo(), library, "Iv9", key_file, DEPS_ON)
    assert gh.events == []


@pytest.mark.unit
def test_add_library_needs_the_feature(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    gh = FakeGh()
    with pytest.raises(gs.SettingsError, match="private_repo_deps"):
        _add(monkeypatch, tmp_path, gh, features=frozenset())
    assert gh.events == []


@pytest.mark.unit
def test_add_library_without_a_project_config_warns_and_goes_on(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    gh = FakeGh(errors={PAT_SECRET: 404})
    _add(monkeypatch, tmp_path, gh, features=None)
    assert len(gh.runs) == 4
    assert "private_repo_deps" in capsys.readouterr().err


@pytest.mark.unit
@pytest.mark.parametrize(
    ("library", "host", "warns"),
    [("octo/lib", GITHUB, False), ("octo/lib", GHE, True), (f"{GHE}/octo/lib", GITHUB, True)],
)
def test_add_library_warns_about_untested_hosts(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    library: str,
    host: str,
    warns: bool,
) -> None:
    _add(monkeypatch, tmp_path, FakeGh(host=host), library=library, repo=a_repo(host=host))
    assert ("not been tested" in capsys.readouterr().err) is warns


@pytest.mark.unit
def test_add_library_prints_what_to_fill_in(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    gh = FakeGh()
    _add(monkeypatch, tmp_path, gh, library=f"{GHE}/team/my-lib")
    lines = [line.strip() for line in capsys.readouterr().out.splitlines()]
    assert any("capitals" in line for line in lines)
    for line in (
        "github-api-url: https://api.octo.ghe.com",
        "client-id: ${{ vars.LIB_OCTO_TEAM_MY_LIB_CLIENT_ID }}",
        "private-key: ${{ secrets.LIB_OCTO_TEAM_MY_LIB_APP_KEY }}",
        "owner: team",
        "repositories: my-lib",
        "LIBRARY: octo.ghe.com/team/my-lib",
        "url: https://octo.ghe.com",
        "password: ${{ secrets.DEPENDABOT_PAT_OCTO_TEAM }}",
    ):
        assert line in lines, line
    stored = {args[2] for args, _ in gh.runs}
    assert {"LIB_OCTO_TEAM_MY_LIB_CLIENT_ID", "LIB_OCTO_TEAM_MY_LIB_APP_KEY"} <= stored


@pytest.mark.unit
def test_add_library_still_asks_for_the_pat_with_yes(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    gs.set_assume_yes(True)
    gh = FakeGh(errors={PAT_SECRET: 404})
    _add(monkeypatch, tmp_path, gh, pat="PATVALUE")
    assert gh.runs[-1][1] == "PATVALUE"


@pytest.mark.unit
@pytest.mark.parametrize(
    "argv", [["add-library", "o/lib"], ["add-library", "o/lib", "--client-id", "x"], ["nonsense"]]
)
def test_main_refuses_incomplete_commands(argv: list[str]) -> None:
    with pytest.raises(SystemExit) as caught:
        gs.main(argv)
    assert caught.value.code == 2


ADD = ["add-library", "octo/lib", "--client-id", "Iv9", "--key-file", "key.pem"]


@pytest.mark.unit
@pytest.mark.parametrize("argv", [["-y", *ADD], [*ADD, "-y"]])
def test_main_runs_add_library(monkeypatch: pytest.MonkeyPatch, argv: list[str]) -> None:
    _main_setup(monkeypatch, True, [])
    gs.set_assume_yes(False)
    seen: list[Any] = []
    monkeypatch.setattr(gs, "add_library", lambda *args: seen.append((*args[2:5], gs._assume_yes)))
    monkeypatch.setattr(gs, "apply_settings", lambda *args: pytest.fail("ran the plain run"))
    assert gs.main(argv) == 0
    assert seen == [(gs.Library("github.com", "octo", "lib"), "Iv9", Path("key.pem"), True)]


@pytest.mark.unit
def test_main_runs_share_library(monkeypatch: pytest.MonkeyPatch) -> None:
    _main_setup(monkeypatch, True, [])
    seen: list[Any] = []
    monkeypatch.setattr(gs, "share_library", lambda gh, repo: seen.append(repo.full_name))
    monkeypatch.setattr(gs, "apply_settings", lambda *args: pytest.fail("ran the plain run"))
    assert gs.main(["share-library"]) == 0
    assert seen == ["o/r"]


@pytest.mark.unit
def test_share_library_does_not_need_a_valid_project_config(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _main_setup(monkeypatch, True, [])

    def broken(root: Path) -> frozenset[str]:
        raise gs.SettingsError("cannot read .template.toml")

    monkeypatch.setattr(gs, "read_features", broken)
    monkeypatch.setattr(gs, "share_library", lambda gh, repo: None)
    assert gs.main(["share-library"]) == 0
    assert gs.main(ADD) == 1


@pytest.mark.unit
@pytest.mark.parametrize("argv", [["share-library"], ADD])
def test_the_library_commands_need_an_origin(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, argv: list[str]
) -> None:
    monkeypatch.chdir(make_repo(tmp_path / "r", None))
    assert gs.main(argv) == 1


@pytest.mark.unit
def test_script_parses_on_python_3_11() -> None:
    ast.parse(SCRIPT.read_text(encoding="utf-8"), feature_version=(3, 11))
