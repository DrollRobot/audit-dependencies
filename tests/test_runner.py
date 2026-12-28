"""Integration tests for whole audit runs on a temporary project.

PyPI and OSV are replaced by ``FakeIndex`` and uv by ``FakeUv``. Everything else is real:
reading and editing pyproject.toml, reading uv.lock, the checks, and the report.
"""

from __future__ import annotations

import io
from pathlib import Path

import pytest

from audit_dependencies.floors import FLOOR_COMMENT
from audit_dependencies.report import (
    DECISION,
    FIXED,
    FLOOR_KEPT,
    FLOOR_REMOVABLE,
    FLOOR_REMOVED,
    STEP_APPLY,
    STEP_KEPT,
    SUGGESTED,
    Report,
    exit_code,
    next_steps,
)
from audit_dependencies.runner import (
    LOCK_CONFLICT_NEXT_STEP,
    NO_SECURITY_FLOOR_NOTE,
    STALE_LOCK_NEXT_STEP,
    UPGRADE_NEXT_STEP,
    run_audit,
)
from audit_dependencies.style import Output
from audit_dependencies.text_report import print_text
from tests._fakes import FakeIndex, FakeUv, lock_text, write_project

pytestmark = pytest.mark.integration

PYPROJECT = """[project]
name = "demo"
version = "0.1.0"
dependencies = [
    "keyring>=25.0,<26",
]

[dependency-groups]
dev = ["ruff>=0.15,<0.16"]
"""

LOCKED = {"keyring": "25.7", "ruff": "0.15.1", "jaraco-classes": "3.4.0", "urllib3": "2.5.0"}
EDGES = {"keyring": 'dependencies = [{ name = "jaraco-classes" }, { name = "urllib3" }]'}
NO_URLLIB3_EDGE = {"keyring": 'dependencies = [{ name = "jaraco-classes" }]'}
RECORD_WHERE = "tool.audit-dependencies.transitive"
FLOOR_TABLE = f"[{RECORD_WHERE}]"
KEYRING_ENTRY = 'urllib3 = { safe-floor = "2.6.0", used-by = ["keyring"] }'

# A project whose urllib3 floor was added by an earlier run.
FLOORED = f"""[project]
name = "demo"
version = "0.1.0"
dependencies = [
    "keyring>=25.0,<26",
    "urllib3>=2.6.0",  # {FLOOR_COMMENT}
]

{FLOOR_TABLE}
{KEYRING_ENTRY}
"""


def make_index(*, transitive_vulnerable: bool = True) -> FakeIndex:
    index = FakeIndex()
    index.release("keyring", "24.0", "25.0", "25.3", "25.5", "25.7", "26.0")
    index.vulnerable("keyring", ["24.0", "25.3"], "GHSA-k", fixed=["25.5"], summary="Keyring bug")
    index.release("ruff", "0.15.0", "0.15.1", "0.16.0")
    index.release("jaraco-classes", "3.4.0")
    index.release("urllib3", "2.5.0", "2.6.0")
    if transitive_vulnerable:
        index.vulnerable("urllib3", ["2.5.0"], "GHSA-u", fixed=["2.6.0"])
    return index


def keyring_requires(index: FakeIndex, rule: str) -> None:
    """Make every keyring release require urllib3 with *rule*."""
    for version in ("25.0", "25.3", "25.5", "25.7"):
        index.requires[("keyring", version)] = ["jaraco-classes", rule]


def audit(root: Path, index: FakeIndex, uv: FakeUv, *, fix: bool) -> Report:
    return run_audit(root, fix=fix, transport=index, uv_factory=lambda _root: uv)


def relock_when_floored(root: Path, edges: dict[str, str] = EDGES) -> FakeUv:
    """Return a FakeUv whose ``uv lock`` moves urllib3 to 2.6.0 once a floor line exists."""
    uv = FakeUv()

    def on_run(args: tuple[str, ...]) -> None:
        if args == ("lock",) and "urllib3>=2.6.0" in (root / "pyproject.toml").read_text("utf-8"):
            (root / "uv.lock").write_text(
                lock_text("demo", {**LOCKED, "urllib3": "2.6.0"}, extra=edges), "utf-8"
            )

    uv.on_run = on_run
    return uv


class Recorder:
    """Records each stage's label, total and number of finished items."""

    def __init__(self) -> None:
        self.stages: list[tuple[str, int | None]] = []
        self.done: list[int] = []

    def stage(self, label: str, total: int | None = None) -> None:
        self.stages.append((label, total))
        self.done.append(0)

    def advance(self) -> None:
        self.done[-1] += 1


def stages_of(
    root: Path, index: FakeIndex, uv: FakeUv, *, fix: bool
) -> list[tuple[str, int | None]]:
    """Run the audit, check that every counted stage finished, and return the stages."""
    seen = Recorder()
    report = run_audit(root, fix=fix, transport=index, uv_factory=lambda _root: uv, progress=seen)
    assert report.error is None
    totals = [total for _, total in seen.stages]
    assert seen.done == [total or 0 for total in totals]
    return seen.stages


def text_of(root: Path) -> str:
    return (root / "pyproject.toml").read_text("utf-8")


def files_of(root: Path) -> tuple[bytes, bytes]:
    return (root / "pyproject.toml").read_bytes(), (root / "uv.lock").read_bytes()


@pytest.fixture
def project(tmp_path: Path) -> Path:
    write_project(tmp_path, PYPROJECT, LOCKED, extra=EDGES)
    return tmp_path


# --- report-only mode ---------------------------------------------------------------------


def test_report_only_on_a_clean_project_exits_0(project: Path) -> None:
    index = FakeIndex()
    index.release("keyring", "25.0", "25.7")
    index.release("ruff", "0.15.1")
    index.release("jaraco-classes", "3.4.0")
    index.release("urllib3", "2.5.0")
    uv = FakeUv()

    report = audit(project, index, uv, fix=False)

    assert report.error is None
    assert exit_code(report) == 0
    assert uv.calls == [("lock", "--check")]
    assert report.lines_checked == 2
    assert report.versions_checked == 3
    assert report.transitive_checked == 2


def test_report_only_finds_a_mid_range_version_and_changes_nothing(project: Path) -> None:
    before = (project / "pyproject.toml").read_bytes(), (project / "uv.lock").read_bytes()
    uv = FakeUv()

    report = audit(project, make_index(), uv, fix=False)

    assert exit_code(report) == 1
    [direct] = report.direct
    assert (direct.status, direct.new_text) == (SUGGESTED, "keyring>=25.5,<26")
    assert [v.release.text for v in direct.audit.vulnerable] == ["25.3"]
    [transitive] = report.transitive
    assert (transitive.status, transitive.new_text) == (SUGGESTED, "urllib3>=2.6.0")
    assert transitive.targets == ("project.dependencies",)
    assert transitive.reason == "its locked version has advisories"
    assert [a.line.text for a in report.held_back] == ["keyring>=25.0,<26", "ruff>=0.15,<0.16"]
    assert ((project / "pyproject.toml").read_bytes(), (project / "uv.lock").read_bytes()) == before
    assert uv.calls == [("lock", "--check")]
    assert report.files_changed is False


def test_report_only_stops_when_the_lock_is_out_of_date(project: Path) -> None:
    index = make_index()
    uv = FakeUv()
    uv.failures[("lock", "--check")] = "error: The lockfile needs to be updated"

    report = audit(project, index, uv, fix=False)

    assert exit_code(report) == 2
    assert report.error is not None
    assert "out of date" in report.error
    assert report.error_next_step == STALE_LOCK_NEXT_STEP
    assert index.requests == []


def test_packages_not_from_pypi_are_never_sent_anywhere(tmp_path: Path) -> None:
    pyproject = PYPROJECT.replace('"keyring>=25.0,<26",', '"keyring>=25.0,<26",\n    "mylib>=1",')
    locked = {**LOCKED, "mylib": "1.0", "privpkg": "0.3"}
    sources = {
        "mylib": '{ git = "https://git.example/mylib" }',
        "privpkg": '{ registry = "https://idx.example" }',
    }
    write_project(tmp_path, pyproject, locked, sources)
    index = make_index()

    report = audit(tmp_path, index, FakeUv(), fix=False)

    assert report.error is None
    assert not index.asked_about("mylib")
    assert not index.asked_about("privpkg")
    assert {s.subject for s in report.skipped} == {"mylib>=1", "privpkg 0.3"}


def test_a_pinned_vulnerable_version_needs_a_decision(tmp_path: Path) -> None:
    write_project(
        tmp_path, PYPROJECT.replace("keyring>=25.0,<26", "keyring==25.3"), LOCKED, extra=EDGES
    )
    uv = relock_when_floored(tmp_path)

    report = audit(tmp_path, make_index(transitive_vulnerable=False), uv, fix=True)

    [direct] = report.direct
    assert direct.status == DECISION
    assert "pins a vulnerable version" in direct.note
    assert report.changes == []
    assert exit_code(report) == 1


# --- fix mode -----------------------------------------------------------------------------


def test_fix_raises_the_floor_adds_a_security_floor_and_ends_clean(project: Path) -> None:
    uv = relock_when_floored(project)

    report = audit(project, make_index(), uv, fix=True)

    assert report.error is None
    assert exit_code(report) == 0
    assert uv.calls == [("lock", "--upgrade"), ("lock",), ("lock",)]
    assert report.commands == ["uv lock --upgrade", "uv lock", "uv lock"]
    text = text_of(project)
    assert '    "keyring>=25.5,<26",\n' in text
    assert f'    "urllib3>=2.6.0",  # {FLOOR_COMMENT}\n' in text
    assert text.endswith(f"\n\n{FLOOR_TABLE}\n{KEYRING_ENTRY}\n")
    assert [(c.where, c.old, c.new) for c in report.changes] == [
        ("project.dependencies", "keyring>=25.0,<26", "keyring>=25.5,<26"),
        ("project.dependencies", None, "urllib3>=2.6.0"),
        (RECORD_WHERE, None, KEYRING_ENTRY),
    ]
    assert [f.status for f in report.direct] == [FIXED]
    assert [(f.status, f.new_text, f.targets) for f in report.transitive] == [
        (FIXED, "urllib3>=2.6.0", ("project.dependencies",))
    ]
    assert report.files_changed is True


def test_a_package_only_the_dev_group_installs_gets_its_floor_in_that_group(
    tmp_path: Path,
) -> None:
    pyproject = PYPROJECT.replace(
        'dev = ["ruff>=0.15,<0.16"]', 'dev = [\n    "ruff>=0.15,<0.16",\n]'
    )
    edges = {**NO_URLLIB3_EDGE, "ruff": 'dependencies = [{ name = "urllib3" }]'}
    write_project(tmp_path, pyproject, LOCKED, extra=edges)

    report = audit(tmp_path, make_index(), relock_when_floored(tmp_path, edges), fix=True)

    assert exit_code(report) == 0
    assert [f.targets for f in report.transitive] == [("dependency-groups.dev",)]
    assert f'dev = [\n    "ruff>=0.15,<0.16",\n    "urllib3>=2.6.0",  # {FLOOR_COMMENT}\n]' in (
        text_of(tmp_path)
    )


@pytest.mark.regression
def test_a_group_floor_skips_the_including_group_and_the_record_goes_at_the_end(
    tmp_path: Path,
) -> None:
    pyproject = '[tool.uv_build]\nmodule-name = "demo"\n\n' + PYPROJECT.replace(
        'dev = ["ruff>=0.15,<0.16"]',
        'lint = [\n    "ruff>=0.15,<0.16",\n]\n'
        'dev = [\n    {include-group = "lint"},\n    "ruff>=0.15,<0.16",\n]',
    )
    edges = {**NO_URLLIB3_EDGE, "ruff": 'dependencies = [{ name = "urllib3" }]'}
    write_project(tmp_path, pyproject, LOCKED, extra=edges)

    report = audit(tmp_path, make_index(), relock_when_floored(tmp_path, edges), fix=True)

    assert exit_code(report) == 0
    assert [f.targets for f in report.transitive] == [("dependency-groups.lint",)]
    text = text_of(tmp_path)
    assert text.count("urllib3>=2.6.0") == 1
    assert f'lint = [\n    "ruff>=0.15,<0.16",\n    "urllib3>=2.6.0",  # {FLOOR_COMMENT}\n]' in text
    entry = 'urllib3 = { safe-floor = "2.6.0", used-by = ["ruff"] }'
    assert text.endswith(f"\n\n{FLOOR_TABLE}\n{entry}\n")


def test_a_package_installed_only_behind_a_marker_needs_a_decision(tmp_path: Path) -> None:
    edges = {
        "keyring": (
            'dependencies = [{ name = "jaraco-classes" }, '
            '{ name = "urllib3", marker = "sys_platform == \'win32\'" }]'
        )
    }
    write_project(tmp_path, PYPROJECT, LOCKED, extra=edges)

    report = audit(tmp_path, make_index(), FakeUv(), fix=False)

    [transitive] = report.transitive
    assert (transitive.status, transitive.new_text, transitive.targets) == (DECISION, None, ())
    assert "without a condition" in transitive.note
    assert exit_code(report) == 1


def test_a_parent_that_allows_a_vulnerable_version_needs_a_floor_when_the_lock_is_clean(
    tmp_path: Path,
) -> None:
    write_project(tmp_path, PYPROJECT, {**LOCKED, "urllib3": "2.6.0"}, extra=EDGES)
    index = make_index()
    keyring_requires(index, "urllib3>=2")

    report = audit(tmp_path, index, FakeUv(), fix=False)

    [transitive] = report.transitive
    assert (transitive.package.version, transitive.status, transitive.new_text) == (
        "2.6.0",
        SUGGESTED,
        "urllib3>=2.6.0",
    )
    assert transitive.reason == "keyring 25.0 allows urllib3 2.5.0"
    assert transitive.advisories == ("GHSA-u",)
    assert transitive.targets == ("project.dependencies",)


def test_fix_adds_the_floor_a_parent_needs_using_the_raised_direct_floors(tmp_path: Path) -> None:
    write_project(tmp_path, PYPROJECT, {**LOCKED, "urllib3": "2.6.0"}, extra=EDGES)
    index = make_index()
    keyring_requires(index, "urllib3>=2")

    report = audit(tmp_path, index, FakeUv(), fix=True)

    assert exit_code(report) == 0
    [transitive] = report.transitive
    assert (transitive.status, transitive.reason) == (FIXED, "keyring 25.5 allows urllib3 2.5.0")
    text = text_of(tmp_path)
    assert f'    "urllib3>=2.6.0",  # {FLOOR_COMMENT}\n' in text
    assert text.endswith(f"{FLOOR_TABLE}\n{KEYRING_ENTRY}\n")


def test_no_floor_is_needed_when_every_parent_excludes_the_vulnerable_versions(
    tmp_path: Path,
) -> None:
    write_project(tmp_path, PYPROJECT, {**LOCKED, "urllib3": "2.6.0"}, extra=EDGES)
    index = make_index()
    keyring_requires(index, "urllib3>=2.6")

    report = audit(tmp_path, index, FakeUv(), fix=False)

    assert report.transitive == []
    assert report.transitive_checked == 2
    assert index.release_pages() == [
        f"/pypi/keyring/{v}/json" for v in ("25.0", "25.3", "25.5", "25.7")
    ]


def test_raising_a_security_floor_line_keeps_its_comment_and_its_record_is_brought_up_to_date(
    tmp_path: Path,
) -> None:
    old_entry = 'urllib3 = { safe-floor = "2.0", used-by = ["old"] }'
    pyproject = FLOORED.replace("urllib3>=2.6.0", "urllib3>=2.0").replace(KEYRING_ENTRY, old_entry)
    write_project(tmp_path, pyproject, LOCKED, extra=EDGES)
    index = make_index()
    index.requires[("keyring", "25.0")] = ["urllib3>=1.26"]
    uv = relock_when_floored(tmp_path)

    report = audit(tmp_path, index, uv, fix=True)

    assert exit_code(report) == 0
    text = text_of(tmp_path)
    assert f'    "urllib3>=2.6.0",  # {FLOOR_COMMENT}\n' in text
    assert text.endswith(f"{FLOOR_TABLE}\n{KEYRING_ENTRY}\n")
    assert [(c.where, c.old, c.new) for c in report.changes][-1] == (
        RECORD_WHERE,
        old_entry,
        KEYRING_ENTRY,
    )
    assert uv.calls == [("lock", "--upgrade"), ("lock",)]
    assert [f.status for f in report.floors] == [FLOOR_KEPT]


# --- recorded security floors -------------------------------------------------------------


def test_a_floor_nothing_depends_on_is_removed(tmp_path: Path) -> None:
    write_project(tmp_path, FLOORED, {**LOCKED, "urllib3": "2.6.0"}, extra=NO_URLLIB3_EDGE)
    index = make_index()
    uv = FakeUv()

    report = audit(tmp_path, index, uv, fix=True)

    assert report.error is None
    [floor] = report.floors
    assert (floor.name, floor.lines, floor.status) == (
        "urllib3",
        (("urllib3>=2.6.0", "project.dependencies"),),
        FLOOR_REMOVED,
    )
    assert floor.reason == "nothing other than this project depends on urllib3"
    text = text_of(tmp_path)
    assert "urllib3" not in text
    assert "audit-dependencies" not in text
    assert text.endswith('"keyring>=25.5,<26",\n]\n')
    assert [(c.where, c.old, c.new) for c in report.changes][:2] == [
        ("project.dependencies", "urllib3>=2.6.0", None),
        (RECORD_WHERE, KEYRING_ENTRY, None),
    ]
    assert uv.calls[:2] == [("lock", "--upgrade"), ("lock",)]
    assert index.release_pages() == []


def test_a_floor_every_parent_now_excludes_is_removable_in_report_only_mode(
    tmp_path: Path,
) -> None:
    write_project(tmp_path, FLOORED, {**LOCKED, "urllib3": "2.6.0"}, extra=EDGES)
    before = files_of(tmp_path)
    index = make_index()
    for version in ("25.0", "25.3", "25.5", "25.7"):
        index.requires[("keyring", version)] = ["urllib3>=2.6"]

    report = audit(tmp_path, index, FakeUv(), fix=False)

    [floor] = report.floors
    assert floor.status == FLOOR_REMOVABLE
    assert floor.reason == (
        "every package that depends on urllib3 excludes its vulnerable versions (keyring)"
    )
    assert index.release_pages() == [
        f"/pypi/keyring/{v}/json" for v in ("25.0", "25.3", "25.5", "25.7")
    ]
    assert STEP_APPLY in next_steps(report)
    assert files_of(tmp_path) == before


def test_a_floor_stays_while_a_parent_allows_a_vulnerable_version(tmp_path: Path) -> None:
    write_project(tmp_path, FLOORED, {**LOCKED, "urllib3": "2.6.0"}, extra=EDGES)
    index = make_index()
    index.requires[("keyring", "25.0")] = ["urllib3>=1.26; python_version >= '3.9'"]

    report = audit(tmp_path, index, FakeUv(), fix=True)

    [floor] = report.floors
    assert (floor.status, floor.reason) == (FLOOR_KEPT, "keyring 25.0 allows urllib3 2.5.0")
    assert index.release_pages() == ["/pypi/keyring/25.0/json"]
    assert FLOOR_TABLE in text_of(tmp_path)


def test_a_floor_stays_when_a_parent_is_not_from_pypi_and_its_name_is_never_sent(
    tmp_path: Path,
) -> None:
    pyproject = FLOORED.replace('"keyring>=25.0,<26",', '"keyring>=25.0,<26",\n    "mylib>=1",')
    edges = {**NO_URLLIB3_EDGE, "mylib": 'dependencies = [{ name = "urllib3" }]'}
    sources = {"mylib": '{ git = "https://git.example/mylib" }'}
    write_project(tmp_path, pyproject, {**LOCKED, "mylib": "1.0"}, sources, edges)
    index = make_index()

    report = audit(tmp_path, index, FakeUv(), fix=True)

    [floor] = report.floors
    assert floor.status == FLOOR_KEPT
    assert (
        floor.reason == "cannot read the urllib3 rule of mylib, because it does not come from PyPI"
    )
    assert not index.asked_about("mylib")


def test_a_floor_on_a_package_not_from_pypi_is_kept_and_its_name_is_never_sent(
    tmp_path: Path,
) -> None:
    sources = {"urllib3": '{ git = "https://git.example/urllib3" }'}
    write_project(tmp_path, FLOORED, LOCKED, sources, EDGES)
    index = make_index()

    report = audit(tmp_path, index, FakeUv(), fix=True)

    [floor] = report.floors
    assert (floor.status, floor.reason) == (
        FLOOR_KEPT,
        "urllib3 does not come from PyPI in uv.lock",
    )
    assert not index.asked_about("urllib3")


def test_a_transitive_package_with_no_fix_keeps_its_note_beside_one_that_gets_a_floor(
    project: Path,
) -> None:
    index = make_index()
    index.release("jaraco-classes", "3.4.0")
    index.vulnerable("jaraco-classes", ["3.4.0"], "GHSA-j")

    report = audit(project, index, FakeUv(), fix=False)

    assert [(f.package.name, f.status, f.note, f.targets) for f in report.transitive] == [
        ("jaraco-classes", DECISION, NO_SECURITY_FLOOR_NOTE, ()),
        ("urllib3", SUGGESTED, "", ("project.dependencies",)),
    ]


def test_a_record_with_no_floor_line_is_removable(tmp_path: Path) -> None:
    write_project(tmp_path, PYPROJECT + f"\n{FLOOR_TABLE}\nidna = {{}}\n", LOCKED, extra=EDGES)

    report = audit(tmp_path, make_index(), FakeUv(), fix=False)

    [floor] = report.floors
    assert (floor.name, floor.lines, floor.status) == ("idna", (), FLOOR_REMOVABLE)
    assert floor.reason == "no dependency line for idna in pyproject.toml"


def test_a_failed_lock_while_removing_floors_puts_both_files_back(tmp_path: Path) -> None:
    write_project(tmp_path, FLOORED, {**LOCKED, "urllib3": "2.6.0"}, extra=NO_URLLIB3_EDGE)
    before = files_of(tmp_path)
    uv = FakeUv()
    uv.failures[("lock",)] = "error: No solution found"

    report = audit(tmp_path, make_index(), uv, fix=True)

    assert exit_code(report) == 2
    assert report.error_next_step == UPGRADE_NEXT_STEP
    assert files_of(tmp_path) == before
    assert [f.status for f in report.floors] == [FLOOR_REMOVABLE]
    assert report.changes == []


def test_a_failed_lock_puts_both_files_back(project: Path) -> None:
    before = (project / "pyproject.toml").read_bytes(), (project / "uv.lock").read_bytes()
    uv = FakeUv()
    uv.failures[("lock",)] = "error: No solution found"

    report = audit(project, make_index(), uv, fix=True)

    assert exit_code(report) == 2
    assert report.error is not None
    assert "put back" in report.error
    assert "No solution found" in report.error
    assert report.error_next_step == LOCK_CONFLICT_NEXT_STEP
    assert ((project / "pyproject.toml").read_bytes(), (project / "uv.lock").read_bytes()) == before
    assert report.changes == []
    assert [f.status for f in report.direct] == [SUGGESTED]
    assert report.files_changed is False


def test_a_failed_later_lock_keeps_the_earlier_changes_and_says_so(project: Path) -> None:
    uv = FakeUv()

    def fail_the_next_lock(args: tuple[str, ...]) -> None:
        if args == ("lock",):
            uv.failures[("lock",)] = "error: No solution found"

    uv.on_run = fail_the_next_lock

    report = audit(project, make_index(), uv, fix=True)

    assert exit_code(report) == 2
    assert uv.calls == [("lock", "--upgrade"), ("lock",), ("lock",)]
    assert '"keyring>=25.5,<26",' in (project / "pyproject.toml").read_text("utf-8")
    assert "urllib3" not in (project / "pyproject.toml").read_text("utf-8")
    assert report.files_changed is True
    assert next_steps(report) == [LOCK_CONFLICT_NEXT_STEP, STEP_KEPT]


def test_cancelling_during_a_lock_puts_both_files_back(project: Path) -> None:
    before = (project / "pyproject.toml").read_bytes(), (project / "uv.lock").read_bytes()
    uv = FakeUv()

    def cancel(args: tuple[str, ...]) -> None:
        if args == ("lock",):
            raise KeyboardInterrupt

    uv.on_run = cancel

    with pytest.raises(KeyboardInterrupt):
        audit(project, make_index(), uv, fix=True)

    assert ((project / "pyproject.toml").read_bytes(), (project / "uv.lock").read_bytes()) == before


def test_a_package_still_vulnerable_after_relocking_needs_a_decision(project: Path) -> None:
    report = audit(project, make_index(), FakeUv(), fix=True)

    [transitive] = report.transitive
    assert transitive.status == DECISION
    assert "still has advisories after adding urllib3>=2.6.0" in transitive.note
    assert exit_code(report) == 1


def test_a_failed_upgrade_stops_the_run(project: Path) -> None:
    index = make_index()
    uv = FakeUv()
    uv.failures[("lock", "--upgrade")] = "error: network"

    report = audit(project, index, uv, fix=True)

    assert exit_code(report) == 2
    assert report.error_next_step == UPGRADE_NEXT_STEP
    assert uv.calls == [("lock", "--upgrade")]
    assert index.requests == []


# --- recorded floors that miss a list -----------------------------------------------------

# urllib3 has a floor only in the dev group, but keyring installs it at runtime.
GROUP_FLOOR = f"""[project]
name = "demo"
version = "0.1.0"
dependencies = [
    "keyring>=25.5,<27",
]

[dependency-groups]
dev = [
    "ruff>=0.15,<0.17",
    "urllib3>=2.6.0",  # {FLOOR_COMMENT}
]

{FLOOR_TABLE}
urllib3 = {{ safe-floor = "2.6.0", used-by = ["ruff"] }}
"""
FIXED_LOCK = {**LOCKED, "urllib3": "2.6.0"}


def test_a_floor_missing_from_a_list_that_installs_the_package_is_suggested(
    tmp_path: Path,
) -> None:
    write_project(tmp_path, GROUP_FLOOR, FIXED_LOCK, extra=EDGES)
    index = make_index()
    keyring_requires(index, "urllib3>=2")
    index.requires[("keyring", "26.0")] = ["urllib3>=2"]

    report = audit(tmp_path, index, FakeUv(), fix=False)

    assert exit_code(report) == 1
    assert [f.status for f in report.floors] == [FLOOR_KEPT]
    [finding] = report.transitive
    assert (finding.package.name, finding.status) == ("urllib3", SUGGESTED)
    assert (finding.new_text, finding.targets) == ("urllib3>=2.6.0", ("project.dependencies",))
    assert finding.advisories == ("GHSA-u",)
    assert finding.reason == (
        "keyring 25.5 allows urllib3 2.5.0, and project.dependencies has no floor line for it"
    )


def test_fix_adds_a_missing_floor_line_once(tmp_path: Path) -> None:
    write_project(tmp_path, GROUP_FLOOR, FIXED_LOCK, extra=EDGES)
    index = make_index()
    keyring_requires(index, "urllib3>=2")
    index.requires[("keyring", "26.0")] = ["urllib3>=2"]

    report = audit(tmp_path, index, FakeUv(), fix=True)

    assert exit_code(report) == 0
    assert [(f.package.name, f.status) for f in report.transitive] == [("urllib3", FIXED)]
    text = text_of(tmp_path)
    assert text.count(f'    "urllib3>=2.6.0",  # {FLOOR_COMMENT}\n') == 2
    assert text.index('"urllib3>=2.6.0"') < text.index("[dependency-groups]")
    assert text.endswith(f"{FLOOR_TABLE}\n{KEYRING_ENTRY}\n")

    again = audit(tmp_path, index, FakeUv(), fix=True)

    assert (exit_code(again), again.transitive, again.changes) == (0, [], [])
    assert text_of(tmp_path) == text


def test_a_missing_floor_list_is_never_looked_up_for_a_package_not_from_pypi(
    tmp_path: Path,
) -> None:
    sources = {"urllib3": '{ git = "https://git.example/urllib3" }'}
    write_project(tmp_path, GROUP_FLOOR, LOCKED, sources, EDGES)
    index = make_index()

    report = audit(tmp_path, index, FakeUv(), fix=False)

    assert report.error is None
    assert report.transitive == []
    assert not index.asked_about("urllib3")


# --- the text report of a whole run -------------------------------------------------------


def printed(report: Report, *, verbose: bool = False) -> str:
    stream = io.StringIO()
    print_text(report, Output(stream, terminal=False), verbose=verbose)
    return stream.getvalue()


@pytest.mark.parametrize("fixed_release", [True, False])
def test_a_vulnerable_floor_that_fix_removes_is_only_a_removal(
    tmp_path: Path, fixed_release: bool
) -> None:
    write_project(tmp_path, FLOORED, {**LOCKED, "urllib3": "2.6.0"}, extra=NO_URLLIB3_EDGE)
    index = make_index()
    index.vulnerable("urllib3", ["2.6.0"], "GHSA-new")
    if fixed_release:
        index.release("urllib3", "2.5.0", "2.6.0", "2.7.0")

    text = printed(audit(tmp_path, index, FakeUv(), fix=False))

    assert "--fix will change 2\n" in text
    assert "  raise   keyring " in text
    assert "  remove  urllib3  >=2.6.0 " in text
    assert text.count("urllib3") == 1
    assert "vulnerability details" not in text


def test_a_decision_note_does_not_name_an_option_the_user_may_already_use(
    tmp_path: Path,
) -> None:
    pyproject = PYPROJECT.replace("keyring>=25.0,<26", "keyring>=25.0,<25.4")
    write_project(tmp_path, pyproject, {**LOCKED, "keyring": "25.3"}, extra=EDGES)

    text = printed(audit(tmp_path, make_index(), FakeUv(), fix=False), verbose=True)

    assert "No allowed version is above every vulnerable one." in text
    assert "--verbose" not in text


@pytest.mark.parametrize("verbose", [False, True])
def test_a_failed_raise_names_the_line_it_tried(project: Path, verbose: bool) -> None:
    uv = FakeUv()
    uv.failures[("lock",)] = "error: No solution found"

    text = printed(audit(project, make_index(), uv, fix=True), verbose=verbose)

    assert "This step tried: keyring>=25.5,<26." in text


# --- progress -----------------------------------------------------------------------------


def test_report_only_mode_reports_its_stages(project: Path) -> None:
    assert stages_of(project, make_index(), FakeUv(), fix=False) == [
        ("Checking uv.lock", None),
        ("Reading direct dependencies", 2),
        ("Asking OSV about direct dependencies", None),
        ("Reading vulnerability details", 1),
        ("Reading transitive dependencies", 2),
        ("Asking OSV about transitive dependencies", None),
        ("Reading vulnerability details", 1),
        ("Checking transitive dependencies", 2),
    ]


def test_checking_the_recorded_floors_is_one_stage(tmp_path: Path) -> None:
    write_project(tmp_path, FLOORED, {**LOCKED, "urllib3": "2.6.0"}, extra=EDGES)

    stages = stages_of(tmp_path, make_index(), FakeUv(), fix=False)

    assert stages[:3] == [
        ("Checking uv.lock", None),
        ("Checking security floors", 1),
        ("Reading direct dependencies", 2),
    ]


def test_fix_mode_reports_uv_commands_and_the_final_check(project: Path) -> None:
    stages = stages_of(project, make_index(), relock_when_floored(project), fix=True)

    assert stages[0] == ("Running uv lock --upgrade", None)
    assert stages.count(("Running uv lock", None)) == 2
    assert stages[-1] == ("Running uv lock", None)


def test_versions_locked_by_the_fix_are_a_stage_when_they_are_new(project: Path) -> None:
    uv = FakeUv()

    def on_run(args: tuple[str, ...]) -> None:
        if "urllib3>=2.6.0" in text_of(project):
            locked = {**LOCKED, "urllib3": "2.6.0", "new-package": "1.0"}
            edges = {"keyring": 'dependencies = [{ name = "new-package" }, { name = "urllib3" }]'}
            (project / "uv.lock").write_text(lock_text("demo", locked, extra=edges), "utf-8")

    uv.on_run = on_run
    index = make_index()
    index.release("new-package", "1.0")

    stages = stages_of(project, index, uv, fix=True)

    assert stages[-1] == ("Asking OSV about the new locked versions", None)
