"""Tests for the report for people: what the short and verbose forms show."""

from __future__ import annotations

import io
from pathlib import Path

import pytest

from audit_dependencies.osv import Advisory
from audit_dependencies.project import Skipped
from audit_dependencies.pypi import Release
from audit_dependencies.report import (
    DECISION,
    FLOOR_KEPT,
    FLOOR_REMOVABLE,
    FLOOR_REMOVED,
    SUGGESTED,
    Change,
    DirectFinding,
    FloorFinding,
    Report,
    TransitiveFinding,
)
from audit_dependencies.style import Output
from audit_dependencies.text_report import print_text, split_rule
from tests._reports import (
    KEPT,
    REMOVABLE,
    REMOVED,
    URLLIB3,
    floor_report,
    full_report,
    line_audit,
    release,
)

pytestmark = pytest.mark.unit

RECORD = "tool.audit-dependencies.transitive"
HINT = "Run with --verbose for vulnerability details."


def plain(report: Report, *, verbose: bool = False) -> str:
    stream = io.StringIO()
    print_text(report, Output(stream, terminal=False), verbose=verbose)
    return stream.getvalue()


def fixed_report(*changes: Change) -> Report:
    report = Report(fix=True, root=Path("/project"), files_changed=True, changes=list(changes))
    report.lines_checked = 1
    return report


def urllib3_floor(status: str, floor: Release | None, *targets: str) -> TransitiveFinding:
    text = "urllib3>=2.6.0" if floor else None
    return TransitiveFinding(URLLIB3, ("GHSA-u",), floor, status, text, "", targets)


def test_the_default_report() -> None:
    assert plain(full_report()) == (
        "project  1 direct line, 4 transitive packages checked\n"
        "\n--fix will change 1\n"
        "  raise  keyring  >=25.0,<26 -> >=25.5,<26  project.dependencies\n"
        "\nNot checked: mylib (not in uv.lock)\n"
        "\nNeeds your decision: 2\n"
        "  urllib3 2.5.0\n"
        "  No fix.\n"
        "\n"
        "  keyring>=25.0,<26 (project.dependencies)\n"
        "  The upper bound holds back 26.1. The newest allowed release is 25.5.\n"
        "\n"
        "  Run with --verbose for vulnerability details.\n"
        "\nRESULT: FINDINGS - run with --fix to apply 1 change, 2 decisions left\n"
    )


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("requests>=2,<3", ("requests", ">=2,<3")),
        ("requests (>=2.32.4,<3)", ("requests", "(>=2.32.4,<3)")),
        ("a[x, y]>=1; sys_platform != 'win32'", ("a[x, y]", ">=1; sys_platform != 'win32'")),
        ("ruff", ("ruff", "")),
    ],
)
def test_split_rule(text: str, expected: tuple[str, str]) -> None:
    assert split_rule(text) == expected


# --- short and verbose --------------------------------------------------------------------


@pytest.mark.parametrize(
    "detail",
    [
        "GHSA-k (aliases: PYSEC-k, CVE-1): Bad [31m thing. Fixed in: 25.5.",
        "GHSA-u: No summary. No fixed version listed.",
        "Vulnerable allowed versions: 25.3 (yanked)",
        "still needed",
        "uv lock --upgrade",
        "old-pkg (2)",
        str(Path("/project")),
        "Why: requests 2.33.0 allows urllib3 2.5.0.",
        'urllib3 = { safe-floor = "2.6.0" }',
    ],
)
def test_details_are_only_in_the_verbose_report(detail: str) -> None:
    report = full_report()
    report.commands.append("uv lock --upgrade")
    report.floors.append(KEPT)
    report.changes.append(Change(RECORD, None, 'urllib3 = { safe-floor = "2.6.0" }'))
    report.transitive.append(
        TransitiveFinding(
            URLLIB3, (), None, DECISION, note="x", reason="requests 2.33.0 allows urllib3 2.5.0"
        )
    )

    assert detail not in plain(report)
    assert detail in plain(report, verbose=True)


def test_the_verbose_report_does_not_suggest_verbose() -> None:
    assert HINT in plain(full_report())
    assert HINT not in plain(full_report(), verbose=True)


@pytest.mark.parametrize("verbose", [False, True])
def test_decisions_are_the_last_panel(verbose: bool) -> None:
    report = full_report()
    report.floors.append(KEPT)

    text = plain(report, verbose=verbose)

    after = text.split("\nNeeds your decision: 2\n")[1].splitlines()
    assert [line for line in after if line and not line.startswith("  ")] == [
        "RESULT: FINDINGS - run with --fix to apply 1 change, 2 decisions left"
    ]


def test_verbose_shows_where_and_why_a_package_is_not_checked() -> None:
    report = Report(fix=False, root=Path("/project"), lines_checked=1)
    reason = "not from PyPI in uv.lock (git = https://git.example/my-library)"
    report.skipped.append(Skipped("my-library[cache]", "project.dependencies", reason))

    assert "\nNot checked: my-library[cache] (not from PyPI in uv.lock)\n" in plain(report)
    assert f"my-library[cache] in project.dependencies ({reason})" in plain(report, verbose=True)


# --- changes ------------------------------------------------------------------------------


def test_suggested_floors_and_removals_are_changes() -> None:
    report = floor_report(KEPT, REMOVABLE)
    targets = ("project.optional-dependencies.cli", "project.optional-dependencies.web")
    report.transitive.append(urllib3_floor(SUGGESTED, release("2.6.0"), *targets))

    text = plain(report)

    assert (
        "\n--fix will change 2\n"
        f"  add     urllib3  >=2.6.0  {', '.join(targets)}\n"
        "  remove  idna              security floor record\n"
    ) in text
    assert "RESULT: FINDINGS - run with --fix to apply 2 changes\n" in text


def test_the_same_rule_in_two_lists_is_one_change() -> None:
    report = full_report()
    report.direct.append(
        DirectFinding(line_audit("dependency-groups"), SUGGESTED, "keyring>=25.5,<26")
    )

    text = plain(report)

    assert "--fix will change 1\n" in text
    assert "project.dependencies, dependency-groups.dependencies\n" in text


@pytest.mark.parametrize("fix", [False, True])
def test_a_floor_that_replaces_a_stale_record_is_one_change(fix: bool) -> None:
    stale = FloorFinding("urllib3", (), FLOOR_REMOVED if fix else FLOOR_REMOVABLE, "no line")
    report = floor_report(stale)
    report.fix = fix
    if fix:
        report.changes.append(Change("project.dependencies", None, "urllib3>=2.6.0"))
    else:
        finding = urllib3_floor(SUGGESTED, release("2.6.0"), "project.dependencies")
        report.transitive.append(finding)

    text = plain(report)

    assert "  add  urllib3  >=2.6.0  project.dependencies\n" in text
    assert "remove" not in text


def test_removable_floors_alone_are_clean() -> None:
    assert plain(floor_report(REMOVABLE)).endswith(
        "\nRESULT: CLEAN - no known-vulnerable versions allowed, run with --fix to apply 1 change\n"
    )


def test_fixed_changes_come_from_the_edits() -> None:
    report = fixed_report(
        Change("project.dependencies", None, "urllib3>=2.6.0"),
        Change("dependency-groups.dev", None, "urllib3>=2.6.0"),
        Change("project.dependencies", "certifi>=2024.7.4", None),
        Change("project.dependencies", "keyring>=25.0", "keyring>=25.5"),
        Change(RECORD, None, 'urllib3 = { safe-floor = "2.6.0" }'),
    )
    report.floors = [REMOVED, FloorFinding("idna", (), "removed", "x")]

    assert plain(report) == (
        "project  1 direct line, 0 transitive packages checked\n"
        "\nChanged: 4\n"
        "  raise   keyring  >=25.0 -> >=25.5  project.dependencies\n"
        "  add     urllib3  >=2.6.0           project.dependencies, dependency-groups.dev\n"
        "  remove  certifi  >=2024.7.4        project.dependencies\n"
        "  remove  idna                       security floor record\n"
        "\nRESULT: CLEAN - no known-vulnerable versions allowed, review the changes, install the "
        "updated uv.lock and run the tests\n"
    )


def test_a_line_with_no_version_rule_shows_any_as_its_old_rule() -> None:
    report = fixed_report(Change("dependency-groups.dev", "ruff", "ruff>=0.15.1"))

    assert "  raise  ruff  (any) -> >=0.15.1  dependency-groups.dev\n" in plain(report)


def test_a_package_that_two_lists_skip_is_named_once() -> None:
    report = Report(fix=False, root=Path("/project"), lines_checked=1)
    for where in ("project.dependencies", "dependency-groups.dev"):
        report.skipped.append(Skipped("my-library>=1", where, "not from PyPI in uv.lock (git)"))

    assert "\nNot checked: my-library>=1 (not from PyPI in uv.lock)\n" in plain(report)
    assert plain(report, verbose=True).count("my-library>=1") == 2


# --- decisions ----------------------------------------------------------------------------


def test_a_vulnerable_pin_that_holds_back_a_release_is_one_decision() -> None:
    report = Report(fix=False, root=Path("/project"), lines_checked=1)
    audit = line_audit()
    report.direct.append(DirectFinding(audit, DECISION, None, "the line pins a version."))
    report.held_back.append(audit)

    text = plain(report)

    assert (
        "\nNeeds your decision: 1\n"
        "  keyring>=25.0,<26 (project.dependencies)\n"
        "  The line pins a version.\n"
        "  The upper bound holds back 26.1. The newest allowed release is 25.5.\n"
    ) in text
    assert text.endswith("RESULT: FINDINGS - 1 decision left\n")


def test_an_upper_bound_alone_is_clean() -> None:
    report = Report(fix=False, root=Path("/project"), lines_checked=1)
    report.held_back.append(line_audit())

    text = plain(report)

    assert HINT not in text
    assert text.endswith(
        "RESULT: CLEAN - no known-vulnerable versions allowed, 1 upper bound to review\n"
    )


def test_an_upper_bound_that_allows_no_release() -> None:
    report = Report(fix=False, root=Path("/project"), lines_checked=1)
    report.held_back.append(line_audit(any_allowed=False))

    assert "The upper bound holds back 26.1. No release is allowed now.\n" in plain(report)


# --- errors -------------------------------------------------------------------------------


def test_an_error_lists_the_kept_edits() -> None:
    report = fixed_report(Change("project.dependencies", "keyring>=25.0", "keyring>=25.5"))
    report.error, report.error_next_step = "boom\nline two", "Do this."

    assert plain(report).endswith(
        "\nChanged: 1\n"
        "  raise  keyring  >=25.0 -> >=25.5  project.dependencies\n"
        "\nError\n"
        "  boom\n"
        "  line two\n"
        "\n"
        "  Next step: Do this.\n"
        "\n"
        "  Changes made before the error were kept. Review pyproject.toml and uv.lock before "
        "committing them.\n"
        "\nRESULT: ERROR - the audit did not finish, so there is no result\n"
    )


def test_an_error_without_changes_does_not_mention_them() -> None:
    report = Report(fix=False, root=Path("/project"), error="boom")

    assert "Changes made" not in plain(report)


def test_an_error_hides_unfinished_findings() -> None:
    report = full_report()
    report.error = "boom"

    for title in ("Needs your decision", "--fix will change"):
        assert title not in plain(report)
        assert title in plain(report, verbose=True)


def test_no_project_found() -> None:
    assert plain(Report(fix=False, error="boom")).startswith("(no project found)\n\nError\n")


# --- other --------------------------------------------------------------------------------


def test_a_clean_report_has_no_panels() -> None:
    report = Report(fix=False, root=Path("/project"), lines_checked=2)

    assert plain(report) == (
        "project  2 direct lines, 0 transitive packages checked\n"
        "\nRESULT: CLEAN - no known-vulnerable versions allowed\n"
    )


def test_outside_text_is_cleaned() -> None:
    bad = "a\x1b[2Jb\N{EM DASH}c"
    report = full_report()
    report.advisories["GHSA-u"] = Advisory("GHSA-u", (bad,), bad, False, ())
    report.floors.append(FloorFinding("x", (), FLOOR_KEPT, bad))
    report.skipped.append(Skipped("mylib", "uv.lock", bad))
    report.error = bad

    text = plain(report, verbose=True)

    assert "\x1b" not in text
    assert text.isascii()


def test_a_terminal_gets_panels() -> None:
    stream = io.StringIO()

    print_text(full_report(), Output(stream, terminal=True, width=100))

    assert "\N{BOX DRAWINGS LIGHT ARC DOWN AND RIGHT}" in stream.getvalue()
    assert "\N{BLACK CIRCLE} FINDINGS" in stream.getvalue()
