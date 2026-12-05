"""Tests for the report: text and JSON output, safe printing, and the exit code."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from packaging.requirements import Requirement
from packaging.utils import canonicalize_name
from packaging.version import Version

from audit_dependencies.checks import LineAudit, Vulnerable
from audit_dependencies.errors import AuditError
from audit_dependencies.osv import Advisory
from audit_dependencies.project import DependencyLine, LockedPackage, Skipped
from audit_dependencies.pypi import Release
from audit_dependencies.report import (
    DECISION,
    FIXED,
    FLOOR_KEPT,
    FLOOR_REMOVABLE,
    FLOOR_REMOVED,
    STEP_APPLY,
    STEP_DECIDE,
    STEP_HELD_BACK,
    STEP_KEPT,
    STEP_REVIEW,
    STEP_TEST,
    SUGGESTED,
    Change,
    DirectFinding,
    FloorFinding,
    Report,
    TransitiveFinding,
    clean,
    exit_code,
    next_steps,
    render_json,
    render_text,
    result_line,
)

pytestmark = pytest.mark.unit

KEYRING = canonicalize_name("keyring")


def release(text: str, yanked: bool = False) -> Release:
    return Release(text, Version(text), yanked)


def line_audit() -> LineAudit:
    text = "keyring>=25.0,<26"
    line = DependencyLine(("project", "dependencies"), 0, text, Requirement(text))
    allowed = (release("25.0"), release("25.3", yanked=True), release("25.5"))
    vulnerable = (Vulnerable(allowed[1], ("GHSA-k", "PYSEC-k")),)
    return LineAudit(line, allowed, vulnerable, allowed[2], release("26.1"), allowed[2])


def full_report(status: str = SUGGESTED) -> Report:
    report = Report(fix=False, root=Path("/project"))
    report.lines_checked, report.versions_checked = 1, 3
    report.direct.append(DirectFinding(line_audit(), status, "keyring>=25.5,<26"))
    report.held_back.append(line_audit())
    report.transitive_checked = 4
    package = LockedPackage(canonicalize_name("urllib3"), "2.5.0", "registry", True)
    report.transitive.append(
        TransitiveFinding(package, ("GHSA-u",), None, DECISION, None, "no fix.")
    )
    report.skipped.append(Skipped("mylib", "project.dependencies", "not in uv.lock"))
    report.unparsable["old-pkg"] = 2
    report.advisories = {
        "GHSA-k": Advisory(
            "GHSA-k", ("PYSEC-k", "CVE-1"), "Bad\x1b[31m thing.", False, ((KEYRING, "25.5"),)
        ),
        "PYSEC-k": Advisory("PYSEC-k", ("GHSA-k",), "", False, ()),
        "GHSA-u": Advisory("GHSA-u", (), "", False, ()),
    }
    return report


URLLIB3 = LockedPackage(canonicalize_name("urllib3"), "2.5.0", "registry", True)
KEPT = FloorFinding(
    "urllib3",
    (("urllib3>=2.6.0", "project.dependencies"), ("urllib3>=2.6.0", "dependency-groups.dev")),
    FLOOR_KEPT,
    "requests 2.33.0 allows urllib3 2.5.0",
)
REMOVABLE = FloorFinding(
    "idna", (), FLOOR_REMOVABLE, "no dependency line for idna in pyproject.toml"
)
REMOVED = FloorFinding(
    "certifi",
    (("certifi>=2024.7.4", "project.optional-dependencies.web"),),
    FLOOR_REMOVED,
    "nothing other than this project depends on certifi",
)


def floor_report(*floors: FloorFinding) -> Report:
    report = Report(fix=False, root=Path("/project"))
    report.floors = list(floors)
    return report


# --- clean --------------------------------------------------------------------------------


def test_clean_removes_control_characters_and_non_ascii() -> None:
    assert clean("a\x1b[2Jb\tc\u2014d\nend") == "a [2Jb c?d end"


def test_clean_shortens_long_text() -> None:
    assert clean("x" * 300, limit=10) == "xxxxxxx..."


# --- exit_code and result_line --------------------------------------------------------------


def test_errors_exit_2() -> None:
    report = full_report()
    report.error = "boom"

    assert exit_code(report) == 2
    assert result_line(report).startswith("RESULT: ERROR")


def test_open_findings_exit_1() -> None:
    report = full_report()

    assert exit_code(report) == 1
    assert result_line(report) == (
        "RESULT: FINDINGS - 1 direct dependency line and 1 transitive package "
        "still allow known-vulnerable versions"
    )


def test_only_fixed_findings_exit_0() -> None:
    report = full_report(status=FIXED)
    report.transitive.clear()

    assert exit_code(report) == 0
    assert result_line(report) == "RESULT: CLEAN"


def test_one_finding_uses_the_singular_verb() -> None:
    report = full_report()
    report.transitive.clear()

    assert result_line(report).endswith(
        "1 direct dependency line still allows known-vulnerable versions"
    )


# --- next_steps ---------------------------------------------------------------------------


def test_next_steps_cover_suggestions_decisions_and_held_back_lines() -> None:
    assert next_steps(full_report()) == [STEP_APPLY, STEP_DECIDE, STEP_HELD_BACK]


def test_next_steps_after_fixes_ask_for_review_and_tests() -> None:
    report = full_report(status=FIXED)
    report.fix, report.files_changed = True, True
    report.transitive.clear()
    report.held_back.clear()

    assert next_steps(report) == [STEP_REVIEW, STEP_TEST]


def test_next_steps_are_empty_when_nothing_is_left_to_do() -> None:
    report = Report(fix=False, root=Path("/project"))

    assert next_steps(report) == []
    assert "\nNext steps: none.\n" in render_text(report)


def test_next_steps_after_an_error_give_only_the_error_step() -> None:
    report = full_report()
    report.error, report.error_next_step = "boom", "Do this."

    assert next_steps(report) == ["Do this."]


def test_next_steps_after_an_error_mention_kept_changes() -> None:
    report = full_report()
    report.error, report.files_changed = "boom", True

    assert next_steps(report) == [AuditError.next_step, STEP_KEPT]


def test_a_removable_floor_asks_for_fix_but_does_not_change_the_exit_code() -> None:
    report = floor_report(KEPT, REMOVABLE)

    assert next_steps(report) == [STEP_APPLY]
    assert exit_code(report) == 0


def test_kept_and_removed_floors_need_no_step() -> None:
    assert next_steps(floor_report(KEPT, REMOVED)) == []


# --- render_text --------------------------------------------------------------------------


def test_render_text_shows_every_section() -> None:
    report = full_report()
    report.commands.append("uv lock")
    report.changes.append(Change("project.dependencies", "keyring>=25.0,<26", "keyring>=25.5,<26"))

    text = render_text(report)

    assert '  project.dependencies: "keyring>=25.0,<26" -> "keyring>=25.5,<26"' in text
    assert "    Vulnerable allowed versions: 25.3 (yanked)" in text
    assert "    GHSA-k (aliases: PYSEC-k, CVE-1): Bad [31m thing. Fixed in: 25.5." in text
    assert "PYSEC-k:" not in text
    assert "    Suggested rule: keyring>=25.5,<26" in text
    assert "    GHSA-u: No summary. No fixed version listed." in text
    assert "    Needs a decision: no fix." in text
    assert "newest release 26.1, newest allowed 25.5" in text
    assert "  mylib (project.dependencies): not in uv.lock" in text
    assert "old-pkg (2)" in text
    assert (
        f"\nNext steps:\n  1. {STEP_APPLY}\n  2. {STEP_DECIDE}\n  3. {STEP_HELD_BACK}\n\n"
        "RESULT: FINDINGS"
    ) in text
    assert text.splitlines()[-1].startswith("RESULT: FINDINGS")
    assert text.isascii()


def test_render_text_shows_the_security_floors_and_removed_lines() -> None:
    report = floor_report(KEPT, REMOVABLE, REMOVED)
    report.changes += [
        Change("project.optional-dependencies.web", "certifi>=2024.7.4", None),
        Change(
            "tool.audit-dependencies.transitive",
            'certifi = { safe-floor = "2024.7.4", used-by = ["requests"] }',
            None,
        ),
    ]

    text = render_text(report)

    assert (
        "Changes to pyproject.toml:\n"
        '  project.optional-dependencies.web: removed "certifi>=2024.7.4"\n'
        "  tool.audit-dependencies.transitive: removed "
        '"certifi = { safe-floor = "2024.7.4", used-by = ["requests"] }"\n'
        "\n"
        "Security floors (recorded in [tool.audit-dependencies.transitive]):\n"
        "  urllib3>=2.6.0 (project.dependencies), urllib3>=2.6.0 (dependency-groups.dev): "
        "still needed - requests 2.33.0 allows urllib3 2.5.0.\n"
        "  idna (no dependency line): no longer needed, and --fix removes it - "
        "no dependency line for idna in pyproject.toml.\n"
        "  certifi>=2024.7.4 (project.optional-dependencies.web): removed - "
        "nothing other than this project depends on certifi.\n"
    ) in text


def test_render_text_cleans_the_floor_reason() -> None:
    finding = FloorFinding("x", (), FLOOR_KEPT, "a\x1b[2Jb\N{EM DASH}c")

    assert "still needed - a [2Jb?c." in render_text(floor_report(finding))


@pytest.mark.parametrize(
    ("status", "expected"),
    [
        (SUGGESTED, '    Suggested: add the security floor "urllib3>=2.6.0" to '),
        (FIXED, '    Fixed: added the security floor "urllib3>=2.6.0" to '),
    ],
)
def test_render_text_says_where_a_security_floor_goes(status: str, expected: str) -> None:
    report = Report(fix=False, root=Path("/project"))
    report.transitive_checked = 1
    targets = ("project.optional-dependencies.cli", "project.optional-dependencies.web")
    report.transitive.append(
        TransitiveFinding(
            URLLIB3, ("GHSA-u",), release("2.6.0"), status, "urllib3>=2.6.0", "", targets
        )
    )
    report.advisories["GHSA-u"] = Advisory("GHSA-u", (), "", False, ())

    text = render_text(report)

    assert expected + ", ".join(targets) + "\n" in text


def test_render_text_says_why_a_transitive_package_needs_a_floor() -> None:
    report = Report(fix=False, root=Path("/project"))
    report.transitive_checked = 3
    reason = "requests 2.33.0 allows urllib3 2.5.0\x1b[2J"
    report.transitive.append(
        TransitiveFinding(URLLIB3, (), release("2.6.0"), SUGGESTED, "urllib3>=2.6.0", reason=reason)
    )

    text = render_text(report)

    assert (
        "Transitive dependencies: 3 packages checked.\n"
        "  urllib3 2.5.0 (locked)\n"
        "    Why: requests 2.33.0 allows urllib3 2.5.0 [2J.\n"
    ) in text
    data = json.loads(render_json(report))
    assert data["transitive"]["findings"][0]["reason"] == "requests 2.33.0 allows urllib3 2.5.0 [2J"


def test_render_text_puts_the_error_before_its_next_step() -> None:
    report = full_report()
    report.error, report.error_next_step = "boom", "Do this."

    text = render_text(report)

    assert "\nERROR: boom\n\nNext steps:\n  1. Do this.\n\nRESULT: ERROR" in text


# --- render_json --------------------------------------------------------------------------


def test_render_json_holds_the_same_content() -> None:
    data = json.loads(render_json(full_report()))

    assert data["result"] == "findings"
    assert data["exit_code"] == 1
    assert data["next_steps"] == [STEP_APPLY, STEP_DECIDE, STEP_HELD_BACK]
    assert data["files_changed"] is False
    assert data["direct"]["findings"][0]["vulnerable_versions"] == [
        {"version": "25.3", "yanked": True, "advisories": ["GHSA-k", "PYSEC-k"]}
    ]
    assert data["transitive"]["findings"][0]["status"] == "decision"
    assert data["transitive"]["findings"][0]["floor_line"] is None
    assert data["transitive"]["findings"][0]["add_to"] == []
    assert data["held_back"][0]["newest"] == "26.1"
    assert data["advisories"]["GHSA-k"]["summary"] == "Bad [31m thing."
    assert data["security_floors"] == []


def test_render_json_lists_the_security_floors() -> None:
    data = json.loads(render_json(floor_report(KEPT, REMOVABLE)))

    assert data["security_floors"] == [
        {
            "package": "urllib3",
            "lines": [
                {"line": "urllib3>=2.6.0", "where": "project.dependencies"},
                {"line": "urllib3>=2.6.0", "where": "dependency-groups.dev"},
            ],
            "status": "kept",
            "reason": "requests 2.33.0 allows urllib3 2.5.0",
        },
        {
            "package": "idna",
            "lines": [],
            "status": "removable",
            "reason": "no dependency line for idna in pyproject.toml",
        },
    ]
    assert data["next_steps"] == [STEP_APPLY]
