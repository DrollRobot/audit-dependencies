"""Tests for the report: safe printing, next steps, and the exit code."""

from __future__ import annotations

from pathlib import Path

import pytest

from audit_dependencies.errors import AuditError
from audit_dependencies.report import (
    FIXED,
    STEP_APPLY,
    STEP_DECIDE,
    STEP_HELD_BACK,
    STEP_KEPT,
    STEP_REVIEW,
    STEP_TEST,
    Report,
    clean,
    exit_code,
    next_steps,
)
from tests._reports import KEPT, REMOVABLE, REMOVED, floor_report, full_report

pytestmark = pytest.mark.unit

# --- clean --------------------------------------------------------------------------------


def test_clean_removes_control_characters_and_non_ascii() -> None:
    assert clean("a\x1b[2Jb\tc\u2014d\nend") == "a [2Jb c?d end"


def test_clean_shortens_long_text() -> None:
    assert clean("x" * 300, limit=10) == "xxxxxxx..."


# --- exit_code --------------------------------------------------------------------------------


def test_errors_exit_2() -> None:
    report = full_report()
    report.error = "boom"

    assert exit_code(report) == 2


def test_open_findings_exit_1() -> None:
    report = full_report()

    assert exit_code(report) == 1


def test_only_fixed_findings_exit_0() -> None:
    report = full_report(status=FIXED)
    report.transitive.clear()

    assert exit_code(report) == 0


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


def test_next_steps_name_the_json_fields_they_are_about() -> None:
    assert '"suggested"' in STEP_APPLY
    assert '"removable"' in STEP_APPLY
    assert '"decision"' in STEP_DECIDE
    assert '"held_back"' in STEP_HELD_BACK
    assert '"changes"' in STEP_REVIEW
