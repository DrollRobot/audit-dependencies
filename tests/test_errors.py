"""Tests for the audit's errors and the next step each one carries."""

from __future__ import annotations

import pytest

from audit_dependencies.errors import (
    REPORT_BUG,
    AuditError,
    EditError,
    FetchError,
    ProjectError,
)

pytestmark = pytest.mark.unit


@pytest.mark.parametrize(
    ("error", "next_step"),
    [
        (AuditError("x"), AuditError.next_step),
        (ProjectError("x"), ProjectError.next_step),
        (FetchError("x"), REPORT_BUG),
        (EditError("x"), REPORT_BUG),
    ],
)
def test_each_error_type_has_a_default_next_step(error: AuditError, next_step: str) -> None:
    assert error.next_step == next_step
    assert str(error) == "x"


def test_a_given_next_step_replaces_the_default_for_that_error_only() -> None:
    error = ProjectError("x", next_step="Do this.")

    assert error.next_step == "Do this."
    assert ProjectError("y").next_step == ProjectError.next_step


def test_fetch_error_keeps_the_status_and_the_next_step() -> None:
    error = FetchError("x", 404, next_step="Do this.")

    assert (error.status, error.next_step) == (404, "Do this.")
