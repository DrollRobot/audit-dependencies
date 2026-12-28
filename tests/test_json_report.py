"""Tests for the JSON report: the short and verbose forms."""

from __future__ import annotations

import json

import pytest

from audit_dependencies.json_report import render_json
from audit_dependencies.report import STEP_APPLY, STEP_DECIDE, STEP_HELD_BACK
from tests._reports import KEPT, REMOVABLE, REMOVED, floor_report, full_report

pytestmark = pytest.mark.unit

SHORT_KEYS = {
    "project",
    "fix",
    "result",
    "exit_code",
    "error",
    "next_steps",
    "files_changed",
    "changes",
    "direct",
    "transitive",
    "security_floors",
    "held_back",
    "not_checked",
}


def test_verbose_json_holds_the_same_content() -> None:
    data = json.loads(render_json(full_report(), verbose=True))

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


def test_verbose_json_lists_the_security_floors() -> None:
    data = json.loads(render_json(floor_report(KEPT, REMOVABLE), verbose=True))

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


def test_verbose_json_has_every_key() -> None:
    data = json.loads(render_json(full_report(), verbose=True))

    assert data.keys() == SHORT_KEYS | {"commands", "unparsable_versions", "advisories"}
    assert "reason" in data["transitive"]["findings"][0]
    assert data["transitive"]["findings"][0]["advisories"] == ["GHSA-u"]


def test_short_json_leaves_out_details() -> None:
    report = full_report()
    report.floors = [KEPT, REMOVABLE, REMOVED]

    text = render_json(report)

    data = json.loads(text)
    assert "\n" not in text
    assert data.keys() == SHORT_KEYS
    assert data["direct"]["findings"] == [
        {
            "line": "keyring>=25.0,<26",
            "where": "project.dependencies",
            "status": "suggested",
            "new_rule": "keyring>=25.5,<26",
            "note": "",
        }
    ]
    assert data["transitive"]["findings"] == [
        {
            "package": "urllib3",
            "version": "2.5.0",
            "status": "decision",
            "floor_line": None,
            "add_to": [],
            "note": "no fix.",
        }
    ]
    assert [f["package"] for f in data["security_floors"]] == ["idna", "certifi"]
    assert "GHSA" not in text


def test_short_json_keeps_the_error_and_its_next_step() -> None:
    report = full_report()
    report.error, report.error_next_step = "boom", "Do this."

    data = json.loads(render_json(report))

    assert (data["result"], data["exit_code"], data["error"]) == ("error", 2, "boom")
    assert data["next_steps"] == ["Do this."]
