"""Print the report as JSON, for scripts and AI agents.

The short form holds what to act on. It leaves out the vulnerabilities, the reasons behind each
security floor and the floors that are still needed, so an agent does not read text it does not
use. The verbose form has every key.
"""

from __future__ import annotations

import json
from typing import Any

from audit_dependencies.report import (
    EXIT_CLEAN,
    EXIT_FINDINGS,
    FLOOR_KEPT,
    Report,
    clean,
    clean_block,
    exit_code,
    next_steps,
)


def render_json(report: Report, *, verbose: bool = False) -> str:
    """Render the report as one JSON object.

    Args:
        report: The report.
        verbose: Include every key, and indent the text. The short form is one line.

    Returns:
        The JSON text, ASCII only.
    """
    data = _data(report)
    if verbose:
        return json.dumps(data, indent=2, ensure_ascii=True)
    _shorten(data)
    return json.dumps(data, separators=(",", ":"), ensure_ascii=True)


def _shorten(data: dict[str, Any]) -> None:
    """Remove the vulnerability details, and what needs no action.

    Args:
        data: The full report. This function changes it.
    """
    for key in ("commands", "unparsable_versions", "advisories"):
        del data[key]
    for finding in data["direct"]["findings"]:
        del finding["vulnerable_versions"]
    for finding in data["transitive"]["findings"]:
        del finding["reason"], finding["advisories"]
    data["security_floors"] = [f for f in data["security_floors"] if f["status"] != FLOOR_KEPT]


def _data(report: Report) -> dict[str, Any]:
    """Convert the report to JSON types.

    Args:
        report: The report.

    Returns:
        The full report.
    """
    code = exit_code(report)
    return {
        "project": str(report.root) if report.root else None,
        "fix": report.fix,
        "result": {EXIT_CLEAN: "clean", EXIT_FINDINGS: "findings"}.get(code, "error"),
        "exit_code": code,
        "error": clean_block(report.error) if report.error is not None else None,
        "next_steps": next_steps(report),
        "files_changed": report.files_changed,
        "commands": list(report.commands),
        "changes": [{"where": c.where, "old": c.old, "new": c.new} for c in report.changes],
        "direct": {
            "lines_checked": report.lines_checked,
            "versions_checked": report.versions_checked,
            "findings": [
                {
                    "line": f.audit.line.text,
                    "where": f.audit.line.where,
                    "status": f.status,
                    "new_rule": f.new_text,
                    "note": f.note,
                    "vulnerable_versions": [
                        {
                            "version": v.release.text,
                            "yanked": v.release.yanked,
                            "advisories": list(v.advisories),
                        }
                        for v in f.audit.vulnerable
                    ],
                }
                for f in report.direct
            ],
        },
        "transitive": {
            "checked": report.transitive_checked,
            "findings": [
                {
                    "package": t.package.name,
                    "version": t.package.version,
                    "status": t.status,
                    "floor_line": t.new_text,
                    "add_to": list(t.targets),
                    "reason": clean(t.reason, limit=None),
                    "note": t.note,
                    "advisories": list(t.advisories),
                }
                for t in report.transitive
            ],
        },
        "security_floors": [
            {
                "package": f.name,
                "lines": [{"line": text, "where": where} for text, where in f.lines],
                "status": f.status,
                "reason": clean(f.reason, limit=None),
            }
            for f in report.floors
        ],
        "held_back": [
            {
                "line": a.line.text,
                "where": a.line.where,
                "newest": a.newest.text if a.newest else None,
                "newest_allowed": a.newest_allowed.text if a.newest_allowed else None,
            }
            for a in report.held_back
        ],
        "not_checked": [
            {"subject": s.subject, "where": s.where, "reason": s.reason} for s in report.skipped
        ],
        "unparsable_versions": dict(sorted(report.unparsable.items())),
        "advisories": {
            advisory_id: {
                "aliases": [clean(a) for a in advisory.aliases],
                "summary": clean(advisory.summary),
                "withdrawn": advisory.withdrawn,
                "fixed": [{"package": p, "version": clean(v)} for p, v in advisory.fixed],
            }
            for advisory_id, advisory in sorted(report.advisories.items())
        },
    }
