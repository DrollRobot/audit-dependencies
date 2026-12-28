"""Report builders shared by the report tests."""

from __future__ import annotations

from pathlib import Path

from packaging.requirements import Requirement
from packaging.utils import canonicalize_name
from packaging.version import Version

from audit_dependencies.checks import LineAudit, Vulnerable
from audit_dependencies.osv import Advisory
from audit_dependencies.project import DependencyLine, LockedPackage, Skipped
from audit_dependencies.pypi import Release
from audit_dependencies.report import (
    DECISION,
    FLOOR_KEPT,
    FLOOR_REMOVABLE,
    FLOOR_REMOVED,
    SUGGESTED,
    DirectFinding,
    FloorFinding,
    Report,
    TransitiveFinding,
)

KEYRING = canonicalize_name("keyring")


def release(text: str, yanked: bool = False) -> Release:
    return Release(text, Version(text), yanked)


def line_audit(table: str = "project", *, any_allowed: bool = True) -> LineAudit:
    text = "keyring>=25.0,<26"
    line = DependencyLine((table, "dependencies"), 0, text, Requirement(text))
    allowed = (release("25.0"), release("25.3", yanked=True), release("25.5"))
    vulnerable = (Vulnerable(allowed[1], ("GHSA-k", "PYSEC-k")),)
    newest_allowed = allowed[2] if any_allowed else None
    return LineAudit(line, allowed, vulnerable, allowed[2], release("26.1"), newest_allowed)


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
