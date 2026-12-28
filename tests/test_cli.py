"""Tests for the audit-dependencies command line."""

from __future__ import annotations

import io
import json
from pathlib import Path
from typing import Any

import pytest

from audit_dependencies import cli
from audit_dependencies.report import Report
from tests._reports import full_report

pytestmark = pytest.mark.unit


def fake_run(report: Report, seen: dict[str, Any]) -> Any:
    def run(start: Path, **kwargs: Any) -> Report:
        seen["start"] = start
        seen.update(kwargs)
        return report

    return run


class Terminal(io.StringIO):
    """A stream that says it is a terminal."""

    def isatty(self) -> bool:
        return True


def run_with_progress(monkeypatch: pytest.MonkeyPatch, root: Path) -> None:
    """Replace the audit with one that reports a stage."""

    def run(start: Path, **kwargs: Any) -> Report:
        kwargs["progress"].stage("Reading things", 1)
        kwargs["progress"].advance()
        return Report(fix=False, root=root)

    monkeypatch.setattr(cli, "run_audit", run)


def test_parse_args_defaults_to_the_current_folder(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.chdir(tmp_path)

    args = cli.parse_args([])

    assert (args.path, args.fix, args.format) == (tmp_path, False, "text")


def test_parse_args_takes_the_folder_as_path_or_option(tmp_path: Path) -> None:
    assert cli.parse_args([str(tmp_path)]).path == tmp_path
    assert cli.parse_args(["--path", str(tmp_path), "--fix"]).path == tmp_path


def test_parse_args_refuses_both_forms_of_the_folder(tmp_path: Path) -> None:
    with pytest.raises(SystemExit) as caught:
        cli.parse_args([str(tmp_path), "--path", str(tmp_path)])

    assert caught.value.code == 2


def test_main_prints_the_text_report_and_returns_its_exit_code(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    seen: dict[str, Any] = {}
    monkeypatch.setattr(cli, "run_audit", fake_run(Report(fix=True, root=tmp_path), seen))

    code = cli.main([str(tmp_path), "--fix"])

    assert code == 0
    assert seen["start"] == tmp_path.resolve()
    assert seen["fix"] is True
    assert capsys.readouterr().out.strip().endswith("no known-vulnerable versions allowed")


@pytest.mark.parametrize(
    ("options", "expected"), [([], False), (["-v"], True), (["--verbose"], True)]
)
def test_verbose_shows_the_details(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    options: list[str],
    expected: bool,
) -> None:
    monkeypatch.setattr(cli, "run_audit", fake_run(full_report(), {}))

    cli.main([str(tmp_path), *options])

    assert ("GHSA-k" in capsys.readouterr().out) is expected


def test_main_prints_json_on_request(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    report = Report(fix=False, root=tmp_path, error="boom")
    monkeypatch.setattr(cli, "run_audit", fake_run(report, {}))

    code = cli.main([str(tmp_path), "--format", "json"])

    assert code == 2
    assert json.loads(capsys.readouterr().out)["error"] == "boom"


def test_main_refuses_a_missing_folder(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main([str(tmp_path / "missing")]) == 2
    assert "Not a folder" in capsys.readouterr().err


def test_main_returns_130_when_cancelled(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    def cancel(start: Path, **kwargs: Any) -> Report:
        raise KeyboardInterrupt

    monkeypatch.setattr(cli, "run_audit", cancel)

    assert cli.main([str(tmp_path)]) == 130


@pytest.mark.parametrize("report_format", ["text", "json"])
def test_no_progress_is_printed_when_stderr_is_not_a_terminal(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    report_format: str,
) -> None:
    run_with_progress(monkeypatch, tmp_path)

    cli.main([str(tmp_path), "--format", report_format])

    assert capsys.readouterr().err == ""


@pytest.mark.parametrize(("report_format", "shown"), [("text", True), ("json", False)])
def test_only_the_text_format_shows_progress_in_a_terminal(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, report_format: str, shown: bool
) -> None:
    terminal = Terminal()
    monkeypatch.setenv("TERM", "xterm-256color")
    monkeypatch.setattr("sys.stderr", terminal)
    run_with_progress(monkeypatch, tmp_path)

    cli.main([str(tmp_path), "--format", report_format])

    assert ("Reading things" in terminal.getvalue()) is shown


def test_the_bar_is_erased_before_the_cancelled_message(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    terminal = Terminal()
    monkeypatch.setenv("TERM", "xterm-256color")
    monkeypatch.setattr("sys.stderr", terminal)

    def cancel(start: Path, **kwargs: Any) -> Report:
        kwargs["progress"].stage("Reading things", 1)
        raise KeyboardInterrupt

    monkeypatch.setattr(cli, "run_audit", cancel)

    assert cli.main([str(tmp_path)]) == 130
    before, after = terminal.getvalue().rsplit("Cancelled.", 1)
    assert after == "\n"
    assert before.endswith("\x1b[2K")


@pytest.mark.parametrize(("options", "expected"), [([], False), (["--verbose"], True)])
def test_json_has_vulnerability_details_only_when_verbose(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    options: list[str],
    expected: bool,
) -> None:
    monkeypatch.setattr(cli, "run_audit", fake_run(full_report(), {}))

    cli.main([str(tmp_path), "--format", "json", *options])

    assert ("advisories" in json.loads(capsys.readouterr().out)) is expected
