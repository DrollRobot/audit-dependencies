"""Tests for rewriting dependency lines and editing pyproject.toml."""

from __future__ import annotations

import tomllib
from pathlib import Path

import pytest
from packaging.utils import canonicalize_name
from packaging.version import Version

from audit_dependencies import edit as edit_module
from audit_dependencies.edit import (
    FloorEdit,
    LineEdit,
    apply_edits,
    check_new_rule,
    raise_floor,
    replace_file,
)
from audit_dependencies.errors import EditError
from audit_dependencies.floors import FLOOR_COMMENT
from audit_dependencies.project import FloorRecord
from audit_dependencies.pypi import Release

pytestmark = pytest.mark.unit

DEPS = ("project", "dependencies")
FLOOR_LINE = f'    "urllib3>=2.6.0",  # {FLOOR_COMMENT}\n'
ENTRY = 'urllib3 = { safe-floor = "2.6.0", used-by = ["requests"] }'
FLOOR_RECORD = f"\n[tool.audit-dependencies.transitive]\n{ENTRY}\n"
REQUESTS = (canonicalize_name("requests"),)
RECORD = FloorRecord("2.6.0", REQUESTS)

TEXT = f"""[project]
name = "demo"
dependencies = [
    "keyring>=24,<26",
    "requests>=2.0",  # http
    'pywin32>=300; sys_platform == "win32"',
    "idna>=3",  # GHSA-i
{FLOOR_LINE}]

[dependency-groups]
lint = ["ruff>=0.1", "mypy>=1"]

[tool.ruff]
line-length = 100
{FLOOR_RECORD}"""


def releases(*texts: str) -> list[Release]:
    return [Release(t, Version(t), False) for t in texts]


# --- raise_floor --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("keyring>=24,<26", "keyring>=25.4,<26"),
        ("keyring>24,!=25.1.0,<26", "keyring>=25.4,!=25.1.0,<26"),
        ("keyring~=25.0", "keyring>=25.4,~=25.0"),
        ("keyring", "keyring>=25.4"),
        (
            "KeyRing[b, a] >= 24 ; sys_platform == 'win32'",
            "KeyRing[b,a]>=25.4 ; sys_platform == 'win32'",
        ),
        ("keyring (>=24,<26)", "keyring>=25.4,<26"),
        ("keyring>=24;python_version<'3.12'", "keyring>=25.4;python_version<'3.12'"),
    ],
)
def test_raise_floor(text: str, expected: str) -> None:
    assert raise_floor(text, Version("25.4")) == expected


def test_raise_floor_rejects_text_it_cannot_parse() -> None:
    with pytest.raises(EditError):
        raise_floor("keyring>=>24", Version("25.4"))


# --- check_new_rule -----------------------------------------------------------------------


def test_check_new_rule_accepts_a_safe_subset() -> None:
    check_new_rule(
        "keyring>=24,<26",
        "keyring>=25.4,<26",
        releases("24.0", "25.0", "25.4", "26.0"),
        {Version("25.0")},
    )


@pytest.mark.parametrize(
    ("new", "message"),
    [
        ("keyring>=25.4", "allows versions"),
        ("keyring>=24,<26", "still allows vulnerable"),
        ("keyring>=30,<26", "allows no released version"),
        ("keyring>=25.4,<26; sys_platform == 'win32'", "changed more"),
        ("keyrings>=25.4,<26", "changed more"),
    ],
)
def test_check_new_rule_rejects_unsafe_rules(new: str, message: str) -> None:
    with pytest.raises(EditError, match=message):
        check_new_rule(
            "keyring>=24,<26", new, releases("24.0", "25.0", "25.4", "26.0"), {Version("25.0")}
        )


# --- apply_edits --------------------------------------------------------------------------


def lines_of(text: str) -> list[str]:
    return text.splitlines()


def test_a_replaced_line_gets_no_comment_and_nothing_else_changes() -> None:
    result = apply_edits(TEXT, [LineEdit(DEPS, 0, "keyring>=24,<26", "keyring>=25.4,<26")])

    assert result == TEXT.replace('    "keyring>=24,<26",', '    "keyring>=25.4,<26",')


def test_a_replaced_line_keeps_its_comment_unchanged() -> None:
    result = apply_edits(TEXT, [LineEdit(DEPS, 1, "requests>=2.0", "requests>=2.32")])

    assert '    "requests>=2.32",  # http' in lines_of(result)


def test_a_single_quoted_string_stays_single_quoted() -> None:
    old = 'pywin32>=300; sys_platform == "win32"'
    new = 'pywin32>=311; sys_platform == "win32"'

    result = apply_edits(TEXT, [LineEdit(DEPS, 2, old, new)])

    assert """    'pywin32>=311; sys_platform == "win32"',""" in lines_of(result)


def test_a_line_holding_several_strings_is_edited_in_place() -> None:
    edit = LineEdit(("dependency-groups", "lint"), 0, "ruff>=0.1", "ruff>=0.15")

    result = apply_edits(TEXT, [edit])

    assert 'lint = ["ruff>=0.15", "mypy>=1"]' in lines_of(result)


def test_crlf_line_endings_are_kept() -> None:
    crlf = TEXT.replace("\n", "\r\n")

    result = apply_edits(crlf, [LineEdit(DEPS, 0, "keyring>=24,<26", "keyring>=25.4,<26")])

    assert result == crlf.replace('"keyring>=24,<26",', '"keyring>=25.4,<26",')


def test_a_line_added_to_a_one_line_array_gets_no_comment() -> None:
    edit = LineEdit(("dependency-groups", "lint"), None, None, "idna>=3.15", FLOOR_COMMENT)

    result = apply_edits(TEXT, [edit])

    assert 'lint = ["ruff>=0.1", "mypy>=1", "idna>=3.15"]' in lines_of(result)


def test_a_floor_line_is_added_with_its_comment_and_its_record() -> None:
    line = LineEdit(DEPS, None, None, "certifi>=2024.7.4", FLOOR_COMMENT)

    record = FloorRecord("2024.7.4", REQUESTS)

    result = apply_edits(TEXT, [line], [FloorEdit(canonicalize_name("certifi"), record)])

    assert result == TEXT.replace(
        FLOOR_LINE, f'{FLOOR_LINE}    "certifi>=2024.7.4",  # {FLOOR_COMMENT}\n'
    ).replace(
        FLOOR_RECORD,
        f'{FLOOR_RECORD}certifi = {{ safe-floor = "2024.7.4", used-by = ["requests"] }}\n',
    )


def test_the_record_and_its_tables_are_created_when_missing() -> None:
    text = '[project]\nname = "demo"\n\n[tool.ruff]\nline-length = 100\n'

    result = apply_edits(text, [], [FloorEdit(canonicalize_name("urllib3"), RECORD)])

    assert result == text + FLOOR_RECORD


@pytest.mark.regression
def test_a_new_record_goes_at_the_end_when_a_tool_table_is_above_project() -> None:
    text = (
        '[tool.uv_build]\nmodule-name = "demo"\n\n'
        '[project]\nname = "demo"\n\n'
        '[tool.uv]\nrequired-version = ">=0.13"\n'
    )

    result = apply_edits(text, [], [FloorEdit(canonicalize_name("urllib3"), RECORD)])

    assert result == text + FLOOR_RECORD


def test_a_record_added_after_split_tool_tables_is_deleted_cleanly() -> None:
    text = '[tool.uv_build]\nmodule-name = "demo"\n\n[project]\nname = "demo"\n'
    added = apply_edits(text, [], [FloorEdit(canonicalize_name("urllib3"), RECORD)])

    result = apply_edits(added, [], [FloorEdit(canonicalize_name("urllib3"), None)])

    assert added == text + FLOOR_RECORD
    assert result == text


def test_the_record_table_goes_at_the_end_when_its_parent_table_exists() -> None:
    text = (
        '[project]\nname = "demo"\n\n[tool.audit-dependencies]\n\n[tool.ruff]\nline-length = 100\n'
    )

    result = apply_edits(text, [], [FloorEdit(canonicalize_name("urllib3"), RECORD)])

    assert result == text + FLOOR_RECORD


IDNA_ENTRY = 'idna = { safe-floor = "3.15", used-by = ["requests"] }'
MOVED = (
    f'[project]\nname = "demo"\n\n[tool.audit-dependencies.transitive]\n{ENTRY}\n\n'
    "[tool.ruff]\nline-length = 100\n"
)
MOVED_TWO = MOVED.replace(f"{ENTRY}\n", f"{ENTRY}\n{IDNA_ENTRY}\n")


@pytest.mark.parametrize(
    ("text", "floor_edit", "expected"),
    [
        pytest.param(
            MOVED,
            FloorEdit(canonicalize_name("idna"), FloorRecord("3.15", REQUESTS)),
            MOVED_TWO,
            id="add",
        ),
        pytest.param(
            MOVED,
            FloorEdit(canonicalize_name("urllib3"), FloorRecord("2.7.0", REQUESTS)),
            MOVED.replace('"2.6.0"', '"2.7.0"'),
            id="change",
        ),
        pytest.param(MOVED_TWO, FloorEdit(canonicalize_name("idna"), None), MOVED, id="remove"),
    ],
)
def test_a_record_table_moved_above_other_tables_is_edited_in_place(
    text: str, floor_edit: FloorEdit, expected: str
) -> None:
    assert apply_edits(text, [], [floor_edit]) == expected


@pytest.mark.regression
def test_a_new_record_gets_a_blank_line_when_the_file_has_no_final_newline() -> None:
    text = '[project]\nname = "demo"'

    result = apply_edits(text, [], [FloorEdit(canonicalize_name("urllib3"), RECORD)])

    assert result == f"{text}\n{FLOOR_RECORD}"


def test_deleting_from_a_file_with_no_record_table_fails() -> None:
    with pytest.raises(EditError, match=r"has no tool$"):
        apply_edits('[project]\nname = "demo"\n', [], [FloorEdit(canonicalize_name("idna"), None)])


def test_an_existing_record_entry_is_replaced_and_its_comment_kept() -> None:
    text = TEXT.replace(ENTRY, f"{ENTRY}  # mine")
    record = FloorRecord("2.7.0", (canonicalize_name("botocore"), *REQUESTS))

    result = apply_edits(text, [], [FloorEdit(canonicalize_name("urllib3"), record)])

    assert result == text.replace(
        ENTRY, 'urllib3 = { safe-floor = "2.7.0", used-by = ["botocore", "requests"] }'
    )
    assert "  # mine\n" in result


def test_an_entry_with_no_safe_floor_and_no_users_is_written_without_the_floor() -> None:
    result = apply_edits(TEXT, [], [FloorEdit(canonicalize_name("urllib3"), FloorRecord(None, ()))])

    assert "\nurllib3 = { used-by = [] }\n" in result


def test_a_raised_floor_line_keeps_its_comment() -> None:
    result = apply_edits(TEXT, [LineEdit(DEPS, 4, "urllib3>=2.6.0", "urllib3>=2.7")])

    assert result == TEXT.replace('"urllib3>=2.6.0"', '"urllib3>=2.7"')


def test_a_floor_line_its_comment_and_its_emptied_record_tables_are_deleted() -> None:
    edits = [LineEdit(DEPS, 4, "urllib3>=2.6.0", None)]

    result = apply_edits(TEXT, edits, [FloorEdit(canonicalize_name("urllib3"), None)])

    assert result == TEXT.replace(FLOOR_LINE, "").replace(FLOOR_RECORD, "")


def test_deletions_use_the_positions_from_before_any_deletion() -> None:
    edits = [
        LineEdit(DEPS, 1, "requests>=2.0", None),
        LineEdit(DEPS, 3, "idna>=3", None),
        LineEdit(DEPS, 0, "keyring>=24,<26", "keyring>=25.4,<26"),
    ]

    result = apply_edits(TEXT, edits)

    assert tomllib.loads(result)["project"]["dependencies"] == [
        "keyring>=25.4,<26",
        'pywin32>=300; sys_platform == "win32"',
        "urllib3>=2.6.0",
    ]


def test_crlf_line_endings_are_kept_when_deleting() -> None:
    crlf = TEXT.replace("\n", "\r\n")
    edits = [LineEdit(DEPS, 4, "urllib3>=2.6.0", None)]

    result = apply_edits(crlf, edits, [FloorEdit(canonicalize_name("urllib3"), None)])

    expected = TEXT.replace(FLOOR_LINE, "").replace(FLOOR_RECORD, "")
    assert result == expected.replace("\n", "\r\n")


def test_deleting_a_record_that_does_not_exist_fails() -> None:
    with pytest.raises(EditError, match="has no entry 'idna'"):
        apply_edits(TEXT, [], [FloorEdit(canonicalize_name("idna"), None)])


def test_a_record_that_is_not_a_table_is_refused() -> None:
    text = '[project]\nname = "demo"\n\n[tool]\naudit-dependencies = 1\n'

    with pytest.raises(EditError, match="is not a table"):
        apply_edits(text, [], [FloorEdit(canonicalize_name("urllib3"), RECORD)])


def test_an_edit_fails_when_the_line_changed() -> None:
    with pytest.raises(EditError, match="no longer") as caught:
        apply_edits(TEXT, [LineEdit(DEPS, 0, "keyring>=1", "keyring>=25.4,<26")])

    assert caught.value.next_step == "Run this command again."


def test_an_edit_fails_when_the_array_is_missing() -> None:
    with pytest.raises(EditError, match="has no"):
        apply_edits(TEXT, [LineEdit(("project", "optional-dependencies", "cli"), 0, "a", "b")])


def test_changes_beyond_the_intended_ones_are_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        edit_module, "_add_comments", lambda text, _: text.replace("idna>=3", "idna>=1")
    )

    with pytest.raises(EditError, match="beyond the intended"):
        apply_edits(TEXT, [LineEdit(DEPS, 0, "keyring>=24,<26", "keyring>=25.4,<26")])


# --- replace_file -------------------------------------------------------------------------


def test_replace_file_writes_the_bytes_and_leaves_no_temporary_file(tmp_path: Path) -> None:
    target = tmp_path / "pyproject.toml"
    target.write_bytes(b"old")

    replace_file(target, b"new\r\n")

    assert target.read_bytes() == b"new\r\n"
    assert [p.name for p in tmp_path.iterdir()] == ["pyproject.toml"]
