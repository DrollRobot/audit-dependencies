"""Change dependency lines and the security floor record in pyproject.toml.

Lines are rewritten, added and deleted. A rewritten line keeps its comment; an added line gets
one. The record is ``[tool.audit-dependencies.transitive]``.

Raising a floor:

1. Every ``>=`` and ``>`` part of the rule is removed. The new floor is an allowed version, so
   each of those parts is already true for every version at or above it.
2. ``>=<floor>`` goes first. Every other part keeps its original order.
3. The package name, extras and marker text stay as written.

Every edit is checked before anything is written:

- The new rule allows only versions the old rule allowed.
- The new rule allows none of the versions it must exclude.
- The new rule allows at least one version.
- Parsing the new pyproject.toml gives the same data as the old one, except for the intended
  changes.

``tomlkit`` replaces values and keeps comments and formatting, but cannot set a comment on an
array item. Comments are added afterwards by a text edit, and the last check above proves
that edit changed nothing else. Deleting an array item with ``tomlkit`` also deletes its
comment.
"""

from __future__ import annotations

import os
import re
import tomllib
from collections.abc import MutableMapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import tomlkit
import tomlkit.exceptions
from packaging.requirements import InvalidRequirement, Requirement
from packaging.specifiers import InvalidSpecifier, Specifier
from packaging.utils import NormalizedName, canonicalize_name
from packaging.version import Version
from tomlkit.items import Array, String

from audit_dependencies.checks import allowed_releases
from audit_dependencies.errors import EditError
from audit_dependencies.project import (
    FLOORS,
    SAFE_FLOOR,
    USED_BY,
    FloorRecord,
    dotted,
)
from audit_dependencies.pypi import Release

_HEAD = re.compile(
    r"^\s*(?P<name>[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)"
    r"\s*(?P<extras>\[[^\]]*\])?\s*(?P<spec>.*?)\s*$",
    re.DOTALL,
)
_LOWER_BOUNDS = frozenset({">=", ">"})


@dataclass(frozen=True)
class LineEdit:
    """One change to a dependency array in pyproject.toml.

    Attributes:
        location: The TOML keys of the array.
        index: The position of the string to replace or delete, or ``None`` to add a new
            string at the end. When adding, the array and its tables are created when missing.
        old: The string expected at *index*. ``None`` when adding.
        new: The new string, or ``None`` to delete the string at *index*.
        note: The comment for an added line, without the ``#``. Empty for none.
    """

    location: tuple[str, ...]
    index: int | None
    old: str | None
    new: str | None
    note: str = ""


@dataclass(frozen=True)
class FloorEdit:
    """One change to the security floor record, ``[tool.audit-dependencies.transitive]``.

    Attributes:
        name: The package name, normalized: the key to set or delete.
        record: The entry to store, or ``None`` to delete the key. When the last key is
            deleted, the emptied tables are deleted too.
    """

    name: NormalizedName
    record: FloorRecord | None


def record_value(record: FloorRecord) -> str:
    """Write the value of one security floor record entry as TOML.

    Nothing is escaped. A version and a normalized package name hold only letters, digits and
    ``.+!-``, so they need none; other text is only for showing in the report.

    Args:
        record: The entry.

    Returns:
        Such as ``{ safe-floor = "2.8.0", used-by = ["requests"] }``. ``safe-floor`` is left
        out when it is ``None``.
    """
    names = ", ".join(f'"{name}"' for name in record.used_by)
    floor = f'{SAFE_FLOOR} = "{record.safe_floor}", ' if record.safe_floor is not None else ""
    return f"{{ {floor}{USED_BY} = [{names}] }}"


def raise_floor(text: str, floor: Version) -> str:
    """Return a dependency string with its floor raised to *floor*.

    Args:
        text: The dependency string, such as ``keyring>=24,<26 ; sys_platform == 'win32'``.
        floor: The new floor.

    Returns:
        The new string, such as ``keyring>=25.4.0,<26 ; sys_platform == 'win32'``.

    Raises:
        EditError: The string is not in a form this function can rewrite.
    """
    head, separator, tail = text.partition(";")
    match = _HEAD.match(head)
    if match is None:
        raise EditError(f"Cannot find the package name in {text!r}")
    spec = match["spec"]
    if spec.startswith("(") and spec.endswith(")"):
        spec = spec[1:-1]
    kept: list[str] = []
    for part in (piece.strip() for piece in spec.split(",")):
        if not part:
            continue
        try:
            specifier = Specifier(part)
        except InvalidSpecifier as error:
            raise EditError(f"Cannot parse {part!r} in {text!r}") from error
        if specifier.operator not in _LOWER_BOUNDS:
            kept.append(str(specifier))
    extras = re.sub(r"\s+", "", match["extras"] or "")
    new_head = match["name"] + extras + ",".join([f">={floor}", *kept])
    if not separator:
        return new_head
    space_before_marker = head[len(head.rstrip()) :]
    return new_head + space_before_marker + separator + tail


def check_new_rule(old: str, new: str, releases: Sequence[Release], excluded: set[Version]) -> None:
    """Check that a rewritten dependency string allows a smaller, safe set of versions.

    Args:
        old: The dependency string before the edit.
        new: The dependency string after the edit.
        releases: Every release of the package.
        excluded: Versions the new string must not allow.

    Raises:
        EditError: The new string names another package, extras or marker; allows a version the
            old one did not; allows an excluded version; or allows no version.
    """
    try:
        before, after = Requirement(old), Requirement(new)
    except InvalidRequirement as error:
        raise EditError(f"The rewritten line {new!r} is not a valid requirement") from error
    if (
        canonicalize_name(before.name) != canonicalize_name(after.name)
        or before.extras != after.extras
        or str(before.marker) != str(after.marker)
        or after.url
    ):
        raise EditError(f"Rewriting {old!r} as {new!r} changed more than the version rule")
    old_allowed = {r.version for r in allowed_releases(before.specifier, releases)}
    new_allowed = {r.version for r in allowed_releases(after.specifier, releases)}
    if extra := new_allowed - old_allowed:
        listed = ", ".join(str(v) for v in sorted(extra))
        raise EditError(f"{new!r} allows versions {old!r} did not: {listed}")
    if still := new_allowed & excluded:
        listed = ", ".join(str(v) for v in sorted(still))
        raise EditError(f"{new!r} still allows vulnerable versions: {listed}")
    if not new_allowed:
        raise EditError(f"{new!r} allows no released version")


def apply_edits(text: str, edits: Sequence[LineEdit], floor_edits: Sequence[FloorEdit] = ()) -> str:
    """Apply edits to the text of a pyproject.toml.

    Replacements and additions are applied in order. Deletions come after them, from the
    highest position down, so each deletion's position still points at its string. Then the
    floor record edits are applied.

    Line endings (LF or CRLF) are kept. The result ends with one newline, even when the text
    has none. A replaced string keeps its quote style when the new text allows it.

    Args:
        text: The current file text.
        edits: The changes to dependency arrays.
        floor_edits: The changes to the security floor record.

    Returns:
        The new file text.

    Raises:
        EditError: The text cannot be parsed, an array or key is missing or of the wrong type,
            a string is not what the edit expects, or the result has changes beyond the
            intended ones.
    """
    uses_crlf = "\r\n" in text
    source = text.replace("\r\n", "\n")
    if not source.endswith("\n"):
        # Without it, tomlkit puts a new table straight after the last line, with no blank line.
        source += "\n"
    try:
        document = tomlkit.parse(source)
        expected = tomllib.loads(source)
    except (tomlkit.exceptions.ParseError, tomllib.TOMLDecodeError) as error:  # fmt: skip
        raise EditError(f"Cannot parse pyproject.toml: {error}") from error

    deletions = sorted(
        (edit for edit in edits if edit.new is None),
        key=lambda edit: (edit.location, -(edit.index if edit.index is not None else -1)),
    )
    comments: list[tuple[str, str]] = []
    for edit in [edit for edit in edits if edit.new is not None] + deletions:
        adding = edit.index is None
        array = _toml_array(document, edit.location, create=adding)
        plain = _plain_array(expected, edit.location, create=adding)
        if edit.new is None:
            index = _checked_index(array, edit)
            del array[index]
            del plain[index]
            continue
        if edit.index is None:
            item = tomlkit.string(edit.new)
            if "\n" in array.as_string():
                array.add_line(item)
            else:
                array.append(item)
            plain.append(edit.new)
            if edit.note:
                comments.append((item.as_string(), edit.note))
        else:
            index = _checked_index(array, edit)
            current = array[index]
            literal = isinstance(current, String) and current.type.is_literal()
            array[index] = tomlkit.string(edit.new, literal=literal and "'" not in edit.new)
            plain[index] = edit.new
    for floor_edit in floor_edits:
        _edit_floor(document, expected, floor_edit)

    result = _add_comments(tomlkit.dumps(document), comments).rstrip("\n") + "\n"
    try:
        parsed = tomllib.loads(result)
    except tomllib.TOMLDecodeError as error:
        raise EditError(f"The edited pyproject.toml is not valid TOML: {error}") from error
    if parsed != expected:
        raise EditError("The edited pyproject.toml has changes beyond the intended ones")
    return result.replace("\n", "\r\n") if uses_crlf else result


def _checked_index(array: Array, edit: LineEdit) -> int:
    """Return an edit's position after checking that the array still holds its old string.

    Args:
        array: The tomlkit array.
        edit: An edit that replaces or deletes a string.

    Returns:
        The position.

    Raises:
        EditError: The edit has no position, or the string there is not the one it expects.
    """
    if edit.index is None:
        raise EditError(f"An edit to {dotted(edit.location)} that is not an addition has no index")
    if edit.index >= len(array) or str(array[edit.index]) != edit.old:
        raise EditError(
            f"{dotted(edit.location)}[{edit.index}] is no longer {edit.old!r}. "
            "pyproject.toml changed while the audit ran.",
            next_step="Run this command again.",
        )
    return edit.index


def _edit_floor(document: Any, data: dict[str, Any], edit: FloorEdit) -> None:
    """Set or delete one key of the security floor record, in tomlkit and in plain data.

    A new value is parsed from the text :func:`record_value` writes, so it keeps that spacing.
    A comment after an existing entry is kept. A new record table goes at the end of the file
    (see :func:`_add_record_table`).

    Args:
        document: The tomlkit document.
        data: The same file as plain data from ``tomllib``, changed to match.
        edit: The change.

    Raises:
        EditError: The key to delete does not exist, or a value on the way has the wrong type.
    """
    create = edit.record is not None
    if create:
        _add_record_table(document)
    node: Any = document
    plain: Any = data
    for depth, key in enumerate(FLOORS):
        if key not in node:
            raise EditError(f"pyproject.toml has no {dotted(FLOORS[: depth + 1])}")
        node, plain = node[key], plain.setdefault(key, {})
        if not isinstance(node, MutableMapping) or not isinstance(plain, dict):
            raise EditError(f"{dotted(FLOORS[: depth + 1])} in pyproject.toml is not a table")
    if edit.record is not None:
        node[edit.name] = tomlkit.parse(f"entry = {record_value(edit.record)}\n")["entry"]
        value: dict[str, Any] = {}
        if edit.record.safe_floor is not None:
            value[SAFE_FLOOR] = edit.record.safe_floor
        value[USED_BY] = list(edit.record.used_by)
        plain[edit.name] = value
        return
    if edit.name not in node:
        raise EditError(f"{dotted(FLOORS)} in pyproject.toml has no entry {edit.name!r}")
    del node[edit.name]
    del plain[edit.name]
    for depth in range(len(FLOORS), 0, -1):
        parent: Any = document
        plain_parent: Any = data
        for key in FLOORS[: depth - 1]:
            parent, plain_parent = parent[key], plain_parent[key]
        if len(parent[FLOORS[depth - 1]]) > 0:
            break
        del parent[FLOORS[depth - 1]]
        del plain_parent[FLOORS[depth - 1]]


def _add_record_table(document: Any) -> None:
    """Add an empty ``[tool.audit-dependencies.transitive]`` at the end of the document.

    Nothing is added when the table exists, or when a value on the way is not a table:
    :func:`_edit_floor` then reports the wrong type.

    Setting a key under ``document["tool"]`` would put the new table inside the first
    ``[tool.*]`` table in the file, which is often above ``[project]``. Appending another
    ``tool`` table to the document puts it at the end, after a blank line. TOML allows this,
    because no table is defined twice.

    Args:
        document: The tomlkit document.
    """
    node: Any = document
    for key in FLOORS:
        if key not in node:
            break
        node = node[key]
        if not isinstance(node, MutableMapping):
            return
    else:
        return
    table: Any = tomlkit.table()
    for key in reversed(FLOORS[1:]):
        parent = tomlkit.table(is_super_table=True)
        parent[key] = table
        table = parent
    document.append(FLOORS[0], table)


def replace_file(path: Path, data: bytes) -> None:
    """Replace a file's contents in one step, so no reader sees half a file.

    Args:
        path: The file.
        data: The new contents.
    """
    temp = path.with_name(f".{path.name}.audit-dependencies-tmp")
    temp.write_bytes(data)
    os.replace(temp, path)


def _toml_array(document: Any, location: tuple[str, ...], *, create: bool) -> Array:
    """Return the tomlkit array at *location*.

    Args:
        document: The tomlkit document.
        location: The TOML keys of the array.
        create: Create missing tables and the array.

    Returns:
        The array.

    Raises:
        EditError: A key is missing and *create* is false, or a value has the wrong type.
    """
    node: Any = document
    for depth, key in enumerate(location[:-1]):
        if key not in node:
            if not create:
                raise EditError(f"pyproject.toml has no {dotted(location[: depth + 1])}")
            node[key] = tomlkit.table(is_super_table=depth < len(location) - 2)
        node = node[key]
        if not isinstance(node, MutableMapping):
            raise EditError(f"{dotted(location[: depth + 1])} in pyproject.toml is not a table")
    if location[-1] not in node:
        if not create:
            raise EditError(f"pyproject.toml has no {dotted(location)}")
        array = tomlkit.array()
        array.multiline(True)
        node[location[-1]] = array
    found = node[location[-1]]
    if not isinstance(found, Array):
        raise EditError(f"{dotted(location)} in pyproject.toml is not an array")
    return found


def _plain_array(data: dict[str, Any], location: tuple[str, ...], *, create: bool) -> list[Any]:
    """Return the list at *location* in parsed TOML data.

    Args:
        data: Data from ``tomllib``.
        location: The TOML keys of the list.
        create: Create missing tables and the list.

    Returns:
        The list.

    Raises:
        EditError: A key is missing and *create* is false, or a value has the wrong type.
    """
    node: Any = data
    for key in location[:-1]:
        node = node.setdefault(key, {}) if create else node.get(key)
        if not isinstance(node, dict):
            raise EditError(f"pyproject.toml has no table at {dotted(location)}")
    found = node.setdefault(location[-1], []) if create else node.get(location[-1])
    if not isinstance(found, list):
        raise EditError(f"pyproject.toml has no array at {dotted(location)}")
    return found


def _add_comments(text: str, comments: Sequence[tuple[str, str]]) -> str:
    """Add a comment to each line that holds one added string and has no comment yet.

    Only lines that hold the string, an optional comma and nothing else are changed. Each gets
    ``  # <note>``.

    Args:
        text: The file text, with LF line endings.
        comments: ``(string as TOML writes it, note)`` for each added string.

    Returns:
        The text with the comments added.
    """
    lines = text.split("\n")
    for literal, note in dict.fromkeys(comments):
        pattern = re.compile(r"^(?P<lead>[ \t]*" + re.escape(literal) + r"[ \t]*,?)[ \t]*$")
        for number, line in enumerate(lines):
            match = pattern.match(line)
            if match is not None:
                lines[number] = f"{match['lead']}  # {note}"
    return "\n".join(lines)
