"""Print command-line output in one visual style: panels, tables, a status line, a progress bar.

This module does not depend on the rest of the package. It imports only the standard library
and ``rich``, so it can be copied to another project as is.

Callers give each piece of text a :class:`Role`, such as ``ATTENTION``, and never a color. A
:class:`Palette` sets the color of each role. To change the colors, pass another palette to
:class:`Output`.

:class:`Output` has two forms, and picks one from the stream it writes to:

- Terminal: rounded panels, color, and text wrapped to the terminal's width.
- Plain, for a pipe or a file: the same text, indented under headings, with no color, no boxes
  and no wrapping. The progress bar prints nothing.

Text is printed as given. Square brackets are never read as ``rich`` markup. A character the
stream's encoding cannot hold is printed as ``?``.
"""

from __future__ import annotations

import os
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from enum import StrEnum
from typing import TextIO

from rich import box
from rich.console import Console, Group, RenderableType
from rich.panel import Panel
from rich.progress import (
    BarColumn,
    Progress,
    SpinnerColumn,
    TaskID,
    TaskProgressColumn,
    TextColumn,
)
from rich.table import Table
from rich.text import Text

INDENT = "  "
COLUMN_GAP = 2
BAR_WIDTH = 30
TITLE_MARGIN = 6  # the corners, the border and the spaces around a panel title


class Role(StrEnum):
    """What a piece of text is for. The palette sets how each role looks."""

    ACCENT = "accent"
    ATTENTION = "attention"
    GOOD = "good"
    BAD = "bad"
    DIM = "dim"
    STRONG = "strong"


@dataclass(frozen=True)
class Palette:
    """The color of each role, as ``rich`` color names or ``#rrggbb``.

    Attributes:
        accent: Names, headings and new values.
        attention: What the user must act on.
        good: Success.
        bad: Errors.
        dim: Less important text.
        border: The border of a panel with the ``ACCENT`` role.
    """

    accent: str = "#af87ff"
    attention: str = "#ffd75f"
    good: str = "#87d787"
    bad: str = "#ff5f5f"
    dim: str = "grey58"
    border: str = "grey42"

    def color(self, role: Role) -> str:
        """Return the style of a role.

        Args:
            role: The role.

        Returns:
            The role's color, or ``bold`` for ``STRONG``, which has no color.
        """
        return {
            Role.ACCENT: self.accent,
            Role.ATTENTION: self.attention,
            Role.GOOD: self.good,
            Role.BAD: self.bad,
            Role.DIM: self.dim,
            Role.STRONG: "bold",
        }[role]


@dataclass(frozen=True)
class Span:
    """Text with a role.

    Attributes:
        text: The text.
        role: The role, or ``None`` for ordinary text.
    """

    text: str
    role: Role | None = None


type Line = str | Span | tuple[str | Span, ...]


@dataclass(frozen=True)
class Rows:
    """A table with aligned columns and no header.

    Attributes:
        rows: The rows. Each row is a tuple of cells.
    """

    rows: tuple[tuple[Line, ...], ...]


class ProgressBar:
    """Shows one progress bar at a time. :meth:`Output.progress` creates it."""

    def __init__(self, progress: Progress | None, fit: Callable[[str], str]) -> None:
        """Set up the bar.

        Args:
            progress: The ``rich`` display, or ``None`` to print nothing.
            fit: Replaces the characters the stream cannot hold.
        """
        self._progress = progress
        self._fit = fit
        self._task: TaskID | None = None

    def stage(self, label: str, total: int | None = None) -> None:
        """Start a stage of the work. Its bar replaces the last stage's bar.

        Args:
            label: What the stage does.
            total: The number of items, or ``None`` when it is not known. The bar then moves
                without showing a percentage.
        """
        if self._progress is None:
            return
        if self._task is not None:
            self._progress.remove_task(self._task)
        self._task = self._progress.add_task(self._fit(label), total=total)

    def advance(self) -> None:
        """Count one item of the current stage as done."""
        if self._progress is not None and self._task is not None:
            self._progress.advance(self._task)


class Output:
    """Prints to one stream, in the terminal form or the plain form."""

    def __init__(
        self,
        stream: TextIO,
        palette: Palette | None = None,
        *,
        terminal: bool | None = None,
        width: int | None = None,
    ) -> None:
        """Set up the output.

        Args:
            stream: Where to print.
            palette: The colors, or ``None`` for the default ones.
            terminal: Use the terminal form. ``None`` uses it when the stream is a terminal
                that can move its cursor. ``FORCE_COLOR`` has no effect, so output that is
                captured stays plain.
            width: The width of the terminal form, or ``None`` for the terminal's own width.
        """
        if terminal is None:
            terminal = stream.isatty() and os.environ.get("TERM") not in ("dumb", "unknown")
        self.terminal = terminal
        self._stream = stream
        self._palette = palette or Palette()
        self._encoding = stream.encoding or "utf-8"
        self._unicode = self._encoding.lower().startswith("utf")
        self._console = Console(
            file=stream,
            force_terminal=terminal,
            width=width,
            markup=False,
            emoji=False,
            highlight=False,
        )

    def headline(self, name: str, detail: str = "") -> None:
        """Print the first line of the output: what it is about.

        Args:
            name: The subject.
            detail: A short description, or ``""``.
        """
        text = (Span(name, Role.ACCENT), Span(f"{INDENT}{detail}" if detail else "", Role.DIM))
        if self.terminal:
            self._console.print(self._text(text, bold_first=True))
        else:
            self._write([self._plain(text)])

    def line(self, line: Line) -> None:
        """Print one line on its own.

        Args:
            line: The line.
        """
        if self.terminal:
            self._console.print(self._text(line))
        else:
            self._write(["", self._plain(line)])

    def panel(self, title: str, body: Sequence[Line | Rows], role: Role = Role.ACCENT) -> None:
        """Print a titled group of lines and tables.

        Args:
            title: The title. One that is too wide for the border is printed inside the panel.
            body: The lines and tables, in order. ``""`` is an empty line.
            role: The role of the title, and of the border unless it is ``ACCENT``.
        """
        if not self.terminal:
            out = ["", self._fit(title)]
            for item in body:
                lines = self._plain_rows(item) if isinstance(item, Rows) else [self._plain(item)]
                out += [f"{INDENT}{line}".rstrip() for line in lines]
            self._write(out)
            return
        color = self._palette.color(role)
        content: list[RenderableType] = [
            self._table(item) if isinstance(item, Rows) else self._text(item) for item in body
        ]
        heading: Text | None = Text(self._fit(title), style=f"bold {color}", overflow="fold")
        if heading and heading.cell_len > self._console.width - TITLE_MARGIN:
            # rich cuts off a title that is wider than the border, so print it as text.
            content.insert(0, heading)
            heading = None
        self._console.print(
            Panel(
                Group(*content),
                title=heading,
                title_align="left",
                border_style=self._palette.border if role is Role.ACCENT else color,
                box=box.ROUNDED,
            )
        )

    def status(self, label: str, detail: str, role: Role) -> None:
        """Print the last line of the output: the result.

        The plain form starts with ``RESULT:``, so a script can find it.

        Args:
            label: The result, in one word.
            detail: What to do next, or ``""``.
            role: The role of the label.
        """
        if self.terminal:
            bullet = "\N{BLACK CIRCLE}" if self._unicode else "*"
            text = (Span(f"{bullet} {label}", role), f"{INDENT}{detail}" if detail else "")
            self._console.print(self._text(text, bold_first=True))
        else:
            self._write(["", self._fit(f"RESULT: {label}" + (f" - {detail}" if detail else ""))])

    @contextmanager
    def progress(self) -> Iterator[ProgressBar]:
        """Show a progress bar while the ``with`` block runs, then erase it.

        The bar is also erased when the block raises, or is cancelled with Ctrl+C. The plain
        form prints nothing.

        Yields:
            The bar. It appears when its first stage starts.
        """
        if not self.terminal:
            yield ProgressBar(None, self._fit)
            return
        accent = self._palette.accent
        with Progress(
            # rich has no ASCII form for the dots spinner, so other encodings use "line".
            SpinnerColumn("dots" if self._unicode else "line", style=accent),
            TextColumn("{task.description}", markup=False),
            BarColumn(
                BAR_WIDTH,
                style=self._palette.border,
                complete_style=accent,
                finished_style=accent,
                pulse_style=accent,
            ),
            TaskProgressColumn("{task.percentage:>3.0f}%", style=accent, markup=False),
            console=self._console,
            transient=True,
        ) as progress:
            yield ProgressBar(progress, self._fit)

    def _write(self, lines: Sequence[str]) -> None:
        """Write lines to the stream without ``rich``.

        Args:
            lines: The lines, without line endings.
        """
        self._stream.write("".join(f"{line}\n" for line in lines))

    def _fit(self, text: str) -> str:
        """Replace the characters the stream's encoding cannot hold with ``?``.

        Args:
            text: The text.

        Returns:
            Text that can be printed to the stream.
        """
        return text.encode(self._encoding, "replace").decode(self._encoding)

    def _plain(self, line: Line) -> str:
        """Return a line without its roles.

        Args:
            line: The line.

        Returns:
            The text.
        """
        return self._fit("".join(span.text for span in _spans(line)))

    def _plain_rows(self, table: Rows) -> list[str]:
        """Align a table's columns with spaces.

        Args:
            table: The table.

        Returns:
            One line per row.
        """
        cells = [[self._plain(cell) for cell in row] for row in table.rows]
        columns = max((len(row) for row in cells), default=0)
        widths = [
            max(len(row[column]) for row in cells if column < len(row)) for column in range(columns)
        ]
        gap = " " * COLUMN_GAP
        return [
            gap.join(cell.ljust(width) for cell, width in zip(row, widths, strict=False)).rstrip()
            for row in cells
        ]

    def _text(self, line: Line, *, bold_first: bool = False) -> Text:
        """Convert a line for ``rich``.

        Args:
            line: The line.
            bold_first: Print the first span in bold.

        Returns:
            The text, with each span in its role's color.
        """
        text = Text(overflow="fold")
        for index, span in enumerate(_spans(line)):
            color = self._palette.color(span.role) if span.role else ""
            text.append(
                self._fit(span.text), f"bold {color}" if bold_first and not index else color
            )
        return text

    def _table(self, table: Rows) -> Table:
        """Convert a table for ``rich``. A cell that does not fit is wrapped, never cut.

        Args:
            table: The table.

        Returns:
            The table.
        """
        grid = Table(box=None, show_header=False, pad_edge=False, padding=(0, COLUMN_GAP, 0, 0))
        for _ in range(max((len(row) for row in table.rows), default=0)):
            grid.add_column(overflow="fold")
        for row in table.rows:
            grid.add_row(*(self._text(cell) for cell in row))
        return grid


def _spans(line: Line) -> tuple[Span, ...]:
    """Split a line into spans.

    Args:
        line: The line.

    Returns:
        The spans. Text without a role becomes a span without one.
    """
    pieces = line if isinstance(line, tuple) else (line,)
    return tuple(Span(piece) if isinstance(piece, str) else piece for piece in pieces)
