"""Tests for the style module: terminal and plain output, colors, and encodings."""

from __future__ import annotations

import ast
import io
import re
import sys
from collections.abc import Callable
from pathlib import Path

import pytest

from audit_dependencies import style
from audit_dependencies.style import Output, Palette, Role, Rows, Span

pytestmark = pytest.mark.unit

ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
CORNER = "\N{BOX DRAWINGS LIGHT ARC DOWN AND RIGHT}"
BOX = re.compile("[\N{BOX DRAWINGS LIGHT HORIZONTAL}-\N{BOX DRAWINGS LIGHT ARC UP AND RIGHT}]")
ROWS = Rows((("raise", "my-library[cache]", ">=1,<3 -> >=2,<3"), ("add", "idna", ">=3.15")))


class Terminal(io.StringIO):
    """A stream that says it is a terminal."""

    def isatty(self) -> bool:
        return True


def show(
    draw: Callable[[Output], None],
    *,
    terminal: bool,
    width: int = 80,
    encoding: str = "utf-8",
    palette: Palette | None = None,
) -> str:
    raw = io.BytesIO()
    stream = io.TextIOWrapper(raw, encoding=encoding, newline="\n")
    draw(Output(stream, palette, terminal=terminal, width=width))
    stream.flush()
    return raw.getvalue().decode(encoding)


@pytest.fixture
def truecolor(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TERM", "xterm-256color")
    monkeypatch.setenv("COLORTERM", "truecolor")
    monkeypatch.delenv("NO_COLOR", raising=False)


# --- plain form ---------------------------------------------------------------------------


def test_plain_panel_is_indented_aligned_text() -> None:
    text = show(lambda o: o.panel("Changed: 2", [ROWS, "", "Done."]), terminal=False)

    assert text == (
        "\nChanged: 2\n"
        "  raise  my-library[cache]  >=1,<3 -> >=2,<3\n"
        "  add    idna               >=3.15\n"
        "\n"
        "  Done.\n"
    )


def test_plain_headline_with_and_without_a_detail() -> None:
    assert show(lambda o: o.headline("my-tool", "3 lines"), terminal=False) == "my-tool  3 lines\n"
    assert show(lambda o: o.headline("my-tool"), terminal=False) == "my-tool\n"


def test_plain_line_joins_its_spans() -> None:
    text = show(lambda o: o.line(("Not checked: ", Span("x", Role.DIM))), terminal=False)

    assert text == "\nNot checked: x\n"


def test_plain_status_starts_with_result() -> None:
    with_detail = show(lambda o: o.status("CLEAN", "all good", Role.GOOD), terminal=False)
    without = show(lambda o: o.status("CLEAN", "", Role.GOOD), terminal=False)

    assert with_detail == "\nRESULT: CLEAN - all good\n"
    assert without == "\nRESULT: CLEAN\n"


def test_plain_text_is_never_wrapped() -> None:
    long = "word " * 60 + "end"

    text = show(lambda o: o.panel("T", [long]), terminal=False, width=40)

    assert text == f"\nT\n  {long}\n"


# --- terminal form ------------------------------------------------------------------------


def test_terminal_panel_has_a_rounded_box_and_keeps_brackets() -> None:
    text = ANSI.sub("", show(lambda o: o.panel("a [bold] b", [ROWS]), terminal=True))

    assert CORNER in text
    assert "a [bold] b" in text
    assert "my-library[cache]" in text


def test_a_narrow_terminal_wraps_and_cuts_nothing() -> None:
    text = ANSI.sub("", show(lambda o: o.panel("T", [ROWS]), terminal=True, width=30))

    assert all(len(line) <= 30 for line in text.splitlines())
    printed = BOX.sub("", text)
    expected = "T" + "".join(str(cell) for row in ROWS.rows for cell in row)
    assert sorted("".join(printed.split())) == sorted("".join(expected.split()))


def test_a_title_that_does_not_fit_is_wrapped_inside_the_panel() -> None:
    title = "A long title that is wider than the terminal"

    text = ANSI.sub("", show(lambda o: o.panel(title, ["x"]), terminal=True, width=30))

    assert all(len(line) <= 30 for line in text.splitlines())
    assert " ".join(BOX.sub("", text).split()) == f"{title} x"


@pytest.mark.usefixtures("truecolor")
def test_accent_panels_use_the_border_color_and_other_roles_their_own() -> None:
    palette = Palette(accent="#040506", attention="#010203", border="#070809")

    accent = show(lambda o: o.panel("T", ["x"]), terminal=True, palette=palette)
    attention = show(lambda o: o.panel("T", ["x"], Role.ATTENTION), terminal=True, palette=palette)

    assert "38;2;7;8;9" in accent.split(CORNER)[0]
    assert "38;2;4;5;6" in accent
    assert "38;2;1;2;3" in attention.split(CORNER)[0]


@pytest.mark.usefixtures("truecolor")
def test_no_color_turns_off_color_but_keeps_boxes(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("NO_COLOR", "1")

    text = show(lambda o: o.panel("T", ["x"], Role.ATTENTION), terminal=True)

    assert CORNER in text
    assert "38;" not in text


def test_terminal_status_has_a_bullet() -> None:
    text = ANSI.sub("", show(lambda o: o.status("CLEAN", "all good", Role.GOOD), terminal=True))

    assert text == "\N{BLACK CIRCLE} CLEAN  all good\n"


# --- encodings and detection ----------------------------------------------------------------


@pytest.mark.parametrize("terminal", [True, False])
def test_other_encodings_never_raise(terminal: bool) -> None:
    def draw(out: Output) -> None:
        out.headline("caf\u00e9 \u4e2d")
        out.panel("caf\u00e9 \u4e2d", [ROWS, "caf\u00e9 \u4e2d"], Role.ATTENTION)
        out.line("caf\u00e9 \u4e2d")
        out.status("CLEAN", "caf\u00e9 \u4e2d", Role.GOOD)

    text = ANSI.sub("", show(draw, terminal=terminal, encoding="cp1252"))

    assert text.count("caf\u00e9 ?") == 5


def test_detection_ignores_force_color(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FORCE_COLOR", "1")
    stream = io.StringIO()

    out = Output(stream)
    out.panel("T", ["x"])

    assert out.terminal is False
    assert stream.getvalue() == "\nT\n  x\n"


def test_detection_follows_the_stream_and_term(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TERM", "xterm-256color")
    assert Output(Terminal()).terminal is True

    monkeypatch.setenv("TERM", "dumb")
    assert Output(Terminal()).terminal is False


def test_the_module_imports_only_the_standard_library_and_rich() -> None:
    tree = ast.parse(Path(style.__file__).read_text("utf-8"))
    modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules |= {alias.name.split(".")[0] for alias in node.names}
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0
            assert node.module is not None
            modules.add(node.module.split(".")[0])

    assert modules <= sys.stdlib_module_names | {"rich"}


# --- progress -----------------------------------------------------------------------------

SHOW_CURSOR = "\x1b[?25h"
ERASE_LINE = "\x1b[2K"


def two_steps(out: Output) -> None:
    with out.progress() as bar:
        bar.stage("Reading [x]", 2)
        bar.advance()
        bar.advance()


def test_progress_prints_nothing_when_not_a_terminal() -> None:
    assert show(two_steps, terminal=False) == ""


def test_progress_shows_the_label_and_erases_the_bar() -> None:
    text = show(two_steps, terminal=True)

    assert "Reading [x]" in ANSI.sub("", text)
    assert "100%" in text
    after = text.rsplit("Reading [x]", 1)[1]
    assert ERASE_LINE in after
    assert SHOW_CURSOR in after


def test_progress_restores_the_terminal_when_cancelled() -> None:
    def cancel(out: Output) -> None:
        with out.progress() as bar:
            bar.stage("Reading", 2)
            raise KeyboardInterrupt

    def draw(out: Output) -> None:
        with pytest.raises(KeyboardInterrupt):
            cancel(out)

    after = show(draw, terminal=True).rsplit("Reading", 1)[1]

    assert ERASE_LINE in after
    assert SHOW_CURSOR in after


def test_a_stage_without_a_total_shows_no_percentage() -> None:
    def draw(out: Output) -> None:
        with out.progress() as bar:
            bar.advance()
            bar.stage("Running")
            bar.advance()

    text = show(draw, terminal=True)

    assert "Running" in text
    assert "%" not in text


def test_a_new_stage_replaces_the_last_one() -> None:
    def draw(out: Output) -> None:
        with out.progress() as bar:
            bar.stage("First", 1)
            bar.stage("Second", 1)

    last_frame = show(draw, terminal=True).rsplit("Second", 1)[0].rsplit(ERASE_LINE, 1)[1]

    assert "First" not in last_frame


def test_progress_in_another_encoding_does_not_raise() -> None:
    def draw(out: Output) -> None:
        with out.progress() as bar:
            bar.stage("caf\u00e9 \u4e2d", 1)
            bar.advance()

    assert "caf\u00e9 ?" in show(draw, terminal=True, encoding="cp1252")
