import io
import os
import re
import signal

import pytest

from kuro_veil import mascot
from kuro_veil import mascot_frames as art

ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


class Screen:
    """Just enough of a terminal to check what the player leaves on it."""

    def __init__(self, stream):
        self.rows, self.row, self.col, self.cursor = {}, 0, 0, True
        for part in re.split(r"(\x1b\[[0-9;?]*[A-Za-z]|\n|\r)", stream):
            self.feed(part)

    def feed(self, part):
        if part == "\n":
            self.row, self.col = self.row + 1, 0
        elif part == "\r":
            self.col = 0
        elif part.startswith("\x1b["):
            kind, count = part[-1], part[2:-1]
            if kind == "A":
                self.row -= int(count)
            elif kind == "B":
                self.row += int(count)
            elif kind == "K":
                self.rows[self.row] = ""
            elif count == "?25":
                self.cursor = kind == "h"
        elif part:
            line = self.rows.get(self.row, "").ljust(self.col)
            self.rows[self.row] = line[: self.col] + part + line[self.col + len(part) :]
            self.col += len(part)

    def text(self, height):
        return [self.rows.get(row, "").rstrip() for row in range(height)]


class Terminal(io.StringIO):
    def isatty(self):
        return True

    def fileno(self):
        return 2


@pytest.fixture(autouse=True)
def terminal_size(monkeypatch):
    monkeypatch.setenv("COLUMNS", "100")
    monkeypatch.setenv("LINES", "40")


def test_frames_are_consistent():
    assert len(art.FRAMES) > 1
    assert {len(frame) for frame in art.FRAMES} == {art.HEIGHT}
    assert len(art.COLOR_LINES) == len(art.MONO_LINES)
    for color, mono in zip(art.COLOR_LINES, art.MONO_LINES, strict=True):
        assert ANSI.sub("", color) == mono
        assert mono.isascii() and mono.isprintable()
        assert "\x1b" not in color or color.endswith("\x1b[0m")
    assert any("\x1b[38;2;168;85;247m" in art.COLOR_LINES[i] for i in art.FRAMES[0])


def test_animation_redraws_to_the_expected_frame():
    out, ticks = Terminal(), []
    mascot.play(out, ["one", "two"], seconds=2, fps=8, sleep=ticks.append)
    assert len(ticks) == 15
    screen = Screen(out.getvalue())
    expected = mascot.compose(art.FRAMES[15 % len(art.FRAMES)], ["one", "two"], color=False)
    assert screen.text(art.HEIGHT) == [line.rstrip() for line in expected]
    assert (screen.row, screen.col, screen.cursor) == (art.HEIGHT, 0, True)


@pytest.mark.parametrize("error", [KeyboardInterrupt, RuntimeError])
def test_cursor_and_color_are_restored_on_failure(error):
    out = Terminal()

    def fail(_):
        raise error

    with pytest.raises(error):
        mascot.play(out, sleep=fail)
    assert mascot.HIDE_CURSOR in out.getvalue()
    assert out.getvalue().endswith(mascot.RESET + mascot.SHOW_CURSOR)


def test_termination_signal_restores_the_terminal():
    out, before = Terminal(), signal.getsignal(signal.SIGTERM)
    with pytest.raises(KeyboardInterrupt):
        mascot.play(out, sleep=lambda _: signal.raise_signal(signal.SIGTERM))
    assert out.getvalue().endswith(mascot.RESET + mascot.SHOW_CURSOR)
    assert signal.getsignal(signal.SIGTERM) == before


def test_signal_handler_is_restored_when_the_stream_breaks():
    class Broken(Terminal):
        def flush(self):
            raise OSError

    before = signal.getsignal(signal.SIGTERM)
    with pytest.raises(OSError):
        mascot.play(Broken())
    assert signal.getsignal(signal.SIGTERM) == before


def test_small_terminal_gets_the_caption_only(monkeypatch):
    monkeypatch.setenv("COLUMNS", "30")
    out = Terminal()
    mascot.play(out, ["masked: 1 CPF"], seconds=1)
    assert out.getvalue() == "masked: 1 CPF\n"


def test_color_support(monkeypatch):
    if os.name == "nt":
        from kuro_veil import win32

        monkeypatch.setattr(win32, "enable_vt", lambda _: True)
    assert mascot.supports_color(Terminal(), {})
    assert not mascot.supports_color(Terminal(), {"NO_COLOR": "1"})
    assert not mascot.supports_color(Terminal(), {"TERM": "dumb"})
    assert not mascot.supports_color(io.StringIO(), {})
    assert mascot.supports_escapes(Terminal(), {"NO_COLOR": "1"})


def test_monochrome_output_has_no_color_codes():
    out = Terminal()
    mascot.play(out, color=False, seconds=1, sleep=lambda _: None)
    assert "38;2" not in out.getvalue()
