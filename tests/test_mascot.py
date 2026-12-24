import contextlib
import io
import os
import re
import signal

import pytest

from kuro_veil import mascot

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
                self.rows[self.row] = self.rows.get(self.row, "")[: self.col]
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


@pytest.mark.parametrize(
    ("preset", "cols", "rows"),
    [
        (mascot.COMPACT, range(20, 28), range(10, 13)),
        (mascot.HEADER, range(34, 39), range(14, 17)),
        (mascot.STAGE, range(44, 60), range(20, 24)),
        (mascot.SHOWCASE, range(84, 101), range(34, 41)),
    ],
)
def test_frames_are_consistent(preset, cols, rows):
    assert preset.cols in cols and preset.rows in rows
    assert len(preset.frames) > 1
    assert {len(frame) for frame in preset.frames} == {preset.rows}
    for index, (line, runs) in enumerate(preset.lines):
        assert len(line) <= preset.cols
        assert line.isascii() and "\x1b" not in line and line == line.rstrip()
        assert sum(int(count) for count, _ in mascot._RUN.findall(runs)) == len(line)
        painted = preset._paint(index)
        assert ANSI.sub("", painted) == line
        assert not line or painted.endswith("\x1b[0m")
    assert "38;2;168;85;247" in "".join(preset.frame(0, color=True))


def test_identical_frames_send_nothing():
    frame = mascot.SHOWCASE.frame(0, color=True)
    assert mascot.redraw(frame, list(frame)) == ""
    changed = [*frame[:-1], "x"]
    update = mascot.redraw(frame, changed)
    assert update == f"{mascot.SYNC_ON}\x1b[1A\rx\x1b[K\x1b[1B\r{mascot.SYNC_OFF}"


def test_rows_are_never_blanked_before_they_are_drawn():
    out = Terminal()
    mascot.play(out, seconds=1, sleep=lambda _: None, presets=mascot.PRESETS)
    assert "\x1b[2K" not in out.getvalue()
    updates = out.getvalue().split(mascot.SYNC_ON)[1:]
    assert updates and all(mascot.SYNC_OFF in update for update in updates)


def test_playback_keeps_its_pace_when_drawing_is_slow():
    now, waits = [0.0], []

    def clock():
        now[0] += 0.01  # every look at the clock costs time, like drawing does
        return now[0]

    def sleep(seconds):
        waits.append(seconds)
        now[0] += seconds

    mascot.play(Terminal(), seconds=2, fps=10, sleep=sleep, clock=clock)
    assert len(waits) == 19
    assert now[0] == pytest.approx(1.9, abs=0.05)


def test_slow_terminals_skip_frames_instead_of_falling_behind():
    now, frames = [0.0], []

    class Slow(Terminal):
        def flush(self):
            now[0] += 0.06
            frames.append(now[0])

    def sleep(seconds):
        now[0] += seconds

    mascot.play(Slow(), seconds=3, fps=24, sleep=sleep, clock=lambda: now[0])
    assert now[0] < 3.2
    assert len(frames) < 55


def test_a_lone_mascot_is_centered():
    out = Terminal()
    mascot.play(out, seconds=1, fps=1, color=False, presets=[mascot.HEADER])
    first = out.getvalue().split(mascot.HIDE_CURSOR)[1].split("\n")[1]
    assert first == " " * 33 + mascot.HEADER.frame(0, False)[1]


def test_animation_redraws_to_the_expected_frame():
    out, ticks = Terminal(), []
    mascot.play(out, ["one", "two"], seconds=2, fps=8, sleep=ticks.append)
    assert len(ticks) == 15
    screen = Screen(out.getvalue())
    expected = mascot.compose(mascot.HEADER, 15, ["one", "two"], color=True)
    rows = mascot.HEADER.rows
    assert screen.text(rows) == [ANSI.sub("", line).rstrip() for line in expected]
    assert (screen.row, screen.col, screen.cursor) == (rows, 0, True)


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


def test_the_largest_cat_that_fits_is_shown(monkeypatch):
    sizes = {42: mascot.SHOWCASE, 41: mascot.STAGE, 24: mascot.HEADER, 17: mascot.COMPACT}
    for lines, preset in sizes.items():
        monkeypatch.setenv("LINES", str(lines))
        out = Terminal()
        mascot.play(out, seconds=1, fps=1, presets=mascot.PRESETS)
        assert out.getvalue().count("\n") == preset.rows
    monkeypatch.setenv("LINES", "8")
    out = Terminal()
    mascot.play(out, seconds=1, presets=mascot.PRESETS)
    assert out.getvalue() == ""


@pytest.mark.parametrize("encoding", ["cp850", "cp1252", "ascii"])
def test_every_code_page_can_show_the_cat(encoding):
    out = Terminal()
    mascot.play(out, ["masked: 1 CPF"], seconds=1, sleep=lambda _: None)
    assert out.getvalue().encode(encoding)


def test_legacy_stream_becomes_utf_8_and_is_put_back(monkeypatch):
    class Legacy(io.TextIOWrapper):
        def isatty(self):
            return True

    if os.name == "nt":
        from kuro_veil import win32

        monkeypatch.setattr(win32, "utf8_console", lambda title: contextlib.nullcontext())
    else:
        monkeypatch.setattr("sys.platform", "linux")
    raw = io.BytesIO()
    stream = Legacy(raw, encoding="cp850", errors="strict")
    with mascot.utf8_terminal(stream, "title"):
        if os.name == "nt":
            stream.write("╭●▸\udc80")
    stream.flush()
    assert (stream.encoding, stream.errors) == ("cp850", "strict")
    assert raw.getvalue() == ("╭●▸?".encode() if os.name == "nt" else b"")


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
