import contextlib
import io
import os
import re
import signal
import subprocess
import sys
from pathlib import Path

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
        (mascot.TINY, 20, 12),
        (mascot.COMPACT, 23, 14),
        (mascot.HEADER, 30, 18),
        (mascot.STAGE, 46, 28),
        (mascot.SHOWCASE, 53, 32),
    ],
)
def test_frames_are_consistent(preset, cols, rows):
    assert (preset.cols, preset.rows) == (cols, rows)
    assert len(preset.frames) == preset.count == 80
    assert {len(frame) for frame in preset.frames} == {rows}
    assert max(map(max, preset.frames)) == len(preset.lines) - 1
    known = {mascot.CLEAR, *mascot.art.INKS}
    for index, (upper, lower) in enumerate(preset.lines):
        assert len(upper) == len(lower) <= cols
        assert set(upper + lower) <= known
        assert (upper + lower)[-1:] != mascot.CLEAR or upper[-1] != mascot.CLEAR
        painted = preset._paint(index)
        text = ANSI.sub("", painted)
        assert len(text) == len(upper) and set(text) <= {" ", "\u2580", "\u2584"}
        assert not text or painted.endswith("\x1b[0m")
    # He is cropped tight: some frame reaches every side.
    assert max(len(upper) for upper, _ in preset.lines) == cols
    assert any(a[:1] + b[:1] != ".." for a, b in preset.lines if a)
    assert any(preset.lines[frame[0]][0] for frame in preset.frames)


def test_the_eyes_ears_and_gem_keep_their_purple():
    def share(preset, test):
        inks = [tuple(map(int, value.split(";"))) for value in mascot.art.INKS.values()]
        chosen = {ink for ink, rgb in zip(mascot.art.INKS, inks, strict=True) if test(*rgb)}
        rows = [preset.lines[row] for row in preset.frames[0]]
        return sum(ink in chosen for pair in rows for row in pair for ink in row)

    for preset in (mascot.HEADER, mascot.STAGE, mascot.SHOWCASE):
        assert share(preset, lambda r, g, b: r > 190 and g < 80 and b > 200) >= 6  # ears
        assert share(preset, lambda r, g, b: min(r, g, b) > 200) >= 2  # the light in the eyes
        assert share(preset, lambda r, g, b: b > r >= g and b < 110) > preset.cols * 4  # dark fur


def test_the_frames_are_small_and_only_read_when_they_are_shown():
    path = Path(mascot.art.__file__)
    assert path.stat().st_size < 80_000
    done = subprocess.run(
        [sys.executable, "-c", "from kuro_veil import mascot, duo; "
         "print([p for p in (*mascot.PRESETS, *duo.PRESETS) if '_art' in vars(p)])"],
        capture_output=True, check=True,
    )  # fmt: skip
    assert done.stdout.strip() == b"[]"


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
    assert first == " " * 35 + mascot.HEADER.frame(0, False)[1]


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
    sizes = {34: mascot.SHOWCASE, 33: mascot.STAGE, 29: mascot.HEADER, 19: mascot.COMPACT}
    for lines, preset in {**sizes, 15: mascot.TINY}.items():
        monkeypatch.setenv("LINES", str(lines))
        out = Terminal()
        mascot.play(out, seconds=1, fps=1, presets=mascot.PRESETS)
        assert out.getvalue().count("\n") == preset.rows
    monkeypatch.setenv("LINES", "8")
    out = Terminal()
    mascot.play(out, seconds=1, presets=mascot.PRESETS)
    assert out.getvalue() == ""


@pytest.mark.parametrize("color", [True, False])
@pytest.mark.parametrize("encoding", ["cp850", "cp437", "cp1252", "ascii", "utf-8"])
def test_every_code_page_can_show_the_cat(encoding, color):
    class Page(Terminal):
        @property
        def encoding(self):
            return encoding

    for show in (
        lambda out: mascot.play(out, ["masked: 1 CPF"], color, seconds=1, sleep=lambda _: None),
        lambda out: mascot.show(out, ["masked: 1 CPF"], color),
    ):
        out = Page()
        show(out)
        text = out.getvalue()
        assert text.encode(encoding).decode(encoding) == text
        blocks = encoding not in ("cp1252", "ascii")
        assert ("\u2580" in text) == blocks == (not text.isascii())
        # Without half blocks there are no pixels to color, only the caption is.
        assert ("48;2" in text) == (blocks and color)


def test_the_ascii_fallback_draws_the_same_outline():
    blocks, plain = (mascot.HEADER.frame(0, False, blocks) for blocks in (True, False))
    assert [row.translate(str.maketrans("\u2580\u2584\u2588", "'.:")) for row in blocks] == plain
    assert sum(map(bool, plain)) == mascot.HEADER.rows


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
