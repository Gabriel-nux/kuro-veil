from __future__ import annotations

import os
import re
import shutil
import signal
import sys
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager, suppress
from typing import Any, TextIO

from . import mascot_frames as art
from . import theme

HIDE_CURSOR = "\x1b[?25l"
SHOW_CURSOR = "\x1b[?25h"
SYNC_ON, SYNC_OFF = "\x1b[?2026h", "\x1b[?2026l"
RESET = theme.RESET
GAP = "   "

_RUN = re.compile(r"([0-9]+)([A-Za-z])")


class Preset:
    """An animation at one size. Rows are stored as text plus color runs, and painted on demand."""

    def __init__(
        self,
        cols: int,
        rows: int,
        lines: tuple[tuple[str, str], ...],
        frames: tuple[tuple[int, ...], ...],
        inks: Mapping[str, str] = art.INKS,
    ) -> None:
        self.cols, self.rows, self.lines, self.frames = cols, rows, lines, frames
        self._inks = inks
        self._painted: dict[int, str] = {}

    def frame(self, tick: int, color: bool) -> list[str]:
        rows = self.frames[tick % len(self.frames)]
        return [self._paint(row) if color else self.lines[row][0] for row in rows]

    def _paint(self, row: int) -> str:
        if row not in self._painted:
            text, runs = self.lines[row]
            out, start = [], 0
            for count, ink in _RUN.findall(runs):
                end = start + int(count)
                out.append(f"\x1b[38;2;{self._inks[ink]}m{text[start:end]}")
                start = end
            self._painted[row] = "".join(out) + (RESET if out else "")
        return self._painted[row]


COMPACT = Preset(*art.COMPACT)
HEADER = Preset(*art.HEADER)
STAGE = Preset(*art.STAGE)
SHOWCASE = Preset(*art.SHOWCASE)
PRESETS = (SHOWCASE, STAGE, HEADER, COMPACT)


def is_interactive(stream: TextIO) -> bool:
    try:
        return stream.isatty()
    except ValueError:  # closed stream
        return False


def supports_escapes(stream: TextIO, environ: Mapping[str, str] = os.environ) -> bool:
    if environ.get("TERM") == "dumb" or not is_interactive(stream):
        return False
    if sys.platform == "win32":
        from . import win32

        return win32.enable_vt(stream.fileno())
    return True


def supports_color(stream: TextIO, environ: Mapping[str, str] = os.environ) -> bool:
    return not environ.get("NO_COLOR") and supports_escapes(stream, environ)


def supports_blocks(stream: TextIO) -> bool:
    try:
        "▀▄█╭●▸".encode(getattr(stream, "encoding", None) or "utf-8")
    except (LookupError, UnicodeEncodeError):
        return False
    return True


@contextmanager
def utf8_terminal(stream: TextIO, title: str | None = None) -> Iterator[None]:
    """Make a Windows console take any character, whatever code page it opened with."""
    if sys.platform != "win32" or not is_interactive(stream):
        yield
        return
    from . import win32

    change = getattr(stream, "reconfigure", None)
    encoding, errors = getattr(stream, "encoding", None), getattr(stream, "errors", None)
    with win32.utf8_console(title):
        if change:
            change(encoding="utf-8", errors="replace")
        try:
            yield
        finally:
            if change:
                with suppress(OSError, ValueError):  # the stream may have broken meanwhile
                    change(encoding=encoding, errors=errors)


def compose(preset: Preset, tick: int, caption: Sequence[str], color: bool) -> list[str]:
    """Lay the caption out beside a frame, vertically centered."""
    painter = theme.Theme(color)
    top = max(0, (preset.rows - len(caption)) // 2)
    composed = []
    for row, line in enumerate(preset.frame(tick, color)):
        text = caption[row - top] if top <= row < top + len(caption) else ""
        composed.append(
            theme.fit(line, preset.cols) + GAP + painter.wave(text, tick) if text else line
        )
    return composed


def largest(presets: Sequence[Preset], cols: int, lines: int) -> Preset | None:
    return next((p for p in presets if p.cols <= cols and p.rows <= lines), None)


def _fitting(presets: Sequence[Preset], caption: Sequence[str]) -> Preset | None:
    size = shutil.get_terminal_size()
    beside = len(GAP) + max(map(len, caption)) if caption else 0
    return largest(presets, size.columns - beside - 1, size.lines - 2)


def show(stream: TextIO, caption: Sequence[str] = (), color: bool = True) -> None:
    lines: Sequence[str] = caption
    if _fitting((COMPACT,), caption):
        lines = compose(COMPACT, 0, caption, color)
    stream.write("".join(f"{line}\n" for line in lines))
    stream.flush()


def _interrupt(signum: int, frame: Any) -> None:
    raise KeyboardInterrupt


@contextmanager
def guarded(
    stream: TextIO, enter: str = HIDE_CURSOR, leave: str = SYNC_OFF + RESET + SHOW_CURSOR
) -> Iterator[None]:
    """Change the terminal and always put it back, whatever ends the block."""
    # SIGTERM skips finally blocks by default, which would leave the cursor hidden.
    names = [n for n in ("SIGTERM", "SIGHUP", "SIGBREAK") if hasattr(signal, n)]
    previous = {}
    try:
        for name in names:
            number = getattr(signal, name)
            previous[number] = signal.getsignal(number)
            with suppress(ValueError):  # only the main thread may set handlers
                signal.signal(number, _interrupt)
        stream.write(enter)
        yield
    finally:
        try:
            stream.write(leave)
            stream.flush()
        finally:
            for number, handler in previous.items():
                with suppress(ValueError):
                    signal.signal(number, handler)


def play(
    stream: TextIO,
    caption: Sequence[str] = (),
    color: bool = True,
    fps: float = art.FPS,
    seconds: float | None = None,
    sleep: Callable[[float], None] = time.sleep,
    presets: Sequence[Preset] = (HEADER, COMPACT),
    clock: Callable[[], float] = time.monotonic,
) -> None:
    """Animate the largest preset that fits, in place. Loops until seconds run out."""
    preset = _fitting(presets, caption)
    if not preset:
        show(stream, caption, color)
        return
    # With nothing beside him, Kuro stays in the middle of the window.
    spare = 0 if caption else (shutil.get_terminal_size().columns - preset.cols) // 2
    margin = " " * spare
    total = None if seconds is None else max(1, round(seconds * fps))

    def draw(tick: int) -> list[str]:
        lines = compose(preset, tick, caption, color)
        return [margin + line if line else line for line in lines]

    with guarded(stream):
        shown, started = draw(0), clock()
        stream.write("".join(f"{line}\n" for line in shown))
        stream.flush()
        tick = 1
        while total is None or tick < total:
            sleep(max(0.0, started + tick / fps - clock()))
            lines = draw(tick)
            update = redraw(shown, lines)
            if update:
                stream.write(update)
                stream.flush()
            shown = lines
            # A slow terminal skips frames instead of falling behind.
            tick = max(tick + 1, int((clock() - started) * fps))


def redraw(before: Sequence[str], after: Sequence[str]) -> str:
    """What turns one frame into the next, from the line below them. Nothing when they match."""
    height = len(after)
    changes = "".join(
        f"\x1b[{height - row}A\r{new}\x1b[K\x1b[{height - row}B\r"
        for row, (old, new) in enumerate(zip(before, after, strict=True))
        if old != new
    )
    return f"{SYNC_ON}{changes}{SYNC_OFF}" if changes else ""
