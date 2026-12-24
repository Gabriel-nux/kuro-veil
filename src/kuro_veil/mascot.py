from __future__ import annotations

import os
import shutil
import signal
import sys
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager, suppress
from typing import Any, NamedTuple, TextIO

from . import mascot_frames as art
from . import theme

HIDE_CURSOR = "\x1b[?25l"
SHOW_CURSOR = "\x1b[?25h"
RESET = theme.RESET
GAP = "   "


class Preset(NamedTuple):
    cols: int
    rows: int
    color_lines: tuple[str, ...]
    color_frames: tuple[tuple[int, ...], ...]
    plain_lines: tuple[str, ...]
    plain_frames: tuple[tuple[int, ...], ...]

    def frame(self, tick: int, color: bool) -> list[str]:
        lines, frames = self.plain_lines, self.plain_frames
        if color:
            lines, frames = self.color_lines, self.color_frames
        return [lines[index] for index in frames[tick % len(frames)]]


HEADER = Preset(*art.HEADER)
SHOWCASE = Preset(*art.SHOWCASE)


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


def compose(preset: Preset, tick: int, caption: Sequence[str], color: bool) -> list[str]:
    """Lay the caption out beside a frame, vertically centered."""
    painter = theme.Theme(color)
    top = max(0, (preset.rows - len(caption)) // 2)
    composed = []
    for row, line in enumerate(preset.frame(tick, color)):
        text = caption[row - top] if top <= row < top + len(caption) else ""
        composed.append(
            theme.fit(line, preset.cols) + GAP + painter.wave(text, 2 * tick) if text else line
        )
    return composed


def _fits(preset: Preset, caption: Sequence[str]) -> bool:
    size = shutil.get_terminal_size()
    width = preset.cols + (len(GAP) + max(map(len, caption)) if caption else 0)
    return size.columns > width and size.lines > preset.rows + 1


def show(stream: TextIO, caption: Sequence[str] = (), color: bool = True) -> None:
    lines: Sequence[str] = caption
    if supports_blocks(stream) and _fits(HEADER, caption):
        lines = compose(HEADER, 0, caption, color)
    stream.write("".join(f"{line}\n" for line in lines))
    stream.flush()


def _interrupt(signum: int, frame: Any) -> None:
    raise KeyboardInterrupt


@contextmanager
def guarded(
    stream: TextIO, enter: str = HIDE_CURSOR, leave: str = RESET + SHOW_CURSOR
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
    preset: Preset = HEADER,
) -> None:
    """Animate in place, redrawing only the rows that changed. Loops until seconds run out."""
    if not _fits(preset, caption):
        preset = HEADER
    if not supports_blocks(stream) or not _fits(preset, caption):
        show(stream, caption, color)
        return
    total = None if seconds is None else max(1, round(seconds * fps))
    with guarded(stream):
        shown = compose(preset, 0, caption, color)
        stream.write("".join(f"{line}\n" for line in shown))
        stream.flush()
        tick = 1
        while total is None or tick < total:
            sleep(1 / fps)
            lines = compose(preset, tick, caption, color)
            stream.write(_redraw(shown, lines))
            stream.flush()
            shown = lines
            tick += 1


def _redraw(before: Sequence[str], after: Sequence[str]) -> str:
    height = len(after)
    return "".join(
        f"\x1b[{height - row}A\r\x1b[2K{new}\x1b[{height - row}B\r"
        for row, (old, new) in enumerate(zip(before, after, strict=True))
        if old != new
    )
