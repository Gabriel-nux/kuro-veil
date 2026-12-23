from __future__ import annotations

import os
import shutil
import signal
import sys
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager, suppress
from typing import Any, TextIO

from . import mascot_frames as art

HIDE_CURSOR = "\x1b[?25l"
SHOW_CURSOR = "\x1b[?25h"
RESET = "\x1b[0m"
GAP = "   "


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


def compose(frame: Sequence[int], caption: Sequence[str], color: bool) -> list[str]:
    """Lay the caption out beside a frame, vertically centered."""
    lines = art.COLOR_LINES if color else art.MONO_LINES
    top = max(0, (len(frame) - len(caption)) // 2)
    composed = []
    for row, index in enumerate(frame):
        text = caption[row - top] if top <= row < top + len(caption) else ""
        if text:
            padding = " " * (art.WIDTH - len(art.MONO_LINES[index]))
            composed.append(lines[index] + padding + GAP + text)
        else:
            composed.append(lines[index].rstrip())
    return composed


def _fits(caption: Sequence[str]) -> bool:
    size = shutil.get_terminal_size()
    width = art.WIDTH + (len(GAP) + max(map(len, caption)) if caption else 0)
    return size.columns > width and size.lines > art.HEIGHT + 1


def show(stream: TextIO, caption: Sequence[str] = (), color: bool = True) -> None:
    lines = compose(art.FRAMES[0], caption, color) if _fits(caption) else caption
    stream.write("".join(f"{line}\n" for line in lines))
    stream.flush()


def _interrupt(signum: int, frame: Any) -> None:
    raise KeyboardInterrupt


@contextmanager
def _terminal(stream: TextIO) -> Iterator[None]:
    # SIGTERM skips finally blocks by default, which would leave the cursor hidden.
    names = [n for n in ("SIGTERM", "SIGHUP", "SIGBREAK") if hasattr(signal, n)]
    previous = {}
    try:
        for name in names:
            number = getattr(signal, name)
            previous[number] = signal.getsignal(number)
            with suppress(ValueError):  # only the main thread may set handlers
                signal.signal(number, _interrupt)
        stream.write(HIDE_CURSOR)
        yield
    finally:
        try:
            stream.write(RESET + SHOW_CURSOR)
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
) -> None:
    """Animate in place, redrawing only the rows that changed. Loops until seconds run out."""
    if not _fits(caption):
        show(stream, caption, color)
        return
    total = None if seconds is None else max(1, round(seconds * fps))
    with _terminal(stream):
        shown = compose(art.FRAMES[0], caption, color)
        stream.write("".join(f"{line}\n" for line in shown))
        stream.flush()
        tick = 1
        while total is None or tick < total:
            sleep(1 / fps)
            lines = compose(art.FRAMES[tick % len(art.FRAMES)], caption, color)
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
