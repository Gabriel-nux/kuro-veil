"""Non-blocking keyboard input for the console, on Windows and POSIX."""

from __future__ import annotations

import codecs
import os
import re
import sys
from collections import deque
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from typing import TextIO

from . import mascot

_NAMES = {
    "\r": "enter",
    "\n": "enter",
    "\t": "tab",
    "\x1b": "esc",
    "\x08": "backspace",
    "\x7f": "backspace",
    "\x15": "clear",
}
_ARROWS = {"A": "up", "B": "down", "C": "right", "D": "left"}
_VIRTUAL_KEYS = {0x26: "up", 0x28: "down", 0x27: "right", 0x25: "left"}
_FINAL = re.compile(r"[@-~]")


def join(text: str) -> str:
    """Windows delivers characters outside the BMP as two separate keys."""
    return text.encode("utf-16-le", "surrogatepass").decode("utf-16-le", "surrogatepass")


class Keyboard:
    """Turns raw input into key names. The reader returns single characters or arrow names."""

    def __init__(self, read: Callable[[], Iterable[str]]) -> None:
        self._read = read
        self._pending: deque[str] = deque()

    def poll(self) -> str | None:
        """Next key without waiting: a printable character or a name such as 'enter'."""
        self._pending.extend(self._read())
        while self._pending:
            key = self._pending.popleft()
            if key == "\x1b" and self._pending and self._pending[0] in "[O":
                key = self._sequence()
            key = _NAMES.get(key, key)
            if len(key) > 1 or key.isprintable() or "\ud800" <= key <= "\udfff":
                return key
        return None

    def _sequence(self) -> str:
        self._pending.popleft()
        while self._pending:
            char = self._pending.popleft()
            if _FINAL.fullmatch(char):
                return _ARROWS.get(char, "\0")
        return "\0"

    def text(self) -> str:
        """Everything typed or pasted so far, untouched except for line endings."""
        self._pending.extend(self._read())
        raw = "".join(key for key in self._pending if len(key) == 1)
        self._pending.clear()
        return raw.replace("\r\n", "\n").replace("\r", "\n")

    def backlog(self) -> int:
        return len(self._pending)

    def clear(self) -> None:
        self._pending.clear()


def is_terminal(stream: TextIO | None) -> bool:
    if stream is None or not mascot.is_interactive(stream):
        return False
    if sys.platform == "win32":
        from . import win32

        # isatty() also says yes to NUL.
        return win32.is_console(stream.fileno())
    return True


@contextmanager
def session(stream: TextIO) -> Iterator[Keyboard]:
    descriptor = stream.fileno()
    if sys.platform == "win32":
        from . import win32

        # msvcrt.kbhit copies the whole queue on every call, so a long paste would hang.
        def read_console() -> list[str]:
            keys = win32.read_keys(descriptor)
            return [_VIRTUAL_KEYS.get(code, char) if char == "\0" else char for code, char in keys]

        yield Keyboard(read_console)
        return

    import select
    import termios
    import tty

    decoder = codecs.getincrementaldecoder("utf-8")("surrogateescape")

    def read_tty() -> str:
        if not select.select([descriptor], [], [], 0)[0]:
            return ""
        data = os.read(descriptor, 65536)
        if not data:
            raise KeyboardInterrupt  # the terminal is gone
        return decoder.decode(data)

    previous = termios.tcgetattr(descriptor)
    try:
        tty.setcbreak(descriptor)
        # Suspending would leave the shell on the alternate screen, without a cursor.
        mode = termios.tcgetattr(descriptor)
        mode[6][termios.VSUSP] = bytes([os.fpathconf(descriptor, "PC_VDISABLE") & 0xFF])
        termios.tcsetattr(descriptor, termios.TCSANOW, mode)
        yield Keyboard(read_tty)
    finally:
        termios.tcsetattr(descriptor, termios.TCSAFLUSH, previous)
