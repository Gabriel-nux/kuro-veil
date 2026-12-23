from __future__ import annotations

import shutil
import subprocess
import sys

from .errors import KuroVeilError

_TOOLS = (
    (("pbpaste",), ("pbcopy",)),
    (("wl-paste", "--no-newline"), ("wl-copy",)),
    (("xclip", "-selection", "clipboard", "-o"), ("xclip", "-selection", "clipboard")),
)
_UNAVAILABLE = "the clipboard is unavailable (needs pbcopy, wl-clipboard, or xclip)"


def _run(command: tuple[str, ...], data: bytes | None = None) -> bytes:
    program = shutil.which(command[0])
    if program is None:
        raise KuroVeilError(_UNAVAILABLE)
    try:
        # xclip stays alive to serve the selection, so its output must not be waited on.
        done = subprocess.run(
            [program, *command[1:]],
            input=data,
            stdin=subprocess.DEVNULL if data is None else None,
            stdout=subprocess.PIPE if data is None else subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=10,
            check=True,
        )
    except (OSError, subprocess.SubprocessError):
        raise KuroVeilError(_UNAVAILABLE) from None
    return done.stdout or b""


def _tools() -> tuple[tuple[str, ...], tuple[str, ...]]:
    for reader, writer in _TOOLS:
        if shutil.which(writer[0]):
            return reader, writer
    raise KuroVeilError(_UNAVAILABLE)


def read() -> str:
    if sys.platform == "win32":
        from . import win32

        return win32.read_clipboard()
    return _run(_tools()[0]).decode("utf-8", "surrogateescape")


def write(text: str) -> None:
    if sys.platform == "win32":
        from . import win32

        win32.write_clipboard(text)
    else:
        _run(_tools()[1], text.encode("utf-8", "surrogateescape"))
