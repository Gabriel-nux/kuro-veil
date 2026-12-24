"""The only module that starts a process: a clipboard tool, or Kuro Veil to test the Guard."""

from __future__ import annotations

import os
import subprocess
from collections.abc import Mapping, Sequence
from pathlib import Path

from .errors import KuroVeilError


class ProcessError(KuroVeilError):
    pass


def run(
    command: Sequence[str],
    data: bytes | None = None,
    capture: bool = False,
    timeout: float = 10,
    folder: Path | None = None,
    environment: Mapping[str, str] | None = None,
) -> tuple[int, bytes, bytes]:
    """Run a program without a shell. Returns its exit status, output, and errors."""
    if not os.path.isabs(command[0]):
        raise ProcessError("the program must be given by its full path")
    # xclip stays alive to serve the selection, so its output must not be waited on.
    sink = subprocess.PIPE if capture else subprocess.DEVNULL
    try:
        done = subprocess.run(
            list(command),
            input=data,
            stdin=subprocess.DEVNULL if data is None else None,
            stdout=sink,
            stderr=sink,
            timeout=timeout,
            cwd=folder,
            env=environment,
        )
    except (OSError, ValueError, subprocess.SubprocessError):
        raise ProcessError("the program could not be started or took too long") from None
    return done.returncode, done.stdout or b"", done.stderr or b""
