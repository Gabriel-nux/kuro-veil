from __future__ import annotations

import codecs
import contextlib
import os
import secrets
import stat
import sys
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path, PurePath
from typing import BinaryIO

from .errors import KuroVeilError

DEFAULT_MAX_BYTES = 64 * 1024 * 1024
_NAME_SURROGATE = 0x20000000


class BinaryInputError(KuroVeilError):
    pass


@dataclass(frozen=True)
class Document:
    text: str
    encoding: str = "utf-8"

    def encode(self, text: str) -> bytes:
        errors = "surrogateescape" if self.encoding == "utf-8" else "surrogatepass"
        return text.encode(self.encoding, errors)


def decode(data: bytes) -> Document:
    # PowerShell redirects as UTF-16. Read as UTF-8 it would slip past every pattern.
    if data.startswith((codecs.BOM_UTF32_LE, codecs.BOM_UTF32_BE)):
        raise BinaryInputError("UTF-32 input is not supported")
    for bom, encoding in ((codecs.BOM_UTF16_LE, "utf-16-le"), (codecs.BOM_UTF16_BE, "utf-16-be")):
        if data.startswith(bom):
            if len(data) % 2:
                raise BinaryInputError("the input is truncated UTF-16")
            return Document(data.decode(encoding, "surrogatepass"), encoding)
    if b"\0" in data:
        raise BinaryInputError("the input looks binary")
    return Document(data.decode("utf-8", "surrogateescape"))


def read_limited(stream: BinaryIO, limit: int) -> bytes:
    data = stream.read(limit + 1)
    if len(data) > limit:
        raise KuroVeilError(f"the input is larger than {limit} bytes; raise it with --max-bytes")
    return data


def check_path(path: Path, windows: bool = os.name == "nt") -> Path:
    """Refuse NTFS alternate data streams and device paths."""
    if windows:
        text = str(path).replace("/", "\\")
        if text.startswith(("\\\\.\\", "\\\\?\\")):
            raise KuroVeilError("device paths are not allowed")
        if ":" in (text[2:] if text[1:2] == ":" else text):
            raise KuroVeilError("':' is not allowed in a file name (alternate data stream)")
    return path


def read_file(path: Path, limit: int) -> bytes:
    check_path(path)
    try:
        with path.open("rb") as stream:
            return read_limited(stream, limit)
    except OSError as error:
        raise KuroVeilError(f"cannot read the file: {_reason(error)}") from None


def _reason(error: OSError) -> str:
    # str(error) would repeat the path; the caller decides how to show that.
    return error.strerror or type(error).__name__


def contained(base: Path, relative: PurePath) -> Path:
    """Join a relative path to base, refusing anything that resolves outside of it."""
    check_path(base)
    if relative.is_absolute() or relative.drive or ".." in relative.parts:
        raise KuroVeilError("the path escapes its base directory")
    if os.name == "nt" and any(":" in part for part in relative.parts):
        raise KuroVeilError("':' is not allowed in a file name (alternate data stream)")
    target = base / relative
    if not target.resolve().is_relative_to(base.resolve()):
        raise KuroVeilError("the path escapes its base directory")
    return target


def _is_link(entry: os.DirEntry[str]) -> bool:
    if entry.is_symlink():
        return True
    # Junctions are not symlinks to Python. Cloud placeholders also use reparse tags and are fine.
    tag = getattr(entry.stat(follow_symlinks=False), "st_reparse_tag", 0)
    return bool(tag & _NAME_SURROGATE)


def walk(base: Path) -> Iterator[PurePath]:
    """Yield regular files below base in a stable order; any link aborts the walk."""
    check_path(base)
    pending = [PurePath()]
    while pending:
        current = pending.pop()
        try:
            with os.scandir(base / current) as entries:
                listing = sorted(entries, key=lambda e: e.name)
        except OSError as error:
            raise KuroVeilError(f"cannot list the directory: {_reason(error)}") from None
        for entry in listing:
            relative = current / entry.name
            if _is_link(entry):
                raise KuroVeilError("links inside the input directory are not followed")
            contained(base, relative)
            if entry.is_dir(follow_symlinks=False):
                pending.append(relative)
            elif stat.S_ISREG(entry.stat(follow_symlinks=False).st_mode):
                yield relative


def _create(path: Path, private: bool) -> int:
    if private and sys.platform == "win32":
        from . import win32

        return win32.create_private_file(str(path))
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    return os.open(path, flags, 0o600 if private else 0o666)


def write_atomic(path: Path, data: bytes, private: bool = False) -> None:
    check_path(path)
    temporary = path.with_name(f".{path.name}.{secrets.token_hex(8)}.tmp")
    try:
        with os.fdopen(_create(temporary, private), "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    except OSError as error:
        raise KuroVeilError(f"cannot write the file: {_reason(error)}") from None
    finally:
        with contextlib.suppress(OSError):
            temporary.unlink(missing_ok=True)
