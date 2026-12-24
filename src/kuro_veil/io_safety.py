from __future__ import annotations

import codecs
import contextlib
import os
import re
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
_DEVICE = re.compile(r"(?i)(?:con|prn|aux|nul|(?:com|lpt)[0-9\u00b9\u00b2\u00b3])[ .]*(?:\..*)?")


class BinaryInputError(KuroVeilError):
    pass


@dataclass(frozen=True)
class Document:
    text: str
    encoding: str = "utf-8"
    bom: bytes = b""

    def encode(self, text: str) -> bytes:
        errors = "surrogateescape" if self.encoding == "utf-8" else "surrogatepass"
        return self.bom + text.encode(self.encoding, errors)


def decode(data: bytes) -> Document:
    # PowerShell redirects as UTF-16. Read as UTF-8 it would slip past every pattern.
    if data.startswith((codecs.BOM_UTF32_LE, codecs.BOM_UTF32_BE)):
        raise BinaryInputError("UTF-32 input is not supported")
    for bom, encoding in ((codecs.BOM_UTF16_LE, "utf-16-le"), (codecs.BOM_UTF16_BE, "utf-16-be")):
        if data.startswith(bom):
            if len(data) % 2:
                raise BinaryInputError("the input is truncated UTF-16")
            text = data[2:].decode(encoding, "surrogatepass")
            if "\0" in text:
                raise BinaryInputError("the input looks binary")
            return Document(text, encoding, bom)
    if b"\0" in data:
        raise BinaryInputError("the input looks binary")
    bom = codecs.BOM_UTF8 if data.startswith(codecs.BOM_UTF8) else b""
    return Document(data[len(bom) :].decode("utf-8", "surrogateescape"), bom=bom)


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
        if any(_DEVICE.fullmatch(part) for part in text.split("\\")):
            raise KuroVeilError("reserved device names are not allowed")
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
    check_path(Path(relative))
    if relative.is_absolute() or relative.drive or ".." in relative.parts:
        raise KuroVeilError("the path escapes its base directory")
    if os.name == "nt" and any(":" in part for part in relative.parts):
        raise KuroVeilError("':' is not allowed in a file name (alternate data stream)")
    target, root = base / relative, base.resolve()
    # The parent counts on its own: a final link can point back inside from an outside directory.
    if not all(p.resolve().is_relative_to(root) for p in (target, target.parent)):
        raise KuroVeilError("the path escapes its base directory")
    return target


def typed_path(text: str) -> Path:
    """Check a path typed in the console: no '..', no streams, no link that leads elsewhere."""
    text = text.strip().strip("\"'")
    if not text or not text.isprintable():
        raise KuroVeilError("type the path of a file or directory")
    path = check_path(Path(text))
    if ".." in path.parts:
        raise KuroVeilError("'..' is not allowed in a path")
    base, relative = Path(), PurePath(path)
    if path.is_absolute():
        # Spelling out the working directory must not relax the check on the links below it.
        base = Path.cwd() if path.is_relative_to(Path.cwd()) else path.parent
        relative = PurePath(path).relative_to(base)
    try:
        contained(base, relative)
        if not path.resolve().name:
            raise KuroVeilError("a whole drive is not allowed; choose a directory")
    except (OSError, RuntimeError):  # a loop of links
        raise KuroVeilError("cannot resolve the path") from None
    return path


def is_link(entry: os.DirEntry[str] | Path) -> bool:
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
            if is_link(entry):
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


def write_atomic(path: Path, data: bytes, private: bool = False, overwrite: bool = True) -> None:
    check_path(path)
    temporary = path.with_name(f".{path.name}.{secrets.token_hex(8)}.tmp")
    created = False
    try:
        descriptor = _create(temporary, private)
        created = True
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        if overwrite:
            os.replace(temporary, path)
        elif os.name == "nt":
            os.rename(temporary, path)
        else:
            os.link(temporary, path)  # unlike rename on POSIX, fails if the target exists
    except OSError as error:
        raise KuroVeilError(f"cannot write the file: {_reason(error)}") from None
    finally:
        if created:
            with contextlib.suppress(OSError):
                temporary.unlink(missing_ok=True)
