"""The folder of this user where the Guard keeps its backups, receipts, and vaults."""

from __future__ import annotations

import os
import re
from pathlib import Path

from .errors import KuroVeilError

_VAULT = ".vault.map.json"
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,39}")


def folder() -> Path:
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local"
        return Path(base) / "KuroVeil-state"
    base = os.environ.get("XDG_STATE_HOME") or Path.home() / ".local" / "state"
    return Path(base) / "kuro-veil"


def ensure() -> Path:
    path = folder()
    try:
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
        if path.is_symlink() or (os.name != "nt" and path.stat().st_mode & 0o077):
            raise KuroVeilError("the private folder of Kuro Veil is open to others or is a link")
    except OSError:
        raise KuroVeilError("cannot create the private folder of Kuro Veil") from None
    return path


def vault(name: str) -> Path:
    if not _NAME.fullmatch(name):
        raise KuroVeilError("a vault name takes letters, digits, '-', and '_', up to 40")
    return folder() / f"{name.lower()}{_VAULT}"


def unfinished(name: str) -> list[Path]:
    """What a program that was killed while saving a vault left behind, originals included."""
    return list(folder().glob(f".{vault(name).name}.*.tmp"))


def vaults() -> list[str]:
    return sorted(path.name.removesuffix(_VAULT) for path in folder().glob(f"*{_VAULT}"))


def record(receipt: str) -> Path:
    return folder() / f"guard-{receipt}.json"


def _seen(receipt: str, channel: str) -> Path:
    return folder() / f"guard-{receipt}.{channel}.seen"


def mark(receipt: str, channel: str) -> None:
    """Leave an empty file behind: proof that the client delivered an event of this kind."""
    if record(receipt).exists():
        _seen(receipt, channel).touch(mode=0o600)


def seen(receipt: str, channel: str) -> bool:
    return _seen(receipt, channel).exists()


def forget(receipt: str) -> None:
    for path in folder().glob(f"guard-{receipt}.*.seen"):
        path.unlink(missing_ok=True)
