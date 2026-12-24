"""Turn the Guard on and off in the settings of the client, touching nothing but its own entries."""

from __future__ import annotations

import copy
import json
import os
import re
import secrets
import sys
from collections.abc import Iterable, Sequence
from contextlib import suppress
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import io_safety, private_state, processes
from .errors import KuroVeilError
from .guard_hook import ALLOW, BLOCK, EVENTS, HEALTH, HOOK, MESSAGE, PROMPT, TOOLS, UNCHECKED

OFF, READY, PARTIAL, VERIFIED, FAILED = "OFF", "READY", "PARTIAL", "VERIFIED", "FAILED"
CHANNELS = {PROMPT: "prompts", **{tool: tool for tool in TOOLS}}
SCOPES = ("folder", "user")
TIMEOUT = 30
MAX_SETTINGS = 4 * 1024 * 1024

_CHANGED = "the settings changed meanwhile and were left alone; try again"


@dataclass(frozen=True)
class Status:
    state: str
    detail: str


@dataclass(frozen=True)
class Settings:
    """What a settings file says, and the exact text that says it."""

    text: str | None
    values: dict[str, Any] = field(default_factory=dict)


def settings_path(scope: str, folder: Path | None = None) -> Path:
    if scope == "user":
        base = os.environ.get("CLAUDE_CONFIG_DIR")
        return (Path(base) if base else Path.home() / ".claude") / "settings.json"
    return (folder or Path.cwd()) / ".claude" / "settings.local.json"


def program() -> list[str]:
    """The command that starts this very copy of Kuro Veil, whatever the current folder is."""
    executable = Path(os.path.abspath(sys.executable))
    if not executable.is_file() or not str(executable).isprintable():
        raise KuroVeilError("cannot tell where the program is")
    if getattr(sys, "frozen", False):
        return [str(executable)]
    # Isolated, or a module of the project being protected could take the place of a real one.
    return [str(executable), "-I", "-m", "kuro_veil"]


def _read(path: Path) -> str | None:
    if any(io_safety.is_link(p) for p in (path, path.parent) if os.path.lexists(p)):
        raise KuroVeilError("the settings are behind a link and were left alone")
    if not os.path.lexists(path):
        return None
    try:
        return io_safety.read_file(path, MAX_SETTINGS).decode("utf-8")
    except UnicodeDecodeError:
        raise KuroVeilError("the settings are not valid UTF-8 and were left alone") from None


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    if len(dict(pairs)) != len(pairs):
        raise ValueError
    return dict(pairs)


def _constant(name: str) -> None:
    raise ValueError


def _load(path: Path) -> Settings:
    text = _read(path)
    if text is None:
        return Settings(None)
    try:
        values = json.loads(
            text.removeprefix("\ufeff"), object_pairs_hook=_unique, parse_constant=_constant
        )
    except (ValueError, RecursionError):
        raise KuroVeilError("the settings are not valid JSON and were left alone") from None
    hooks = values.get("hooks", {}) if isinstance(values, dict) else None
    if not isinstance(hooks, dict) or not all(
        isinstance(groups, list)
        and all(isinstance(g, dict) and isinstance(g.get("hooks"), list) for g in groups)
        for groups in hooks.values()
    ):
        raise KuroVeilError("the settings have an unexpected structure and were left alone")
    return Settings(text, values)


def _render(values: dict[str, Any], like: str | None) -> str:
    """JSON written the way the file already was."""
    like = like or "\n"
    indent = re.search(r"\n([ \t]+)\"", like)
    try:
        if "\n" in like.strip() or not like.strip():
            text = json.dumps(
                values, indent=indent[1] if indent else 2, ensure_ascii=False, allow_nan=False
            )
        else:
            text = json.dumps(values, ensure_ascii=False, allow_nan=False)
        text.encode("utf-8")
    except ValueError:
        raise KuroVeilError("the settings hold values that cannot be kept as they are") from None
    text = "\ufeff" * like.startswith("\ufeff") + text + "\n" * like.endswith("\n")
    return text.replace("\n", "\r\n") if "\r\n" in like else text


def _receipt(handler: Any) -> str | None:
    """The mark of an entry created here. Anything else belongs to somebody else."""
    arguments = handler.get("args") if isinstance(handler, dict) else None
    if not isinstance(arguments, list) or "hook" not in arguments:
        return None
    rest = arguments[arguments.index("hook") + 1 :]
    if rest[:2] != [HOOK, "--receipt"] or len(rest) < 3:
        return None
    return rest[2] if re.fullmatch(r"[0-9a-f]{16}", str(rest[2])) else None


def _own(values: dict[str, Any]) -> list[tuple[str, dict[str, Any], dict[str, Any]]]:
    return [
        (event, group, handler)
        for event, groups in values.get("hooks", {}).items()
        for group in groups
        for handler in group["hooks"]
        if _receipt(handler)
    ]


def _without(values: dict[str, Any]) -> dict[str, Any]:
    values = copy.deepcopy(values)
    for event in {event for event, _, _ in _own(values)}:
        groups = values["hooks"][event]
        for group in list(groups):
            kept = [handler for handler in group["hooks"] if not _receipt(handler)]
            if not kept and group["hooks"]:
                groups.remove(group)
            group["hooks"] = kept
        if not groups:
            del values["hooks"][event]
    if values.get("hooks") == {}:
        del values["hooks"]
    return values


def _handler(command: Sequence[str], receipt: str, options: Iterable[str]) -> dict[str, Any]:
    return {
        "type": "command",
        "command": command[0],
        "args": [*command[1:], "hook", HOOK, "--receipt", receipt, *options],
        "timeout": TIMEOUT,
        # Without this the client goes on whenever the Guard cannot start or takes too long.
        "onFailure": "block",
    }


def _with(values: dict[str, Any], handler: dict[str, Any]) -> dict[str, Any]:
    values = copy.deepcopy(values)
    hooks = values.setdefault("hooks", {})
    for event, matcher in EVENTS.items():
        group = {"matcher": matcher} if matcher else {}
        hooks.setdefault(event, []).append({**group, "hooks": [handler]})
    return values


def _swap(path: Path, expected: str | None, text: str | None) -> None:
    if _read(path) != expected:
        raise KuroVeilError(_CHANGED)
    if text is None:
        path.unlink(missing_ok=True)
    else:
        path.parent.mkdir(parents=True, exist_ok=True)
        # On POSIX a replaced file would otherwise lose the protection the user gave it.
        private = os.name != "nt" and (expected is None or not path.stat().st_mode & 0o077)
        io_safety.write_atomic(path, text.encode("utf-8"), private, overwrite=expected is not None)
    if _read(path) != text:
        raise KuroVeilError(_CHANGED)


def _recorded(receipt: str) -> dict[str, Any]:
    with suppress(KuroVeilError, ValueError, OSError):
        data = io_safety.read_file(private_state.record(receipt), 16 * MAX_SETTINGS)
        found = json.loads(data)
        if isinstance(found, dict) and isinstance(found.get("settings"), str):
            return found
    return {}


def _forget(receipts: Iterable[str]) -> None:
    for receipt in receipts:
        with suppress(OSError):
            private_state.forget(receipt)
            private_state.record(receipt).unlink(missing_ok=True)


def check(program: Sequence[str]) -> None:
    """Start the program the way the client will, with invented events."""
    folder = private_state.ensure()
    base = {"session_id": HEALTH, "cwd": str(folder)}
    ask = {**base, "hook_event_name": PROMPT}
    use = {**base, "hook_event_name": "PreToolUse"}
    command = {"command": "echo $HOME"}
    search = {"pattern": "x", "path": "..", "output_mode": "content"}
    cases = (
        ({**ask, "prompt": "hello"}, ALLOW, ""),
        ({**ask, "prompt": "529.982.247-25"}, BLOCK, MESSAGE),
        ({**use, "tool_name": "Bash", "tool_input": command}, BLOCK, UNCHECKED),
        ({**use, "tool_name": "PowerShell", "tool_input": command}, BLOCK, UNCHECKED),
        ({**use, "tool_name": "Grep", "tool_input": search}, BLOCK, UNCHECKED),
        ({}, BLOCK, UNCHECKED),
    )
    environment = {**os.environ, "PYINSTALLER_RESET_ENVIRONMENT": "1"}
    environment.pop("CLAUDE_PROJECT_DIR", None)
    for event, expected, notice in cases:
        code, output, errors = processes.run(
            program, json.dumps(event).encode(), True, TIMEOUT, folder, environment
        )
        if (code, output, errors.replace(b"\r", b"")) != (expected, b"", notice.encode()):
            raise KuroVeilError("the Guard did not answer as it should")


def turn_on(path: Path, strict: bool = False, roots: Sequence[Path] = ()) -> str:
    """Add both events, or fail and leave the settings as they were."""
    found = _load(path)
    if found.values.get("disableAllHooks"):
        raise KuroVeilError("these settings turn every hook off (disableAllHooks)")
    options = ["--strict-pii"] if strict else []
    for root in roots:
        if not root.is_dir() or root.resolve() == root.resolve().parent:
            raise KuroVeilError("an extra root must be a directory, and not a whole drive")
        options += ["--root", str(root.resolve())]
    old = sorted({_receipt(handler) or "" for _, _, handler in _own(found.values)})
    clean = _without(found.values)
    if len(old) == 1 and _recorded(old[0]):
        same = _handler(program(), old[0], options)
        if _with(clean, same) == found.values:
            check([same["command"], *same["args"]])
            return "already on"

    receipt = secrets.token_hex(8)
    handler = _handler(program(), receipt, options)
    text = _render(_with(clean, handler), found.text)
    before = found.text
    if old:
        before = _original(found, old)
    private_state.ensure()
    record = {
        "version": 1,
        "settings": str(path),
        "before": before,
        "after": text,
        "folder": _recorded(old[0]).get("folder", True) if old else path.parent.exists(),
    }
    io_safety.write_atomic(private_state.record(receipt), json.dumps(record).encode(), private=True)
    try:
        _swap(path, found.text, text)
        try:
            check([handler["command"], *handler["args"]])
        except BaseException:
            _swap(path, text, found.text)
            raise
    except BaseException:
        _forget([receipt])
        raise
    _forget(old)
    return "on"


def _original(found: Settings, receipts: Sequence[str]) -> str | None:
    """The settings without the Guard: byte by byte if nobody touched them since."""
    for receipt in receipts:
        record = _recorded(receipt)
        if record.get("after") == found.text:
            before = record.get("before")
            return before if isinstance(before, str) else None
    return _render(_without(found.values), found.text)


def turn_off(path: Path) -> str:
    """Remove the entries created here and nothing else."""
    found = _load(path)
    receipts = sorted({_receipt(handler) or "" for _, _, handler in _own(found.values)})
    if not receipts:
        return "already off"
    created = not all(_recorded(receipt).get("folder", True) for receipt in receipts)
    _swap(path, found.text, _original(found, receipts))
    if created:
        with suppress(OSError):
            path.parent.rmdir()  # only goes away if it is empty
    _forget(receipts)
    return "off"


def status(path: Path) -> Status:
    try:
        found = _load(path)
    except KuroVeilError as error:
        return Status(FAILED, str(error))
    own = _own(found.values)
    if not own:
        return Status(OFF, "not configured here")
    receipts = {_receipt(handler) or "" for _, _, handler in own}
    handler = own[0][2]
    expected = [(event, matcher or None, handler) for event, matcher in EVENTS.items()]
    if sorted(map(str, expected)) != sorted(str((e, g.get("matcher"), h)) for e, g, h in own):
        return Status(FAILED, "the entries are incomplete or were edited; turn it on again")
    if handler.get("onFailure") != "block" or handler.get("type") != "command":
        return Status(FAILED, "the entries were edited; turn it on again")
    if found.values.get("disableAllHooks"):
        return Status(FAILED, "these settings turn every hook off (disableAllHooks)")
    if not Path(str(handler.get("command"))).is_file():
        return Status(FAILED, "the program is not where the entries point to")
    receipt = receipts.pop()
    seen = [name for key, name in CHANNELS.items() if private_state.seen(receipt, key)]
    waiting = [name for name in CHANNELS.values() if name not in seen]
    if not seen:
        return Status(READY, "no session has delivered an event yet")
    if waiting:
        return Status(PARTIAL, f"seen: {', '.join(seen)}; not yet: {', '.join(waiting)}")
    return Status(VERIFIED, "a session delivered prompts, " + ", ".join(TOOLS))


def overall(states: Iterable[Status]) -> Status:
    """One state for the badge. A failure counts more than what works somewhere else."""
    found = list(states)
    for state in (FAILED, VERIFIED, PARTIAL, READY):
        for one in found:
            if one.state == state:
                return one
    return Status(OFF, "not configured")


def retire(executable: Path) -> list[str]:
    """Turn off every activation that starts this program, which is about to be removed."""
    problems = []
    for file in sorted(private_state.folder().glob("guard-*.json")):
        recorded = _recorded(file.stem.removeprefix("guard-")).get("settings")
        if not isinstance(recorded, str):
            continue
        path = Path(recorded)
        try:
            commands = {str(handler.get("command")) for _, _, handler in _own(_load(path).values)}
            if os.path.normcase(executable) in map(os.path.normcase, commands):
                turn_off(path)
        except (KuroVeilError, OSError):
            problems.append(f"the Guard entries in {path} could not be removed")
    return problems
