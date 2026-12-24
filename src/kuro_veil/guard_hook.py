"""Adapter between the events of the client and the Guard.

The contract is the exit status: 0 lets the event go on and 2 blocks it. Standard output stays
empty, because the client would add it to the conversation, and standard error is a fixed line.
"""

from __future__ import annotations

import json
import os
import re
import sys
import threading
from collections.abc import Sequence
from contextlib import suppress
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import private_state
from .errors import Blocked, Sensitive
from .guard import Guard

HOOK = "guard"
PROMPT = "UserPromptSubmit"
TOOLS = ("Read", "Bash", "Grep", "PowerShell")
EVENTS = {PROMPT: "", "PreToolUse": "|".join(TOOLS)}
ALLOW, BLOCK = 0, 2
HEALTH = "kuro-veil-health"
MAX_EVENT_BYTES = 2 * 1024 * 1024
DEADLINE = 8.0
MESSAGE = (
    "Kuro Veil Guard blocked this. Mask it on this machine with kuro-veil, "
    "then send only the clean copy.\n"
)
UNCHECKED = (
    "Kuro Veil Guard blocked this because it cannot check all of it beforehand. Use a plainer "
    "command, a narrower path, a glob such as *.py, or a clean copy.\n"
)
_SEARCH = {
    **dict.fromkeys(("pattern", "path", "glob", "type", "output_mode"), str),
    **dict.fromkeys(("-A", "-B", "-C", "context", "head_limit", "offset"), int),
    **dict.fromkeys(("-n", "-i", "-o", "multiline"), bool),
}
_SEARCH_MODES = ("files_with_matches", "count", "content")
_RECEIPT = re.compile(r"[0-9a-f]{16}")


@dataclass
class Options:
    strict: bool = False
    receipt: str = ""
    roots: list[Path] = field(default_factory=list)


def parse_options(arguments: Sequence[str]) -> Options:
    options, rest = Options(), list(arguments)
    if not rest or rest.pop(0) != HOOK:
        raise Blocked
    while rest:
        name = rest.pop(0)
        if name == "--strict-pii":
            options.strict = True
        elif name == "--receipt" and rest and _RECEIPT.fullmatch(rest[0]):
            options.receipt = rest.pop(0)
        elif name == "--root" and rest:
            options.roots.append(Path(rest.pop(0)))
        else:
            raise Blocked
    return options


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    found = dict(pairs)
    if len(found) != len(pairs):
        raise Blocked  # which one counts would depend on who reads it
    return found


def _constant(name: str) -> None:
    raise Blocked


def _field(event: dict[str, Any], name: str, kind: type) -> Any:
    value = event.get(name)
    if type(value) is not kind:
        raise Blocked
    return value


def parse_event(data: bytes) -> dict[str, Any]:
    if len(data) > MAX_EVENT_BYTES:
        raise Blocked
    event = json.loads(data.decode("utf-8"), object_pairs_hook=_unique, parse_constant=_constant)
    if not isinstance(event, dict) or _field(event, "hook_event_name", str) not in EVENTS:
        raise Blocked
    for name in ("session_id", "cwd"):
        if not _field(event, name, str):
            raise Blocked
    return event


def decide(event: dict[str, Any], options: Options, project: str | None = None) -> None:
    """Return when the event may go on. Anything else is an exception."""
    folder = Path(event["cwd"])
    if not folder.is_absolute():
        raise Blocked
    roots = [Path(project) if project else folder, *options.roots]
    guard = Guard(folder, roots, options.strict, private_state.folder())
    if event["hook_event_name"] == PROMPT:
        if event.get("attachments"):
            raise Blocked  # an image or a document cannot be judged as text
        guard.prompt(_field(event, "prompt", str))
        return
    tool, given = _field(event, "tool_name", str), _field(event, "tool_input", dict)
    if tool == "Read":
        for name in ("offset", "limit"):
            if name in given and (type(given[name]) is not int or given[name] < 0):
                raise Blocked
        guard.file(_field(given, "file_path", str))
    elif tool == "Bash":
        guard.command(_field(given, "command", str))
    elif tool == "PowerShell":
        guard.powershell(_field(given, "command", str))
    elif tool == "Grep":
        if any(type(value) is not _SEARCH.get(name) for name, value in given.items()):
            raise Blocked
        mode = given.get("output_mode", _SEARCH_MODES[0])
        if "pattern" not in given or mode not in _SEARCH_MODES:
            raise Blocked
        guard.search(given.get("path", "."), given.get("glob"), mode == "content")
    else:
        raise Blocked
    for value in given.values():
        if isinstance(value, str):
            guard.text(value)


def _refuse(message: str = UNCHECKED) -> int:
    with suppress(BaseException):
        os.write(2, message.encode("ascii"))
    return BLOCK


def _channel(event: dict[str, Any]) -> str:
    return PROMPT if event["hook_event_name"] == PROMPT else str(event.get("tool_name"))


def _expire() -> None:
    _refuse()
    os._exit(BLOCK)


def run(arguments: Sequence[str]) -> int:
    timer = threading.Timer(DEADLINE, _expire)
    timer.daemon = True
    try:
        timer.start()
        options = parse_options(arguments)
        event = parse_event(sys.stdin.buffer.read(MAX_EVENT_BYTES + 1))
        if options.receipt and event["session_id"] != HEALTH:
            with suppress(OSError):
                if (channel := _channel(event)) in (PROMPT, *TOOLS):
                    private_state.mark(options.receipt, channel)
        decide(event, options, os.environ.get("CLAUDE_PROJECT_DIR"))
        return ALLOW
    except Sensitive:
        return _refuse(MESSAGE)
    except BaseException:
        # Even an interruption or a lack of memory has to end as a refusal, and in silence.
        return _refuse()
    finally:
        timer.cancel()
