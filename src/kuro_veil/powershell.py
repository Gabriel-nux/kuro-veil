"""Read a line of PowerShell as long as it is plain, and refuse the rest. Nothing is executed.

Bash is judged by what must not be there. PowerShell has too many ways to say the same thing, so
here it is the other way around: only the commands below, with parameters spelled in full, pass.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass, field

from .errors import Blocked

# What a command does.
READS, NAMES, CHANGES, MOVES, PRINTS, FILTERS, RUNS = (
    "reads", "names", "changes", "moves", "prints", "filters", "runs",
)  # fmt: skip
# What a parameter takes.
_PATH, _TEXT, _WORD, _FLAG = "path", "text", "word", "flag"


@dataclass(frozen=True)
class Step:
    """One command of a pipeline."""

    name: str
    does: str
    words: list[str]
    paths: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class _Word:
    text: str
    quoted: bool
    joined: bool  # by a comma to the one before


@dataclass(frozen=True)
class _Command:
    does: str
    places: tuple[str, ...]
    parameters: dict[str, str]


def _command(does: str, places: str = "", **parameters: str) -> _Command:
    kinds = {name: kind for kind, names in parameters.items() for name in names.split()}
    return _Command(does, tuple(places.split()), kinds)


_COMMANDS = {
    "get-content": _command(
        READS, "path", path="path literalpath", word="totalcount first head tail last encoding",
        flag="raw",
    ),
    "select-string": _command(
        READS, "pattern path", path="path literalpath", text="pattern", word="context encoding",
        flag="simplematch casesensitive allmatches list quiet notmatch",
    ),
    "get-childitem": _command(
        NAMES, "path filter", path="path literalpath", text="filter include exclude",
        word="depth attributes", flag="recurse force name file directory hidden",
    ),
    "get-item": _command(NAMES, "path", path="path literalpath", flag="force"),
    "test-path": _command(NAMES, "path", path="path literalpath", word="pathtype"),
    "resolve-path": _command(NAMES, "path", path="path literalpath", flag="relative"),
    "get-location": _command(PRINTS),
    "get-date": _command(PRINTS, text="format"),
    "write-output": _command(PRINTS),
    "set-location": _command(MOVES, "path", path="path literalpath"),
    "mkdir": _command(CHANGES, "path", path="path", flag="force"),
    "new-item": _command(CHANGES, "path", path="path", word="itemtype", flag="force"),
    "remove-item": _command(CHANGES, "path", path="path literalpath", flag="recurse force"),
    "copy-item": _command(
        CHANGES, "path destination", path="path literalpath destination", flag="recurse force"
    ),
    "move-item": _command(
        CHANGES, "path destination", path="path literalpath destination", flag="force"
    ),
    "select-object": _command(
        FILTERS, "property", word="property expandproperty first last skip", flag="unique"
    ),
    "sort-object": _command(FILTERS, "property", word="property", flag="descending unique"),
    "measure-object": _command(FILTERS, "property", word="property", flag="line word character"),
    "format-table": _command(FILTERS, "property", word="property", flag="autosize wrap"),
    "format-list": _command(FILTERS, "property", word="property"),
    "out-string": _command(FILTERS, word="width"),
}  # fmt: skip
_ALIASES = {
    alias: name
    for name, aliases in {
        "get-content": "gc cat type",
        "select-string": "sls",
        "get-childitem": "gci ls dir",
        "get-item": "gi",
        "resolve-path": "rvpa",
        "get-location": "gl pwd",
        "write-output": "echo write",
        "set-location": "cd sl chdir",
        "mkdir": "md",
        "new-item": "ni",
        "remove-item": "ri rm rmdir del erase rd",
        "copy-item": "cpi cp copy",
        "move-item": "mi mv move",
        "select-object": "select",
        "sort-object": "sort",
        "measure-object": "measure",
        "format-table": "ft",
        "format-list": "fl",
    }.items()
    for alias in aliases.split()
}
_PROGRAM = re.compile(
    r"(?:git|python[0-9.]*|py|pip[0-9.]*|pytest|ruff|node|npm|pnpm|yarn|cargo|go|dotnet|java|javac"
    r"|mvn|gradle|make|cmake)(?:\.exe)?"
)
# Their launchers are batch files, which read the line a second time.
_REREAD = re.compile(r"[%^&|<>!]")
_WILDCARD = re.compile(r"[*?\[\]]")

_TO_NOTHING = re.compile(r"(?:2>&1|[1-6*]?>\$null)(?=[ \t\n;|]|\Z)", re.IGNORECASE)
_BARE = re.compile(r"[^\s;|,'\"`$(){}@&<>#\u2013-\u2015]+")
# These end a string too.
_CURLY_QUOTES = re.compile("[\u2018-\u201e]")
_VALUE = re.compile(r"[A-Za-z0-9_.*-]{1,80}")


def plan(line: str) -> list[list[Step]]:
    """The pipelines of a line, once every one of them is known to be plain."""
    if _CURLY_QUOTES.search(line):
        raise Blocked
    return [_pipeline(stages) for stages in _split(line)]


def _split(line: str) -> Iterator[list[list[_Word]]]:
    stages: list[list[_Word]] = [[]]
    position, glued, joined = 0, False, False
    while position < len(line):
        char = line[position]
        if char in " \t" or (char == "\n" and len(stages) > 1 and not stages[-1]):
            glued = False
            position += 1
            continue
        if joined and char in ",\n;|":
            raise Blocked
        if char in "\n;":
            if stages != [[]]:
                yield stages
            stages, glued = [[]], False
        elif char == "|":
            stages.append([])
            glued = False
        elif char == ",":
            joined, glued = True, False
        elif glued:
            raise Blocked  # 'a'b is two words to a cmdlet and one to a program
        elif stages[-1] and (nothing := _TO_NOTHING.match(line, position)):
            position, glued = nothing.end(), True
            continue
        else:
            text, position = _word(line, position)
            stages[-1].append(_Word(text, char in "'\"", joined))
            joined, glued = False, True
            continue
        position += 1
    if joined:
        raise Blocked
    if stages != [[]]:
        yield stages


def _word(line: str, position: int) -> tuple[str, int]:
    quote = line[position]
    if quote in "'\"":
        end = line.find(quote, position + 1)
        text = line[position + 1 : end]
        if end < 0 or (quote == '"' and re.search(r"[$`]", text)):
            raise Blocked
        return text, end + 1
    bare = _BARE.match(line, position)
    if not bare or bare[0] == "--%":
        raise Blocked
    return bare[0], bare.end()


def _pipeline(stages: list[list[_Word]]) -> list[Step]:
    steps: list[Step] = []
    for words in stages:
        if not words or words[0].quoted or words[0].joined:
            raise Blocked
        name = words[0].text.lower()
        step = _program(name, words[1:]) if _PROGRAM.fullmatch(name) else _bind(name, words[1:])
        if steps and step.does not in (FILTERS, RUNS):
            # Whatever comes through a pipe as a file would be opened, unless it is all text.
            text = all(s.does in (FILTERS, RUNS) or s.name == "get-content" for s in steps)
            if step.name != "select-string" or step.paths or not text:
                raise Blocked
        steps.append(step)
    if len(steps) > 1 and steps[0].does == MOVES:
        raise Blocked
    return steps


def _program(name: str, words: list[_Word]) -> Step:
    name = name.removesuffix(".exe")
    for word in words:
        text = word.text
        # Windows PowerShell passes these on as something else.
        broken = not text or '"' in text or (text.endswith("\\") and re.search(r"\s", text))
        parted = not word.quoted and text.startswith("-") and re.search(r"[.:]", text)
        if broken or parted or word.joined:
            raise Blocked
        if name != "git" and _WILDCARD.search(text):
            raise Blocked
        if not re.fullmatch(r"git|py|python[0-9.]*", name) and _REREAD.search(text):
            raise Blocked
    return Step(name, RUNS, [word.text for word in words])


def _bind(name: str, words: list[_Word]) -> Step:
    """Tell which parameter every word belongs to, the way the shell does."""
    name = _ALIASES.get(name, name)
    command = _COMMANDS.get(name)
    if command is None:
        raise Blocked
    given: dict[str, list[str]] = {}
    loose: list[list[str]] = []
    last: list[str] | None = None
    waiting = False
    for word in words:
        if word.joined:
            if last is None or waiting:
                raise Blocked
            last.append(word.text)
        elif word.text.startswith("-") and not word.quoted:
            parameter = word.text[1:].lower()
            kind = command.parameters.get(parameter)
            if kind is None or parameter in given or waiting:
                raise Blocked
            given[parameter] = values = []
            last, waiting = (None, False) if kind == _FLAG else (values, True)
        elif waiting and last is not None:
            last.append(word.text)
            waiting = False
        else:
            last = [word.text]
            loose.append(last)
    taken = {*given, "path"} if "literalpath" in given else set(given)
    free = [place for place in command.places if place not in taken]
    if waiting or (len(loose) > len(free) and name != "write-output"):
        raise Blocked
    given.update(zip(free, loose, strict=False))
    paths = []
    for parameter, values in given.items():
        kind = command.parameters[parameter]
        if kind == _PATH:
            paths += [_path(value, command.does == READS) for value in values]
        elif kind == _WORD and not all(map(_VALUE.fullmatch, values)):
            raise Blocked
    if command.does == MOVES and len(paths) != 1:
        raise Blocked
    return Step(name, command.does, [word.text for word in words], paths)


def _path(text: str, exact: bool) -> str:
    """A path inside a folder. Drives such as Env: and shares have no place here."""
    plain = re.sub(r"\A[A-Za-z]:(?=[\\/])", "", text)
    if not text or ":" in plain or "`" in text or (plain == text and text[0] in "~/\\"):
        raise Blocked
    if not _WILDCARD.search(text):
        return text
    if exact:
        raise Blocked
    kept = []
    for part in re.split(r"[\\/]", text):
        if _WILDCARD.search(part):
            break
        kept.append(part)
    return "/".join(kept) + "/" if kept else "."
