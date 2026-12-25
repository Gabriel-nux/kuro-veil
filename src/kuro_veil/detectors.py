from __future__ import annotations

import re
from bisect import bisect_left
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from itertools import pairwise

from . import validators

Range = tuple[int, int]
Finder = Callable[[str], Iterator[Range]]


@dataclass(frozen=True)
class Detector:
    label: str
    find: Finder


class Text(str):
    """A text under scan, with what many detectors ask about it. It lives as long as the scan."""

    __slots__ = ("folded", "newline")
    folded: str
    newline: Range


def fold(text: str) -> str:
    """Lowercase with every offset kept, and with the letters that (?i) takes for i and s."""
    folded = getattr(text, "folded", None)
    if folded is None:
        folded = text.replace("\u0130", "i").replace("\u0131", "i").replace("\u017f", "s").lower()
        if isinstance(text, Text):
            text.folded = folded
    return folded


def _newline(text: str, start: int) -> int:
    """Where the line of start ends, or the text. Looked up again only once that is behind."""
    since, found = getattr(text, "newline", (0, -1))
    if not since <= start <= found:
        found = text.find("\n", start)
        found = len(text) if found == -1 else found
        if isinstance(text, Text):
            text.newline = start, found
    return found


# In JSON or URL-encoded logs the character before a token is often the tail of \n or %3D.
_ESCAPED = r"(?<=\\[nrt])|(?<=%[0-9A-Fa-f]{2})"
_LEFT = rf"(?:(?<![A-Za-z0-9])|{_ESCAPED})"


def _free(first: str, glued: str = "A-Za-z0-9") -> str:
    """Nothing is glued to the left of what was just read, or only the tail of an escape."""
    return rf"(?:(?<![{glued}]{first})|(?<=\\[nrt]{first})|(?<=%[0-9A-Fa-f]{{2}}{first}))"


def _opening(first: str, glued: str = "A-Za-z0-9") -> str:
    """The first characters of a token, of a fixed width.

    The engine jumps straight to a literal, but tries a pattern that starts by looking behind at
    every offset. So the characters come first, and what precedes them is checked afterwards.
    """
    return first + _free(first, glued)


_TEMPLATE = r"\$\{\w+\}|\$?\{\{[^{}]*\}\}|\[[A-Z][A-Z0-9_]*_[0-9]+\]|[*•]+"
_STRICT_REFERENCE = re.compile(_TEMPLATE)
_OPENS_REFERENCE = frozenset("$%<[{*\u2022")
_REFERENCE = re.compile(rf"{_TEMPLATE}|\$[A-Z_][A-Z0-9_]*|%[A-Z_][A-Z0-9_]*%|<[A-Za-z _-]+>")


_MAX_KNOWN = 4096


def _regex(pattern: str, group: int = 0) -> Finder:
    compiled = re.compile(pattern)

    def find(text: str) -> Iterator[Range]:
        for match in compiled.finditer(text):
            if not _REFERENCE.fullmatch(match[group]):
                yield match.span(group)

    return find


def remembered(accept: Callable[[str], bool]) -> Callable[[str], bool]:
    known: dict[str, bool] = {}

    def check(value: str) -> bool:
        verdict = known.get(value)
        if verdict is None:
            if len(known) >= _MAX_KNOWN:
                known.clear()
            verdict = known[value] = accept(value)
        return verdict

    return check


def _digits(rest: str, accept: Callable[[str], bool]) -> Finder:
    """A number in groups, given by what follows its first digit."""
    # Only one digit is consumed, so a rejected candidate cannot hide a real one inside it.
    compiled = re.compile(rf"[0-9](?<![0-9][0-9])(?=({rest})(?![0-9]))")

    def find(text: str) -> Iterator[Range]:
        check = remembered(accept)
        for match in compiled.finditer(text):
            start, end = match.start(), match.end(1)
            if check(text[start:end]):
                yield start, end

    return find


def _after_escape(text: str, start: int) -> tuple[int, ...]:
    """Where a value may start in a run of digits or capitals: %20 can be glued to its left."""
    if text[start - 1 : start] == "%":
        return start, start + 2
    return (start, start + 1) if text[start - 2 : start - 1] == "%" else (start,)


def when(clue: Callable[[str], object], find: Finder) -> Finder:
    """Skip a scan that cannot succeed. The clue is something every match contains."""
    return lambda text: find(text) if clue(text) else iter(())


def _has(*parts: str) -> Callable[[str], bool]:
    return lambda text: any(part in text for part in parts)


_PEM_BEGIN = re.compile(r"-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----")
_PEM_END = re.compile(r"-----END [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----")
_PEM_BLANK = re.compile(r"(?:\s+|\\[nrt])*")
_PEM_LINE = re.compile(r"(?:Proc-Type|DEK-Info|Version|Comment):[^\r\n]*|[A-Za-z0-9+/=]{16,}")
_PEM_LAST_LINE = re.compile(
    r"[A-Za-z0-9+/=]{1,15}(?=[ \t]*(?:[\r\n\"']|\\[nr]|\.\.|[\u2026\[(<]|$))"
)
_WINDOW = 65_536


def _pem_body_end(text: str, position: int) -> int:
    while True:
        blank = _PEM_BLANK.match(text, position)
        start = blank.end() if blank else position
        line = _PEM_LINE.match(text, start)
        if not line:
            last = _PEM_LAST_LINE.match(text, start)
            return last.end() if last else position
        position = line.end()


def _find_private_keys(text: str) -> Iterator[Range]:
    ends = [m.end() for m in _PEM_END.finditer(text)]
    position = 0
    while begin := _PEM_BEGIN.search(text, position):
        index = bisect_left(ends, begin.end())
        if index < len(ends) and ends[index] - begin.start() <= _WINDOW:
            position = ends[index]
        else:
            # Truncated key: hide the header and whatever body made it into the log.
            position = _pem_body_end(text, begin.end())
        yield begin.start(), position


_HINTS = ("pass", "pwd", "senha", "secret", "token", "key", "credential")
_SENSITIVE_HINT = re.compile("(?i)" + "|".join(_HINTS))
_WORDS = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+")
_SECRET_SUFFIXES = (
    "password", "passwd", "passphrase", "passcode", "pwd", "senha",
    "secret", "token", "apikey", "credential", "credentials", "passwords", "secrets",
)  # fmt: skip
_KEY_QUALIFIERS = frozenset({
    "api", "access", "secret", "private", "encryption", "signing", "master",
    "account", "shared", "auth", "service", "storage", "license",
})  # fmt: skip
_METADATA = frozenset({
    "name", "url", "uri", "path", "file", "type", "count", "length", "size", "limit", "usage",
    "policy", "expires", "expiry", "expiration", "ttl", "hint", "enabled", "required", "arn",
    "min", "max", "budget", "cost", "price", "at",
})  # fmt: skip


def is_sensitive_key(key: str) -> bool:
    if not _SENSITIVE_HINT.search(key):
        return False
    words = [w.lower() for w in _WORDS.findall(key)]
    while words and words[-1].isdigit():
        words.pop()
    if not words or words[-1] in _METADATA:
        return False
    if any(w.endswith(_SECRET_SUFFIXES) for w in words):
        return True
    if len(words) > 1 and words[-1] == "pass":
        return True
    if words[-1] == "id":
        return False
    return any(q in _KEY_QUALIFIERS and k in {"key", "keys"} for q, k in pairwise(words))


def _may_name_a_secret(text: str) -> bool:
    folded = fold(text)
    return any(hint in folded for hint in _HINTS)


_HINTED = re.compile(rf"(?:{'|'.join(_HINTS)})[\w.-]*")
_KEY = re.compile(r"[\w.-]*")
_AFTER_KEY = frozenset(" \t=:%\"']\\")
_BEFORE_KEY = frozenset(" \t\n\"'{[(,;:=<>&?/")


def _sensitive_keys(text: str) -> Iterator[int]:
    """The start of every word that would be sensitive as a key. The hints say where to look."""
    is_sensitive = remembered(is_sensitive_key)
    backwards, size = text[::-1], len(text)
    for hinted in _HINTED.finditer(fold(text)):
        start, end = hinted.span()
        if text[end : end + 1] not in _AFTER_KEY:
            continue
        if start and text[start - 1] not in _BEFORE_KEY:
            before = _KEY.match(backwards, size - start)
            start = size - before.end() if before else start
        key = text[start:end]
        # "\npassword" inside an escaped string reads as the key "npassword".
        if is_sensitive(key) or (
            key[0] in "nrt" and text[start - 1 : start] == "\\" and is_sensitive(key[1:])
        ):
            yield start


_ASSIGNMENT = re.compile(
    r"(?<![\w.-])([\w.-]+)(?P<quote>\\{0,3}[\"'])?\]?"
    # A quoted key may be JSON, which allows line breaks anywhere around the colon.
    r"((?(quote)\s{0,40}|[ \t]{0,8})(?:=>|:=|={1,3}|:|%3[Dd])"
    r"(?(quote)(?:\s{0,40}(?=[\"'\[{0-9]|-[0-9]|(?:true|false|null)\b)|[ \t]{0,8})"
    r"|[ \t]{0,8}(?:\r?\n[ \t]{0,40}(?=[\"']))?))"
    r"(?:(?<=[: ])[A-Za-z_][\w.\[\]|]{0,40}[ \t]{1,4}=[ \t]{1,4})?"
)
_FLAG = re.compile(r"--(?<![\w-]--)([\w-]{1,100})[ \t]{1,4}(?=[^\s-])")
_ELEMENT = re.compile(r"<([\w.:-]{1,100})(?:\s[^<>]{0,200})?>")
# {"name": "DB_PASSWORD", "value": "x"}, as in Kubernetes manifests and .NET settings.
# This one, like every pattern in lowercase below, is for the folded text.
_NAMED = re.compile(
    r"(?:n(?<!\wn)ame|k(?<!\wk)ey)(?:\\{0,3}[\"'])?\s{0,4}[:=]\s{0,4}(?:\\{0,3}[\"'])?([\w.-]{1,100})"
    r"(?:\\{0,3}[\"'])?[\s,]{1,40}(?:\\{0,3}[\"'])?(?=(value)(?:\\{0,3}[\"'])?\s{0,4}[:=])"
)
_USER_FLAG = re.compile(
    r"-(?:u(?<![\w-]-u)|-user(?<![\w-]--user))[ \t=]{1,4}"
    r"(?:\"([^\":\r\n]*:[^\"\r\n]+)\"|'([^':\r\n]*:[^'\r\n]+)'"
    r"|(?![0-9]+:[0-9]+\b)([^\s\"':/]+:(?:\"[^\"\r\n]+\"|'[^'\r\n]+'|[^\s\"']+)))"
)
_BLOCK_SCALAR = re.compile(r"[|>][+-]?[0-9]?[+-]?(?:[ \t]+#[^\r\n]*|[ \t]*)\r?\n")
_STRUCTURE = re.compile(
    r"\"(?:[^\"\\]|\\.)*(?:\"|\\?\Z)|'(?:[^'\\]|\\.)*(?:'|\\?\Z)|[\[\]{}]", re.DOTALL
)
_ENDS_VALUE = re.compile(r"[\s,;)\]}<>&]|\\[nrt\"']|\Z")
# "[a],b" after a bare key is one odd password, not a list followed by something else.
_ENDS_BARE_VALUE = re.compile(r"[\s;)\]}<>&]|,(?=[\s\"'])|\Z")
_ENDS_LINE = re.compile(r"[ \t]*(?:[,;][ \t]*)?(?:#[^\n]*)?(?:\r?\n|\Z)")
_NOT_A_PATH = frozenset("0123456789-=;:, \t\n")
_WORKING_DIRECTORY = re.compile(r"[\"']?(?:[/~]|[A-Za-z]:[\\/])")
_OPENING = re.compile(r"[bBrRuUfF]{0,2}(\"\"\"|'''|\\{0,3}[\"'`])")
_OPENS = frozenset("bBrRuUfF\\\"'`")
_LINE_PREFIX = re.compile(r"([ \t]*(?:-[ \t]+)?)(?:(?:export|set|ENV)[ \t]+)?[\"']?")
_JSON_SCALAR = re.compile(r"(?i)(?:null|none|true|false|-?[0-9][0-9.e+-]*)[ \t]*[,}\]]")
_INDENTS = frozenset(" \t\"'")
_OPENS_SCALAR = frozenset("nNtTfF-0123456789")
_NOT_A_VALUE = frozenset({
    "", "null", "none", "nil", "undefined", "true", "false",
    "str", "string", "int", "bool", "bytes", "any",
})  # fmt: skip
_CODE = re.compile(
    r"(?:await |new )?(?:[A-Za-z_][\w.]*\("
    r"|(?:self|this|os|process|config|settings|request|req|args|env|options|props)[.\[])[^\"']*"
)


def _quoted_value(text: str, opening: re.Match[str]) -> Range:
    start, delimiter = opening.end(), opening[1]
    if len(delimiter) == 1:
        # SQL, YAML, and CSV escape a quote by doubling it.
        body = re.compile(rf"(?:[^{delimiter}\\]|\\.|{delimiter}{{2}})*", re.DOTALL)
        found = body.match(text, start, start + _WINDOW)
        end = found.end() if found else start
        closed = text.startswith(delimiter, end)
    else:
        closing = re.compile(rf"(?<!\\){re.escape(delimiter)}").search(text, start)
        end = closing.start() if closing else start
        closed = closing is not None
        if delimiter[0] == "\\" and text.startswith(('"', "'"), end + len(delimiter)):
            return start, end  # the outer string ends right after the inner one
    # Past the first line, a quote that opens another string must not pass for the closing one.
    if closed and (
        text.find("\n", start, end) == -1 or _ENDS_VALUE.match(text, end + len(delimiter))
    ):
        return start, end
    return start, _line_end(text, start)


def _after_quote(text: str, opening: re.Match[str], end: int) -> int:
    # Standard SQL and YAML take a backslash literally, so 'a\' may already be complete. The span
    # covers the longer reading; scanning resumes at the shorter one to miss nothing in between.
    first = text.find(opening[1], opening.end(), end)
    return end if first == -1 else first + len(opening[1])


_DEPTH = {"[": 1, "{": 1, "]": -1, "}": -1}


def _container_end(text: str, start: int) -> tuple[int, bool]:
    """Return where a [...] or {...} value stops, and whether it was closed."""
    window = min(len(text), start + _WINDOW)
    line_end = min(_newline(text, start), window)
    end = _closing(text, start, line_end)
    if end != -1:
        return end, True
    if text[max(start, line_end - 8) : line_end].rstrip().endswith(("[", "{", ",")) or (
        text[line_end : line_end + 64].lstrip().startswith((",", "]", "}"))
    ):
        end = _closing(text, start, window)
        return (window, False) if end == -1 else (end, True)
    return line_end, False


def _closing(text: str, start: int, limit: int) -> int:
    depth = 0
    for token in _STRUCTURE.finditer(text, start, limit):
        depth += _DEPTH.get(token[0], 0)
        if depth == 0:
            return token.end()
    return -1


def _line_end(text: str, start: int) -> int:
    end = _newline(text, start)
    return end - 1 if end > start and text[end - 1] == "\r" else end


_UNTIL_BLANK = {
    "": re.compile(r"[^\s\"'`<>]*"),
    "&": re.compile(r"[^\s\"'`<>&]*"),
    ";": re.compile(r"[^\s\"'`<>;]*"),
}
_STOPS = {"&": "&", "?": "&", ";": ";"}
# After a quote, " #" may be inside a string.
_COMMENT = re.compile(r"[^\"'`\n]*?[ \t](?=#)")


def _may_be_indented(text: str, start: int) -> bool:
    """Whether a line can belong to the key above. A list item needs no indentation."""
    return text[start : start + 1].isspace() or text.startswith("-", start)


def _indented_block(text: str, parent: int, start: int) -> Range:
    """Take the lines from start that are indented deeper than the parent key's column."""
    if not _may_be_indented(text, start):
        return start, start

    def indent(position: int) -> int:
        line = text[position : _line_end(text, position)]
        return len(line) - len(line.lstrip(" "))

    end = start
    while end < len(text):
        line_end = _line_end(text, end)
        line = text[end:line_end].strip()
        item = line.startswith("- ") and indent(end) == parent
        if line and indent(end) <= parent and not item:
            break
        end = text.find("\n", end) + 1 or len(text)
    end = _trim(text, start, end, " \t\r\n")
    while start < end and text[start].isspace():
        start += 1
    return start, end


def _unquoted_value(text: str, key: re.Match[str], first: str) -> Range:
    key_start, start = key.span()
    rest, closed = start, False
    contained = first in ("[", "{") and not _REFERENCE.match(text, start)
    if contained:
        # A value that only starts like a container continues after its bracket.
        rest, closed = _container_end(text, start)
        if closed and key["quote"] and _ENDS_VALUE.match(text, rest):
            return start + 1, rest - 1
    before = text[key_start - 1 : key_start]
    leads_line, column = before in ("", "\n"), 0
    if before in _INDENTS:
        line_start = text.rfind("\n", max(0, key_start - 64), key_start) + 1
        if line_start or key_start <= 64:
            prefix = _LINE_PREFIX.match(text, line_start)
            leads_line = prefix is not None and prefix.end() == key_start
            column = prefix.end(1) - line_start if prefix else 0
    if contained:
        if not closed:
            below = text.find("\n", rest) + 1 or len(text)
            block = _indented_block(text, column, below) if leads_line else (rest, rest)
            return start, max(rest, block[1]) if block[1] > block[0] else rest
        ending = _ENDS_LINE if leads_line else _ENDS_BARE_VALUE
        if not key["quote"] and ending.match(text, rest):
            return start + 1, rest - 1
    if leads_line and not (first in _OPENS_SCALAR and _JSON_SCALAR.match(text, start)):
        if first in ("|", ">") and (block := _BLOCK_SCALAR.match(text, start)):
            return _indented_block(text, column, block.end())
        end = _line_end(text, rest)
        if text.find("#", rest, end) != -1 and (comment := _COMMENT.match(text, rest, end)):
            return start, _trim(text, start, comment.end(), " \t,;")
        if key[3].rstrip(" \t").endswith(":"):
            # The value, or the rest of it, can sit on the indented lines below.
            following = min(_newline(text, rest) + 1, len(text))
            block_start, block_end = _indented_block(text, column, following)
            if block_end > block_start:
                return (block_start if end == start else start), block_end
        return start, _trim(text, start, end, " \t,;")
    # Query strings and connection strings delimit their own values; anywhere else, take it all.
    before = text[max(0, key_start - 2) : key_start].rstrip()[-1:]
    body = _UNTIL_BLANK[_STOPS.get(before, "")].match(text, rest)
    return start, _trim(text, start, body.end() if body else rest, ",;)]}\\")


def _trim(text: str, start: int, end: int, extra: str) -> int:
    while end > start and text[end - 1] in extra:
        end -= 1
    return end


def _is_literal(value: str, separator: str = "", quoted: bool = False, data: bool = False) -> bool:
    # Nothing expands $NAME inside a JSON string, so there it is the password itself.
    if not value or value.isspace():
        return False
    reference = _STRICT_REFERENCE if data else _REFERENCE
    if value[0] in _OPENS_REFERENCE and reference.fullmatch(value):
        return False
    if quoted:
        return True
    if value.strip().lower() in _NOT_A_VALUE:
        return False
    return not (separator.startswith(" ") and _CODE.fullmatch(value))


def _find_assignments(text: str) -> Iterator[Range]:
    position = 0
    glued = _Glued(text) if "%3d" in fold(text) else None
    for start in _sensitive_keys(text):
        # A key can sit inside the value of another one: "INFO: password = x".
        if start < position or (glued and glued.to_a_key(start, position)):
            continue
        key = _ASSIGNMENT.match(text, start)
        if not key or (key[1] in ("PWD", "OLDPWD") and _is_directory(text, key)):
            continue
        value, position = _assigned_value(text, key)
        if value:
            yield value


def _is_directory(text: str, key: re.Match[str]) -> bool:
    """The shell's PWD is a directory; in a connection string it is a password."""
    start = key.end()
    if text[start : start + 1] in _NOT_A_PATH or not _WORKING_DIRECTORY.match(text, start):
        return False
    return not text[max(0, key.start() - 8) : key.start()].rstrip(" \t").endswith(";")


class _Glued:
    """In "a%3Db" the "3Db" is no key, since the "%3D" went with "a". After "a%3Db%3D" one is."""

    _KEY_BACKWARDS = re.compile(r"\s{0,40}\]?(?:[\"']\\{0,3})?([\w.-]+)")

    def __init__(self, text: str) -> None:
        self._text, self._folded, self._backwards = text, fold(text), text[::-1]
        self._known: dict[int, bool] = {}

    def to_a_key(self, start: int, position: int) -> bool:
        if self._text[start - 1 : start] != "%":
            return False
        chain: list[int] = []
        while start not in self._known:
            chain.append(start)
            before = self._key_before(start)
            if before is None or before < position:
                self._known[start] = False
                break
            start = before
        for later in reversed(chain):
            self._known.setdefault(later, not self._known[start])
            start = later
        return self._known[start]

    def _key_before(self, start: int) -> int | None:
        """The key that takes the "%3D" right before this one, if it is a key itself."""
        if self._text[start - 1 : start] != "%" or not self._folded.startswith("3d", start):
            return None
        size = len(self._text)
        found = self._KEY_BACKWARDS.match(self._backwards, size - start + 1)
        match = _ASSIGNMENT.match(self._text, size - found.end()) if found else None
        return match.start() if match and match.end(3) > start else None


def _assigned_value(text: str, key: re.Match[str]) -> tuple[Range | None, int]:
    start = key.end()
    first = text[start : start + 1]
    if first == "\n" and not _may_be_indented(text, start + 1):
        return None, start
    opening = _OPENING.match(text, start) if first in _OPENS else None
    if opening:
        start, end = _quoted_value(text, opening)
        literal = _is_literal(text[start:end], quoted=True, data=key["quote"] is not None)
        after = _after_quote(text, opening, end)
    else:
        start, after = _unquoted_value(text, key, first)
        literal = _is_literal(text[start:after], key[3])
        end = after
    return (start, end) if literal else None, after


def _find_named(text: str) -> Iterator[Range]:
    position, folded, is_sensitive = 0, fold(text), remembered(is_sensitive_key)
    if "value" not in folded:
        return
    while match := _NAMED.search(folded, position):
        position = match.end()
        name = text[match.start(1) : match.end(1)]
        key = _ASSIGNMENT.match(text, match.start(2)) if is_sensitive(name) else None
        if key:
            value, after = _assigned_value(text, key)
            position = max(after, position)
            if value:
                yield value


def _find_keyed(pattern: re.Pattern[str], text: str) -> Iterator[Range]:
    position, is_sensitive = 0, remembered(is_sensitive_key)
    while match := pattern.search(text, position):
        start = position = match.end()
        if not is_sensitive(match[1]):
            continue
        opening = _OPENING.match(text, start)
        if opening:
            start, end = _quoted_value(text, opening)
            position = max(_after_quote(text, opening, end), position)
        else:
            body = _UNTIL_BLANK[""].match(text, start)
            end = body.end() if body else start
            position = max(end, position)
        if _is_literal(text[start:end], quoted=bool(opening)):
            yield start, end


_USER_START = re.compile(r"-(?:u(?<![\w-]-u)|-user(?<![\w-]--user))[ \t=]{1,4}")
_USER_NAME = re.compile(r"[^\s\"':/]*")


def _find_users(text: str) -> Iterator[Range]:
    position, name_end, useless = 0, 0, -1
    for flag in _USER_START.finditer(text):
        start, end = flag.span()
        if start < position:
            continue
        if text[end : end + 1] not in ('"', "'"):
            # As in "-u=-u=-u=", many flags can share one long name. It is read once.
            if end > name_end and (name := _USER_NAME.match(text, end)):
                name_end = name.end()
            if name_end == useless or not text.startswith(":", name_end):
                continue
        match = _USER_FLAG.match(text, start)
        if match:
            position = match.end()
            yield match.span(match.lastindex or 0)
        else:
            useless = name_end


def _find_flags(text: str) -> Iterator[Range]:
    if "-u" in text:
        yield from _find_users(text)
    if _may_name_a_secret(text):
        yield from _find_keyed(_FLAG, text)
        yield from _find_named(text)


_CLOSING_TAG = re.compile(r"</([\w.:-]{1,100})")


def _find_elements(text: str) -> Iterator[Range]:
    closings: dict[str, list[int]] = {}
    for tag in _CLOSING_TAG.finditer(text):
        closings.setdefault(tag[1], []).append(tag.start())
    # Indexed once: searching again from every element would read the same text many times.
    sections = [m.start() for m in re.finditer(r"<!\[CDATA\[", text)]
    section_ends = [m.start() for m in re.finditer(r"\]\]>", text)]
    position, is_sensitive = 0, remembered(is_sensitive_key)
    while match := _ELEMENT.search(text, position):
        start = position = match.end()
        if not is_sensitive(match[1]):
            continue
        end = _element_end(start, closings.get(match[1], []), sections, section_ends)
        if end == -1:
            body = _UNTIL_BLANK[""].match(text, start)
            end = body.end() if body else start
        position = end
        if _is_literal(text[start:end], quoted=True):
            yield start, end


def _element_end(
    start: int, closings: list[int], sections: list[int], section_ends: list[int]
) -> int:
    closing = _following(closings, start)
    while closing is not None and closing - start <= _WINDOW:
        section = _following(sections, start)
        if section is None or section > closing:
            return closing
        # Markup inside CDATA is data, including something that reads like the closing tag.
        section_end = _following(section_ends, section)
        if section_end is None or section_end - section > _WINDOW:
            return -1
        start = section_end
        closing = _following(closings, start)
    return -1


def _following(offsets: list[int], start: int) -> int | None:
    index = bisect_left(offsets, start)
    return offsets[index] if index < len(offsets) else None


_SQL_PASSWORD = re.compile(r"(?:i(?<!\wi)dentified\s{1,4}by|p(?<!\wp)assword)\s{1,4}(?=')")


def _find_sql_passwords(text: str) -> Iterator[Range]:
    position, folded = 0, fold(text)
    while match := _SQL_PASSWORD.search(folded, position):
        position = match.end()
        opening = _OPENING.match(text, position)
        if not opening:
            continue
        start, end = _quoted_value(text, opening)
        position = max(_after_quote(text, opening, end), position)
        if _is_literal(text[start:end], quoted=True, data=True):
            yield start, end


_AUTHORIZATION = re.compile(r"authorization(?:\\{0,3}[\"'])?[ \t]{0,8}[:=][ \t]{0,8}(?=[^\s])")
# JSON may write "/" as "\/" and any character as \uXXXX.
_JSON_ESCAPE = r"\\{1,3}(?:/|u[0-9A-Fa-f]{4})"
_SINGLE_TOKEN = re.compile(
    r"(?i)(?:basic|bearer|token|apikey|negotiate)[ \t]{1,8}"
    rf"((?:[^\s\"'\\,;]+|{_JSON_ESCAPE})+)"
)
_SWITCH = re.compile(r"(?i)(?:true|false|null|none)(?![^\s,;}\])])")


def _find_authorization(text: str) -> Iterator[Range]:
    position, folded = 0, fold(text)
    while match := _AUTHORIZATION.search(folded, position):
        opening = _OPENING.match(text, match.end())
        start = opening.end() if opening else match.end()
        # Other schemes carry parameters, so the whole header value goes.
        if token := _SINGLE_TOKEN.match(text, start):
            start, end = token.span(1)
        elif opening:
            start, end = _quoted_value(text, opening)
        elif _SWITCH.match(text, start):
            position = match.end()
            continue
        else:
            end = _line_end(text, start)
        position = max(end, match.end())
        if _is_literal(text[start:end], quoted=True):
            yield start, end


_BEARER = re.compile(
    rf"bearer[ \t]{{1,8}}((?:[a-z0-9._~+/-]|{_JSON_ESCAPE}){{6}}"
    rf"(?:[a-z0-9._~+/-]+|{_JSON_ESCAPE})*=*)"
)


def _find_bearer(text: str) -> Iterator[Range]:
    for match in _BEARER.finditer(fold(text)):
        # Shorter all-letter matches are prose, such as "bearer authentication".
        if len(match[1]) >= 20 or any(c.isdigit() for c in match[1]):
            yield match.span(1)


_DATABASES = (
    "amqp", "amqps", "mssql", "mysql", "redis", "rediss", "mariadb", "mongodb", "postgres",
    "sqlserver", "clickhouse", "postgresql", "cockroachdb",
)  # fmt: skip


def _after_database(mark: str) -> str:
    """The mark, right after the name of a database. Names of one size share a lookbehind."""
    sizes = sorted({len(name) for name in _DATABASES})
    groups = ("|".join(n for n in _DATABASES if len(n) == size) for size in sizes)
    return mark + "(?:" + "|".join(f"(?<=(?:{names}){mark})" for names in groups) + ")"


_DATABASE_MARKS = (
    re.compile(_after_database("://")),
    re.compile(_after_database(r"\+") + r"[a-z0-9_]{1,20}(?:\+[a-z0-9_]{1,20})?://"),
)
_DATABASE = re.compile(rf"(?:jdbc:)?(?:{'|'.join(_DATABASES)})\Z")
_MAX_DATABASE = 16
_DATABASE_REST = re.compile(r"(?:[^\s/\"<>@]*@)?(?:[^\s\"'`<>\\]+|\\(?![\"'nrtNRT]))+")


def _find_database_urls(text: str) -> Iterator[Range]:
    folded, position = fold(text), 0
    marks = sorted(match.span() for mark in _DATABASE_MARKS for match in mark.finditer(folded))
    for name_end, start in marks:
        name = _DATABASE.search(folded, max(position, name_end - _MAX_DATABASE), name_end)
        rest = _DATABASE_REST.match(text, start) if name else None
        if name and rest:
            position = rest.end()
            yield name.start(), _trim(text, name.start(), position, ".,;:)]}")


# "node:2001:db8::1" is a label and an address; "a:2001:db8::1" could be one address.
_LABEL = r"(?<=[G-Zg-z]:)|(?<=[G-Zg-z][A-Fa-f]:)|(?<=[G-Zg-z][A-Fa-f]{2}:)"
_IPV6_START = re.compile(
    rf"(?=[0-9A-Fa-f]{{0,4}}:)(?:(?<![\w:.])|{_ESCAPED}|{_LABEL})[0-9A-Fa-f:]{{2}}"
)
_IPV6 = re.compile(
    r"[0-9A-Fa-f:]{2,45}(?:(?<=:)[0-9]{1,3}(?:\.[0-9]{1,3}){3}|(?<=[0-9])(?:\.[0-9]{1,3}){3})?"
)
_UNIQUE_LOCAL = re.compile(r"(?i)f[cd][0-9a-f]{2}::")
# An address needs a second colon close to its first one, and more than the "::" of "std::sort".
_COLONS = re.compile(r":(?!(?<![0-9A-Fa-f]:):(?![0-9A-Fa-f:]))[0-9A-Fa-f]{0,4}(:)[0-9A-Fa-f:]*")


def _find_ipv6(text: str) -> Iterator[Range]:
    known: dict[str, tuple[int, bool]] = {}
    position = 0
    for colons in _COLONS.finditer(text):
        match = _ipv6_around(text, position, colons.start(), colons.end(1) + 1)
        position = max(colons.end(), match.end() if match else 0)
        if not match:
            continue
        start = match.start()
        verdict = known.get(match[0])
        if verdict is None:
            if len(known) >= _MAX_KNOWN:
                known.clear()
            verdict = known[match[0]] = _judge_ipv6(match[0])
        size, plausible = verdict
        # "ab::cd" is more likely C++ scope syntax than an address, unless a URL brackets it.
        if size and (
            plausible
            or (text.startswith("]", start + size) and text[max(0, start - 3) : start] == "//[")
        ):
            yield start, start + size


def _ipv6_around(text: str, position: int, colon: int, limit: int) -> re.Match[str] | None:
    # The first group goes before that colon, and a label such as "node:" ends with it.
    position = max(position, colon - 4)
    while (first := _IPV6_START.search(text, position, limit)) and first.start() <= colon + 1:
        match = _IPV6.match(text, first.start())
        if match and match.end() > colon:
            return match
        position = match.end() if match else first.start() + 1  # that was "1:", right before "1::"
    return None


def _judge_ipv6(raw: str) -> tuple[int, bool]:
    """How much of it is an address, if any is, and whether it looks like one on its own."""
    if raw.endswith(":") and not raw.endswith("::"):
        raw = raw[:-1]
    if raw.count(":") < 2 or raw == "::1" or not validators.is_public_or_private_ip(raw):
        return 0, False
    return len(raw), (
        raw.count(":") > 2
        or len(raw) >= 10
        or any(c.isdigit() for c in raw)
        or _UNIQUE_LOCAL.match(raw) is not None
    )


_OCTET = r"(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])"
# Everything outside ASCII except spaces and quotes: \w alone would split combining marks and
# undecodable bytes, which arrive as lone surrogates.
_LOCAL = r"[^\s\x00-\x20\"&-),/:-@\[-\]`{-}\x7f\u00ab\u00bb\u2018-\u201f]"

_EMAIL_DOMAIN = r"(?:@|%40)(?:[\w-]{1,63}\.){1,10}(?:xn--[A-Za-z0-9-]{2,59}|[A-Za-z]{2,63})"
_EMAIL = re.compile(rf"(?<!{_LOCAL}){_LOCAL}+(?:'{_LOCAL}+)?{_EMAIL_DOMAIN}")
_EMAIL_HOST = re.compile(_EMAIL_DOMAIN)
_EMAIL_USER_BACKWARDS = re.compile(rf"{_LOCAL}+(?:'{_LOCAL}+)?")


def _find_emails(text: str) -> Iterator[Range]:
    backwards, size, position, after = "", len(text), 0, 0
    while host := _EMAIL_HOST.search(text, after):
        backwards = backwards or text[::-1]
        after = host.start() + 1
        user = _EMAIL_USER_BACKWARDS.match(backwards, size - host.start(), size - position)
        if not user:
            continue
        match = _EMAIL.search(text, size - user.end())
        if not match:
            return
        position = after = match.end()
        if not _REFERENCE.fullmatch(match[0]):
            yield match.span()


_DIGITS_CPF = re.compile(r"[0-9]{9,}")
_BARE_CPF = re.compile(
    rf"(?:{_LEFT}|(?<=[Cc][Pp][Ff]))(?<![0-9]\.)[0-9]{{9}}-?[0-9]{{2}}(?![0-9A-Za-z])"
)


def _find_bare_cpfs(text: str) -> Iterator[Range]:
    check = remembered(validators.is_cpf)
    for run in _DIGITS_CPF.finditer(text):
        first, end = run.span()
        # It takes the last eleven digits, or the last nine and two more after a hyphen.
        for start in (end - 11, end - 9 if text.startswith("-", end) else -1):
            match = _BARE_CPF.match(text, start) if start >= first else None
            if match and check(match[0]):
                yield match.span()


_CAPITALS_CNPJ = re.compile(r"[0-9A-Z]{14,}")
_BARE_CNPJ = re.compile(
    rf"(?:{_LEFT}|(?<=[Cc][Nn][Pp][Jj]))(?<![0-9]\.)[0-9A-Z]{{12}}[0-9]{{2}}(?![0-9A-Za-z])"
)


def _find_bare_cnpjs(text: str) -> Iterator[Range]:
    check = remembered(validators.is_bare_cnpj)
    for run in _CAPITALS_CNPJ.finditer(text):
        match = _BARE_CNPJ.match(text, run.end() - 14)
        if match and check(match[0]):
            yield match.span()


_CNPJ = re.compile(
    r"/(?<=(?<![0-9A-Za-z])[0-9A-Za-z]{2}\.[0-9A-Za-z]{3}\.[0-9A-Za-z]{3}/)"
    r"[0-9A-Za-z]{4}-[0-9]{2}(?![0-9])"
)


def _find_cnpjs(text: str) -> Iterator[Range]:
    check = remembered(validators.is_cnpj)
    for match in _CNPJ.finditer(text):
        start, end = match.start() - 10, match.end()
        if check(text[start:end]):
            yield start, end


_DIGITS_CARD = re.compile(r"[0-9]{13,}")
_BARE_CARD = re.compile(rf"{_LEFT}(?<![0-9]\.)[0-9]{{13,19}}(?![0-9A-Za-z])")


def _find_bare_cards(text: str) -> Iterator[Range]:
    check = remembered(validators.is_card)
    for run in _DIGITS_CARD.finditer(text):
        for start in _after_escape(text, run.start()):
            match = _BARE_CARD.match(text, start)
            if match and check(match[0]):
                yield match.span()


_IBAN_START = re.compile(r"[A-Z](?=[A-Z][0-9]{2}[ \u00a0]?[0-9A-Z])" + _free("[A-Z]"))


def _find_ibans(text: str) -> Iterator[Range]:
    check, position = remembered(validators.is_iban), 0
    for first in _IBAN_START.finditer(text):
        start = first.start()
        size = validators.IBAN_LENGTHS.get(text[start : start + 2])
        if not size or start < position:
            continue
        if text[start + 4] in " \u00a0":
            size += (size - 1) // 4
        end = start + size
        if not text[end : end + 1].isalnum() and check(text[start:end]):
            position = end
            yield start, end


_IPV4_START = re.compile(
    r"[0-9](?=[0-9]{0,2}(?:\.[0-9]{1,3}){3}(?![0-9]|\.[0-9]))" + _free("[0-9]", "0-9A-Za-z.")
)
_IPV4 = re.compile(rf"(?:{_OCTET}\.){{3}}{_OCTET}(?![0-9])")


def _find_ipv4(text: str) -> Iterator[Range]:
    for first in _IPV4_START.finditer(text):
        match = _IPV4.match(text, first.start())
        if match and validators.is_public_or_private_ipv4(match[0]):
            yield match.span()


_JWT_START = re.compile(_opening("eyJ", "A-Za-z0-9_-"))
_JWT_PART = re.compile(r"[\w-]*")
_JWT_REST = re.compile(r"\.[\w-]{2,}(?:\.[\w-]*){0,3}")


def _find_jwts(text: str) -> Iterator[Range]:
    position = part = 0
    for first in _JWT_START.finditer(text):
        start, end = first.span()
        if start < position:
            continue
        # Many starts can share one long part. Its end is looked up once, not from each of them.
        if end > part and (word := _JWT_PART.match(text, end)):
            part = word.end()
        rest = _JWT_REST.match(text, part) if part - end >= 8 else None
        if rest:
            position = rest.end()
            yield start, position


_API_KEYS = tuple(
    (clues, re.compile(pattern))
    for clues, pattern in (
        (
            ("sk-",),
            _opening("sk-") + r"(?:(?:ant|proj|svcacct|admin|or)-[\w-]{20,}|[A-Za-z0-9]{20,})",
        ),
        (("k_live_", "k_test_"), _opening("[srp]k_(?:live|test)_") + r"[A-Za-z0-9]{16,}"),
        (("AIza",), _opening("AIza") + r"[\w-]{35,}"),
        (("xox",), _opening("xox[abeoprs]-") + r"[A-Za-z0-9-]{10,}"),
        (("glpat-",), _opening("glpat-") + r"[\w.-]{20,}"),
        (("npm_",), _opening("npm_") + r"[A-Za-z0-9]{36,}"),
        (("pypi-",), _opening("pypi-") + r"[\w-]{40,}"),
        (("hf_",), _opening("hf_") + r"[A-Za-z0-9]{30,}"),
        (("SG.",), _opening(r"SG\.") + r"[\w-]{16,}\.[\w-]{16,}"),
    )
)


def _find_api_keys(text: str) -> Iterator[Range]:
    """As one pattern for every kind of key would: the leftmost first, and never two at once."""
    found = [
        (match, pattern)
        for clues, pattern in _API_KEYS
        if any(clue in text for clue in clues) and (match := pattern.search(text))
    ]
    while found:
        start, end = min(match.span() for match, _ in found)
        yield start, end
        later = ((m if m.start() >= end else p.search(text, end), p) for m, p in found)
        found = [(match, pattern) for match, pattern in later if match]


_USER_INFO = re.compile(r"://([^\s/?#\"<>@:]*:[^\s/?#\"<>]+@[^\s/?#\"'<>]+)")
_SCHEME = re.compile(r"(?<![a-z0-9+.-])[a-z][a-z0-9+.-]{1,30}\Z")


def _find_url_credentials(text: str) -> Iterator[Range]:
    position = after = 0
    while match := _USER_INFO.search(text, after):
        end = match.start()
        after = end + 1
        if _SCHEME.search(fold(text), max(position, end - 31), end):
            position = after = match.end()
            if not _REFERENCE.fullmatch(match[1]):
                yield match.span(1)


_CARD_GROUPS = re.compile(r"[0-9]{4}[ .\u00a0-][0-9]{4}").search

# Order breaks ties: when two findings cover the same span, the first label wins.
BUILTIN: tuple[Detector, ...] = (
    Detector("PRIVATE_KEY", _find_private_keys),
    Detector("DB_URL", when(_has("://"), _find_database_urls)),
    Detector("JWT", _find_jwts),
    Detector(
        "AWS_KEY",
        _regex(_opening("A(?:KIA|SIA|BIA|CCA)") + r"[A-Z2-7]{16}(?![A-Za-z0-9])"),
    ),
    Detector("GITHUB_TOKEN", _regex(_opening("gh[pousr]_") + r"[A-Za-z0-9]{20,}")),
    Detector(
        "GITHUB_TOKEN",
        _regex(
            rf"(?:{_opening('github_pat_')}|{_opening('ghs_')})"
            r"[A-Za-z0-9_]{20,}(?:\.[\w-]{10,}){0,2}"
        ),
    ),
    Detector("API_KEY", _find_api_keys),
    Detector("AUTH_TOKEN", _find_authorization),
    Detector("AUTH_TOKEN", _find_bearer),
    Detector(
        "CPF",
        _digits(r"[0-9]{2}([. ])[0-9]{3}\2[0-9]{3}[-/. ][0-9]{2}", validators.is_cpf),
    ),
    Detector("CPF", _find_bare_cpfs),
    Detector("CNPJ", _find_cnpjs),
    Detector("CNPJ", _find_bare_cnpjs),
    Detector("CREDIT_CARD", _find_bare_cards),
    *(
        Detector("CREDIT_CARD", when(_CARD_GROUPS, _digits(rest, validators.is_card)))
        for rest in (
            r"[0-9]{3}(?:[ .\u00a0-][0-9]{4}){3}",
            r"[0-9]{3}(?:[ .\u00a0-][0-9]{4}){2,3}[ .\u00a0-][0-9]{1,3}",
            r"[0-9]{3}[ .\u00a0-][0-9]{6}[ .\u00a0-][0-9]{4,5}",
        )
    ),
    Detector("IBAN", _find_ibans),
    Detector("EMAIL", when(_has("@", "%40"), _find_emails)),
    Detector("IP", _find_ipv4),
    Detector("IP", _find_ipv6),
    Detector("URL_CREDENTIAL", when(_has("://"), _find_url_credentials)),
    Detector("SECRET", when(_has("'"), _find_sql_passwords)),
    Detector("SECRET", when(_may_name_a_secret, _find_assignments)),
    Detector("SECRET", _find_flags),
    Detector("SECRET", when(_may_name_a_secret, _find_elements)),
)

LABELS: tuple[str, ...] = tuple(dict.fromkeys(d.label for d in BUILTIN))
