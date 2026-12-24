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


# In JSON or URL-encoded logs the character before a token is often the tail of \n or %3D.
_ESCAPED = r"(?<=\\[nrt])|(?<=%[0-9A-Fa-f]{2})"
_LEFT = rf"(?:(?<![A-Za-z0-9])|{_ESCAPED})"
_LEFT_STRICT = rf"(?:(?<![A-Za-z0-9_-])|{_ESCAPED})"

_TEMPLATE = r"\$\{\w+\}|\$?\{\{[^{}]*\}\}|\[[A-Z][A-Z0-9_]*_[0-9]+\]|[*•]+"
_STRICT_REFERENCE = re.compile(_TEMPLATE)
_REFERENCE = re.compile(rf"{_TEMPLATE}|\$[A-Z_][A-Z0-9_]*|%[A-Z_][A-Z0-9_]*%|<[A-Za-z _-]+>")


def _regex(pattern: str, group: int = 0) -> Finder:
    compiled = re.compile(pattern)

    def find(text: str) -> Iterator[Range]:
        for match in compiled.finditer(text):
            if not _REFERENCE.fullmatch(match[group]):
                yield match.span(group)

    return find


def _validated(pattern: str, accept: Callable[[str], bool]) -> Finder:
    # The lookahead tries every offset, so a rejected candidate cannot hide a real one inside it.
    compiled = re.compile(f"(?=({pattern}))")

    def find(text: str) -> Iterator[Range]:
        for match in compiled.finditer(text):
            if accept(match[1]):
                yield match.span(1)

    return find


_PEM_BEGIN = re.compile(r"-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----")
_PEM_END = re.compile(r"-----END [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----")
_PEM_BODY = re.compile(
    r"(?:(?:\s|\\[nrt])*(?:(?:Proc-Type|DEK-Info|Version|Comment):[^\r\n]*|[A-Za-z0-9+/=]{16,}))*"
    r"(?:(?:\s|\\[nrt])*[A-Za-z0-9+/=]{1,15}(?=[ \t]*(?:[\r\n\"']|\\[nr]|\.\.|[\u2026\[(<]|$)))?"
)
_WINDOW = 65_536


def _find_private_keys(text: str) -> Iterator[Range]:
    ends = [m.end() for m in _PEM_END.finditer(text)]
    position = 0
    while begin := _PEM_BEGIN.search(text, position):
        index = bisect_left(ends, begin.end())
        if index < len(ends) and ends[index] - begin.start() <= _WINDOW:
            position = ends[index]
        else:
            # Truncated key: hide the header and whatever body made it into the log.
            body = _PEM_BODY.match(text, begin.end())
            position = body.end() if body else begin.end()
        yield begin.start(), position


_SENSITIVE_HINT = re.compile(r"(?i)pass|pwd|senha|secret|token|key|credential")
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


_ASSIGNMENT = re.compile(
    r"(?<![\w.-])([\w.-]+)(?P<quote>\\{0,3}[\"'])?\]?"
    # A quoted key may be JSON, which allows line breaks anywhere around the colon.
    r"((?(quote)\s{0,40}|[ \t]{0,8})(?:=>|:=|={1,3}|:|%3[Dd])"
    r"(?(quote)(?:\s{0,40}(?=[\"'\[{0-9]|-[0-9]|(?:true|false|null)\b)|[ \t]{0,8})"
    r"|[ \t]{0,8}(?:\r?\n[ \t]{0,40}(?=[\"']))?))"
    r"(?:(?<=[: ])[A-Za-z_][\w.\[\]|]{0,40}[ \t]{1,4}=[ \t]{1,4})?"
)
_FLAG = re.compile(r"(?<![\w-])--([\w-]{1,100})[ \t]{1,4}(?=[^\s-])")
_ELEMENT = re.compile(r"<([\w.:-]{1,100})(?:\s[^<>]{0,200})?>")
# {"name": "DB_PASSWORD", "value": "x"}, as in Kubernetes manifests and .NET settings
_NAMED = re.compile(
    r"(?i)\b(?:name|key)(?:\\{0,3}[\"'])?\s{0,4}[:=]\s{0,4}(?:\\{0,3}[\"'])?([\w.-]{1,100})"
    r"(?:\\{0,3}[\"'])?[\s,]{1,40}(?:\\{0,3}[\"'])?(?=(value)(?:\\{0,3}[\"'])?\s{0,4}[:=])"
)
_USER_FLAG = re.compile(
    r"(?<![\w-])(?:-u|--user)[ \t=]{1,4}(?:\"([^\":\r\n]*:[^\"\r\n]+)\"|'([^':\r\n]*:[^'\r\n]+)'"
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
_WORKING_DIRECTORY = re.compile(r"[\"']?(?:[/~]|[A-Za-z]:[\\/])")
_OPENING = re.compile(r"[bBrRuUfF]{0,2}(\"\"\"|'''|\\{0,3}[\"'`])")
_LINE_PREFIX = re.compile(r"([ \t]*(?:-[ \t]+)?)(?:(?:export|set|ENV)[ \t]+)?[\"']?")
_JSON_SCALAR = re.compile(r"(?i)(?:null|none|true|false|-?[0-9][0-9.e+-]*)[ \t]*[,}\]]")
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


def _container_end(text: str, start: int) -> tuple[int, bool]:
    """Return where a [...] or {...} value stops, and whether it was closed."""
    window = min(len(text), start + _WINDOW)
    line_end = text.find("\n", start, window)
    line_end = window if line_end == -1 else line_end
    spans_lines = text[max(start, line_end - 8) : line_end].rstrip().endswith(("[", "{", ","))
    spans_lines |= text[line_end : line_end + 64].lstrip().startswith((",", "]", "}"))
    limit = window if spans_lines else line_end
    depth = 0
    for token in _STRUCTURE.finditer(text, start, limit):
        depth += {"[": 1, "{": 1, "]": -1, "}": -1}.get(token[0], 0)
        if depth == 0:
            return token.end(), True
    return limit, False


def _line_end(text: str, start: int) -> int:
    end = text.find("\n", start)
    end = len(text) if end == -1 else end
    return end - 1 if end > start and text[end - 1] == "\r" else end


_UNTIL_BLANK = {
    "": re.compile(r"[^\s\"'`<>]*"),
    "&": re.compile(r"[^\s\"'`<>&]*"),
    ";": re.compile(r"[^\s\"'`<>;]*"),
}
# After a quote, " #" may be inside a string.
_COMMENT = re.compile(r"[^\"'`\n]*?[ \t](?=#)")


def _indented_block(text: str, parent: int, start: int) -> Range:
    """Take the lines from start that are indented deeper than the parent key's column."""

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


def _unquoted_value(text: str, key: re.Match[str]) -> Range:
    key_start, start = key.start(), key.end()
    rest = start  # a value that only starts like a container continues after its bracket
    line_start = text.rfind("\n", max(0, key_start - 64), key_start) + 1
    prefix = _LINE_PREFIX.match(text, line_start) if line_start or key_start <= 64 else None
    leads_line = prefix is not None and prefix.end() == key_start
    column = prefix.end(1) - line_start if prefix else 0
    if text.startswith(("[", "{"), start) and not _REFERENCE.match(text, start):
        rest, closed = _container_end(text, start)
        if not closed:
            below = text.find("\n", rest) + 1 or len(text)
            block = _indented_block(text, column, below) if leads_line else (rest, rest)
            return start, max(rest, block[1]) if block[1] > block[0] else rest
        ending = _ENDS_LINE if leads_line else _ENDS_BARE_VALUE
        if (_ENDS_VALUE if key["quote"] else ending).match(text, rest):
            return start + 1, rest - 1
    if leads_line and not _JSON_SCALAR.match(text, start):
        if block := _BLOCK_SCALAR.match(text, start):
            return _indented_block(text, column, block.end())
        end = _line_end(text, rest)
        following = text.find("\n", rest) + 1 or len(text)
        if comment := _COMMENT.match(text, rest, end):
            return start, _trim(text, start, comment.end(), " \t,;")
        if key[3].rstrip(" \t").endswith(":"):
            # The value, or the rest of it, can sit on the indented lines below.
            block_start, block_end = _indented_block(text, column, following)
            if block_end > block_start:
                return (block_start if end == start else start), block_end
        return start, _trim(text, start, end, " \t,;")
    # Query strings and connection strings delimit their own values; anywhere else, take it all.
    before = text[max(0, key_start - 2) : key_start].rstrip()[-1:]
    stop = {"&": "&", "?": "&", ";": ";"}.get(before, "")
    body = _UNTIL_BLANK[stop].match(text, rest)
    return start, _trim(text, start, body.end() if body else rest, ",;)]}\\")


def _trim(text: str, start: int, end: int, extra: str) -> int:
    while end > start and text[end - 1] in extra:
        end -= 1
    return end


def _is_literal(value: str, separator: str = "", quoted: bool = False, data: bool = False) -> bool:
    # Nothing expands $NAME inside a JSON string, so there it is the password itself.
    if not value.strip() or (_STRICT_REFERENCE if data else _REFERENCE).fullmatch(value):
        return False
    if quoted:
        return True
    if value.strip().lower() in _NOT_A_VALUE:
        return False
    return not (separator.startswith(" ") and _CODE.fullmatch(value))


def _find_assignments(text: str) -> Iterator[Range]:
    position = 0
    while match := _ASSIGNMENT.search(text, position):
        # Resume at the value, which can hold a key of its own: "INFO: password = x".
        position = match.end(3)
        key = match[1]
        # "\npassword" inside an escaped string reads as the key "npassword".
        escaped = key[0] in "nrt" and text[match.start() - 1 : match.start()] == "\\"
        if not is_sensitive_key(key) and not (escaped and is_sensitive_key(key[1:])):
            continue
        # The shell's PWD is a directory; in a connection string it is a password.
        if (
            key in {"PWD", "OLDPWD"}
            and not text[max(0, match.start() - 8) : match.start()].rstrip(" \t").endswith(";")
            and _WORKING_DIRECTORY.match(text, match.end())
        ):
            continue
        value, after = _assigned_value(text, match)
        position = max(after, position)
        if value:
            yield value


def _assigned_value(text: str, key: re.Match[str]) -> tuple[Range | None, int]:
    opening = _OPENING.match(text, key.end())
    if opening:
        start, end = _quoted_value(text, opening)
        after = _after_quote(text, opening, end)
    else:
        start, end = _unquoted_value(text, key)
        after = end
    quoted = opening is not None
    literal = _is_literal(text[start:end], key[3], quoted, quoted and key["quote"] is not None)
    return (start, end) if literal else None, after


def _find_named(text: str) -> Iterator[Range]:
    position = 0
    while match := _NAMED.search(text, position):
        position = match.end()
        key = _ASSIGNMENT.match(text, match.start(2)) if is_sensitive_key(match[1]) else None
        if key:
            value, after = _assigned_value(text, key)
            position = max(after, position)
            if value:
                yield value


def _find_keyed(pattern: re.Pattern[str], text: str) -> Iterator[Range]:
    position = 0
    while match := pattern.search(text, position):
        start = position = match.end()
        if not is_sensitive_key(match[1]):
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


def _find_flags(text: str) -> Iterator[Range]:
    yield from (match.span(match.lastindex or 0) for match in _USER_FLAG.finditer(text))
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
    position = 0
    while match := _ELEMENT.search(text, position):
        start = position = match.end()
        if not is_sensitive_key(match[1]):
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


_SQL_PASSWORD = re.compile(r"(?i)\b(?:identified\s{1,4}by|password)\s{1,4}(?=')")


def _find_sql_passwords(text: str) -> Iterator[Range]:
    position = 0
    while match := _SQL_PASSWORD.search(text, position):
        position = match.end()
        opening = _OPENING.match(text, position)
        if not opening:
            continue
        start, end = _quoted_value(text, opening)
        position = max(_after_quote(text, opening, end), position)
        if _is_literal(text[start:end], quoted=True, data=True):
            yield start, end


_AUTHORIZATION = re.compile(r"(?i)authorization(?:\\{0,3}[\"'])?[ \t]{0,8}[:=][ \t]{0,8}(?=[^\s])")
# JSON may write "/" as "\/" and any character as \uXXXX.
_JSON_ESCAPE = r"\\{1,3}(?:/|u[0-9A-Fa-f]{4})"
_SINGLE_TOKEN = re.compile(
    r"(?i)(?:basic|bearer|token|apikey|negotiate)[ \t]{1,8}"
    rf"((?:[^\s\"'\\,;]|{_JSON_ESCAPE})+)"
)
_SWITCH = re.compile(r"(?i)(?:true|false|null|none)(?![^\s,;}\])])")


def _find_authorization(text: str) -> Iterator[Range]:
    position = 0
    while match := _AUTHORIZATION.search(text, position):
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


_BEARER = re.compile(rf"(?i)bearer[ \t]{{1,8}}((?:[A-Za-z0-9._~+/-]|{_JSON_ESCAPE}){{6,}}=*)")


def _find_bearer(text: str) -> Iterator[Range]:
    for match in _BEARER.finditer(text):
        # Shorter all-letter matches are prose, such as "bearer authentication".
        if len(match[1]) >= 20 or any(c.isdigit() for c in match[1]):
            yield match.span(1)


_DATABASE = re.compile(
    r"(?i)(?:jdbc:)?(?:postgres(?:ql)?|mysql|mariadb|mongodb|rediss?|amqps?|mssql|sqlserver"
    r"|cockroachdb|clickhouse)(?:\+[a-z0-9_]{1,20}){0,2}://(?:[^\s/\"<>@]*@)?(?:[^\s\"'`<>\\]|\\(?![\"'nrt]))+"
)


def _find_database_urls(text: str) -> Iterator[Range]:
    for match in _DATABASE.finditer(text):
        yield match.start(), _trim(text, match.start(), match.end(), ".,;:)]}")


# "node:2001:db8::1" is a label and an address; "a:2001:db8::1" could be one address.
_LABEL = r"(?<=[G-Zg-z]:)|(?<=[G-Zg-z][A-Fa-f]:)|(?<=[G-Zg-z][A-Fa-f]{2}:)"
_IPV6 = re.compile(
    rf"(?:(?<![\w:.])|{_ESCAPED}|{_LABEL})(?=[0-9A-Fa-f]{{0,4}}:)"
    r"[0-9A-Fa-f:]{2,45}(?:(?<=:)[0-9]{1,3}(?:\.[0-9]{1,3}){3}|(?<=[0-9])(?:\.[0-9]{1,3}){3})?"
)
_UNIQUE_LOCAL = re.compile(r"(?i)f[cd][0-9a-f]{2}::")


def _find_ipv6(text: str) -> Iterator[Range]:
    accepted = {"::1": False}
    for match in _IPV6.finditer(text):
        start, end = match.span()
        raw = match[0]
        if raw.endswith(":") and not raw.endswith("::"):
            raw, end = raw[:-1], end - 1
        colons = raw.count(":")
        if colons < 2:
            continue
        # "ab::cd" is more likely C++ scope syntax than an address, unless a URL brackets it.
        bracketed = text.startswith("]", end) and text[max(0, start - 3) : start] == "//["
        plausible = bracketed or colons > 2 or any(c.isdigit() for c in raw)
        plausible = plausible or len(raw) >= 10 or _UNIQUE_LOCAL.match(raw)
        if not plausible:
            continue
        if raw not in accepted:
            accepted[raw] = validators.is_public_or_private_ip(raw)
        if accepted[raw]:
            yield start, end


_OCTET = r"(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])"
# Everything outside ASCII except spaces and quotes: \w alone would split combining marks and
# undecodable bytes, which arrive as lone surrogates.
_LOCAL = r"[^\s\x00-\x20\"&-),/:-@\[-\]`{-}\x7f\u00ab\u00bb\u2018-\u201f]"

# Order breaks ties: when two findings cover the same span, the first label wins.
BUILTIN: tuple[Detector, ...] = (
    Detector("PRIVATE_KEY", _find_private_keys),
    Detector("DB_URL", _find_database_urls),
    Detector("JWT", _regex(_LEFT_STRICT + r"eyJ[\w-]{8,}\.[\w-]{2,}(?:\.[\w-]*){0,3}")),
    Detector(
        "AWS_KEY",
        _regex(_LEFT + r"(?:AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16}(?![A-Za-z0-9])"),
    ),
    Detector("GITHUB_TOKEN", _regex(_LEFT + r"gh[pousr]_[A-Za-z0-9]{20,}")),
    Detector(
        "GITHUB_TOKEN",
        _regex(_LEFT + r"(?:github_pat|ghs)_[A-Za-z0-9_]{20,}(?:\.[\w-]{10,}){0,2}"),
    ),
    Detector(
        "API_KEY",
        _regex(
            _LEFT + r"(?:sk-(?:ant|proj|svcacct|admin|or)-[\w-]{20,}|sk-[A-Za-z0-9]{20,}"
            r"|[srp]k_(?:live|test)_[A-Za-z0-9]{16,}|AIza[\w-]{35,}|xox[abeoprs]-[A-Za-z0-9-]{10,}"
            r"|glpat-[\w.-]{20,}|npm_[A-Za-z0-9]{36,}|pypi-[\w-]{40,}|hf_[A-Za-z0-9]{30,}"
            r"|SG\.[\w-]{16,}\.[\w-]{16,})"
        ),
    ),
    Detector("AUTH_TOKEN", _find_authorization),
    Detector("AUTH_TOKEN", _find_bearer),
    Detector(
        "CPF",
        _validated(
            r"(?<![0-9])[0-9]{3}([. ])[0-9]{3}\2[0-9]{3}[-/. ][0-9]{2}(?![0-9])"
            rf"|(?:{_LEFT}|(?<=[Cc][Pp][Ff]))(?<![0-9]\.)[0-9]{{9}}-?[0-9]{{2}}(?![0-9A-Za-z])",
            validators.is_cpf,
        ),
    ),
    Detector(
        "CNPJ",
        _validated(
            r"(?<![0-9A-Za-z])[0-9A-Za-z]{2}\.[0-9A-Za-z]{3}\.[0-9A-Za-z]{3}/[0-9A-Za-z]{4}"
            r"-[0-9]{2}(?![0-9])",
            validators.is_cnpj,
        ),
    ),
    Detector(
        "CNPJ",
        _validated(
            rf"(?:{_LEFT}|(?<=[Cc][Nn][Pp][Jj]))(?<![0-9]\.)[0-9A-Z]{{12}}[0-9]{{2}}(?![0-9A-Za-z])",
            validators.is_bare_cnpj,
        ),
    ),
    Detector(
        "CREDIT_CARD",
        _validated(rf"{_LEFT}(?<![0-9]\.)[0-9]{{13,19}}(?![0-9A-Za-z])", validators.is_card),
    ),
    *(
        Detector(
            "CREDIT_CARD",
            _validated(rf"(?<![0-9]){shape}(?![0-9])", validators.is_card),
        )
        for shape in (
            r"[0-9]{4}(?:[ .\u00a0-][0-9]{4}){3}",
            r"[0-9]{4}(?:[ .\u00a0-][0-9]{4}){2,3}[ .\u00a0-][0-9]{1,3}",
            r"[0-9]{4}[ .\u00a0-][0-9]{6}[ .\u00a0-][0-9]{4,5}",
        )
    ),
    Detector(
        "EMAIL",
        _regex(
            rf"(?<!{_LOCAL}){_LOCAL}+(?:'{_LOCAL}+)?(?:@|%40)"
            r"(?:[\w-]{1,63}\.){1,10}(?:xn--[A-Za-z0-9-]{2,59}|[A-Za-z]{2,63})"
        ),
    ),
    Detector(
        "IP",
        _validated(
            rf"(?:(?<![0-9A-Za-z.])|{_ESCAPED})(?:{_OCTET}\.){{3}}{_OCTET}(?![0-9])(?!\.[0-9])",
            validators.is_public_or_private_ip,
        ),
    ),
    Detector("IP", _find_ipv6),
    Detector(
        "URL_CREDENTIAL",
        _regex(
            r"(?i)(?<![a-z0-9+.-])[a-z][a-z0-9+.-]{1,30}://"
            r"([^\s/?#\"<>@:]*:[^\s/?#\"<>]+@[^\s/?#\"'<>]+)",
            1,
        ),
    ),
    Detector("SECRET", _find_sql_passwords),
    Detector("SECRET", _find_assignments),
    Detector("SECRET", _find_flags),
    Detector("SECRET", _find_elements),
)

LABELS: tuple[str, ...] = tuple(dict.fromkeys(d.label for d in BUILTIN))
