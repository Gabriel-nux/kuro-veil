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

_REFERENCE = re.compile(
    r"\$\{\w+\}|\$[A-Z_][A-Z0-9_]*|%[A-Z_][A-Z0-9_]*%|\{\{[^{}]*\}\}|<[A-Za-z _-]+>"
    r"|\[[A-Z][A-Z0-9_]*_[0-9]+\]|[*•]+"
)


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
)
_PEM_LIMIT = 65_536


def _find_private_keys(text: str) -> Iterator[Range]:
    ends = [m.end() for m in _PEM_END.finditer(text)]
    position = 0
    while begin := _PEM_BEGIN.search(text, position):
        index = bisect_left(ends, begin.end())
        if index < len(ends) and ends[index] - begin.start() <= _PEM_LIMIT:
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
    "secret", "token", "apikey", "credential", "credentials",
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
    if not _SENSITIVE_HINT.search(key) or key in {"PWD", "OLDPWD"}:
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
    return any(q in _KEY_QUALIFIERS and k == "key" for q, k in pairwise(words))


_ASSIGNMENT = re.compile(
    r"(?<![\w.-])([\w.-]{1,100})(?:\\{0,3}[\"'])?\]?"
    r"([ \t]{0,8}(?:=>|:=|={1,3}|:|%3[Dd])[ \t]{0,8})"
    r"(?:(?<=[: ])[A-Za-z_][\w.\[\]|]{0,40}[ \t]{1,4}=[ \t]{1,4})?"
)
_FLAG = re.compile(r"(?<![\w-])--([\w-]{1,100})[ \t]{1,4}(?=[^\s-])")
_ELEMENT = re.compile(r"<([\w.:-]{1,100})(?:\s[^<>]{0,200})?>(?=[^<>\s])")
_OPENING = re.compile(r"[bBrRuUfF]{0,2}(\"\"\"|'''|\\{0,3}[\"'`])")
_LINE_PREFIX = re.compile(r"[ \t]*(?:-[ \t]+)?(?:(?:export|set|ENV)[ \t]+)?")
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
        body = re.compile(rf"(?:[^{delimiter}\\\r\n]|\\.)*").match(text, start)
        return start, body.end() if body else start
    end = text.find(delimiter, start)
    return start, end if end != -1 else _line_end(text, start)


def _line_end(text: str, start: int) -> int:
    end = text.find("\n", start)
    end = len(text) if end == -1 else end
    return end - 1 if end > start and text[end - 1] == "\r" else end


_UNTIL_BLANK = {
    "": re.compile(r"[^\s\"'`<>]*"),
    "&": re.compile(r"[^\s\"'`<>&]*"),
    ";": re.compile(r"[^\s\"'`<>;]*"),
}
_COMMENT = re.compile(r"[ \t]#")


def _unquoted_value(text: str, key_start: int, start: int) -> Range:
    line_start = text.rfind("\n", max(0, key_start - 64), key_start) + 1
    if line_start or key_start <= 64:
        prefix = _LINE_PREFIX.match(text, line_start)
        if prefix and prefix.end() == key_start:
            end = _line_end(text, start)
            comment = _COMMENT.search(text, start, end)
            return start, _trim(text, start, comment.start() if comment else end, " \t,;")
    # Query strings and connection strings delimit their own values; anywhere else, take it all.
    before = text[max(0, key_start - 2) : key_start].rstrip()[-1:]
    stop = {"&": "&", "?": "&", ";": ";"}.get(before, "")
    body = _UNTIL_BLANK[stop].match(text, start)
    return start, _trim(text, start, body.end() if body else start, ",;)]}\\")


def _trim(text: str, start: int, end: int, extra: str) -> int:
    while end > start and text[end - 1] in extra:
        end -= 1
    return end


def _is_literal(value: str, separator: str) -> bool:
    if value.strip().lower() in _NOT_A_VALUE or _REFERENCE.fullmatch(value):
        return False
    return not (separator.startswith(" ") and _CODE.fullmatch(value))


def _find_assignments(text: str) -> Iterator[Range]:
    position = 0
    while match := _ASSIGNMENT.search(text, position):
        # Resume at the value, which can hold a key of its own: "INFO: password = x".
        position = match.end(2)
        key = match[1]
        # "\npassword" inside an escaped string reads as the key "npassword".
        escaped = key[0] in "nrt" and text[match.start() - 1 : match.start()] == "\\"
        if not is_sensitive_key(key) and not (escaped and is_sensitive_key(key[1:])):
            continue
        opening = _OPENING.match(text, match.end())
        if opening:
            start, end = _quoted_value(text, opening)
        else:
            start, end = _unquoted_value(text, match.start(), match.end())
        position = max(end, position)
        if _is_literal(text[start:end], match[2]):
            yield start, end


def _find_flags(text: str) -> Iterator[Range]:
    for match in _FLAG.finditer(text):
        if is_sensitive_key(match[1]):
            opening = _OPENING.match(text, match.end())
            if opening:
                start, end = _quoted_value(text, opening)
            else:
                start = match.end()
                body = _UNTIL_BLANK[""].match(text, start)
                end = body.end() if body else start
            if _is_literal(text[start:end], ""):
                yield start, end


def _find_elements(text: str) -> Iterator[Range]:
    for match in _ELEMENT.finditer(text):
        if is_sensitive_key(match[1]):
            end = text.find("<", match.end())
            end = len(text) if end == -1 else end
            if _is_literal(text[match.end() : end], ""):
                yield match.end(), end


_BEARER = re.compile(r"(?i)bearer[ \t]{1,8}([A-Za-z0-9._~+/-]{16,}=*)")


def _find_bearer(text: str) -> Iterator[Range]:
    for match in _BEARER.finditer(text):
        if any(c.isdigit() for c in match[1]):
            yield match.span(1)


_DATABASE = re.compile(
    r"(?i)(?:jdbc:)?(?:postgres(?:ql)?|mysql|mariadb|mongodb|rediss?|amqps?|mssql|sqlserver"
    r"|cockroachdb|clickhouse)(?:\+[a-z0-9_]{1,20}){0,2}://(?:[^\s\"'`<>\\]|\\(?![\"'nrt]))+"
)


def _find_database_urls(text: str) -> Iterator[Range]:
    for match in _DATABASE.finditer(text):
        yield match.start(), _trim(text, match.start(), match.end(), ".,;:)]}")


_IPV6 = re.compile(
    rf"(?:(?<![\w:.])|{_ESCAPED})(?=[0-9A-Fa-f]{{0,4}}:)"
    r"[0-9A-Fa-f:]{2,45}(?:(?<=:)[0-9]{1,3}(?:\.[0-9]{1,3}){3}|(?<=[0-9])(?:\.[0-9]{1,3}){3})?"
)


def _find_ipv6(text: str) -> Iterator[Range]:
    for match in _IPV6.finditer(text):
        start, end = match.span()
        raw = match[0]
        if raw.endswith(":") and not raw.endswith("::"):
            raw, end = raw[:-1], end - 1
        # Without a digit or a third group it is more likely C++ scope syntax than an address.
        if (any(c.isdigit() for c in raw) or raw.count(":") > 2) and (
            validators.is_public_or_private_ip(raw)
        ):
            yield start, end


_OCTET = r"(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])"
_AUTH_HEADER = r"(?i)authorization\\{0,3}[\"']?[ \t]{0,8}[:=][ \t]{0,8}\\{0,3}[\"']?"

# Order breaks ties: when two findings cover the same span, the first label wins.
BUILTIN: tuple[Detector, ...] = (
    Detector("PRIVATE_KEY", _find_private_keys),
    Detector("DB_URL", _find_database_urls),
    Detector("JWT", _regex(_LEFT_STRICT + r"eyJ[\w-]{8,}\.[\w-]{8,}(?:\.[\w-]*){0,3}")),
    Detector(
        "AWS_KEY",
        _regex(_LEFT + r"(?:AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16}(?![A-Za-z0-9])"),
    ),
    Detector("GITHUB_TOKEN", _regex(_LEFT + r"gh[pousr]_[A-Za-z0-9]{20,}")),
    Detector(
        "GITHUB_TOKEN",
        _regex(_LEFT_STRICT + r"(?:github_pat|ghs)_[A-Za-z0-9_]{20,}(?:\.[\w-]{10,}){0,2}"),
    ),
    Detector(
        "API_KEY",
        _regex(
            _LEFT_STRICT + r"(?:sk-(?:ant|proj|svcacct|admin|or)-[\w-]{20,}|sk-[A-Za-z0-9]{20,}"
            r"|[srp]k_(?:live|test)_[A-Za-z0-9]{16,}|AIza[\w-]{35,}|xox[abeoprs]-[A-Za-z0-9-]{10,}"
            r"|glpat-[\w.-]{20,}|npm_[A-Za-z0-9]{36,}|pypi-[\w-]{40,}|hf_[A-Za-z0-9]{30,}"
            r"|SG\.[\w-]{16,}\.[\w-]{16,})"
        ),
    ),
    Detector(
        "AUTH_TOKEN",
        _regex(
            _AUTH_HEADER + r"(?:(?:basic|bearer|token|apikey|negotiate)[ \t]{1,8})?"
            r"(?!(?:digest|aws4-hmac-sha256|basic|bearer|token|apikey|negotiate)\b)"
            r"([^\s\"'\\,;]+)",
            1,
        ),
    ),
    Detector(
        "AUTH_TOKEN",
        _regex(_AUTH_HEADER + r"(?:digest|aws4-hmac-sha256)[ \t]{1,8}([^\r\n]+)", 1),
    ),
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
            r"[0-9]{4}(?:[ .\u00a0-][0-9]{4}){3}[ .\u00a0-][0-9]{3}",
            r"[0-9]{4}[ .\u00a0-][0-9]{6}[ .\u00a0-][0-9]{4,5}",
        )
    ),
    Detector(
        "EMAIL",
        # Undecodable bytes arrive as lone surrogates; they must not cut a local part in half.
        _regex(
            r"(?<![\w.%+\-\udc80-\udcff])[\w.%+\-\udc80-\udcff]+(?:'[\w.%+-]+)?@"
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
            r"([^\s/?#\"'<>@:]*:[^\s/?#\"'<>]+@[^\s/?#\"'<>]+)",
            1,
        ),
    ),
    Detector(
        "SECRET",
        _regex(r"(?i)\b(?:identified\s{1,4}by|password)\s{1,4}'([^'\r\n]+)'", 1),
    ),
    Detector("SECRET", _find_assignments),
    Detector("SECRET", _find_flags),
    Detector("SECRET", _find_elements),
)

LABELS: tuple[str, ...] = tuple(dict.fromkeys(d.label for d in BUILTIN))
