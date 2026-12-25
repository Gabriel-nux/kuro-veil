from __future__ import annotations

import os
import re
import stat
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, NamedTuple

from . import io_safety
from .detectors import BUILTIN, LABELS, Detector, Range
from .errors import KuroVeilError
from .strict_pii import STRICT

try:
    from re import _constants as sre
    from re import _parser as sre_parse
except ImportError:  # Python 3.10
    import sre_constants as sre  # type: ignore[no-redef]
    import sre_parse  # type: ignore[no-redef]

CONFIG_NAME = ".kuroveil.yaml"
MAX_CONFIG_BYTES = 65_536
MAX_RULES = 50
MAX_PATTERN_LENGTH = 500
MAX_STEPS = 2_000

_KEYS = ("version", "strict_pii", "animation", "disable", "allow", "rules")

_RULE_NAME = re.compile(r"[A-Z](?:[A-Z0-9_]{0,30}[A-Z])?")


class Settings(NamedTuple):
    """What the console can change. The rest of the file is only kept."""

    disabled: tuple[str, ...] = ()
    strict_pii: bool = False
    animation: bool = True


class Rule(NamedTuple):
    name: str
    pattern: str
    ignore_case: bool = False


@dataclass(frozen=True)
class Config:
    detectors: tuple[Detector, ...] = BUILTIN
    allow: tuple[str, ...] = ()
    disabled: tuple[str, ...] = ()
    strict_pii: bool = False
    animation: bool = True
    rules: tuple[Rule, ...] = ()

    @property
    def settings(self) -> Settings:
        return Settings(self.disabled, self.strict_pii, self.animation)

    def adjusted(self, settings: Settings) -> Config:
        """The same allowed values and rules, with other settings."""
        custom = (d for d in self.detectors if d not in BUILTIN and d not in STRICT)
        enabled = (d for d in BUILTIN if d.label not in settings.disabled)
        strict = STRICT if settings.strict_pii else ()
        return replace(self, detectors=(*custom, *enabled, *strict), **settings._asdict())


def _cost(items: Any) -> tuple[int, int]:
    """Return (steps, ways): matching work and backtracking paths from one start offset."""
    steps, ways = 0, 1
    for op, arg in items:
        if op in (sre.LITERAL, sre.NOT_LITERAL, sre.ANY, sre.IN, sre.AT):
            item_steps, item_ways = 1, 1
        elif op in (sre.MAX_REPEAT, sre.MIN_REPEAT):
            low, high, body = arg
            if high is sre.MAXREPEAT:
                raise KuroVeilError("uses an unbounded quantifier; write {1,64} instead of + or *")
            body_steps, body_ways = _cost(body)
            item_steps = item_ways = 0
            paths = 1
            for count in range(min(high, MAX_STEPS) + 1):
                item_ways += paths if count >= low else 0
                item_steps += paths * max(1, body_steps)
                paths = min(paths * body_ways, MAX_STEPS + 1)
        elif op is sre.SUBPATTERN:
            item_steps, item_ways = _cost(arg[3])
        elif op is sre.BRANCH:
            branches = [_cost(branch) for branch in arg[1]]
            item_steps, item_ways = sum(s for s, _ in branches), sum(w for _, w in branches)
        elif op in (sre.ASSERT, sre.ASSERT_NOT):
            item_steps, item_ways = _cost(arg[1])
        else:
            raise KuroVeilError("uses an unsupported construct (backreference or conditional)")
        steps += ways * item_steps
        ways *= item_ways
        if steps > MAX_STEPS or ways > MAX_STEPS:
            raise KuroVeilError("can backtrack too much; use tighter quantifiers")
    return steps, ways


def compile_rule(pattern: str, ignore_case: bool = False) -> re.Pattern[str]:
    if len(pattern) > MAX_PATTERN_LENGTH:
        raise KuroVeilError(f"is longer than {MAX_PATTERN_LENGTH} characters")
    try:
        parsed = sre_parse.parse(pattern)
        _cost(parsed)
        if parsed.getwidth()[0] == 0:
            raise KuroVeilError("can match an empty string")
        return re.compile(pattern, re.IGNORECASE if ignore_case else 0)
    except (re.error, OverflowError, RecursionError):
        raise KuroVeilError("is not a valid regular expression") from None


def _custom_detector(name: str, pattern: re.Pattern[str]) -> Detector:
    def find(text: str) -> list[Range]:
        return [match.span() for match in pattern.finditer(text)]

    return Detector(name, find)  # type: ignore[arg-type]


def _strings(data: dict[str, Any], key: str) -> tuple[str, ...]:
    value = data.get(key, [])
    if not isinstance(value, list) or not all(isinstance(v, str) and v for v in value):
        raise KuroVeilError(f"{CONFIG_NAME}: '{key}' must be a list of non-empty strings")
    return tuple(value)


def _flag(data: dict[str, Any], key: str, default: bool) -> bool:
    value = data.get(key, default)
    if not isinstance(value, bool):
        raise KuroVeilError(f"{CONFIG_NAME}: '{key}' must be true or false")
    return value


def _rule(index: int, data: Any) -> tuple[Rule, Detector]:
    where = f"{CONFIG_NAME}: rule {index}"
    if not isinstance(data, dict) or not {"name", "pattern"} <= data.keys() <= {
        "name",
        "pattern",
        "ignore_case",
    }:
        raise KuroVeilError(f"{where} needs 'name' and 'pattern', plus an optional 'ignore_case'")
    name, pattern, ignore_case = data["name"], data["pattern"], data.get("ignore_case", False)
    if not isinstance(name, str) or not _RULE_NAME.fullmatch(name) or name in LABELS:
        raise KuroVeilError(f"{where}: 'name' must be a new UPPER_CASE label ending in a letter")
    if not isinstance(pattern, str) or not isinstance(ignore_case, bool):
        raise KuroVeilError(f"{where}: 'pattern' must be a string and 'ignore_case' a boolean")
    try:
        detector = _custom_detector(name, compile_rule(pattern, ignore_case))
    except KuroVeilError as error:
        raise KuroVeilError(f"{where}: the pattern {error}") from None
    return Rule(name, pattern, ignore_case), detector


def parse_config(document: str) -> Config:
    try:
        import yaml
    except ImportError:
        return _parse_saved(document)
    try:
        data = yaml.safe_load(document)
    except (yaml.YAMLError, ValueError, RecursionError):
        # The parser quotes the offending line, which may hold a secret.
        raise KuroVeilError(f"{CONFIG_NAME} is not valid YAML or uses a forbidden tag") from None
    return _config({} if data is None else data)


def _config(data: Any) -> Config:
    if not isinstance(data, dict) or not data.keys() <= set(_KEYS):
        raise KuroVeilError(f"{CONFIG_NAME} accepts only: {', '.join(_KEYS)}")
    if data.get("version", 1) != 1:
        raise KuroVeilError(f"{CONFIG_NAME}: unsupported version")

    disabled = _strings(data, "disable")
    if not set(disabled) <= set(LABELS):
        raise KuroVeilError(f"{CONFIG_NAME}: 'disable' accepts only: {', '.join(LABELS)}")
    rules = data.get("rules", [])
    if not isinstance(rules, list) or len(rules) > MAX_RULES:
        raise KuroVeilError(f"{CONFIG_NAME}: 'rules' must be a list of at most {MAX_RULES} items")
    custom = [_rule(index, rule) for index, rule in enumerate(rules, start=1)]
    config = Config(
        detectors=tuple(detector for _, detector in custom),
        allow=_strings(data, "allow"),
        rules=tuple(rule for rule, _ in custom),
    )
    strict, animation = _flag(data, "strict_pii", False), _flag(data, "animation", True)
    return config.adjusted(Settings(disabled, strict, animation))


def _quote(text: str) -> str:
    """A YAML string in plain ASCII, whatever it holds."""

    def escape(char: str) -> str:
        if char in '"\\':
            return "\\" + char
        code = ord(char)
        if 0x20 <= code < 0x7F:
            return char
        return (
            f"\\x{code:02x}"
            if code < 0x100
            else f"\\u{code:04x}"
            if code < 0x10000
            else f"\\U{code:08x}"
        )

    return f'"{"".join(map(escape, text))}"'


_ESCAPE = re.compile(r"\\(?:x([0-9a-f]{2})|u([0-9a-f]{4})|U(0[0-9a-f]{7})|(.))")


def _unquote(text: str) -> str:
    def plain(match: re.Match[str]) -> str:
        code = match[1] or match[2] or match[3]
        return chr(int(code, 16)) if code else match[4]

    return _ESCAPE.sub(plain, text.strip()[1:-1])


def dump_config(config: Config) -> str:
    """The same settings always give the same bytes."""
    disabled = [label for label in LABELS if label in config.disabled]
    lines = [
        "version: 1",
        f"strict_pii: {str(config.strict_pii).lower()}",
        f"animation: {str(config.animation).lower()}",
        f"disable: [{', '.join(disabled)}]",
    ]
    if config.allow:
        lines += ["allow:", *(f"  - {_quote(value)}" for value in config.allow)]
    if config.rules:
        lines.append("rules:")
    for rule in config.rules:
        lines += [
            f"  - name: {_quote(rule.name)}",
            f"    pattern: {_quote(rule.pattern)}",
            f"    ignore_case: {str(rule.ignore_case).lower()}",
        ]
    return "\n".join(lines) + "\n"


def _parse_saved(document: str) -> Config:
    """Read what dump_config wrote, so a file saved by the console never needs PyYAML."""
    document = document.replace("\r\n", "\n")
    data: dict[str, Any] = {}
    items: list[Any] = []
    for line in document.splitlines():
        key, _, value = line.partition(":")
        if line.startswith("  - name:"):
            items.append({"name": _unquote(value)})
        elif line.startswith("  - "):
            items.append(_unquote(line[4:]))
        elif line.startswith("    ") and items and isinstance(items[-1], dict):
            items[-1][key.strip()] = _unquote(value) if value[:2] == ' "' else value == " true"
        elif key in ("allow", "rules"):
            items = data[key] = []
        elif key == "disable":
            data[key] = [label for label in value.strip(" []").split(", ") if label]
        elif key == "version":
            data[key] = 1
        else:
            data[key] = value == " true"
    # Anything that does not come out byte for byte the same was written by someone else.
    try:
        config = _config(data)
        if dump_config(config) == document:
            return config
    except KuroVeilError:
        pass
    raise KuroVeilError(
        f"{CONFIG_NAME} needs PyYAML: pip install 'kuro-veil[config]', or pass --no-config"
    )


def save_config(config: Config, folder: Path) -> None:
    """Write the file of a folder in one step. Links and read-only files are left alone."""
    path = io_safety.contained(folder, Path(CONFIG_NAME))
    if os.path.lexists(path):
        if io_safety.is_link(path):
            raise KuroVeilError(f"{CONFIG_NAME} is a link, and links are not followed")
        mode = path.stat().st_mode
        if not stat.S_ISREG(mode):
            raise KuroVeilError(f"{CONFIG_NAME} is not a regular file")
        if not mode & stat.S_IWUSR:
            raise KuroVeilError(f"{CONFIG_NAME} is read-only")
    data = dump_config(config).encode("ascii")
    if len(data) > MAX_CONFIG_BYTES:
        raise KuroVeilError(f"{CONFIG_NAME} would be larger than {MAX_CONFIG_BYTES} bytes")
    io_safety.write_atomic(path, data)
