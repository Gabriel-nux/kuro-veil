from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from .detectors import BUILTIN, LABELS, Detector, Range
from .errors import KuroVeilError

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

_RULE_NAME = re.compile(r"[A-Z](?:[A-Z0-9_]{0,30}[A-Z])?")


@dataclass(frozen=True)
class Config:
    detectors: tuple[Detector, ...] = BUILTIN
    allow: tuple[str, ...] = ()
    disabled: tuple[str, ...] = ()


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


def _rule(index: int, data: Any) -> Detector:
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
        return _custom_detector(name, compile_rule(pattern, ignore_case))
    except KuroVeilError as error:
        raise KuroVeilError(f"{where}: the pattern {error}") from None


def parse_config(document: str) -> Config:
    try:
        import yaml
    except ImportError:
        raise KuroVeilError(
            f"{CONFIG_NAME} needs PyYAML: pip install 'kuro-veil[config]', or pass --no-config"
        ) from None
    try:
        data = yaml.safe_load(document)
    except (yaml.YAMLError, ValueError, RecursionError):
        # The parser quotes the offending line, which may hold a secret.
        raise KuroVeilError(f"{CONFIG_NAME} is not valid YAML or uses a forbidden tag") from None
    data = {} if data is None else data
    if not isinstance(data, dict) or not data.keys() <= {"version", "disable", "allow", "rules"}:
        raise KuroVeilError(f"{CONFIG_NAME} accepts only: version, disable, allow, rules")
    if data.get("version", 1) != 1:
        raise KuroVeilError(f"{CONFIG_NAME}: unsupported version")

    disabled = _strings(data, "disable")
    if not set(disabled) <= set(LABELS):
        raise KuroVeilError(f"{CONFIG_NAME}: 'disable' accepts only: {', '.join(LABELS)}")
    rules = data.get("rules", [])
    if not isinstance(rules, list) or len(rules) > MAX_RULES:
        raise KuroVeilError(f"{CONFIG_NAME}: 'rules' must be a list of at most {MAX_RULES} items")
    custom = tuple(_rule(index, rule) for index, rule in enumerate(rules, start=1))
    enabled = tuple(d for d in BUILTIN if d.label not in disabled)
    return Config(custom + enabled, _strings(data, "allow"), disabled)
