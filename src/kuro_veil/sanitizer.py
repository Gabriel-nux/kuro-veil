from __future__ import annotations

import json
import re
from collections import Counter
from collections.abc import Iterable, Mapping
from typing import NamedTuple

from .detectors import BUILTIN, Detector, Text
from .errors import KuroVeilError

MAP_VERSION = 1
_TOKEN = re.compile(r"\[[A-Z][A-Z0-9_]{0,48}\]")
PLACEHOLDER = re.compile(r"\[[A-Z][A-Z0-9_]{0,31}_[0-9]{1,12}\]")


class Span(NamedTuple):
    start: int
    end: int
    label: str
    rank: int


def merge_spans(spans: Iterable[Span]) -> list[Span]:
    """Collapse overlapping spans into their union, labelled after the longest one."""
    return _merge([(start, -end, rank, label) for start, end, label, rank in spans])


def _merge(found: list[tuple[int, int, int, str]]) -> list[Span]:
    """The same, for tuples that sort by start, then by length, then by rank."""
    found.sort()
    merged: list[Span] = []
    first = reached = -1
    leader = (0, 0)
    for start, back, rank, label in found:
        # Keeping only a winner would leave the loser's tail in clear text.
        if start < reached:
            if (start + back, rank) < leader:
                leader = start + back, rank
            else:
                rank, label = leader[1], merged[-1].label
            reached = max(reached, -back)
            merged[-1] = Span(first, reached, label, rank)
        else:
            first, reached, leader = start, -back, (start + back, rank)
            merged.append(Span(start, reached, label, rank))
    return merged


class Sanitizer:
    def __init__(self, detectors: Iterable[Detector] = BUILTIN, allow: Iterable[str] = ()) -> None:
        self._detectors = tuple(detectors)
        self._allow = frozenset(allow)
        self._placeholders: dict[str, str] = {}
        self._originals: dict[str, str] = {}
        self._counters: Counter[str] = Counter()
        self._reserved: set[str] = set()
        self._resumed: set[str] = set()

    @property
    def mapping(self) -> dict[str, str]:
        return dict(self._originals)

    def resume(self, mapping: Mapping[str, str]) -> None:
        """Go on from a saved mapping: a known value keeps its placeholder, in any later text."""
        for tag, raw in mapping.items():
            label, _, number = tag[1:-1].rpartition("_")
            self._originals[tag] = raw
            self._placeholders.setdefault(raw, tag)
            self._counters[label] = max(self._counters[label], int(number))
            self._resumed.add(tag)

    def scan(self, text: str) -> list[Span]:
        text, allow = Text(text), self._allow
        return _merge(
            [
                (start, -end, rank, detector.label)
                for rank, detector in enumerate(self._detectors)
                for start, end in detector.find(text)
                if end > start and not (allow and text[start:end] in allow)
            ]
        )

    def reserve(self, text: str) -> None:
        """Keep placeholders already present in the input from being issued again."""
        found = set(_TOKEN.findall(text))
        if any(token in self._originals for token in found - self._resumed):
            raise KuroVeilError("a placeholder in the input was already issued; reserve it first")
        self._reserved |= found

    def sanitize(self, text: str) -> tuple[str, Counter[str]]:
        self.reserve(text)
        counts: Counter[str] = Counter()
        pieces: list[str] = []
        position = 0
        for span in self.scan(text):
            pieces.append(text[position : span.start])
            pieces.append(self._placeholder(text[span.start : span.end], span.label))
            counts[span.label] += 1
            position = span.end
        pieces.append(text[position:])
        return "".join(pieces), counts

    def _placeholder(self, raw: str, label: str) -> str:
        known = self._placeholders.get(raw)
        if known:
            return known
        while True:
            self._counters[label] += 1
            candidate = f"[{label}_{self._counters[label]}]"
            if candidate not in self._reserved:
                self._placeholders[raw] = candidate
                self._originals[candidate] = raw
                return candidate


def restore(text: str, mapping: Mapping[str, str]) -> tuple[str, int]:
    """Undo placeholders in one pass; a restored value is never scanned again."""
    replaced = 0

    def substitute(match: re.Match[str]) -> str:
        nonlocal replaced
        raw = mapping.get(match[0])
        if raw is None:
            return match[0]
        replaced += 1
        return raw

    return _TOKEN.sub(substitute, text), replaced


def dump_mapping(mapping: Mapping[str, str]) -> str:
    return json.dumps({"version": MAP_VERSION, "entries": dict(mapping)}, indent=2) + "\n"


def load_mapping(document: str) -> dict[str, str]:
    try:
        data = json.loads(document)
    except (ValueError, RecursionError):
        raise KuroVeilError("the map file is not valid JSON") from None
    if not isinstance(data, dict) or data.get("version") != MAP_VERSION:
        raise KuroVeilError("the map file has an unsupported format")
    entries = data.get("entries")
    if not isinstance(entries, dict) or not all(
        PLACEHOLDER.fullmatch(key) and isinstance(value, str) for key, value in entries.items()
    ):
        raise KuroVeilError("the map file has invalid entries")
    return entries
