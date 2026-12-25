"""Colors, gradients, and motion for the terminal. Pure functions, no I/O."""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterator

RGB = tuple[int, int, int]

INDIGO: RGB = (0x4C, 0x1D, 0x95)
VIOLET: RGB = (0x7C, 0x3A, 0xED)
PURPLE: RGB = (0xA8, 0x55, 0xF7)
ORCHID: RGB = (0xD9, 0x46, 0xEF)
SKY: RGB = (0x38, 0xBD, 0xF8)
CYAN: RGB = (0x22, 0xD3, 0xEE)
ROSE: RGB = (0xF4, 0x3F, 0x5E)
PINK: RGB = (0xEC, 0x48, 0x99)
AMBER: RGB = (0xF5, 0x9E, 0x0B)
LILAC: RGB = (0xC0, 0x84, 0xFC)
GREEN: RGB = (0x34, 0xD3, 0x99)
CORAL: RGB = (0xFB, 0x71, 0x85)
SLATE: RGB = (0x47, 0x55, 0x69)
MUTED: RGB = (0x94, 0xA3, 0xB8)
TEXT: RGB = (0xE2, 0xE8, 0xF0)

PRISM = (INDIGO, VIOLET, PURPLE, ORCHID, SKY, CYAN)
LABEL_COLORS = {
    "PRIVATE_KEY": ROSE,
    "AWS_KEY": ROSE,
    "GITHUB_TOKEN": ROSE,
    "API_KEY": PINK,
    "JWT": PINK,
    "AUTH_TOKEN": PINK,
    "DB_URL": AMBER,
    "URL_CREDENTIAL": AMBER,
    "SECRET": AMBER,
    "CPF": LILAC,
    "CNPJ": LILAC,
    "CREDIT_CARD": LILAC,
    "IBAN": LILAC,
    "EMAIL": CYAN,
    "IP": CYAN,
    "PIX_KEY": LILAC,
    "RG": LILAC,
    "CNH": LILAC,
    "US_SSN": LILAC,
    "UK_NINO": LILAC,
    "PHONE": CYAN,
    "CEP": CYAN,
    "ADDRESS": CYAN,
    "NAME": CYAN,
}

RESET = "\x1b[0m"
_METER = "░▒▓█"
_STYLE = re.compile(r"\x1b\[[0-9;]*m")
_TAG = re.compile(r"\[([A-Z][A-Z0-9_]{0,48})_[0-9]{1,12}\]")
_SEQUENCE = re.compile(
    r"(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]"
    r"|(?:\x1b[\]PX^_]|[\x90\x98\x9d-\x9f])[^\x07\x1b\x9c\r\n]*(?:\x07|\x1b\\|\x9c)?"
    r"|\x1b[ -/]*[0-~]"
)


def safe_text(text: str) -> str:
    """Drop escape sequences and control characters, so outside text cannot drive the terminal."""
    plain = _SEQUENCE.sub("", text).replace("\t", "    ")
    return "".join(c if c.isprintable() else "?" for c in plain)


def strip_ansi(text: str) -> str:
    return _STYLE.sub("", text)


def _cells(char: str) -> int:
    if unicodedata.combining(char):
        return 0
    return 2 if unicodedata.east_asian_width(char) in "WF" else 1


def width(text: str) -> int:
    plain = strip_ansi(text)
    return len(plain) if plain.isascii() else sum(map(_cells, plain))


def _pieces(text: str) -> Iterator[tuple[str, bool]]:
    position = 0
    for match in _STYLE.finditer(text):
        yield from ((char, False) for char in text[position : match.start()])
        yield match[0], True
        position = match.end()
    yield from ((char, False) for char in text[position:])


def clip(text: str, cells: int) -> str:
    """Cut to a number of terminal cells, keeping escape sequences whole."""
    if width(text) <= cells:
        return text
    kept, used, styled = [], 0, False
    for piece, is_style in _pieces(text):
        if not is_style:
            used += _cells(piece)
            if used > cells:
                break
        styled |= is_style
        kept.append(piece)
    return "".join(kept) + (RESET if styled else "")


def fit(text: str, cells: int) -> str:
    clipped = clip(text, cells)
    return clipped + " " * (cells - width(clipped))


def lerp_rgb(start: RGB, end: RGB, share: float) -> RGB:
    share = min(max(share, 0.0), 1.0)
    r, g, b = (round(a + (z - a) * share) for a, z in zip(start, end, strict=True))
    return r, g, b


def prism(position: float) -> RGB:
    """Color at a point of the brand gradient, which closes on itself every 1.0."""
    scaled = position % 1.0 * len(PRISM)
    index = int(scaled) % len(PRISM)
    return lerp_rgb(PRISM[index], PRISM[(index + 1) % len(PRISM)], scaled - int(scaled))


def ping_pong(step: int, size: int) -> int:
    """Walk 0..size-1 and back, forever."""
    if size < 2:
        return 0
    period = 2 * (size - 1)
    offset = step % period
    return min(offset, period - offset)


def label_color(label: str) -> RGB:
    return LABEL_COLORS.get(label, ORCHID)


def pulse(step: int) -> RGB:
    return lerp_rgb(PURPLE, CYAN, ping_pong(step, 9) / 8)


class Theme:
    def __init__(self, color: bool = True) -> None:
        self.color = color

    def paint(self, text: str, color: RGB) -> str:
        if not self.color or not text:
            return text
        return "\x1b[38;2;{};{};{}m{}{}".format(*color, text, RESET)

    def _run(self, cells: list[tuple[str, RGB]]) -> str:
        if not self.color:
            return "".join(char for char, _ in cells)
        out: list[str] = []
        active = None
        for char, color in cells:
            if color != active and char != " ":
                out.append("\x1b[38;2;{};{};{}m".format(*color))
                active = color
            out.append(char)
        return "".join(out) + (RESET if active else "")

    def wave(self, text: str, step: int = 0, spread: int = 60) -> str:
        """Paint the gradient along the text; raising step slides it to the right."""
        return self._run([(c, prism((x - step) / spread)) for x, c in enumerate(text)])

    def scanner(self, cells: int, step: int, tail: int = 14) -> str:
        """A bright head going back and forth, with a tail over the path it came from."""
        if cells < 1:
            return ""
        line = [("━", SLATE)] * cells
        for age in range(tail, 0, -1):
            glow = lerp_rgb(CYAN, PURPLE, age / (tail / 2))
            glow = lerp_rgb(glow, SLATE, age / tail - 0.3)
            line[ping_pong(step - age, cells)] = ("━", glow)
        head = ping_pong(step, cells)
        for x, char in ((head - 1, "╸"), (head + 1, "╺")):
            if 0 <= x < cells:
                line[x] = (char, line[x][1])
        line[head] = ("●", CYAN)
        return self._run(line)

    def meter(self, step: int, cells: int = 5) -> str:
        levels = [_METER[ping_pong(step + x, len(_METER))] for x in range(cells)]
        return self.paint("".join(levels), GREEN)

    def label(self, label: str) -> str:
        return self.paint(label, label_color(label))

    def tags(self, text: str) -> str:
        """Color every placeholder like its entity."""
        if not self.color:
            return text
        return _TAG.sub(lambda m: self.paint(m[0], label_color(m[1])), text)
