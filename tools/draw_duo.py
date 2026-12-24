"""Draw Kuro and the fox as pixel art for half blocks, and write src/kuro_veil/duo_frames.py.

    python tools/draw_duo.py
    python tools/draw_duo.py --export-gif path/to/duo.gif

Both characters are shapes written in this file. No picture is read. Needs Pillow and numpy
(pip install "kuro-veil[tools]"). The installed package never imports this.
"""

from __future__ import annotations

import argparse
import math
import sys
import textwrap
from collections.abc import Sequence
from itertools import pairwise
from pathlib import Path
from typing import NamedTuple

import numpy as np
from PIL import Image, ImageDraw

ROOT = Path(__file__).resolve().parent.parent
MODULE = ROOT / "src/kuro_veil/duo_frames.py"

HOLD = 0.15
COUNT = 16
FINE = 12
CLEAR = "."
CANVAS = (0x0C, 0x0C, 0x0C)
GIF_CELL = 9

INKS = {
    "a": (0x2A, 0x20, 0x45),  # fur of Kuro
    "b": (0x3E, 0x2F, 0x66),  # fur in the light
    "c": (0x1B, 0x14, 0x2E),  # fur in the shade
    "d": (0x6D, 0x28, 0xD9),  # inside of the ears
    "e": (0xE9, 0xD5, 0xFF),  # rim in the light
    "f": (0xA7, 0x8B, 0xFA),  # rim
    "g": (0xC0, 0x84, 0xFC),  # eyes
    "h": (0xF5, 0xF3, 0xFF),  # glint
    "i": (0xE8, 0x79, 0xF9),  # nose
    "j": (0x7C, 0x3A, 0xED),  # collar and lock
    "k": (0xA8, 0x55, 0xF7),  # lock in the light
    "l": (0x3B, 0x0F, 0x7A),  # keyhole
    "m": (0xF9, 0x73, 0x16),  # fur of the fox
    "n": (0xFF, 0x9A, 0x45),  # fur in the light
    "o": (0xC2, 0x4E, 0x10),  # fur in the shade
    "p": (0xFF, 0xED, 0xD5),  # cheeks, chest, and tip of the tail
    "q": (0x7A, 0x2E, 0x12),  # legs and tips of the ears
    "r": (0x2B, 0x12, 0x0A),  # eyes and nose of the fox
    "s": (0xFF, 0xC4, 0x8A),  # rim of the fox
    "t": (0x6A, 0x56, 0xB0),  # lines inside Kuro
}
# Without color, only these are drawn.
LIT = "efghijkmnps"

Point = tuple[float, float]


class Size(NamedTuple):
    name: str
    cols: int
    rows: int
    scale: float


SIZES = (Size("SMALL", 30, 10, 0.375), Size("MEDIUM", 48, 16, 0.6), Size("LARGE", 80, 26, 1.0))


class Brush:
    """Flat shapes in units of the large drawing, on a canvas much finer than the pixels."""

    def __init__(self, size: Size, shift: float = 0) -> None:
        self.size, self.zoom, self.shift = size, size.scale * FINE, shift
        self.image = Image.new("L", (size.cols * FINE, 2 * size.rows * FINE))
        self.draw = ImageDraw.Draw(self.image)

    def _at(self, points: Sequence[Point]) -> list[Point]:
        return [((x + self.shift) * self.zoom, y * self.zoom) for x, y in points]

    def shape(self, ink: str, *points: Point) -> None:
        self.draw.polygon(self._at(points), fill=ord(ink))

    def oval(self, ink: str, x: float, y: float, rx: float, ry: float) -> None:
        self.draw.ellipse(sum(self._at([(x - rx, y - ry), (x + rx, y + ry)]), ()), fill=ord(ink))

    def stroke(
        self, ink: str, points: Sequence[Point], widths: Point, bulge: float = 0, since: float = 0
    ) -> None:
        """A curve through control points. It is widest in the middle by as much as bulge says."""
        for step in range(round(since * 160), 161):
            share = step / 160
            x, y = bezier(points, share)
            wide = widths[0] + (widths[1] - widths[0]) * share + bulge * math.sin(math.pi * share)
            self.oval(ink, x, y, wide / 2, wide / 2)

    def pixels(self) -> np.ndarray:
        """The ink that covers most of each pixel. No mixing, so every edge stays sharp."""
        fine = np.asarray(self.image)
        rows, cols = 2 * self.size.rows, self.size.cols
        blocks = fine.reshape(rows, FINE, cols, FINE).transpose(0, 2, 1, 3).reshape(rows, cols, -1)
        inks = np.unique(fine)
        votes = np.stack([(blocks == ink).sum(-1) for ink in inks])
        return inks[votes.argmax(0)]


def bezier(points: Sequence[Point], share: float) -> Point:
    while len(points) > 1:
        points = [
            (x0 + (x1 - x0) * share, y0 + (y1 - y0) * share)
            for (x0, y0), (x1, y1) in pairwise(points)
        ]
    return points[0]


STAMPS = {
    "LARGE": {
        "eye": ("ggg...", "ghhlg.", "ggglgg", "..gggg"),
        "shut": ("......", "g.....", ".gg..g", "...gg."),
        "bead": (".rr.", "rhrr", "rrrr", ".rr."),
        "wink": ("....", "r..r", ".rr.", "...."),
        "nose": ("iii", ".i."),
        "snout": ("rrr", "rrr"),
        "tag": ("hhh", "ggg", ".g."),
        "whisker": ("fff..", ".....", ".ffff"),
        "lock": (
            "..ffff..",
            ".f....f.",
            ".f....f.",
            "kkkkkkkk",
            "kjjlljjk",
            "kjjlljjk",
            "kjjjjjjk",
            ".kkkkkk.",
        ),
    },
    "MEDIUM": {
        "eye": ("gg.", "hlg"),
        "shut": ("...", "ggg"),
        "bead": ("rr", "rr"),
        "wink": ("..", "rr"),
        "nose": ("ii",),
        "snout": ("rrr",),
        "tag": ("hh",),
        "lock": (".fff.", "f...f", "kkkkk", "kjljk", "kjjjk"),
    },
    "SMALL": {
        "eye": ("g.", "hg"),
        "shut": ("..", "tt"),
        "bead": ("r",),
        "wink": ("o",),
        "snout": ("r",),
        "lock": (".f.", "kkk", "klk"),
    },
}

class Scene:
    """One frame. Parts go from back to front, and each one gets its own outline."""

    def __init__(self, size: Size) -> None:
        self.size, self.center, self.shift = size, 0.0, 0.0
        self.inks = np.full((2 * size.rows, size.cols), ord(CLEAR), np.uint8)

    def turn_to(self, center: float) -> None:
        """Put the middle of a character on the grid, or one half would differ from the other."""
        self.center = round(2 * center * self.size.scale) / 2
        self.shift = self.center / self.size.scale - center

    def part(self) -> Brush:
        return Brush(self.size, self.shift)

    def whole(self, units: float) -> float:
        """The same distance, as a whole number of pixels."""
        return round(units * self.size.scale) / self.size.scale
    def add(self, brush: Brush, top: str, side: str, under: str, inside: str) -> None:
        part = brush.pixels()
        solid = part != 0
        wide = np.pad(solid, 1)
        around = np.pad(self.inks != ord(CLEAR), 1)
        neighbors = (
            (inside, True, slice(2, None), slice(1, -1)),
            (inside, True, slice(None, -2), slice(1, -1)),
            (inside, True, slice(1, -1), slice(None, -2)),
            (inside, True, slice(1, -1), slice(2, None)),
            (under, False, slice(2, None), slice(1, -1)),
            (side, False, slice(1, -1), slice(None, -2)),
            (side, False, slice(1, -1), slice(2, None)),
            (top, False, slice(None, -2), slice(1, -1)),
        )
        drawn = np.where(solid, part, self.inks)
        for ink, behind, *place in neighbors:
            edge = solid & ~wide[tuple(place)] & (around[tuple(place)] == behind)
            drawn = np.where(edge, ord(ink), drawn)
        self.inks = drawn.astype(np.uint8)

    def _put(self, rows: Sequence[str], left: float, y: float) -> None:
        first = round(y * self.size.scale - len(rows) / 2)
        for down, row in enumerate(rows):
            for across, ink in enumerate(row):
                if ink != CLEAR:
                    self.inks[first + down, int(left) + across] = ord(ink)

    def stamp(self, name: str, y: float, lean: float = 0, apart: float = 0) -> None:
        """A detail set pixel by pixel: one in the middle, or a mirrored pair that far from it."""
        rows = STAMPS[self.size.name].get(name)
        if not rows:
            return
        wide, middle = len(rows[0]), self.center + lean * self.size.scale
        if not apart:
            self._put(rows, middle - wide / 2, y)
            return
        reach = round(apart * self.size.scale - wide / 2 + middle % 1) - middle % 1
        self._put(rows, middle - reach - wide, y)
        self._put([row[::-1] for row in rows], middle + reach, y)

    def place(self, name: str, x: float, y: float) -> None:
        rows = STAMPS[self.size.name][name]
        self._put(rows, round(x * self.size.scale - len(rows[0]) / 2), y)

def moved(points: Sequence[Point], x: float) -> list[Point]:
    return [(px + x, py) for px, py in points]


def kuro(scene: Scene, phase: float, reach: float, shut: bool) -> None:
    scene.turn_to(23.5)
    rim = ("e", "f", "f", "t")
    sway = 2.0 * math.sin(2 * math.pi * phase)
    tail = scene.part()
    tail.stroke("a", [(14, 48), (0, 51), (-1 + sway, 30), (7 + 2 * sway, 23)], (6, 4.6))
    scene.add(tail, *rim)

    body = scene.part()
    body.shape("a", (16, 24), (30, 24), (33, 33), (33, 51), (12, 51), (9, 43), (13, 32))
    body.shape("b", (19, 29), (28, 29), (26, 36), (23.5, 39), (21, 36))
    scene.add(body, *rim)

    haunch = scene.part()
    haunch.oval("a", 15, 43, 8, 8)
    haunch.oval("a", 17, 49, 7, 2.2)
    scene.add(haunch, *rim)

    legs = scene.part()
    legs.shape("a", (23.5, 38), (27.5, 38), (27.6, 51), (22, 51), (22, 48.6), (23.5, 47.5))
    if not reach:
        legs.shape("a", (29, 38), (33, 34), (33, 47.5), (34.5, 48.6), (34.5, 51), (29, 51))
    scene.add(legs, *rim)

    if reach:
        arm = scene.part()
        arm.stroke("a", [(29.5, 32), (34, 41 - 4 * reach), (37, 38 - 9 * reach)], (6, 5.4))
        scene.add(arm, *rim)

    collar = scene.part()
    collar.shape("j", (17, 25), (30, 25), (30.6, 29), (16.4, 29))
    scene.add(collar, "j", "j", "j", "j")
    scene.stamp("tag", 30)

    lean = scene.whole(reach)
    head = scene.part()
    head.shape("a", *moved([
        (11.5, 0), (20, 7.5), (27, 7.5), (35.5, 0), (36, 13), (38, 18), (33, 23.5), (26, 26.5),
        (21, 26.5), (14, 23.5), (9, 18), (11, 13),
    ], lean))  # fmt: skip
    head.shape("d", *moved([(14, 5), (18.5, 9), (14, 12.5)], lean))
    head.shape("d", *moved([(33, 5), (28.5, 9), (33, 12.5)], lean))
    head.shape("b", *moved([(21, 9), (26, 9), (24, 13), (23, 13)], lean))
    scene.add(head, *rim)
    scene.stamp("shut" if shut else "eye", 15.5, lean, apart=6.5)
    scene.stamp("whisker", 20.5, lean, apart=15.5)
    scene.stamp("nose", 20.5, lean)


def fox(scene: Scene, phase: float, reach: float, shut: bool) -> None:
    scene.turn_to(60.5)
    rim = ("s", "n", "o", "o")
    sway = math.sin(2 * math.pi * phase + 2)
    path = [(65, 48), (79, 50), (77.5 + sway, 32), (71.5 + 1.6 * sway, 24)]
    tail = scene.part()
    tail.stroke("m", path, (4, 2), 7)
    tail.stroke("p", path, (4, 2), 7, since=0.66)
    scene.add(tail, *rim)

    body = scene.part()
    body.shape("m", (54, 25), (67, 25), (71, 36), (71, 51), (50, 51), (50, 36))
    body.shape("p", (54, 25), (67, 25), (65, 35), (60.5, 41), (56, 35))
    scene.add(body, *rim)

    legs = scene.part()
    if not reach:
        legs.shape("m", (50, 36), (57, 38), (57, 51), (50, 51))
        legs.shape("q", (50, 44), (57, 44), (57, 51), (50, 51))
    legs.shape("m", (64, 38), (71, 36), (71, 51), (64, 51))
    legs.shape("q", (64, 44), (71, 44), (71, 51), (64, 51))
    scene.add(legs, *rim)

    if reach:
        path = [(55, 32), (50, 41 - 4 * reach), (47, 38 - 9 * reach)]
        arm = scene.part()
        arm.stroke("m", path, (6, 5.4))
        arm.stroke("q", path, (6, 5.4), since=0.55)
        scene.add(arm, *rim)

    lean = -scene.whole(reach)
    head = scene.part()
    head.shape("m", *moved([
        (48, 0), (57, 7.5), (64, 7.5), (73, 0), (73, 12), (76, 18), (68, 23), (63, 28),
        (58, 28), (53, 23), (45, 18), (48, 12),
    ], lean))  # fmt: skip
    head.shape("q", *moved([(50, 4), (54.5, 8.5), (50, 11)], lean))
    head.shape("q", *moved([(71, 4), (66.5, 8.5), (71, 11)], lean))
    head.shape("p", *moved([
        (45, 18), (52, 17.5), (57, 21), (60.5, 17.5), (64, 21), (69, 17.5), (76, 18), (68, 23),
        (63, 28), (58, 28), (53, 23),
    ], lean))  # fmt: skip
    scene.add(head, *rim)
    scene.stamp("wink" if shut else "bead", 14, lean, apart=6.5)
    scene.stamp("snout", 25, lean)

def frame(size: Size, index: int) -> np.ndarray:
    """The lock goes from one paw to the other and back. The last frame has it at the top."""
    phase = (index + 5) % COUNT / COUNT
    scene = Scene(size)
    kuro(scene, phase, max(0.0, 1 - 8 * min(phase, 1 - phase)), index in (6, 7))
    fox(scene, phase, max(0.0, 1 - 8 * abs(phase - 0.5)), index in (13,))
    away = 1 - abs(1 - 2 * phase)
    high = 4 * (2 * phase % 1) * (1 - 2 * phase % 1)
    scene.place("lock", 39.5 + 4.5 * away, 25 - 19 * high)
    return scene.inks


def encode(frames: Sequence[np.ndarray]) -> tuple[list[tuple[str, str]], list[list[int]]]:
    """Every pair of pixel rows that shares a line of the terminal, stored once."""
    seen: dict[tuple[str, str], int] = {}
    order = []
    for inks in frames:
        rows = [bytes(row).decode("ascii") for row in inks]
        lines = []
        for top, bottom in zip(rows[::2], rows[1::2], strict=True):
            used = max(len(top.rstrip(CLEAR)), len(bottom.rstrip(CLEAR)))
            lines.append(seen.setdefault((top[:used], bottom[:used]), len(seen)))
        order.append(lines)
    return list(seen), order


def to_module(drawn: dict[Size, list[np.ndarray]]) -> str:
    parts = ['"""Generated by tools/draw_duo.py. Do not edit."""\n', f"HOLD = {HOLD}", "INKS = {"]
    parts += [f'    "{ink}": "{r};{g};{b}",' for ink, (r, g, b) in INKS.items()]
    parts += ["}", f'LIT = "{LIT}"']
    for size, frames in drawn.items():
        lines, order = encode(frames)
        parts += [f"{size.name} = (", f"    {size.cols},", f"    {size.rows},", "    ("]
        for pair in lines:
            parts += ["        (", *(f'            "{pixels}",' for pixels in pair), "        ),"]
        parts += ["    ),", "    ("]
        for row in order:
            numbers = textwrap.fill(", ".join(map(str, row)) + ",", 84)
            parts += ["        (", textwrap.indent(numbers, " " * 12), "        ),"]
        parts += ["    ),", ")"]
    return "\n".join(parts) + "\n"


def export_gif(frames: Sequence[np.ndarray], path: Path) -> None:
    """The frames as a terminal shows them: each half block is a square."""
    order = [CLEAR, *INKS]
    table = np.zeros(256, np.uint8)
    table[[ord(ink) for ink in order]] = range(len(order))
    colors = bytes(np.array([CANVAS, *INKS.values()], np.uint8))
    images = []
    for inks in frames:
        image = Image.fromarray(np.kron(table[inks], np.ones((GIF_CELL, GIF_CELL), np.uint8)), "P")
        image.putpalette(colors)
        images.append(image)
    path.parent.mkdir(parents=True, exist_ok=True)
    images[0].save(
        path, save_all=True, append_images=images[1:], duration=round(1000 * HOLD), loop=0
    )


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Draw the duo and write its module.")
    parser.add_argument("-o", "--output", type=Path, default=MODULE, help="the module to write")
    parser.add_argument("--export-gif", type=Path, metavar="FILE")
    args = parser.parse_args(argv)
    drawn = {size: [frame(size, index) for index in range(COUNT)] for size in SIZES}
    args.output.write_text(to_module(drawn), encoding="utf-8", newline="\n")
    sys.stderr.write(f"wrote {args.output}\n")
    if args.export_gif:
        export_gif(drawn[SIZES[-1]], args.export_gif)
        sys.stderr.write(f"wrote {args.export_gif}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
