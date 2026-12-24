"""Convert an animated GIF or a horizontal PNG sprite sheet into half-block terminal frames.

    python tools/bake_mascot.py path/to/mascot.gif

Needs Pillow (pip install "kuro-veil[tools]"). The installed package never imports this file.
"""

from __future__ import annotations

import argparse
import re
import sys
from collections import Counter
from collections.abc import Sequence
from itertools import pairwise
from pathlib import Path
from typing import NamedTuple

from PIL import Image

RGB = tuple[int, int, int]
Pixels = list[list[RGB | None]]
Box = tuple[int, int, int, int]

DEFAULT_OUTPUT = Path(__file__).resolve().parent.parent / "src/kuro_veil/mascot_frames.py"
RESET = "\x1b[0m"
BACKGROUND_LIMIT = 6
EYE_SHARE = 0.2

BODY = ((0, (0x22, 0x26, 0x34)), (45, (0x34, 0x39, 0x4F)))
RIM = (
    (90, (0x5B, 0x5F, 0x8F)),
    (126, (0x82, 0x89, 0xC4)),
    (165, (0xA9, 0xB4, 0xF5)),
    (205, (0xC7, 0xE3, 0xFF)),
)
EYES = ((0x4C, 0x1D, 0x95), (0xA8, 0x55, 0xF7), (0xC0, 0x84, 0xFC), (0xE8, 0x79, 0xF9))


class Preset(NamedTuple):
    name: str
    cols: int
    rows: int


PRESETS = (Preset("HEADER", 20, 11), Preset("SHOWCASE", 36, 21))


def luma(color: Sequence[int]) -> float:
    return 0.299 * color[0] + 0.587 * color[1] + 0.114 * color[2]


def is_purple(color: RGB) -> bool:
    return min(color[0], color[2]) > color[1] + 25


def grade(color: RGB) -> RGB:
    """Lift the dark fur, cool the rim light, and snap the eyes to the brand purples."""
    if is_purple(color):
        return min(EYES, key=lambda e: sum((a - b) ** 2 for a, b in zip(e, color, strict=True)))
    value, stops = luma(color), BODY + RIM
    for (low, start), (high, end) in pairwise(stops):
        if value <= high:
            share = (value - low) / (high - low)
            r, g, b = (round(a + (z - a) * share) for a, z in zip(start, end, strict=True))
            return r, g, b
    return stops[-1][1]


def load_frames(path: Path) -> list[Image.Image]:
    with Image.open(path) as image:
        count = getattr(image, "n_frames", 1)
        if count > 1:
            frames = []
            for index in range(count):
                image.seek(index)
                frames.append(flatten(image))
            return frames
        sheet = flatten(image)
    side = sheet.height
    if sheet.width % side:
        raise ValueError("a sprite sheet must be one row of square frames")
    return [sheet.crop((x, 0, x + side, side)) for x in range(0, sheet.width, side)]


def flatten(image: Image.Image) -> Image.Image:
    rgba = image.convert("RGBA")
    return Image.alpha_composite(Image.new("RGBA", rgba.size, "#000000"), rgba).convert("RGB")


def cut_out(image: Image.Image, limit: int = BACKGROUND_LIMIT) -> Pixels:
    """Clear the dark backdrop. Only what touches the border goes, so black fur stays."""
    data, width, height = image.tobytes(), image.width, image.height
    pixels: Pixels = [
        [(data[i], data[i + 1], data[i + 2]) for i in range(y * width * 3, (y + 1) * width * 3, 3)]
        for y in range(height)
    ]
    pending = [(x, y) for x in range(width) for y in (0, height - 1)]
    pending += [(x, y) for y in range(height) for x in (0, width - 1)]
    while pending:
        x, y = pending.pop()
        if not (0 <= x < width and 0 <= y < height):
            continue
        color = pixels[y][x]
        if color is None or max(color) > limit:
            continue
        pixels[y][x] = None
        pending += ((x + 1, y), (x - 1, y), (x, y + 1), (x, y - 1))
    return pixels


def content_box(frames: Sequence[Pixels]) -> Box:
    solid = [
        (x, y)
        for pixels in frames
        for y, line in enumerate(pixels)
        for x, color in enumerate(line)
        if color
    ]
    if not solid:
        raise ValueError("every frame is empty")
    xs, ys = {x for x, _ in solid}, {y for _, y in solid}
    return min(xs), min(ys), max(xs) + 1, max(ys) + 1


def widen(box: Box, aspect: float) -> Box:
    """Grow the box to the target aspect, so the pixels stay square after scaling."""
    left, top, right, bottom = box
    width, height = right - left, bottom - top
    extra_x = max(0, round(height * aspect) - width)
    extra_y = max(0, round(width / aspect) - height)
    left, top = left - extra_x // 2, top - extra_y
    return left, top, left + width + extra_x, bottom


def _pick(cell: list[RGB | None]) -> RGB | None:
    solid = [color for color in cell if color]
    if 2 * len(solid) < len(cell):
        return None
    purple = Counter(grade(color) for color in solid if is_purple(color))
    if sum(purple.values()) >= EYE_SHARE * len(cell):
        return purple.most_common(1)[0][0]
    # Averaging would blur the pixel art. Bright pixels weigh more, or the thin rim disappears.
    votes: Counter[RGB] = Counter()
    for color in solid:
        votes[grade(color)] += 2 + round(luma(color) / 16)
    return max(votes, key=lambda color: (votes[color], color))


def shrink(pixels: Pixels, box: Box, cols: int, lines: int) -> Pixels:
    left, top, right, bottom = box
    height, width = len(pixels), len(pixels[0])

    def edges(low: int, high: int, count: int) -> list[tuple[int, int]]:
        cuts = [low + (high - low) * i // count for i in range(count + 1)]
        return [(a, max(b, a + 1)) for a, b in pairwise(cuts)]

    columns = edges(left, right, cols)
    return [
        [
            _pick(
                [
                    pixels[y][x] if 0 <= x < width and 0 <= y < height else None
                    for y in range(*row)
                    for x in range(*column)
                ]
            )
            for column in columns
        ]
        for row in edges(top, bottom, lines)
    ]


def render(pixels: Pixels) -> list[str]:
    """Pack two pixels per cell. A color is written only when it changes along the row."""
    lines = []
    for upper, lower in zip(pixels[::2], pixels[1::2], strict=True):
        out, ink, paper = [], None, None
        for top, bottom in zip(upper, lower, strict=True):
            front, back = (top, bottom) if top else (bottom, None)
            codes = []
            if front and front != ink:
                codes.append("38;2;{};{};{}".format(*front))
                ink = front
            if back != paper:
                codes.append("48;2;{};{};{}".format(*back) if back else "49")
                paper = back
            if codes:
                out.append(f"\x1b[{';'.join(codes)}m")
            out.append("▀" if top else "▄" if bottom else " ")
        lines.append("".join(out).rstrip(" ") + (RESET if ink else ""))
    return lines


def silhouette(pixels: Pixels) -> list[str]:
    """Plain blocks for NO_COLOR, with the eyes left open."""

    def on(color: RGB | None) -> bool:
        return color is not None and color not in EYES[1:]

    return [
        "".join(" ▄▀█"[2 * on(top) + on(bottom)] for top, bottom in zip(a, b, strict=True)).rstrip()
        for a, b in zip(pixels[::2], pixels[1::2], strict=True)
    ]


def strip_ansi(line: str) -> str:
    return re.sub(r"\x1b\[[0-9;]*m", "", line)


def bake(path: Path, step: int) -> dict[Preset, list[Pixels]]:
    frames = [cut_out(frame) for frame in load_frames(path)]
    box = content_box(frames)
    return {
        preset: [
            shrink(f, widen(box, preset.cols / (2 * preset.rows)), preset.cols, 2 * preset.rows)
            for f in frames[::step]
        ]
        for preset in PRESETS
    }


def _table(frames: list[list[str]]) -> list[str]:
    # Most rows repeat between frames, so each unique row is stored once.
    index: dict[str, int] = {}
    order = [tuple(index.setdefault(line, len(index)) for line in frame) for frame in frames]
    return [
        "    (",
        *(f"        {_literal(line)}," for line in index),
        "    ),",
        "    (",
        *(f"        {row}," for row in order),
        "    ),",
    ]


def to_module(baked: dict[Preset, list[Pixels]], fps: int) -> str:
    parts = ['"""Generated by tools/bake_mascot.py. Do not edit."""\n', f"FPS = {fps}"]
    for preset, frames in baked.items():
        parts += [
            f"{preset.name} = (",
            f"    {preset.cols},",
            f"    {preset.rows},",
            *_table([render(frame) for frame in frames]),
            *_table([silhouette(frame) for frame in frames]),
            ")",
        ]
    return "\n".join(parts) + "\n"


def _literal(line: str) -> str:
    return '"' + line.replace("\x1b", "\\x1b") + '"'


def _positive(value: str) -> int:
    number = int(value)
    if number < 1:
        raise ValueError
    return number


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Bake a GIF or PNG sprite sheet for the terminal.")
    parser.add_argument("source", type=Path)
    parser.add_argument("-o", "--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--step", type=_positive, default=2, help="keep one of every STEP frames")
    parser.add_argument("--fps", type=_positive, default=8)
    args = parser.parse_args(argv)

    baked = bake(args.source, args.step)
    args.output.write_text(to_module(baked, args.fps), encoding="utf-8", newline="\n")
    count = len(next(iter(baked.values())))
    sys.stderr.write(f"wrote {count} frames per preset to {args.output}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
