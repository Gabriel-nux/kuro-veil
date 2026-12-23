"""Convert an animated GIF or a horizontal PNG sprite sheet into terminal frames.

    python tools/bake_mascot.py path/to/mascot.gif

Needs Pillow (pip install "kuro-veil[tools]"). The installed package never imports this file.
"""

from __future__ import annotations

import argparse
import math
import re
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from PIL import Image

RAMP = " .:^;!+rcixnoeZbO#%8@"
RGB = tuple[float, float, float]
Grid = list[list[RGB]]

DEFAULT_OUTPUT = Path(__file__).resolve().parent.parent / "src/kuro_veil/mascot_frames.py"
RESET = "\x1b[0m"


@dataclass(frozen=True)
class Style:
    char_aspect: float = 0.5
    edge_threshold: float = 0.6
    color_lift: float = 0.3
    saturation: float = 1.3
    black_threshold: float = 0.02
    contrast_low: float = 0.02
    contrast_high: float = 0.3
    density_floor: float = 0.06
    sharpen: float = 1.2
    accent: tuple[int, int, int] = (0xA8, 0x55, 0xF7)
    accent_share: float = 0.12


def luma(color: Sequence[float]) -> float:
    return 0.299 * color[0] + 0.587 * color[1] + 0.114 * color[2]


def _clamp(value: float) -> float:
    return min(max(value, 0.0), 1.0)


def _at(lumas: list[list[float]], x: int, y: int) -> float:
    return lumas[min(max(y, 0), len(lumas) - 1)][min(max(x, 0), len(lumas[0]) - 1)]


def sobel(lumas: list[list[float]], x: int, y: int) -> tuple[float, float]:
    tl, t, tr = (_at(lumas, x + dx, y - 1) for dx in (-1, 0, 1))
    left, right = _at(lumas, x - 1, y), _at(lumas, x + 1, y)
    bl, b, br = (_at(lumas, x + dx, y + 1) for dx in (-1, 0, 1))
    return tr + 2 * right + br - (tl + 2 * left + bl), bl + 2 * b + br - (tl + 2 * t + tr)


def edge_glyph(gx: float, gy: float) -> str:
    # The stroke runs perpendicular to the gradient, with y growing downwards.
    angle = math.atan2(gy, gx) % math.pi
    return "|/-\\|"[int(angle / (math.pi / 4) + 0.5)]


def density(value: float, style: Style) -> float:
    x = _clamp((value - style.contrast_low) / (style.contrast_high - style.contrast_low))
    return style.density_floor + (1 - style.density_floor) * x * x * (3 - 2 * x)


def lift(color: RGB, style: Style) -> RGB:
    center = luma(color)
    gamma = 1 / (1 + style.color_lift)
    r, g, b = (_clamp(center + (c - center) * style.saturation) ** gamma for c in color)
    return r, g, b


def cell_glyph(lumas: list[list[float]], x: int, y: int, style: Style) -> str:
    center = lumas[y][x]
    if center <= style.black_threshold:
        return " "
    gx, gy = sobel(lumas, x, y)
    if math.hypot(gx, gy) > style.edge_threshold:
        return edge_glyph(gx, gy)
    blur = sum(_at(lumas, x + dx, y + dy) for dx in (-1, 0, 1) for dy in (-1, 0, 1)) / 9
    sharp = _clamp(center + style.sharpen * (center - blur))
    return RAMP[min(int(density(sharp, style) * len(RAMP)), len(RAMP) - 1)]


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


def content_box(frames: list[Image.Image], cutoff: int = 12) -> tuple[int, int, int, int]:
    boxes = [f.convert("L").point(lambda v: 255 if v > cutoff else 0).getbbox() for f in frames]
    found = [b for b in boxes if b]
    if not found:
        raise ValueError("every frame is black")
    lefts, tops, rights, bottoms = zip(*found, strict=True)
    return min(lefts), min(tops), max(rights), max(bottoms)


def _is_accent(color: RGB, accent: RGB) -> bool:
    if max(color) < 0.4:
        return False
    peak, target = max(color), max(accent)
    return all(abs(c / peak - a / target) < 0.25 for c, a in zip(color, accent, strict=True))


def sample(image: Image.Image, cols: int, rows: int, style: Style) -> tuple[Grid, set]:
    """Average each cell, and list the cells that hold enough of the accent color."""
    accent: RGB = tuple(c / 255 for c in style.accent)  # type: ignore[assignment]
    grid: Grid = []
    accents = set()
    for row in range(rows):
        line: list[RGB] = []
        for col in range(cols):
            x0, x1 = image.width * col // cols, image.width * (col + 1) // cols
            y0, y1 = image.height * row // rows, image.height * (row + 1) // rows
            pixels = [
                tuple(c / 255 for c in image.getpixel((x, y)))
                for y in range(y0, max(y1, y0 + 1))
                for x in range(x0, max(x1, x0 + 1))
            ]
            r, g, b = (sum(channel) / len(pixels) for channel in zip(*pixels, strict=True))
            line.append((r, g, b))
            if sum(_is_accent(p, accent) for p in pixels) >= style.accent_share * len(pixels):
                accents.add((col, row))
        grid.append(line)
    return grid, accents


def render(image: Image.Image, cols: int, style: Style) -> list[str]:
    rows = max(1, round(cols * style.char_aspect * image.height / image.width))
    grid, accents = sample(image, cols, rows, style)
    lumas = [[luma(color) for color in line] for line in grid]
    lines = []
    for y, line in enumerate(grid):
        out, active = [], None
        for x, color in enumerate(line):
            glyph = cell_glyph(lumas, x, y, style)
            if (x, y) in accents:
                glyph = "@" if glyph == " " else glyph
                code = style.accent
            else:
                # Coarser steps let neighbors share one escape sequence.
                code = tuple(min(255, round(c * 255 / 16) * 16) for c in lift(color, style))
            if glyph != " " and code != active:
                out.append("\x1b[38;2;{};{};{}m".format(*code))
                active = code
            out.append(glyph)
        lines.append("".join(out) + (RESET if active else ""))
    return lines


def strip_ansi(line: str) -> str:
    return re.sub(r"\x1b\[[0-9;]*m", "", line)


def bake(path: Path, cols: int, step: int, style: Style) -> list[list[str]]:
    frames = load_frames(path)
    box = content_box(frames)
    return [render(frame.crop(box), cols, style) for frame in frames[::step]]


def to_module(frames: list[list[str]], fps: int) -> str:
    # Most rows repeat between frames, so each unique row is stored once.
    index: dict[str, int] = {}
    table = [tuple(index.setdefault(line, len(index)) for line in frame) for frame in frames]
    width = max(len(strip_ansi(line)) for line in index)
    parts = [
        '"""Generated by tools/bake_mascot.py. Do not edit."""\n',
        f"FPS = {fps}",
        f"WIDTH = {width}",
        f"HEIGHT = {len(frames[0])}",
        "COLOR_LINES = (",
        *(f"    {_literal(line)}," for line in index),
        ")",
        "MONO_LINES = (",
        *(f"    {_literal(strip_ansi(line))}," for line in index),
        ")",
        "FRAMES = (",
        *(f"    {row}," for row in table),
        ")",
    ]
    return "\n".join(parts) + "\n"


def _literal(line: str) -> str:
    escaped = line.replace("\\", "\\\\").replace('"', '\\"').replace("\x1b", "\\x1b")
    return f'"{escaped}"'


def _positive(value: str) -> int:
    number = int(value)
    if number < 1:
        raise ValueError
    return number


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Bake a GIF or PNG sprite sheet for the terminal.")
    parser.add_argument("source", type=Path)
    parser.add_argument("-o", "--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--cols", type=_positive, default=24)
    parser.add_argument("--step", type=_positive, default=2, help="keep one of every STEP frames")
    parser.add_argument("--fps", type=_positive, default=8)
    parser.add_argument("--preview", action="store_true", help="print the first frame and exit")
    args = parser.parse_args(argv)

    frames = bake(args.source, args.cols, args.step, Style())
    if args.preview:
        sys.stdout.write("\n".join(strip_ansi(line) for line in frames[0]) + "\n")
        return 0
    args.output.write_text(to_module(frames, args.fps), encoding="utf-8", newline="\n")
    sys.stderr.write(f"wrote {len(frames)} frames to {args.output}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
