"""Turn an animated GIF or a horizontal PNG sprite sheet into ASCII art for the terminal.

    python tools/bake_mascot.py path/to/mascot.gif
    python tools/bake_mascot.py path/to/mascot.gif --export-gif --export-ico

Needs Pillow and numpy (pip install "kuro-veil[tools]"). The installed package never imports this.
"""

from __future__ import annotations

import argparse
import json
import string
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import NamedTuple

import numpy as np
from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parent.parent
MODULE = ROOT / "src/kuro_veil/mascot_frames.py"
GIF = ROOT / "docs/assets/kuro-veil-ascii.gif"
ICON = ROOT / "installer/assets/kuro_veil.ico"

RAMP = " .'`^\",:;Il!i><~+_-?][}{1)(|\\/tfjrxnuvczXYUJCLQ0OZmwqpdbkhao*#MW&8%B@$"
EDGES = "|/-\\"
GLYPHS = np.array(list(RAMP + EDGES))
INKS = string.ascii_letters
LUMA = np.array([0.299, 0.587, 0.114])
CHAR_ASPECT = 0.5

ACCENTS = np.array(
    [
        (0x4C, 0x1D, 0x95),
        (0xA8, 0x55, 0xF7),
        (0xC0, 0x84, 0xFC),
        (0xD9, 0x36, 0xF4),
        (0xE8, 0x79, 0xF9),
        (0xEA, 0xCF, 0xFF),
    ]
)
CANVAS = (0x0D, 0x11, 0x17)
FONTS = (
    "CascadiaMono.ttf",
    "JetBrainsMono-Regular.ttf",
    "consola.ttf",
    "DejaVuSansMono.ttf",
    "Menlo.ttc",
)
GIF_FPS = 20
GIF_COLORS = 56
LAPS = 12
ICON_SIZES = (16, 32, 48, 256)

Box = tuple[int, int, int, int]


class Preset(NamedTuple):
    name: str
    cols: int
    rows: int


PRESETS = (
    Preset("COMPACT", 24, 12),
    Preset("HEADER", 34, 16),
    Preset("STAGE", 48, 23),
    Preset("SHOWCASE", 84, 40),
)
POSTER = Preset("POSTER", 100, 54)


@dataclass(frozen=True)
class Look:
    black_threshold: int = 6
    edge_threshold: float = 2.0
    lift: float = 1.35
    saturation: float = 1.2
    gamma: float = 0.7
    coverage: float = 0.45
    accent_share: float = 0.25
    hold_levels: int = 4
    hold_color: int = 26


class Cells(NamedTuple):
    """One animation as arrays of (frame, row, column): an index into GLYPHS, and an RGB color."""

    glyphs: np.ndarray
    colors: np.ndarray


def load_frames(path: Path) -> np.ndarray:
    """Read every composed frame as RGBA. Pillow applies the disposal method of a GIF."""
    with Image.open(path) as image:
        count = getattr(image, "n_frames", 1)
        if count > 1:
            frames = []
            for index in range(count):
                image.seek(index)
                frames.append(np.asarray(image.convert("RGBA")))
            return np.stack(frames)
        sheet = np.asarray(image.convert("RGBA"))
    side = sheet.shape[0]
    if sheet.shape[1] % side:
        raise ValueError("a sprite sheet must be one row of square frames")
    return np.stack(np.split(sheet, sheet.shape[1] // side, axis=1))


def native(frames: np.ndarray) -> np.ndarray:
    """Undo an exact enlargement of pixel art, which only costs time and memory."""
    height, width = frames.shape[1:3]
    for scale in range(min(height, width) // 32, 1, -1):
        if height % scale or width % scale:
            continue
        small = frames[:, ::scale, ::scale]
        if all(
            (np.kron(a, np.ones((scale, scale, 1), a.dtype)) == b).all()
            for a, b in zip(small, frames, strict=True)
        ):
            return small
    return frames


def spread(seeds: np.ndarray, allowed: np.ndarray) -> np.ndarray:
    """Everything allowed that touches a seed, directly or through its neighbors."""
    seen = seeds & allowed
    while True:
        wide = np.pad(seen, ((0, 0), (1, 1), (1, 1)))
        grown = seen | wide[:, :-2, 1:-1] | wide[:, 2:, 1:-1] | wide[:, 1:-1, :-2]
        grown = (grown | wide[:, 1:-1, 2:]) & allowed
        if np.array_equal(grown, seen):
            return seen
        seen = grown


def body_mask(frames: np.ndarray, threshold: int) -> np.ndarray:
    """Flood-fill the dark backdrop from the border. Black fur inside the body stays."""
    dark = (frames[..., :3].max(-1) <= threshold) | (frames[..., 3] < 128)
    border = np.zeros_like(dark)
    border[:, [0, -1]] = border[:, :, [0, -1]] = True
    return ~spread(border, dark)


def accent_mask(frames: np.ndarray, mask: np.ndarray) -> np.ndarray:
    """Eyes, ears, and gem: vivid areas inside the body. What reaches the outline is rim light."""
    rgb = frames[..., :3].astype(int)
    purple = np.minimum(rgb[..., 0], rgb[..., 2]) > rgb[..., 1] + 25
    vivid = mask & (purple | (rgb.min(-1) > 200))
    inner = vivid & ~spread(~surrounded(mask), vivid)
    # A line between two legs has no pixel with vivid ones all around it.
    return spread(surrounded(inner), inner)


def surrounded(area: np.ndarray) -> np.ndarray:
    """The pixels whose eight neighbors are also in the area."""
    wide = np.pad(area, ((0, 0), (1, 1), (1, 1)))
    rows = wide[:, :-2] & wide[:, 1:-1] & wide[:, 2:]
    return rows[..., :-2] & rows[..., 1:-1] & rows[..., 2:]


def content_box(mask: np.ndarray) -> Box:
    ys, xs = np.flatnonzero(mask.any((0, 2))), np.flatnonzero(mask.any((0, 1)))
    if not len(ys):
        raise ValueError("every frame is empty")
    return int(xs[0]), int(ys[0]), int(xs[-1]) + 1, int(ys[-1]) + 1


def retime(frames: np.ndarray, count: int) -> np.ndarray:
    """Blend neighbors into a new frame count. The last frame leads into the first."""
    position = np.arange(count) * len(frames) / count
    index = position.astype(int)
    share = (position - index).reshape(-1, *[1] * (frames.ndim - 1))
    return frames[index % len(frames)] * (1 - share) + frames[(index + 1) % len(frames)] * share


def coverage(cells: int, size: int, start: float, step: float) -> np.ndarray:
    """How much of every pixel falls in every cell, so a product with it is an area average."""
    edges, pixels = start + np.arange(cells + 1) * step, np.arange(size)
    overlap = np.minimum(edges[1:, None], pixels + 1) - np.maximum(edges[:-1, None], pixels)
    return np.clip(overlap, 0, None) / step


def luma(colors: np.ndarray) -> np.ndarray:
    return colors @ LUMA / 255


def lift_colors(colors: np.ndarray, lift: float, saturation: float) -> np.ndarray:
    """Raise the value of dark colors much more than of bright ones, keeping the hue."""
    gray = 255 * luma(colors)[..., None]
    vivid = np.clip(gray + (colors - gray) * saturation, 0, 255)
    value = vivid.max(-1, keepdims=True) / 255
    raised = np.clip(lift * np.sqrt(value), 0, 1)
    return np.clip(vivid * raised / np.maximum(value, 1e-6), 0, 255)


def sobel(field: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
    """Magnitude of the gradient, and its angle on the screen in [0, 180)."""
    p = np.pad(field, [(0, 0)] * (field.ndim - 2) + [(1, 1), (1, 1)])
    left = p[..., :-2, :-2] + 2 * p[..., 1:-1, :-2] + p[..., 2:, :-2]
    right = p[..., :-2, 2:] + 2 * p[..., 1:-1, 2:] + p[..., 2:, 2:]
    top = p[..., :-2, :-2] + 2 * p[..., :-2, 1:-1] + p[..., :-2, 2:]
    bottom = p[..., 2:, :-2] + 2 * p[..., 2:, 1:-1] + p[..., 2:, 2:]
    gx, gy = right - left, bottom - top
    # A cell is taller than wide, so a step down covers more of the screen than a step right.
    return np.hypot(gx, gy), np.degrees(np.arctan2(gy * CHAR_ASPECT, gx)) % 180


def edge_glyphs(angle: np.ndarray) -> np.ndarray:
    """The stroke that runs along the edge, at a right angle to the gradient."""
    return len(RAMP) + ((angle + 22.5) // 45).astype(int) % 4


def render(
    frames: np.ndarray, mask: np.ndarray, accents: np.ndarray, preset: Preset, look: Look
) -> Cells:
    left, top, right, bottom = content_box(mask)
    tall = max((bottom - top) / preset.rows, (right - left) / preset.cols / CHAR_ASPECT)
    wide = tall * CHAR_ASPECT
    x = (left + right - preset.cols * wide) / 2
    down = coverage(preset.rows, frames.shape[1], bottom - preset.rows * tall, tall)
    across = coverage(preset.cols, frames.shape[2], x, wide).T

    def area(values: np.ndarray) -> np.ndarray:
        return down @ values @ across

    rgb = frames[..., :3].astype(float)
    light = luma(rgb)
    solid = area(mask.astype(float))
    safe = np.maximum(solid, 1e-6)
    weight = mask * (0.05 + light)
    average = [area(rgb[..., c] * weight) for c in range(3)]
    colors = np.stack(average, -1) / np.maximum(area(weight), 1e-6)[..., None]
    colors = lift_colors(colors, look.lift, look.saturation)
    # A cubic mean keeps the thin bright rim that a plain average would wash out.
    tone = np.clip(np.cbrt(area(mask * light**3) / safe), 0, 1)

    magnitude, angle = sobel(tone * solid + 0.5 * solid)
    levels = 1 + np.rint(tone**look.gamma * (len(RAMP) - 2)).astype(int)

    share = area(accents)
    shade = np.stack([area(rgb[..., c] * accents) for c in range(3)], -1)
    shade /= np.maximum(share, 1e-6)[..., None]
    vivid = share >= look.accent_share
    nearest = ((shade[..., None, :] - ACCENTS) ** 2).sum(-1).argmin(-1)
    colors = np.where(vivid[..., None], ACCENTS[nearest], colors)
    levels = np.where(vivid, np.maximum(levels, RAMP.index("#")), levels)

    edges = (magnitude > look.edge_threshold) & ~vivid
    glyphs = np.where(edges, edge_glyphs(angle), levels)
    empty = solid < look.coverage
    return steady(Cells(np.where(empty, 0, glyphs), np.where(empty[..., None], 0, colors)), look)


def steady(cells: Cells, look: Look) -> Cells:
    """Keep a cell as it was until it changes enough to matter, or the shading would shimmer."""
    glyphs, colors = cells.glyphs.copy(), np.rint(cells.colors).astype(int)
    shaded = (cells.glyphs > 0) & (cells.glyphs < len(RAMP))
    # Each lap starts from the end of the one before. The loop closes once a lap changes nothing.
    settled = None
    for index in (i for _ in range(LAPS) for i in range(len(glyphs))):
        if index == 0:
            state = glyphs.tobytes() + colors.tobytes()
            if state == settled:
                break
            settled = state
        near = shaded[index] & (glyphs[index - 1] > 0) & (glyphs[index - 1] < len(RAMP))
        near &= abs(cells.glyphs[index] - glyphs[index - 1]) < look.hold_levels
        glyphs[index] = np.where(near, glyphs[index - 1], cells.glyphs[index])
        alike = abs(cells.colors[index] - colors[index - 1]).max(-1) < look.hold_color
        alike &= (glyphs[index] > 0) & (glyphs[index - 1] > 0)
        fresh = np.rint(cells.colors[index]).astype(int)
        colors[index] = np.where(alike[..., None], colors[index - 1], fresh)
    return Cells(glyphs, colors)


def quantize(colors: np.ndarray, count: int, exact: np.ndarray) -> np.ndarray:
    """Reduce a list of colors to a palette that holds the exact ones."""
    strip = Image.fromarray(colors.reshape(1, -1, 3).astype(np.uint8))
    found = strip.quantize(count - len(exact), Image.Quantize.MEDIANCUT).getpalette()
    palette = np.array(found).reshape(-1, 3)[: count - len(exact)]
    return np.unique(np.vstack([exact, palette]), axis=0)


def nearest_ink(colors: np.ndarray, palette: np.ndarray) -> np.ndarray:
    packed = np.rint(colors).astype(int) @ (1 << 16, 1 << 8, 1)
    unique, places = np.unique(packed, return_inverse=True)
    known = np.stack([unique >> 16, unique >> 8 & 255, unique & 255], -1)
    distance = ((known[:, None] - palette.astype(int)) ** 2).sum(-1)
    return distance.argmin(-1)[places].reshape(packed.shape)


def encode_row(glyphs: np.ndarray, inks: np.ndarray) -> tuple[str, str]:
    """The text of a row, and its colors as runs: "3a2b" is three cells of a, then two of b."""
    text = "".join(GLYPHS[glyphs]).rstrip()
    solid = np.flatnonzero(glyphs)
    if not len(solid):
        return "", ""
    # A blank shows no color, so it extends the run it is in.
    runs = [(int(inks[solid[0]]), 0)]
    for index in solid[1:]:
        if inks[index] != runs[-1][0]:
            runs.append((int(inks[index]), int(index)))
    ends = [start for _, start in runs[1:]] + [len(text)]
    return text, "".join(
        f"{end - start}{INKS[ink]}" for (ink, start), end in zip(runs, ends, strict=True)
    )


def to_module(baked: dict[Preset, Cells], fps: int) -> str:
    used = np.concatenate([cells.colors[cells.glyphs > 0] for cells in baked.values()])
    palette = quantize(used, len(INKS), ACCENTS)
    table = {INKS[i]: ";".join(map(str, color)) for i, color in enumerate(palette.tolist())}
    parts = [
        '"""Generated by tools/bake_mascot.py. Do not edit."""\n',
        f"FPS = {fps}",
        f"INKS = {json.dumps(table)}",
    ]
    for preset, cells in baked.items():
        inks = nearest_ink(cells.colors, palette)
        # Many rows repeat between frames, so each unique row is stored once.
        index: dict[tuple[str, str], int] = {}
        order = [
            tuple(index.setdefault(encode_row(*row), len(index)) for row in zip(*pair, strict=True))
            for pair in zip(cells.glyphs, inks, strict=True)
        ]
        parts += [
            f"{preset.name} = (",
            f"    {preset.cols},",
            f"    {preset.rows},",
            "    (",
            *(f"        ({json.dumps(text)}, {json.dumps(runs)})," for text, runs in index),
            "    ),",
            "    (",
            *(f"        {row}," for row in order),
            "    ),",
            ")",
        ]
    return "\n".join(parts) + "\n"


def find_font(size: int) -> ImageFont.FreeTypeFont:
    for name in FONTS:
        try:
            return ImageFont.truetype(name, size)
        except OSError:
            continue
    raise ValueError(f"none of these fonts is installed: {', '.join(FONTS)}")


def glyph_atlas(width: int) -> np.ndarray:
    """The ink of every glyph as a (glyph, height, width) mask from 0 to 1."""
    height = round(width / CHAR_ASPECT)
    size = 6
    while find_font(size + 1).getlength("M") <= width:
        size += 1
    font, tiles = find_font(size), []
    for glyph in GLYPHS:
        tile = Image.new("L", (width, height))
        ImageDraw.Draw(tile).text((width / 2, height * 0.76), glyph, 255, font, anchor="ms")
        tiles.append(np.asarray(tile) / 255)
    return np.stack(tiles) ** 0.8


def export_gif(cells: Cells, path: Path, width: int = 8) -> None:
    """Draw the characters over the dark background of GitHub, as a seamless loop."""
    palette = quantize(cells.colors[cells.glyphs > 0], 24, ACCENTS)
    colors, atlas = palette[nearest_ink(cells.colors, palette)], glyph_atlas(width)
    canvas, images = np.array(CANVAS), []
    for glyphs, inks in zip(cells.glyphs, colors, strict=True):
        ink = atlas[glyphs][..., None]
        tiles = canvas + ink * (inks[:, :, None, None] - canvas)
        rows, cols, high, wide, _ = tiles.shape
        images.append(np.rint(tiles.transpose(0, 2, 1, 3, 4)).reshape(rows * high, cols * wide, 3))
    drawn = np.concatenate([image[(image != canvas).any(-1)] for image in images[::8]])
    shades = quantize(drawn, GIF_COLORS, np.vstack([CANVAS, ACCENTS]))
    # A shade next to the background would show up as a stain on it.
    shades = np.vstack([canvas, shades[abs(shades - canvas).max(-1) > 6]])
    frames = [Image.fromarray(nearest_ink(image, shades).astype(np.uint8), "P") for image in images]
    for frame in frames:
        frame.putpalette(shades.astype(np.uint8).tobytes())
    path.parent.mkdir(parents=True, exist_ok=True)
    frames[0].save(
        path, save_all=True, append_images=frames[1:], duration=1000 // GIF_FPS, loop=0, disposal=1
    )


def export_icon(
    frame: np.ndarray, mask: np.ndarray, accents: np.ndarray, look: Look, path: Path
) -> None:
    """The whole cat where there is room, and only the face at the sizes of a title bar."""
    lifted = lift_colors(frame[..., :3].astype(float), look.lift, look.saturation)
    _, top, _, bottom = content_box(mask[None])
    part = np.zeros_like(mask)
    part[top : top + round((bottom - top) * 0.42)] = True
    # The tip of the tail can be as high as the ears, but only the head holds the eyes.
    head = spread((accents if accents[part].any() else mask)[None], (mask & part)[None])[0]
    images = []
    for size in ICON_SIZES:
        shown = head if size < 48 else mask
        rgba = Image.fromarray(np.dstack([lifted, 255 * shown]).astype(np.uint8))
        x0, y0, x1, y1 = content_box(shown[None])
        side = max(x1 - x0, y1 - y0)
        square = Image.new("RGBA", (side, side))
        square.paste(rgba.crop((x0, y0, x1, y1)), ((side - x1 + x0) // 2, (side - y1 + y0) // 2))
        scale = Image.Resampling.NEAREST if size > side else Image.Resampling.BOX
        images.append(square.resize((size, size), scale))
    path.parent.mkdir(parents=True, exist_ok=True)
    images[-1].save(path, sizes=[image.size for image in images], append_images=images[:-1])


def _positive(value: str) -> int:
    number = int(value)
    if number < 1:
        raise ValueError
    return number


def main(argv: Sequence[str] | None = None) -> int:
    look = Look()
    parser = argparse.ArgumentParser(description="Bake a GIF or PNG sprite sheet into ASCII art.")
    parser.add_argument("source", type=Path)
    parser.add_argument("-o", "--output", type=Path, default=MODULE)
    parser.add_argument("--fps", type=_positive, default=24)
    parser.add_argument("--source-fps", type=float, default=1000 / 60, help="speed of the source")
    parser.add_argument("--lift", type=float, default=look.lift)
    parser.add_argument("--saturation", type=float, default=look.saturation)
    parser.add_argument("--edge-threshold", type=float, default=look.edge_threshold)
    parser.add_argument("--black-threshold", type=int, default=look.black_threshold)
    parser.add_argument("--export-gif", type=Path, nargs="?", const=GIF, metavar="FILE")
    parser.add_argument("--export-ico", type=Path, nargs="?", const=ICON, metavar="FILE")
    args = parser.parse_args(argv)
    look = Look(args.black_threshold, args.edge_threshold, args.lift, args.saturation)

    source = native(load_frames(args.source))
    mask = body_mask(source, look.black_threshold)
    accents = accent_mask(source, mask)

    def baked(preset: Preset, fps: int) -> Cells:
        count = max(1, round(len(source) / args.source_fps * fps))
        solid = retime(mask.astype(float), count)
        # Blending the colors by their mask keeps the backdrop from darkening a moving outline.
        colors = retime(source[..., :3] * mask[..., None].astype(float), count)
        colors /= np.maximum(solid, 1e-6)[..., None]
        return render(colors, solid, retime(accents.astype(float), count), preset, look)

    module = to_module({preset: baked(preset, args.fps) for preset in PRESETS}, args.fps)
    args.output.write_text(module, encoding="utf-8", newline="\n")
    sys.stderr.write(f"wrote {args.output}\n")
    if args.export_gif:
        export_gif(baked(POSTER, GIF_FPS), args.export_gif)
        sys.stderr.write(f"wrote {args.export_gif}\n")
    if args.export_ico:
        export_icon(source[0], mask[0], accents[0], look, args.export_ico)
        sys.stderr.write(f"wrote {args.export_ico}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
