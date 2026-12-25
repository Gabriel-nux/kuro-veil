"""Turn an animated GIF or a horizontal PNG sprite sheet into half-block pixel art for the terminal.

    python tools/bake_mascot.py path/to/mascot.gif
    python tools/bake_mascot.py path/to/mascot.gif --export-gif --export-ico

Needs Pillow and numpy (pip install "kuro-veil[tools]"). The installed package never imports this.
"""

from __future__ import annotations

import argparse
import base64
import json
import string
import sys
import textwrap
import zlib
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import NamedTuple

import numpy as np
from PIL import Image

ROOT = Path(__file__).resolve().parent.parent
MODULE = ROOT / "src/kuro_veil/mascot_frames.py"
GIF = ROOT / "docs/assets/kuro-veil-mascot.gif"
ICON = ROOT / "installer/assets/kuro_veil.ico"

CLEAR = "."
INKS = string.ascii_letters + string.digits
LUMA = np.array([0.299, 0.587, 0.114])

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
DEFAULT_MS = 60
LAPS = 12
LIT = 0.36
ICON_SIZES = (16, 32, 48, 256)

Box = tuple[int, int, int, int]


class Preset(NamedTuple):
    """A size in characters. Each one holds two square pixels, one over the other."""

    name: str
    cols: int
    rows: int


PRESETS = (
    Preset("TINY", 20, 12),
    Preset("COMPACT", 23, 14),
    Preset("HEADER", 30, 18),
    Preset("STAGE", 46, 28),
    Preset("SHOWCASE", 53, 32),
)


@dataclass(frozen=True)
class Look:
    black_threshold: int = 6
    lift: float = 1.15
    gamma: float = 0.75
    sharpness: float = 1.6
    saturation: float = 1.3
    coverage: float = 0.42
    accent_share: float = 0.3
    hold: int = 14


class Art(NamedTuple):
    """One animation as arrays of (frame, y, x): which pixels are solid, and their RGB colors."""

    solid: np.ndarray
    colors: np.ndarray


def load_frames(path: Path) -> tuple[np.ndarray, int]:
    """Every composed frame as RGBA, and how long each lasts. Pillow applies the disposal method."""
    with Image.open(path) as image:
        count = getattr(image, "n_frames", 1)
        if count > 1:
            frames = []
            for index in range(count):
                image.seek(index)
                frames.append(np.asarray(image.convert("RGBA")))
            return np.stack(frames), int(image.info.get("duration") or DEFAULT_MS)
        sheet = np.asarray(image.convert("RGBA"))
    side = sheet.shape[0]
    if sheet.shape[1] % side:
        raise ValueError("a sprite sheet must be one row of square frames")
    return np.stack(np.split(sheet, sheet.shape[1] // side, axis=1)), DEFAULT_MS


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


def saturate(colors: np.ndarray, amount: float) -> np.ndarray:
    gray = 255 * luma(colors)[..., None]
    return np.clip(gray + (colors - gray) * amount, 0, 255)


def lanczos(
    planes: np.ndarray, cols: int, rows: int, x: float, y: float, step: float
) -> np.ndarray:
    """Resample the window of cols x rows steps that starts at x, y. It may leave the picture."""
    spare = 1 + int(
        max(0, -x, -y, x + cols * step - planes.shape[2], y + rows * step - planes.shape[1])
    )
    window = (x + spare, y + spare, x + spare + cols * step, y + spare + rows * step)
    padded = np.pad(planes, ((0, 0), (spare, spare), (spare, spare))).astype(np.float32)
    size, best = (cols, rows), Image.Resampling.LANCZOS
    return np.stack([np.asarray(Image.fromarray(p).resize(size, best, window)) for p in padded])


def render(
    frames: np.ndarray, mask: np.ndarray, accents: np.ndarray, preset: Preset, look: Look
) -> Art:
    """Fit the cat, with nothing around it, in a grid of square pixels."""
    left, top, right, bottom = content_box(mask)
    high, wide = 2 * preset.rows, preset.cols
    step = max((bottom - top) / high, (right - left) / wide)
    # He stands on the last row. What is spare goes above, and half to each side.
    x, y = (left + right - wide * step) / 2, bottom - high * step
    down = coverage(high, frames.shape[1], y, step)
    across = coverage(wide, frames.shape[2], x, step).T

    def area(values: np.ndarray) -> np.ndarray:
        return down @ values @ across

    rgb = frames[..., :3].astype(float)
    light = luma(rgb)
    share = area(mask.astype(float))
    safe = np.maximum(share, 1e-6)
    # Bright pixels weigh more, so the thin rim keeps its hue beside the dark fur.
    weight = mask * (0.1 + light)
    colors = np.stack([area(rgb[..., c] * weight) for c in range(3)], -1)
    colors = saturate(colors / np.maximum(area(weight), 1e-6)[..., None], look.saturation)

    # Lanczos sharpens the brightness alone. On each channel it would leave halos of other hues.
    sharp = lanczos(mask * light, wide, high, x, y, step)
    flat = area(mask * light)
    tone = np.clip((flat + look.sharpness * (sharp - flat)) / safe, 0, 1)
    want = np.clip(look.lift * tone**look.gamma, 0, 1)
    drawn = colors / np.maximum(luma(colors), 1e-3)[..., None] * want[..., None]
    drawn = np.clip(drawn, 0, 255)
    # A hue that cannot get that bright goes on towards white.
    drawn = np.clip(drawn + 0.6 * 255 * (want - luma(drawn))[..., None], 0, 255)

    part = area(accents.astype(float))
    shade = np.stack([area(rgb[..., c] * accents) for c in range(3)], -1)
    shade = saturate(shade / np.maximum(part, 1e-6)[..., None], look.saturation)
    drawn = np.where((part >= look.accent_share)[..., None], shade, drawn)
    solid = share >= look.coverage
    return steady(Art(solid, np.where(solid[..., None], drawn, 0)), look.hold)


def steady(art: Art, hold: int) -> Art:
    """Keep a pixel as it was until it changes enough to matter, or the shading would shimmer."""
    colors = np.rint(art.colors).astype(int)
    fresh, settled = colors.copy(), None
    # Each lap starts from the end of the one before. The loop closes once a lap changes nothing.
    for index in (i for _ in range(LAPS) for i in range(len(colors))):
        if index == 0:
            state = colors.tobytes()
            if state == settled:
                break
            settled = state
        alike = abs(fresh[index] - colors[index - 1]).max(-1) < hold
        alike &= art.solid[index] & art.solid[index - 1]
        colors[index] = np.where(alike[..., None], colors[index - 1], fresh[index])
    return Art(art.solid, colors)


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


def pack(inks: np.ndarray) -> str:
    """Frames of ink letters as text: each XORed with the one before, then deflated."""
    flat = inks.reshape(len(inks), -1)
    changes = np.vstack([flat[:1], flat[1:] ^ flat[:-1]])
    return base64.b85encode(zlib.compress(changes.tobytes(), 9)).decode("ascii")


def to_module(baked: dict[Preset, Art], palette: np.ndarray, fps: float) -> str:
    letters = np.frombuffer(INKS.encode("ascii"), np.uint8)
    table = {INKS[i]: ";".join(map(str, color)) for i, color in enumerate(palette.tolist())}
    lit = "".join(i for i, tone in zip(INKS, luma(palette), strict=False) if tone >= LIT)
    parts = [
        '"""Generated by tools/bake_mascot.py. Do not edit."""\n',
        f"FPS = {fps:g}",
        f"LIT = {json.dumps(lit)}",
        "INKS = {",
        *(f"    {json.dumps(ink)}: {json.dumps(color)}," for ink, color in table.items()),
        "}",
    ]
    for preset, art in baked.items():
        inks = np.where(art.solid, letters[nearest_ink(art.colors, palette)], ord(CLEAR))
        parts += [
            f"{preset.name} = (",
            f"    {preset.cols},",
            f"    {preset.rows},",
            f"    {len(inks)},",
            *(f"    {json.dumps(line)}" for line in textwrap.wrap(pack(inks.astype(np.uint8)), 92)),
            ")",
        ]
    return "\n".join(parts) + "\n"


def export_gif(art: Art, palette: np.ndarray, path: Path, duration: int, scale: int = 8) -> None:
    """Every pixel as a square over the dark background of GitHub, as a seamless loop."""
    shades = np.vstack([CANVAS, palette])
    inks = np.where(art.solid, 1 + nearest_ink(art.colors, palette), 0).astype(np.uint8)
    inks = np.pad(inks, ((0, 0), (1, 1), (1, 1))).repeat(scale, 1).repeat(scale, 2)
    frames = [Image.fromarray(ink, "P") for ink in inks]
    for frame in frames:
        frame.putpalette(shades.astype(np.uint8).tobytes())
    path.parent.mkdir(parents=True, exist_ok=True)
    frames[0].save(
        path, save_all=True, append_images=frames[1:], duration=duration, loop=0, disposal=1
    )


def export_icon(frame: np.ndarray, mask: np.ndarray, accents: np.ndarray, path: Path) -> None:
    """The whole cat where there is room, and only the face at the sizes of a title bar."""
    lifted = lift_colors(frame[..., :3].astype(float), 1.35, 1.2)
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


def main(argv: Sequence[str] | None = None) -> int:
    look = Look()
    parser = argparse.ArgumentParser(description="Bake a GIF or PNG sprite sheet into pixel art.")
    parser.add_argument("source", type=Path)
    parser.add_argument("-o", "--output", type=Path, default=MODULE)
    for name in ("lift", "gamma", "sharpness", "saturation"):
        parser.add_argument(f"--{name}", type=float, default=getattr(look, name))
    parser.add_argument("--black-threshold", type=int, default=look.black_threshold)
    parser.add_argument("--export-gif", type=Path, nargs="?", const=GIF, metavar="FILE")
    parser.add_argument("--export-ico", type=Path, nargs="?", const=ICON, metavar="FILE")
    args = parser.parse_args(argv)
    look = Look(args.black_threshold, args.lift, args.gamma, args.sharpness, args.saturation)

    frames, duration = load_frames(args.source)
    source = native(frames)
    mask = body_mask(source, look.black_threshold)
    accents = accent_mask(source, mask)
    baked = {preset: render(source, mask, accents, preset, look) for preset in PRESETS}
    used = np.concatenate([art.colors[art.solid] for art in baked.values()])
    palette = quantize(used, len(INKS), ACCENTS)
    module = to_module(baked, palette, round(1000 / duration, 2))
    args.output.write_text(module, encoding="utf-8", newline="\n")
    sys.stderr.write(f"wrote {args.output}\n")
    if args.export_gif:
        export_gif(baked[PRESETS[-1]], palette, args.export_gif, duration)
        sys.stderr.write(f"wrote {args.export_gif}\n")
    if args.export_ico:
        export_icon(source[0], mask[0], accents[0], args.export_ico)
        sys.stderr.write(f"wrote {args.export_ico}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
