"""Kuro and a fox, shown while the Guard is on. Pixel art: every character holds two pixels."""

from __future__ import annotations

from . import duo_frames as art
from .mascot import CLEAR, Pair, Preset

__all__ = ["CLEAR", "LARGE", "MEDIUM", "PRESETS", "SMALL", "pose"]


def _scene(
    cols: int, rows: int, lines: tuple[Pair, ...], frames: tuple[tuple[int, ...], ...]
) -> Preset:
    return Preset(cols, rows, len(frames), art.INKS, art.LIT, lambda: (lines, frames))


SMALL = _scene(*art.SMALL)
MEDIUM = _scene(*art.MEDIUM)
LARGE = _scene(*art.LARGE)
PRESETS = (LARGE, MEDIUM, SMALL)


def pose(seconds: float) -> int:
    # Ticks add up to a hair less than a multiple of HOLD, which would hold a frame twice.
    return int(seconds / art.HOLD + 1e-6) % SMALL.count
