"""Kuro and a fox, shown while the Guard is on. Pixel art: every character holds two pixels."""

from __future__ import annotations

from . import duo_frames as art
from .mascot import RESET, Preset

CLEAR = "."


class Scene(Preset):
    """An animation whose rows are pairs of pixel rows, one letter for the ink of each pixel."""

    def __init__(
        self,
        cols: int,
        rows: int,
        pixels: tuple[tuple[str, str], ...],
        frames: tuple[tuple[int, ...], ...],
    ) -> None:
        super().__init__(cols, rows, pixels, frames, art.INKS)
        self._plain: dict[int, str] = {}

    def frame(self, tick: int, color: bool) -> list[str]:
        draw = self._paint if color else self._outline
        return [draw(row) for row in self.frames[tick % len(self.frames)]]

    def _outline(self, row: int) -> str:
        """Without color the dark fur is left out, and the bright inks draw the shapes."""
        if row not in self._plain:
            pairs = zip(*self.lines[row], strict=True)
            text = "".join(" ▄▀█"[2 * (a in art.LIT) + (b in art.LIT)] for a, b in pairs)
            self._plain[row] = text.rstrip()
        return self._plain[row]

    def _paint(self, row: int) -> str:
        if row not in self._painted:
            out, front, back = [], CLEAR, CLEAR
            for upper, lower in zip(*self.lines[row], strict=True):
                ink, below = (upper, lower) if upper != CLEAR else (lower, CLEAR)
                style = []
                if ink not in (CLEAR, front):
                    style.append(f"38;2;{self._inks[ink]}")
                    front = ink
                if below != back:
                    style.append("49" if below == CLEAR else f"48;2;{self._inks[below]}")
                    back = below
                if style:
                    out.append(f"\x1b[{';'.join(style)}m")
                out.append(" " if ink == CLEAR else "▄" if upper == CLEAR else "▀")
            self._painted[row] = "".join(out) + (RESET if out else "")
        return self._painted[row]


SMALL = Scene(*art.SMALL)
MEDIUM = Scene(*art.MEDIUM)
LARGE = Scene(*art.LARGE)
PRESETS = (LARGE, MEDIUM, SMALL)


def pose(seconds: float) -> int:
    # Ticks add up to a hair less than a multiple of HOLD, which would hold a frame twice.
    return int(seconds / art.HOLD + 1e-6) % len(SMALL.frames)
