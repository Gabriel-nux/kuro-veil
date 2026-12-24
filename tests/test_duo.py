import re
import runpy

import draw_duo
import numpy as np
import pytest
from PIL import Image

from kuro_veil import duo, duo_frames, theme

SIZES = list(zip(duo.PRESETS, reversed(draw_duo.SIZES), strict=True))
INKS = {value: ink for ink, value in duo_frames.INKS.items()}
KURO, FOX = "abcdefgit", "mnopqrs"


def pixels(rows, cols):
    """What a terminal shows, read back from the escape sequences: one ink for each pixel."""
    shown = []
    for row in rows:
        front = back = duo.CLEAR
        top, bottom = "", ""
        for style, char in re.findall(r"\x1b\[([0-9;]*)m|(.)", row):
            if char:
                over, under = {" ": (back, back), "▀": (front, back), "▄": (back, front)}[char]
                top, bottom = top + over, bottom + under
                continue
            if style == "0":
                front = back = duo.CLEAR
            for part in re.findall(r"38;2;\d+;\d+;\d+|48;2;\d+;\d+;\d+|49", style):
                if part == "49":
                    back = duo.CLEAR
                elif part.startswith("38"):
                    front = INKS[part[5:]]
                else:
                    back = INKS[part[5:]]
        assert (front, back) == (duo.CLEAR, duo.CLEAR)  # nothing leaks into the next line
        shown += [top.ljust(cols, duo.CLEAR), bottom.ljust(cols, duo.CLEAR)]
    return shown


@pytest.mark.parametrize(("preset", "size"), SIZES)
def test_the_terminal_shows_the_drawing_pixel_by_pixel(preset, size):
    assert (preset.cols, preset.rows) == (size.cols, size.rows)
    assert len(preset.frames) == draw_duo.COUNT
    for index in range(draw_duo.COUNT):
        painted = preset.frame(index, True)
        assert len(painted) == preset.rows
        assert max(map(theme.width, painted)) <= preset.cols
        drawn = draw_duo.frame(size, index)
        shown = np.array([list(row.encode()) for row in pixels(painted, preset.cols)])
        # Another version of Pillow may round the edge of a curve in another way.
        assert (shown != drawn).mean() < 0.01


@pytest.mark.parametrize("color", [True, False])
@pytest.mark.parametrize("preset", duo.PRESETS)
def test_only_half_blocks_are_used_and_every_old_code_page_has_them(preset, color):
    text = "".join(theme.strip_ansi("".join(preset.frame(i, color))) for i in range(16))
    assert set(text) <= set(" ▀▄█")
    assert text.encode("cp850").decode("cp850") == text == text.encode("cp437").decode("cp437")
    assert color or not any("\x1b" in row for row in preset.frame(0, color))


@pytest.mark.parametrize("preset", duo.PRESETS)
def test_both_are_whole_and_apart_in_every_frame(preset):
    half = preset.cols // 2
    for index in range(draw_duo.COUNT):
        shown = pixels(preset.frame(index, True), preset.cols)
        kuro = sum(ink in KURO for row in shown for ink in row[:half])
        fox = sum(ink in FOX for row in shown for ink in row[half - 2 :])
        assert min(kuro, fox) > 0.25 * half * len(shown)
        assert not any(ink in FOX for row in shown for ink in row[: half - 4])


@pytest.mark.parametrize("preset", duo.PRESETS)
def test_without_color_the_outline_of_kuro_still_shows(preset):
    for row in preset.frame(15, False):
        assert row == row.rstrip()
    lit = [row[: preset.cols // 2].strip() for row in preset.frame(15, False)]
    assert sum(map(bool, lit)) >= preset.rows - 2


def test_frames_follow_one_another_at_the_pace_of_the_console():
    assert [duo.pose(tick * 0.075) for tick in range(66)] == [tick // 2 % 16 for tick in range(66)]


def test_the_module_and_the_preview_are_written(tmp_path):
    output, gif = tmp_path / "frames.py", tmp_path / "new" / "duo.gif"
    assert draw_duo.main(["-o", str(output), "--export-gif", str(gif)]) == 0
    written = output.read_bytes()
    assert b"\r" not in written and written.isascii()
    assert max(map(len, written.splitlines())) <= 100
    module = runpy.run_path(str(output))
    assert (module["HOLD"], module["LIT"]) == (duo_frames.HOLD, duo_frames.LIT)
    assert module["INKS"] == duo_frames.INKS
    with Image.open(gif) as image:
        assert (image.size, image.n_frames) == ((80 * 9, 26 * 18), draw_duo.COUNT)
        assert image.info["loop"] == 0
