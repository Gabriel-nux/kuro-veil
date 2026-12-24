import runpy

import bake_mascot as bake
import pytest
from PIL import Image, ImageDraw

from kuro_veil import theme

PURPLE = (0xA8, 0x55, 0xF7)
FUR = (13, 13, 27)


def scene(offset=0, size=96):
    """A dark body with a black patch inside, a bright rim, and one purple eye."""
    image = Image.new("RGB", (size, size))
    draw = ImageDraw.Draw(image)
    draw.rectangle((16 + offset, 8, 63 + offset, 87), fill=FUR, outline=(197, 201, 241), width=3)
    draw.rectangle((34 + offset, 50, 44 + offset, 60), fill=(0, 0, 0))
    draw.rectangle((24 + offset, 20, 34 + offset, 30), fill=PURPLE)
    return image


def test_only_the_backdrop_connected_to_the_border_is_cleared():
    pixels = bake.cut_out(scene())
    assert pixels[0][0] is pixels[95][95] is pixels[40][5] is None
    assert pixels[70][30] == FUR
    assert pixels[55][39] == (0, 0, 0)


def test_near_black_noise_is_backdrop_but_dark_fur_is_not():
    image = Image.new("RGB", (3, 1), (6, 6, 6))
    image.putpixel((1, 0), (7, 7, 16))
    assert bake.cut_out(image) == [[None, (7, 7, 16), None]]


def test_dark_fur_is_lifted_and_eyes_keep_the_brand_purple():
    assert bake.grade((0, 0, 0)) == (0x22, 0x26, 0x34)
    for shade in (FUR, (21, 22, 40), (34, 36, 59)):
        lifted = bake.grade(shade)
        limits = zip((0x22, 0x26, 0x34), lifted, (0x34, 0x39, 0x4F), strict=True)
        assert all(low <= channel <= high for low, channel, high in limits)
    assert bake.grade(PURPLE) == PURPLE
    assert bake.grade((231, 188, 255)) == (0xE8, 0x79, 0xF9)
    r, g, b = bake.grade((255, 255, 255))
    assert r < g < b


def test_scaling_keeps_the_outline_the_patch_and_the_eye():
    pixels = bake.cut_out(scene())
    small = bake.shrink(pixels, (0, 0, 96, 96), 24, 24)
    assert small[0][0] is None
    assert small[13][9] == bake.grade((0, 0, 0))
    assert small[6][7] == PURPLE
    assert small[10][4] == bake.grade((197, 201, 241))


def test_box_grows_to_the_aspect_without_stretching():
    left, top, right, bottom = bake.widen((10, 10, 50, 110), 1.0)
    assert (right - left, bottom - top) == (100, 100)
    assert bake.widen((0, 0, 100, 50), 1.0) == (0, -50, 100, 50)


def test_half_blocks_use_both_colors_and_a_transparent_background():
    a, b = (1, 2, 3), (4, 5, 6)
    line = bake.render([[a, a, None, a, None], [b, b, b, None, None]])[0]
    assert line == (
        "\x1b[38;2;1;2;3;48;2;4;5;6m▀▀\x1b[38;2;4;5;6;49m▄\x1b[38;2;1;2;3m▀" + bake.RESET
    )


def test_silhouette_is_plain_and_leaves_the_eyes_open():
    assert bake.silhouette([[FUR, PURPLE, FUR, None], [FUR, FUR, None, None]]) == ["█▄▀"]


def test_gif_becomes_an_importable_module(tmp_path):
    source, output = tmp_path / "pet.gif", tmp_path / "frames.py"
    frames = [scene(offset) for offset in (0, 8, 16, 8)]
    frames[0].save(source, save_all=True, append_images=frames[1:], duration=60, loop=0)
    assert bake.main([str(source), "-o", str(output), "--step", "1"]) == 0

    module = runpy.run_path(str(output))
    for name, cols, rows in bake.PRESETS:
        width, height, color_lines, color_frames, plain_lines, plain_frames = module[name]
        assert (width, height, len(color_frames), len(plain_frames)) == (cols, rows, 4, 4)
        assert color_frames[1] == color_frames[3] != color_frames[0]
        assert {len(frame) for frame in (*color_frames, *plain_frames)} == {rows}
        assert max(theme.width(line) for line in color_lines) <= cols
        assert any("▀" in line and "168;85;247" in line for line in color_lines)
        assert set("".join(plain_lines)) <= set(" ▀▄█")
    assert b"\r" not in output.read_bytes()


def test_sprite_sheet_is_split_into_frames(tmp_path):
    sheet = Image.new("RGB", (192, 96))
    sheet.paste(scene(0), (0, 0))
    sheet.paste(scene(6), (96, 0))
    sheet.save(tmp_path / "sheet.png")
    assert len(bake.load_frames(tmp_path / "sheet.png")) == 2


@pytest.mark.parametrize("option", ["--step", "--fps"])
def test_zero_is_refused(option):
    with pytest.raises(SystemExit):
        bake.main(["pet.gif", option, "0"])


def test_bad_sources_are_refused(tmp_path):
    Image.new("RGB", (50, 48)).save(tmp_path / "odd.png")
    with pytest.raises(ValueError, match="square"):
        bake.load_frames(tmp_path / "odd.png")
    with pytest.raises(ValueError, match="empty"):
        bake.content_box([bake.cut_out(Image.new("RGB", (4, 4)))])
