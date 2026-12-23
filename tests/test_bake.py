import runpy

import bake_mascot as bake
import pytest
from PIL import Image, ImageDraw

STYLE = bake.Style()


def scene(offset=0, size=48):
    image = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(image)
    draw.rectangle((8 + offset, 8, 31 + offset, 39), fill=(230, 230, 230, 255))
    draw.rectangle((14 + offset, 14, 21 + offset, 21), fill=(0xA8, 0x55, 0xF7, 255))
    return image


def test_luma_uses_rec601_weights():
    assert bake.luma((1, 1, 1)) == pytest.approx(1)
    assert [bake.luma(c) for c in ((1, 0, 0), (0, 1, 0), (0, 0, 1))] == [0.299, 0.587, 0.114]


@pytest.mark.parametrize(
    ("lumas", "glyph"),
    [
        ([[0, 0, 1]] * 3, "|"),
        ([[1, 0, 0]] * 3, "|"),
        ([[0, 0, 0], [0, 0, 0], [1, 1, 1]], "-"),
        ([[1, 1, 0], [1, 0, 0], [0, 0, 0]], "/"),
        ([[0, 1, 1], [0, 0, 1], [0, 0, 0]], "\\"),
    ],
)
def test_sobel_strokes_follow_the_edge(lumas, glyph):
    assert bake.edge_glyph(*bake.sobel(lumas, 1, 1)) == glyph


def test_flat_area_has_no_gradient():
    assert bake.sobel([[0.5] * 3] * 3, 0, 0) == (0, 0)


def test_black_threshold_and_ramp():
    assert bake.cell_glyph([[0.02] * 3] * 3, 1, 1, STYLE) == " "
    assert bake.cell_glyph([[1.0] * 3] * 3, 1, 1, STYLE) == bake.RAMP[-1]


def test_color_lift_brightens_and_keeps_gray_neutral():
    r, g, b = bake.lift((0.2, 0.2, 0.2), STYLE)
    assert r == pytest.approx(g) == pytest.approx(b)
    assert r > 0.2


def test_transparency_is_composited_over_black():
    image = Image.new("RGBA", (2, 1), (255, 255, 255, 0))
    image.putpixel((1, 0), (255, 255, 255, 128))
    flat = bake.flatten(image)
    assert flat.getpixel((0, 0)) == (0, 0, 0)
    assert flat.getpixel((1, 0)) == (128, 128, 128)


def test_cell_aspect_halves_the_rows():
    lines = bake.render(bake.flatten(scene()), 24, STYLE)
    assert len(lines) == 12
    assert {len(bake.strip_ansi(line)) for line in lines} == {24}


def test_gif_becomes_an_importable_module(tmp_path):
    source, output = tmp_path / "pet.gif", tmp_path / "frames.py"
    frames = [bake.flatten(scene(offset)) for offset in (0, 4, 8, 4)]
    frames[0].save(source, save_all=True, append_images=frames[1:], duration=60, loop=0)
    assert bake.main([str(source), "-o", str(output), "--cols", "20", "--step", "1"]) == 0

    module = runpy.run_path(str(output))
    assert len(module["FRAMES"]) == 4
    assert module["FRAMES"][1] == module["FRAMES"][3] != module["FRAMES"][0]
    assert module["WIDTH"] == 20
    assert any("\x1b[38;2;168;85;247m" in line for line in module["COLOR_LINES"])
    assert not any("\x1b" in line for line in module["MONO_LINES"])
    assert b"\r" not in output.read_bytes()


def test_sprite_sheet_is_split_into_frames(tmp_path):
    sheet = Image.new("RGBA", (96, 48))
    sheet.paste(scene(0), (0, 0))
    sheet.paste(scene(6), (48, 0))
    sheet.save(tmp_path / "sheet.png")
    assert len(bake.load_frames(tmp_path / "sheet.png")) == 2


@pytest.mark.parametrize("option", ["--step", "--fps", "--cols"])
def test_zero_is_refused(option):
    with pytest.raises(SystemExit):
        bake.main(["pet.gif", option, "0"])


def test_bad_sources_are_refused(tmp_path):
    Image.new("RGB", (50, 48)).save(tmp_path / "odd.png")
    with pytest.raises(ValueError, match="square"):
        bake.load_frames(tmp_path / "odd.png")
    with pytest.raises(ValueError, match="black"):
        bake.content_box([Image.new("RGB", (4, 4))])
