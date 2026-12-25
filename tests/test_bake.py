import runpy

import bake_mascot as bake
import numpy as np
import pytest
from conftest import ROOT
from PIL import Image, ImageDraw

from kuro_veil import mascot, theme

PURPLE = (0xA8, 0x55, 0xF7)
FUR = (13, 13, 27)
RIM = (197, 201, 241)
TINY = bake.Preset("TINY", 24, 12)


def scene(offset=0, size=96):
    """A dark body with a black patch inside, a bright rim, and one purple eye."""
    image = Image.new("RGB", (size, size))
    draw = ImageDraw.Draw(image)
    draw.rectangle((16 + offset, 8, 63 + offset, 87), fill=FUR, outline=RIM, width=3)
    draw.rectangle((34 + offset, 50, 44 + offset, 60), fill=(0, 0, 0))
    draw.rectangle((24 + offset, 20, 34 + offset, 30), fill=PURPLE)
    return image


def frames(*images):
    return np.stack([np.asarray(image.convert("RGBA")) for image in images])


def baked(image, preset=TINY):
    source, look = frames(image), bake.Look()
    mask = bake.body_mask(source, look.black_threshold)
    accents = bake.accent_mask(source, mask).astype(float)
    return bake.render(source[..., :3].astype(float), mask.astype(float), accents, preset, look)


def text(cells):
    return ["".join(row) for row in bake.GLYPHS[cells.glyphs[0]]]


def test_only_the_backdrop_connected_to_the_border_is_cleared():
    mask = bake.body_mask(frames(scene()), 6)[0]
    assert not mask[0, 0] and not mask[95, 95] and not mask[40, 5]
    assert mask[70, 30]
    assert mask[55, 39]  # black, but inside the body


def test_near_black_noise_and_transparency_are_backdrop_but_dark_fur_is_not():
    noisy = np.full((1, 3, 3, 4), 6, np.uint8)
    noisy[..., 3] = 255
    noisy[0, 1, 1, :3] = 7, 7, 16
    assert bake.body_mask(noisy, 6).sum() == 1
    noisy[0, 1, 1, 3] = 0
    assert not bake.body_mask(noisy, 6).any()


def test_only_an_exact_enlargement_is_undone():
    small = frames(scene(), scene(8))
    large = small.repeat(4, 1).repeat(4, 2)
    assert np.array_equal(bake.native(large), small)
    assert bake.native(small) is small
    large[1, 5, 5, 0] ^= 1
    assert bake.native(large) is large


def test_accents_are_vivid_areas_that_do_not_reach_the_outline():
    image = scene()
    draw = ImageDraw.Draw(image)
    draw.rectangle((16, 8, 63, 87), outline=PURPLE, width=3)  # rim light
    draw.line((40, 64, 40, 80), fill=PURPLE)  # the line between two legs
    draw.rectangle((27, 23, 31, 27), fill=(252, 248, 255))  # the light in the eye
    source = frames(image)
    [found] = bake.accent_mask(source, bake.body_mask(source, 6))
    assert found[20:31, 24:35].all()
    assert found.sum() == 11 * 11


def test_a_tail_as_high_as_the_head_stays_out_of_the_small_icons(tmp_path):
    image = scene(20)
    draw = ImageDraw.Draw(image)
    draw.rectangle((4, 10, 9, 80), fill=RIM)
    draw.rectangle((4, 75, 40, 80), fill=RIM)
    source = frames(image)
    mask = bake.body_mask(source, 6)
    accents = bake.accent_mask(source, mask)
    bake.export_icon(source[0], mask[0], accents[0], bake.Look(), tmp_path / "cat.ico")
    with Image.open(tmp_path / "cat.ico") as icon:
        gaps = {}
        for size in (32, 48):
            icon.size = (size, size)
            columns = (np.asarray(icon.convert("RGBA"))[: size // 3, :, 3] > 0).any(0)
            gaps[size] = int(np.diff(np.flatnonzero(columns)).max())
    assert gaps[32] == 1 < gaps[48]


def test_luma_follows_rec_601():
    primaries = np.array([(255, 0, 0), (0, 255, 0), (0, 0, 255), (255, 255, 255), (0, 0, 0)])
    assert bake.luma(primaries).tolist() == pytest.approx([0.299, 0.587, 0.114, 1.0, 0.0])


def test_brighter_cells_take_denser_glyphs():
    levels = []
    for gray in (20, 60, 120, 200, 255):
        cells = baked(Image.new("RGB", (96, 96), (gray, gray, gray)))
        levels.append(int(cells.glyphs[0, 6, 12]))
    assert levels == sorted(set(levels))
    assert bake.RAMP[levels[-1]] == "$"
    assert len(bake.RAMP) == len(set(bake.RAMP))


@pytest.mark.parametrize(
    ("across", "down", "stroke"),
    # Twice as many columns as rows is 45 degrees, because a cell is twice as tall as it is wide.
    [(1, 0, "|"), (0, 1, "-"), (1, 2, "/"), (1, -2, "\\"), (-1, 2, "\\"), (-1, -2, "/")],
)
def test_sobel_strokes_run_along_the_edge(across, down, stroke):
    y, x = np.mgrid[0:7, 0:7]
    magnitude, angle = bake.sobel(across * x + down * y.astype(float))
    assert magnitude[3, 3] > 0
    assert 0 <= angle[3, 3] < 180
    assert bake.GLYPHS[bake.edge_glyphs(angle)[3, 3]] == stroke


def test_flat_areas_have_no_edges_and_outlines_do():
    drawn = text(baked(scene()))
    assert any("|" in line for line in drawn) and any("--" in line for line in drawn)
    magnitude, _ = bake.sobel(np.full((5, 5), 0.5))
    assert magnitude[2, 2] == 0


def test_dark_colors_are_lifted_without_overflow_or_a_new_hue():
    source = np.array([FUR, (34, 36, 59), PURPLE, (255, 255, 255), (0, 0, 0), (255, 0, 0)], float)
    lifted = bake.lift_colors(source, 1.4, 1.5)
    assert lifted.min() >= 0 and lifted.max() <= 255
    assert lifted[0].max() > 3 * max(FUR)
    assert lifted[0].argmax() == 2 and lifted[2].argmax() == 2
    assert lifted[3].tolist() == [255, 255, 255] and lifted[4].tolist() == [0, 0, 0]
    assert bake.lift_colors(source, 1.4, 1.0)[0].max() > bake.lift_colors(source, 1.1, 1.0)[0].max()


def test_background_is_blank_and_uncolored_and_eyes_keep_the_brand_purple():
    cells = baked(scene())
    blank = cells.glyphs == 0
    assert blank[0, 6, 0] and blank[0, 6, -1]
    assert not cells.colors[blank].any()
    assert (cells.colors == PURPLE).all(-1).any()
    assert not blank[0, 6:9, 10:13].any()  # the black patch belongs to the body


def test_cells_are_area_averages():
    pixels = np.random.default_rng(7).integers(0, 256, (60, 50), np.uint8)
    down, across = bake.coverage(12, 60, 0, 5), bake.coverage(10, 50, 0, 5).T
    expected = Image.fromarray(pixels).resize((10, 12), Image.Resampling.BOX)
    assert np.abs(down @ pixels @ across - np.asarray(expected)).max() <= 1.01
    # Box resampling gives a split pixel to one side; here each cell takes the part it covers.
    assert bake.coverage(2, 3, 0, 1.5) * 1.5 == pytest.approx(np.array([[1, 0.5, 0], [0, 0.5, 1]]))


def test_proportions_are_kept_inside_the_canvas():
    square = Image.new("RGB", (96, 96))
    ImageDraw.Draw(square).rectangle((20, 20, 59, 59), fill=RIM)
    rows = [line for line in text(baked(square, bake.Preset("WIDE", 60, 10))) if line.strip()]
    assert (len(rows), len(rows[5].strip())) == (10, 20)


def test_retiming_blends_and_closes_the_loop():
    ramp = np.array([0.0, 30.0, 60.0])[:, None]
    assert bake.retime(ramp, 6).ravel().tolist() == [0, 15, 30, 45, 60, 30]


def test_small_changes_are_held_and_large_ones_are_not():
    glyphs = np.array([10, 12, 30, 31]).reshape(4, 1, 1)
    colors = np.array([(90, 90, 90), (95, 90, 90), (200, 90, 90), (201, 90, 90)], float)
    held = bake.steady(bake.Cells(glyphs, colors.reshape(4, 1, 1, 3)), bake.Look())
    assert held.glyphs.ravel().tolist() == [10, 10, 30, 30]
    assert held.colors[:, 0, 0, 0].tolist() == [90, 90, 200, 200]


def test_held_cells_close_the_loop():
    look = bake.Look()
    glyphs = np.random.default_rng(3).integers(1, 14, (12, 4, 40))
    glyphs[:6, 0, 0] = 5, 1, 7, 9, 5, 4
    held = bake.steady(bake.Cells(glyphs, np.full((12, 4, 40, 3), 90.0)), look).glyphs
    for index in range(12):
        near = abs(glyphs[index] - held[index - 1]) < look.hold_levels
        assert (held[index] == np.where(near, held[index - 1], glyphs[index])).all()


def test_rows_are_stored_as_runs():
    glyphs = np.array([0, 5, 5, 0, 7, 0, 0])
    inks = np.array([9, 1, 1, 9, 2, 9, 9])
    row, runs = bake.encode_row(glyphs, inks)
    assert row == " " + bake.RAMP[5] * 2 + " " + bake.RAMP[7]
    assert runs == "4b1c"
    assert bake.encode_row(np.zeros(4, int), inks[:4]) == ("", "")


def test_gif_becomes_an_importable_module_a_gif_and_an_icon(tmp_path):
    source, output = tmp_path / "pet.gif", tmp_path / "frames.py"
    movie, icon = tmp_path / "ascii.gif", tmp_path / "pet.ico"
    images = [scene(offset) for offset in (0, 8, 16, 8)]
    images[0].save(source, save_all=True, append_images=images[1:], duration=50, loop=0)
    options = ["--fps", "20", "--source-fps", "20", "--export-gif", str(movie)]
    assert bake.main([str(source), "-o", str(output), *options, "--export-ico", str(icon)]) == 0
    assert b"\r" not in output.read_bytes()

    module = runpy.run_path(str(output))
    assert "168;85;247" in module["INKS"].values()
    for name, cols, rows in bake.PRESETS:
        preset = mascot.Preset(*module[name])
        assert (preset.cols, preset.rows, len(preset.frames)) == (cols, rows, 4)
        assert preset.frame(1, False) == preset.frame(3, False) != preset.frame(0, False)
        assert {len(frame) for frame in preset.frames} == {rows}
        for line, runs in preset.lines:
            assert len(line) <= cols and set(line) <= set(bake.GLYPHS)
            assert sum(int(n) for n, _ in mascot._RUN.findall(runs)) == len(line)
    with Image.open(movie) as image:
        assert (image.n_frames, image.info["loop"], image.info["duration"]) == (4, 0, 50)
        assert image.convert("RGB").getpixel((0, 0)) == bake.CANVAS
    with Image.open(icon) as image:
        assert image.info["sizes"] == {(size, size) for size in bake.ICON_SIZES}


def test_published_gif_and_icon_are_as_promised():
    path = ROOT / "docs/assets/kuro-veil-ascii.gif"
    assert path.stat().st_size < 2_000_000
    with Image.open(path) as image:
        assert image.n_frames > 1 and image.info["loop"] == 0
        assert 18 <= 1000 / image.info["duration"] <= 24
        assert image.convert("RGB").getpixel((0, 0)) == bake.CANVAS
    with Image.open(ROOT / "installer/assets/kuro_veil.ico") as image:
        assert image.info["sizes"] == {(size, size) for size in bake.ICON_SIZES}
        for size in image.info["sizes"]:
            image.size = size
            alpha = np.asarray(image.convert("RGBA"))[..., 3]
            assert alpha[-1, -1] == 0 < alpha.max()


def test_sprite_sheet_is_split_into_frames(tmp_path):
    sheet = Image.new("RGB", (192, 96))
    sheet.paste(scene(0), (0, 0))
    sheet.paste(scene(6), (96, 0))
    sheet.save(tmp_path / "sheet.png")
    assert bake.load_frames(tmp_path / "sheet.png").shape == (2, 96, 96, 4)


def test_partial_gif_frames_are_composed(tmp_path):
    images = [scene(0), scene(0)]
    ImageDraw.Draw(images[1]).point((40, 40), fill=RIM)
    images[0].save(tmp_path / "p.gif", save_all=True, append_images=images[1:], disposal=1)
    second = bake.load_frames(tmp_path / "p.gif")[1]
    assert (second[..., :3] == np.asarray(images[1])).all()


def test_zero_fps_is_refused():
    with pytest.raises(SystemExit):
        bake.main(["pet.gif", "--fps", "0"])


def test_bad_sources_are_refused(tmp_path):
    Image.new("RGB", (50, 48)).save(tmp_path / "odd.png")
    with pytest.raises(ValueError, match="square"):
        bake.load_frames(tmp_path / "odd.png")
    with pytest.raises(ValueError, match="empty"):
        bake.content_box(np.zeros((1, 4, 4), bool))


def test_color_adds_nothing_but_escapes_to_the_plain_art():
    for preset in mascot.PRESETS:
        for tick in range(0, len(preset.frames), 9):
            painted = [theme.strip_ansi(line) for line in preset.frame(tick, color=True)]
            assert painted == preset.frame(tick, color=False)
