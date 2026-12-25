import runpy

import bake_mascot as bake
import numpy as np
import pytest
from conftest import ROOT
from PIL import Image, ImageDraw

from kuro_veil import mascot

PURPLE = (0xA8, 0x55, 0xF7)
FUR = (13, 13, 27)
RIM = (197, 201, 241)
TINY = bake.Preset("TINY", 24, 12)  # 24 x 24 pixels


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


def baked(*images, preset=TINY, **look):
    source, look = frames(*images), bake.Look(**look)
    mask = bake.body_mask(source, look.black_threshold)
    return bake.render(source, mask, bake.accent_mask(source, mask), preset, look)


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
    bake.export_icon(source[0], mask[0], accents[0], tmp_path / "cat.ico")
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


def test_brighter_areas_give_brighter_pixels():
    tones = []
    for gray in (20, 60, 120, 200, 255):
        art = baked(Image.new("RGB", (96, 96), (gray, gray, gray)))
        tones.append(float(bake.luma(art.colors[0, 12, 12])))
    assert tones == sorted(set(tones))
    assert tones[0] > 0.1 and tones[-1] > 0.95


def test_dark_colors_are_lifted_without_overflow_or_a_new_hue():
    source = np.array([FUR, (34, 36, 59), PURPLE, (255, 255, 255), (0, 0, 0), (255, 0, 0)], float)
    lifted = bake.lift_colors(source, 1.4, 1.5)
    assert lifted.min() >= 0 and lifted.max() <= 255
    assert lifted[0].max() > 3 * max(FUR)
    assert lifted[0].argmax() == 2 and lifted[2].argmax() == 2
    assert lifted[3].tolist() == [255, 255, 255] and lifted[4].tolist() == [0, 0, 0]
    assert bake.lift_colors(source, 1.4, 1.0)[0].max() > bake.lift_colors(source, 1.1, 1.0)[0].max()


def test_background_is_clear_and_eyes_keep_the_brand_purple():
    art = baked(scene(), preset=bake.Preset("LARGE", 48, 24), saturation=1.0)
    assert not art.colors[~art.solid].any()
    assert not art.solid[0, :, 0].any() and not art.solid[0, :, -1].any()
    assert art.solid[0, 24:32, 18:28].all()  # the black patch belongs to the body
    near = abs(art.colors[art.solid] - PURPLE).max(-1) <= 2
    assert near.sum() >= 16


def test_the_edge_of_a_bright_line_is_not_tinted():
    # On each channel apart, Lanczos rings by a different amount and leaves another hue there.
    art = baked(scene())
    red, green, blue = np.moveaxis(art.colors[art.solid], -1, 0)
    assert (green <= np.maximum(red, blue)).all()


def test_the_crop_is_tight():
    art = baked(scene(), preset=bake.Preset("SNUG", 24, 20))
    assert art.solid[0, 0].any() and art.solid[0, -1].any()
    assert art.solid[0, :, 0].any() and art.solid[0, :, -1].any()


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
    [solid] = baked(square, preset=bake.Preset("WIDE", 60, 10)).solid
    assert solid.sum() == 20 * 20 and solid[:, 20:40].all()


def test_small_changes_are_held_and_large_ones_are_not():
    colors = np.array([(90, 90, 90), (95, 90, 90), (200, 90, 90), (201, 90, 90)], float)
    art = bake.Art(np.ones((4, 1, 1), bool), colors.reshape(4, 1, 1, 3))
    assert bake.steady(art, 14).colors[:, 0, 0, 0].tolist() == [90, 90, 200, 200]


def test_held_pixels_close_the_loop():
    fresh = np.random.default_rng(3).integers(60, 90, (12, 4, 40, 3))
    held = bake.steady(bake.Art(np.ones((12, 4, 40), bool), fresh), 14).colors
    for index in range(12):
        near = (abs(fresh[index] - held[index - 1]).max(-1) < 14)[..., None]
        assert (held[index] == np.where(near, held[index - 1], fresh[index])).all()


def test_packed_frames_come_back_and_repeated_rows_are_kept_once():
    still = ["ab..", "a...", "....", "...."]
    moved = ["ab..", "a...", ".c..", "...."]
    inks = np.array([[list(row.encode()) for row in frame] for frame in (still, moved, still)])
    lines, order = mascot.unpack(4, 3, bake.pack(inks.astype(np.uint8)))
    assert lines == (("ab", "a."), ("", ""), (".c", ".."))
    assert order == ((0, 1), (0, 2), (0, 1))


def test_gif_becomes_an_importable_module_a_gif_and_an_icon(tmp_path):
    source, output = tmp_path / "pet.gif", tmp_path / "frames.py"
    movie, icon = tmp_path / "pixels.gif", tmp_path / "pet.ico"
    images = [scene(offset) for offset in (0, 8, 16, 8)]
    images[0].save(source, save_all=True, append_images=images[1:], duration=50, loop=0)
    options = ["-o", str(output), "--export-gif", str(movie), "--export-ico", str(icon)]
    assert bake.main([str(source), *options]) == 0
    assert b"\r" not in output.read_bytes()

    module = runpy.run_path(str(output))
    assert module["FPS"] == 20
    assert "168;85;247" in module["INKS"].values()
    assert set(module["LIT"]) < set(module["INKS"]) and bake.CLEAR not in module["INKS"]
    for name, cols, rows in bake.PRESETS:
        assert module[name][:3] == (cols, rows, 4)
        lines, order = mascot.unpack(cols, 4, module[name][3])
        assert order[1] == order[3] != order[0]
        assert {len(frame) for frame in order} == {rows}
        assert all(len(upper) == len(lower) <= cols for upper, lower in lines)
    with Image.open(movie) as image:
        assert (image.n_frames, image.info["loop"], image.info["duration"]) == (4, 0, 50)
        assert image.convert("RGB").getpixel((0, 0)) == bake.CANVAS
    with Image.open(icon) as image:
        assert image.info["sizes"] == {(size, size) for size in bake.ICON_SIZES}


def test_published_gif_and_icon_are_as_promised():
    path = ROOT / "docs/assets/kuro-veil-mascot.gif"
    assert path.stat().st_size < 500_000
    with Image.open(path) as image:
        assert image.n_frames > 40 and image.info["loop"] == 0
        assert image.convert("RGB").getpixel((0, 0)) == bake.CANVAS
        # The picture of the README is the cat of the terminal, pixel by pixel.
        shown = np.asarray(image.convert("RGB"))[4::8, 4::8]
        assert shown.shape == (2 * mascot.SHOWCASE.rows + 2, mascot.SHOWCASE.cols + 2, 3)
    inks = {ink: tuple(map(int, rgb.split(";"))) for ink, rgb in mascot.art.INKS.items()}
    for y, row in enumerate(mascot.SHOWCASE.frames[0]):
        for half, inked in enumerate(mascot.SHOWCASE.lines[row]):
            for x, ink in enumerate(inked):
                wanted = inks.get(ink, bake.CANVAS)
                assert tuple(shown[1 + 2 * y + half, 1 + x]) == wanted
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
    sheet, duration = bake.load_frames(tmp_path / "sheet.png")
    assert (sheet.shape, duration) == ((2, 96, 96, 4), bake.DEFAULT_MS)


def test_partial_gif_frames_are_composed(tmp_path):
    images = [scene(0), scene(0)]
    ImageDraw.Draw(images[1]).point((40, 40), fill=RIM)
    images[0].save(tmp_path / "p.gif", save_all=True, append_images=images[1:], disposal=1)
    second = bake.load_frames(tmp_path / "p.gif")[0][1]
    assert (second[..., :3] == np.asarray(images[1])).all()


def test_bad_sources_are_refused(tmp_path):
    Image.new("RGB", (50, 48)).save(tmp_path / "odd.png")
    with pytest.raises(ValueError, match="square"):
        bake.load_frames(tmp_path / "odd.png")
    with pytest.raises(ValueError, match="empty"):
        bake.content_box(np.zeros((1, 4, 4), bool))
