from itertools import pairwise

import pytest

from kuro_veil import theme
from kuro_veil.detectors import LABELS
from kuro_veil.strict_pii import STRICT_LABELS


def test_lerp_reaches_both_ends_and_never_leaves_the_range():
    start, end = (0, 10, 255), (100, 20, 0)
    assert theme.lerp_rgb(start, end, 0) == theme.lerp_rgb(start, end, -5) == start
    assert theme.lerp_rgb(start, end, 1) == theme.lerp_rgb(start, end, 9) == end
    assert theme.lerp_rgb(start, end, 0.5) == (50, 15, 128)


def test_prism_passes_every_brand_color_and_closes_without_a_jump():
    for index, color in enumerate(theme.PRISM):
        assert theme.prism(index / len(theme.PRISM)) == color
    points = [theme.prism(step / 600) for step in range(-600, 1201)]
    for before, after in pairwise(points):
        assert max(abs(a - b) for a, b in zip(before, after, strict=True)) <= 4


@pytest.mark.parametrize("size", [0, 1, 2, 3, 7, 83])
def test_ping_pong_stays_inside_and_turns_around(size):
    walk = [theme.ping_pong(step, size) for step in range(-5, 400)]
    assert all(0 <= position < max(size, 1) for position in walk)
    assert all(abs(a - b) <= 1 for a, b in pairwise(walk))
    assert set(walk) == set(range(max(size, 1)))


def test_no_color_removes_every_escape():
    plain = theme.Theme(color=False)
    shown = [
        plain.paint("x", theme.ROSE),
        plain.wave("KURO", 3),
        plain.scanner(20, 7),
        plain.meter(4),
        plain.label("CPF"),
        plain.tags("[CPF_1]"),
    ]
    assert not any("\x1b" in text for text in shown)
    assert shown[0] == "x" and shown[1] == "KURO" and shown[-1] == "[CPF_1]"


@pytest.mark.parametrize("cells", [1, 2, 3, 40])
def test_scanner_always_fills_its_width(cells):
    for step in range(100):
        line = theme.strip_ansi(theme.Theme().scanner(cells, step))
        assert len(line) == cells
        assert line.index("●") == theme.ping_pong(step, cells)


def test_wave_moves_and_keeps_the_text():
    painter = theme.Theme()
    assert painter.wave("KURO-VEIL", 0) != painter.wave("KURO-VEIL", 5)
    assert theme.strip_ansi(painter.wave("KURO-VEIL", 5)) == "KURO-VEIL"


def test_every_entity_has_a_color():
    assert set(theme.LABEL_COLORS) == {*LABELS, *STRICT_LABELS}
    assert "\x1b[38;2;34;211;238m[EMAIL_12]\x1b[0m" in theme.Theme().tags("to [EMAIL_12].")


@pytest.mark.parametrize(
    ("raw", "safe"),
    [
        ("\x1b]0;pwn\x07name", "name"),
        ("\x1b]8;;http://x\x1b\\link\x1b]8;;\x1b\\", "link"),
        ("a\x1b[2J\x1b[31mb\x1b[?1049l", "ab"),
        ("\x9b2Jx", "x"),
        ("\x9d0;pwn\x9cx", "x"),
        ("\x1bPq...\x1b\\x\x1bc", "x"),
        ("a\x00\x08\x7f\x85b", "a????b"),
        ("\x1b", "?"),
        ("abc\u202egnp.exe", "abc?gnp.exe"),
        ("a\tb", "a    b"),
        ("caf\u00e9 \u6f22", "caf\u00e9 \u6f22"),
    ],
)
def test_outside_text_cannot_drive_the_terminal(raw, safe):
    assert theme.safe_text(raw) == safe


def test_width_and_clip_count_cells_not_characters():
    painted = theme.Theme().paint("\u6f22\u5b57", theme.CYAN)
    assert theme.width(painted) == 4
    assert theme.width("e\u0301") == 1
    assert theme.strip_ansi(theme.clip(painted, 3)) == "\u6f22"
    assert theme.clip(painted, 3).endswith(theme.RESET)
    assert theme.fit("ab", 4) == "ab  "
    assert theme.width(theme.fit(painted, 3)) == 3
