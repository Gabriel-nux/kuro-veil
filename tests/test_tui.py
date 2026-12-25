import io
import json
import os
import subprocess
import sys
import time
from contextlib import contextmanager

import pytest
import samples as s
from test_io_safety import link_directory

from kuro_veil import clipboard, keyboard, mascot, theme, tui
from kuro_veil.config import CONFIG_NAME, Settings, dump_config, parse_config
from kuro_veil.detectors import BUILTIN, LABELS
from kuro_veil.strict_pii import STRICT, STRICT_LABELS

TEXT = f"cpf {s.CPF}\nkey {s.VENDOR_KEY}\nmail {s.EMAIL}\nurl {s.DB_URL}\n"
RAW = (s.CPF, s.VENDOR_KEY, s.EMAIL, s.DB_URL, "s3cr3t")
ESCAPE = "\x1b]0;pwn\x07"


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)


@pytest.fixture
def board(monkeypatch):
    held = [TEXT]
    monkeypatch.setattr(clipboard, "read", lambda: held[-1])
    monkeypatch.setattr(clipboard, "write", held.append)
    return held


class Session:
    """A console with scripted keys, a fake clock, and everything it ever wrote."""

    def __init__(self, *script, cols=100, lines=30, color=True, animate=False):
        self.script, self.now, self.pages = list(script), 0.0, []
        self.reads, self.last, self.pressed = 0, "", 0.0
        self.size = os.terminal_size((cols, lines))
        self.out = io.StringIO()
        self.console = tui.Console(
            self.out,
            keyboard.Keyboard(self.read),
            color=color,
            animate=animate,
            clock=lambda: self.now,
            sleep=self.sleep,
            size=lambda: self.size,
        )

    def sleep(self, seconds):
        self.now += seconds

    def screen(self):
        return theme.strip_ansi("\n".join(self.console._shown))

    def read(self):
        shown = self.screen()
        if "VEIL SWEEP" in shown:
            time.sleep(0.001)  # the worker is a real thread
            return ""
        self.reads += 1
        assert self.reads < 20_000, f"stuck on:\n{shown}"
        # A paste ends only once the input goes quiet, so the next key has to wait.
        ended = "characters" in shown and self.last in ("END\n", "\x1a", "\x04")
        if ended or self.console.keys._pending:
            return ""
        if self.last.endswith("\r") and self.now < self.pressed + 0.3:
            return ""  # people pause after Enter; a paste does not
        assert self.script, f"no keys left on:\n{shown}"
        self.pages.append(shown)
        self.last, self.pressed = self.script.pop(0), self.now
        return self.last

    def run(self):
        self.console.run()
        written = self.out.getvalue()
        for value in RAW:
            assert value not in theme.strip_ansi(written)
        assert "pwn" not in written and "\x1b]" not in written and "\x07" not in written
        return self

    def saw(self, text):
        return any(text in page for page in self.pages)


def test_every_detector_is_described():
    assert set(tui.DETECTORS) == set(LABELS)
    assert set(tui.STRICT_DETECTORS) == set(STRICT_LABELS)
    assert set(tui.OPTIONS) == {"STRICT PII", "ANIMATION", *LABELS}
    assert all(0 < len(line) <= 46 for lines in tui.OPTIONS.values() for line in lines)
    assert all(len(line) <= 46 for module in tui.MODULES for line in module.summary)


@pytest.mark.parametrize(
    "size",
    [(80, 24), (80, 26), (120, 30), (200, 60), (79, 40), (120, 20), (40, 12), (9, 3), (1, 1)],
)
@pytest.mark.parametrize("color", [True, False])
def test_every_screen_fits_the_terminal(size, color):
    session = Session(cols=size[0], lines=size[1], color=color, animate=True)
    console = session.console
    console.log("CLIP", "2 API_KEY, 1 CPF")
    for session.now in (0.0, 1.3, 7.7):
        settings = Settings(("IP",), True)
        for lines in (
            console.home(),
            console._portrait("T", 3, "[q] Back"),
            *(console._config_page("T", i, Settings(), settings, "note") for i in (0, 9, 16)),
        ):
            console.draw(lines)
            assert len(console._shown) <= size[1]
            assert max(map(theme.width, console._shown)) <= max(1, size[0] - 1)
            assert color or not any("\x1b" in line for line in console._shown)


def test_full_and_compact_layouts():
    full = Session(cols=84, lines=24)
    full.console.draw(full.console.home())
    shown = full.screen().split("\n")
    assert len(shown) == 24
    assert "MODULES" in full.screen() and "SESSION LOG" in full.screen()
    assert "ZERO EGRESS (AST-VERIFIED)" in full.screen()
    assert shown[-1].startswith("[↑↓/jk] Move") and "AIR-GAPPED" in shown[-1]
    assert {len(line) for line in shown[13:22]} == {83}
    assert [line[2:27].strip("│▸ ") for line in shown[14:21]] == [
        f"[{number:02}] {module.title}" for number, module in enumerate(tui.MODULES, start=1)
    ]
    compact = Session(cols=79, lines=24)
    compact.console.draw(compact.console.home())
    assert "╭" not in compact.screen() and "[07]" in compact.screen()


@pytest.mark.parametrize(
    ("size", "preset"),
    [
        ((80, 24), mascot.TINY),
        ((80, 26), mascot.COMPACT),
        ((80, 40), mascot.COMPACT),
        ((87, 30), mascot.HEADER),
        ((120, 29), mascot.COMPACT),
        ((120, 30), mascot.HEADER),
    ],
)
def test_the_home_screen_gets_the_largest_cat_that_fits(size, preset):
    session = Session(cols=size[0], lines=size[1])
    session.console.draw(session.console.home())
    shown = session.screen().split("\n")
    assert len(shown) == size[1] or size[1] > 35
    assert "\u25cf" in shown[preset.rows]
    for row, line in enumerate(preset.frame(0, color=True)):
        assert shown[row].startswith(theme.strip_ansi(line))
    assert all(module.title in session.screen() for module in tui.MODULES)
    # Nothing on the screen is cut, down to the smallest full layout.
    assert all(line in session.screen() for line in tui.MODULES[0].summary)


@pytest.mark.parametrize(
    ("size", "preset", "framed"),
    [
        ((120, 30), mascot.STAGE, False),
        ((120, 34), mascot.SHOWCASE, False),
        ((120, 39), mascot.SHOWCASE, True),
        ((80, 26), mascot.HEADER, True),
    ],
)
def test_the_gallery_gives_the_cat_the_whole_window(size, preset, framed):
    session = Session(cols=size[0], lines=size[1])
    page = [theme.strip_ansi(line) for line in session.console._portrait("T", 0, "[q] Back")]
    cat = [theme.strip_ansi(line).rstrip() for line in preset.frame(0, color=True)]
    top = 4 if framed else 1
    assert len(page) == size[1] and page[-1].startswith("[q] Back")
    for row, line in enumerate(cat):
        assert line in page[top + row]
    assert ("╭" in page[top - 1]) == framed


def test_every_character_exists_in_consolas():
    # What Consolas has among the characters a console screen may want. Eighth blocks are not there.
    known = set("─━│╭╮╯╰├┤┼╸╺▀▄█▌░▒▓●▸↑↓—")
    session = Session(cols=120, lines=50, color=False, animate=True)
    console, seen = session.console, set()
    console.log("CLIP", "1 CPF")
    pages = [
        console.home,
        console._compact,
        lambda: console._page("T", console._matrix(), "[q]"),
        lambda: console._portrait("T", 5, "[q]"),
        lambda: console._config_page("T", 1, Settings(), Settings(("IP",)), "note"),
    ]
    for step in range(60):
        session.now = step * tui.TICK
        for page in pages:
            seen |= set("".join(page()))
    unusual = {char for char in seen if not char.isascii()}
    assert unusual <= known
    assert {"░", "▒", "▓"} <= unusual
    assert not unusual & set("▁▂▃▄▅▆▇") - {"▄"}
    if os.name == "nt":
        assert missing_glyphs("Consolas", known | {"▁"}) == {"▁"}


def missing_glyphs(face, characters):
    import ctypes
    from ctypes import wintypes

    gdi = ctypes.WinDLL("gdi32")
    gdi.CreateCompatibleDC.restype = gdi.CreateFontW.restype = wintypes.HANDLE
    gdi.SelectObject.argtypes = (wintypes.HANDLE, wintypes.HANDLE)
    gdi.GetGlyphIndicesW.argtypes = (
        wintypes.HANDLE,
        wintypes.LPCWSTR,
        ctypes.c_int,
        wintypes.LPVOID,
        wintypes.DWORD,
    )
    gdi.DeleteDC.argtypes = gdi.DeleteObject.argtypes = (wintypes.HANDLE,)
    device = gdi.CreateCompatibleDC(None)
    font = gdi.CreateFontW(16, *[0] * 12, face)
    gdi.SelectObject(device, font)
    text = "".join(sorted(characters))
    found = (wintypes.WORD * len(text))()
    gdi.GetGlyphIndicesW(device, text, len(text), found, 1)
    gdi.DeleteDC(device)
    gdi.DeleteObject(font)
    return {char for char, index in zip(text, found, strict=True) if index == 0xFFFF}


if os.name == "nt":

    @pytest.mark.parametrize(("length", "error"), [(0, 0), (0, 5), (3, 0)])
    def test_console_title_and_pages_come_back(monkeypatch, length, error):
        import ctypes

        from kuro_veil import win32

        calls = []

        class Kernel:
            def GetConsoleTitleW(self, buffer, size):
                buffer.value = "old"[:length]
                ctypes.set_last_error(error)
                return length

            def __getattr__(self, name):
                return lambda *value: calls.append((name, *value)) or 437

        monkeypatch.setattr(win32, "_kernel32", Kernel())
        with pytest.raises(RuntimeError), win32.utf8_console("new"):
            raise RuntimeError
        titles = [value for name, *value in calls if name == "SetConsoleTitleW"]
        assert titles == ([] if error else [["new"], ["old"[:length]]])
        pages = [value for name, *value in calls if name == "SetConsoleOutputCP"]
        assert pages == [[65001], [437]]


def test_navigation_wraps_and_quits():
    session = Session("j", "\x1b[B", "k", "k", "k", "A", "x", "q")
    session.run()
    assert session.console.selected == len(tui.MODULES) - 1
    assert session.console.animate
    assert Session("\x1b").run().console.selected == 0


def test_frames_are_single_synchronized_writes_without_clearing():
    session = Session(animate=True)
    writes = []
    session.out.write = writes.append
    for _ in range(5):
        session.console.draw(session.console.home())
        session.now += tui.TICK
    assert len(writes) == 5
    assert all(w.startswith(mascot.SYNC_ON + "\x1b[H") for w in writes)
    assert all(w.endswith(mascot.SYNC_OFF) for w in writes)
    assert "\x1b[J" in writes[0]
    assert not any("\x1b[J" in w or "\x1b[2J" in w for w in writes[1:])


def test_still_screen_is_not_written_again():
    session = Session()
    session.console.draw(session.console.home())
    size = len(session.out.getvalue())
    session.now += 10
    session.console.draw(session.console.home())
    assert len(session.out.getvalue()) == size


def test_animations_move_every_part_of_the_home_screen():
    session = Session(cols=80, lines=24, animate=True)
    first = session.console.home()
    session.now = 0.25
    second = session.console.home()
    changed = {row for row in range(24) if first[row] != second[row]}
    assert {1, 2, 3, 12, 14, 22, 23} <= changed


def test_keys_are_answered_within_one_poll():
    session = Session("j", animate=True)
    slept = []
    session.console.sleep = lambda seconds: (slept.append(seconds), session.sleep(seconds))
    session.script.insert(0, "")
    assert session.console.key(session.console.home) == "j"
    assert slept == [tui.POLL]


@pytest.mark.parametrize("pasted", [["1" * 40], ["12345"], ["1" * 9, "1", "11"]])
def test_text_pasted_on_the_home_screen_presses_nothing(board, pasted):
    session = Session(*pasted, *[""] * 12, "q").run()
    assert board == [TEXT]
    assert "pasted text ignored" in session.console.history[-1]


def test_clipboard_veil_and_map(board, tmp_path):
    session = Session("1", "s", *"m.map.json", "\r", "\r", "q").run()
    masked = "cpf [CPF_1]\nkey [API_KEY_1]\nmail [EMAIL_1]\nurl [DB_URL_1]\n"
    assert board == [TEXT, masked]
    assert session.saw("ENTITY") and session.saw("cpf [CPF_1]") and session.saw(" ms")
    entries = json.loads((tmp_path / "m.map.json").read_text())["entries"]
    assert entries["[EMAIL_1]"] == s.EMAIL
    assert any("CLIP :: 1 CPF" in line for line in session.console.history)
    assert any("keep it private" in line for line in session.console.history)


def test_clean_clipboard_is_not_rewritten(board):
    board[:] = ["nothing here"]
    assert Session("1", "\r", "q").run().saw("left as it was")
    assert board == ["nothing here"]


def test_existing_map_is_never_replaced(board, tmp_path):
    (tmp_path / "m.json").write_text("precious")
    session = Session("1", "s", *"m.json", "\r", "\x1b", "\r", "q").run()
    assert session.saw("already exists; choose another name")
    assert (tmp_path / "m.json").read_text() == "precious"


def test_failed_map_can_be_saved_again(board, tmp_path):
    script = ["1", "s", *"no/m.json", "\r", "\r", "s", "\x1b", "s", *"m.json", "\r", "\r", "q"]
    session = Session(*script).run()
    assert session.saw("BLOCKED") and session.saw("The map was not saved.")
    assert s.EMAIL in (tmp_path / "m.json").read_text()


@pytest.mark.parametrize("script", [["1"], ["4", *"m.json", "\r", "1"]])
def test_newer_clipboard_is_not_overwritten(board, tmp_path, monkeypatch, script):
    (tmp_path / "m.json").write_text('{"version": 1, "entries": {}}')
    reads = iter([TEXT, "copied meanwhile"])
    monkeypatch.setattr(clipboard, "read", lambda: next(reads))
    assert Session(*script, "\r", "q").run().saw("the clipboard changed meanwhile")
    assert board == [TEXT]


@pytest.mark.parametrize("folder", [True, False])
def test_file_that_appears_during_the_work_is_kept(tmp_path, monkeypatch, folder):
    (tmp_path / "in").mkdir()
    (tmp_path / "in/a.txt").write_text(TEXT)
    target = tmp_path / ("in-clean/a.txt" if folder else "in/a.clean.txt")
    original = tui.cli.mask

    def slow(*args):
        target.parent.mkdir(exist_ok=True)
        target.write_text("mine")
        return original(*args)

    monkeypatch.setattr(tui.cli, "mask", slow)
    source = "in" if folder else "in/a.txt"
    assert Session("3", *source, "\r", "\r", "\r", "\r", "q").run().saw("BLOCKED")
    assert target.read_text() == "mine"


def test_paste_with_enter_cannot_consent_to_a_replacement(tmp_path):
    (tmp_path / "in.log").write_text(TEXT)
    (tmp_path / "out.log").write_text("mine")
    pasted = ["out.log\r\ry", "", "", "", "y", "\r"]
    session = Session("3", *"in.log", "\r", *pasted, "\r", "\x1b", "q").run()
    assert session.saw("[y] Replace")
    assert (tmp_path / "out.log").read_text() == "mine"


def test_too_long_paste_does_not_accept_the_default(tmp_path):
    (tmp_path / "in.log").write_text(TEXT)
    Session("3", *"in.log", "\r", "x" * 9_000 + "\r\r\r", "\x1b", "q").run()
    assert [path.name for path in tmp_path.iterdir()] == ["in.log"]


def test_preview_is_masked_before_it_is_cut(tmp_path):
    (tmp_path / ".kuroveil.yaml").write_text(
        "allow: ['BADGE-123456']\nrules: [{name: BADGE, pattern: 'BADGE-[0-9]{6}'}]\n"
    )
    console = Session().console
    console.config = tui.cli.load_config(tui.cli.sanitize_options())
    value = "BADGE-123456"
    for limit in (tui.PREVIEW_CHARS, tui.PREVIEW_CHARS + tui.PREVIEW_MARGIN):
        for shift in range(len(value) + 1):
            text = "." * (limit - shift) + value + " tail" * 2_000
            assert "BADGE-1" not in "".join(console._preview(text))


def test_custom_rules_also_mask_names_and_previews(board, tmp_path):
    (tmp_path / ".kuroveil.yaml").write_text("rules: [{name: BADGE, pattern: 'B-[0-9]{4}'}]")
    (tmp_path / "B-1234.txt").write_text(s.EMAIL)
    board[:] = [f"{s.EMAIL} B-\x1b[0m5678"]
    session = Session("5", ".", "\r", "\r", "1", "\r", "q").run()
    assert session.saw("[BADGE_1].txt")
    written = theme.strip_ansi(session.out.getvalue())
    assert "B-1234" not in written and "5678" not in written


def test_pasted_secret_is_never_drawn_in_parts():
    session = Session("5", s.VENDOR_KEY[:20], "", "", s.VENDOR_KEY[20:], "\r", "\x1b", "q").run()
    written = theme.strip_ansi(session.out.getvalue())
    assert s.VENDOR_KEY[:12] not in written
    assert session.saw("[API_KEY_1]")


def test_endless_path_is_refused():
    session = Session("5", "x" * 200_000 + "\r", "\x1b", "q").run()
    assert "the path is too long" in theme.strip_ansi(session.out.getvalue())


@pytest.mark.parametrize("ending", ["END\n", "\x1a", "\x04"])
def test_live_sanitizer_masks_hidden_input(board, ending):
    session = Session("2", TEXT, ending, "c", "\r", "q").run()
    assert session.saw(f"{len(TEXT)} characters, 4 lines")
    assert board[-1] == "cpf [CPF_1]\nkey [API_KEY_1]\nmail [EMAIL_1]\nurl [DB_URL_1]\n"


def test_keys_waiting_when_the_live_sanitizer_opens_are_kept(board):
    Session("2ab", "c\n", "END\n", "c", "\r", "q").run()
    assert board[-1] == "abc\n"


def test_end_inside_a_paste_does_not_cut_it(board):
    Session("2", "BEGIN\nEND\n", f"{s.EMAIL}\n", "END\n", "c", "\r", "q").run()
    assert board[-1] == "BEGIN\nEND\n[EMAIL_1]\n"


def test_escapes_cannot_join_a_secret_in_the_preview(board):
    split = s.EMAIL.replace("@", f"@{ESCAPE}\x1b[0m")
    board[:] = [f"{s.CPF} {split}"]
    session = Session("1", "\r", "q").run()
    assert session.saw("[EMAIL_1]")


def test_sweep_writes_a_clean_file_and_asks_before_replacing(tmp_path):
    (tmp_path / "in.log").write_text(TEXT)
    session = Session("3", *"in.log", "\r", "\r", *"m.map.json", "\r", "\r", "q").run()
    clean = tmp_path / "in.clean.log"
    assert "[CPF_1]" in clean.read_text()
    assert (tmp_path / "m.map.json").exists()
    assert session.saw("ENTITY TYPE") and session.saw("in.log")

    clean.write_text("mine")
    Session("3", *"in.log", "\r", "\r", "\r", "\x1b", "q").run()
    assert clean.read_text() == "mine"
    Session("3", *"in.log", "\r", "\r", "\r", "y", "\r", "q").run()
    assert "[CPF_1]" in clean.read_text()


def test_sweep_cleans_a_directory(tmp_path):
    (tmp_path / "logs/sub").mkdir(parents=True)
    (tmp_path / "logs/a.txt").write_text(TEXT)
    (tmp_path / "logs/sub/b.txt").write_text(s.EMAIL)
    session = Session("3", *"logs", "\r", "\r", "\r", "\r", "q").run()
    assert session.saw("2 file(s) written")
    assert (tmp_path / "logs-clean/sub/b.txt").read_text() == "[EMAIL_1]"


def test_unveil_restores_the_clipboard_and_files(board, tmp_path):
    (tmp_path / "m.json").write_text(json.dumps({"version": 1, "entries": {"[EMAIL_1]": s.EMAIL}}))
    board[:] = ["ask [EMAIL_1]"]
    session = Session("4", *"m.json", "\r", "1", "\r", "q").run()
    assert board[-1] == f"ask {s.EMAIL}"
    assert session.saw("1 value(s) restored to the clipboard")

    (tmp_path / "answer.txt").write_text("to [EMAIL_1]")
    Session("4", *"m.json", "\r", "2", *"answer.txt", "\r", "\r", "\r", "q").run()
    assert (tmp_path / "answer.restored.txt").read_text() == f"to {s.EMAIL}"


def test_audit_shows_types_and_counts_only(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src/bad.txt").write_text(TEXT + s.EMAIL)
    (tmp_path / "src/logo.bin").write_bytes(b"\0")
    session = Session("5", *"src", "\r", "\r", "q").run()
    assert session.saw("LEAKS DETECTED (5)")
    assert session.saw("bad.txt") and session.saw("skipped")
    assert (tmp_path / "src/bad.txt").read_text() == TEXT + s.EMAIL
    (tmp_path / "ok.txt").write_text("fine")
    assert Session("5", *"ok.txt", "\r", "\r", "q").run().saw("CLEAN (0 LEAKS)")


def test_file_names_are_neutralized_and_masked(tmp_path):
    console = Session().console
    assert console.display(f"{ESCAPE}\x1b[2J{s.EMAIL}.log\x9b1m") == "[EMAIL_1]"
    (tmp_path / f"{s.CPF}.txt").write_text(s.EMAIL)
    assert Session("5", ".", "\r", "\r", "q").run().saw("[CPF_1].txt")
    assert console.history.maxlen == 50


def test_escape_in_an_error_or_a_typed_path_is_neutralized(tmp_path):
    Session("5", *f"{ESCAPE}{s.CPF}", "\r", "\x1b", "q").run()
    if os.name == "posix":
        (tmp_path / f"{ESCAPE}a.txt").write_text(s.EMAIL)
        assert Session("5", ".", "\r", "\r", "q").run().saw("a.txt")


BLOCKED = ["../in.log", "sub/../../in.log", "missing.txt", s.EMAIL]
if os.name == "nt":
    BLOCKED += ["in.log:ads", "NUL", "\\\\.\\C:", "C:\\", "C:in.log"]


@pytest.mark.parametrize("module", ["3", "4", "5"])
@pytest.mark.parametrize("path", BLOCKED)
def test_unsafe_sources_are_blocked(tmp_path, module, path):
    (tmp_path / "in.log").write_text(TEXT)
    before = sorted(tmp_path.iterdir())
    session = Session(module, *path, "\r", "\x1b", "q").run()
    assert any(map(session.saw, ("not allowed", "does not exist", "escapes its base")))
    assert sorted(tmp_path.iterdir()) == before


@pytest.mark.parametrize("path", ["../out.log", *(["out.log:ads"] if os.name == "nt" else [])])
def test_unsafe_targets_and_maps_are_blocked(tmp_path, board, path):
    (tmp_path / "in.log").write_text(TEXT)
    assert Session("3", *"in.log", "\r", *path, "\r", "\x1b", "q").run().saw("not allowed")
    assert Session("3", *"in.log", "\r", "\r", *path, "\r", "\x1b", "q").run().saw("not allowed")
    assert Session("1", "s", *path, "\r", "\x1b", "\r", "q").run().saw("not allowed")
    assert [p.name for p in tmp_path.iterdir()] == ["in.log"]


def test_link_that_leaves_the_directory_is_blocked(tmp_path, monkeypatch):
    (tmp_path / "outside").mkdir()
    (tmp_path / "outside/x.txt").write_text(s.EMAIL)
    (tmp_path / "work").mkdir()
    link_directory(tmp_path / "work/link", tmp_path / "outside")
    monkeypatch.chdir(tmp_path / "work")
    assert Session("5", *"link", "\r", "\x1b", "q").run().saw("escapes its base")
    for name in ("link", "link/x.txt"):
        absolute = str(tmp_path / "work" / name)
        assert Session("5", *absolute, "\r", "\x1b", "q").run().saw("escapes its base")


def test_failures_never_show_the_text(board, monkeypatch):
    def explode(self, text):
        raise RuntimeError(text)

    monkeypatch.setattr(tui.Sanitizer, "scan", explode)
    monkeypatch.setattr(tui.cli, "redact", str)
    session = Session("1", "\r", "q").run()
    assert session.saw("internal error (RuntimeError)")
    assert board == [TEXT]


def test_broken_config_blocks_every_action(board, tmp_path):
    (tmp_path / ".kuroveil.yaml").write_text("disable: 3")
    session = Session("1", "\r", "q").run()
    assert session.saw("INVALID") and session.saw("BLOCKED")
    assert board == [TEXT]


def test_weaker_config_is_announced(tmp_path):
    (tmp_path / ".kuroveil.yaml").write_text(
        "disable: [EMAIL]\nrules: [{name: BADGE, pattern: 'B-[0-9]{4}'}]\n"
    )
    session = Session("6", "\t", "\t", "q", "q").run()
    assert any("disables EMAIL" in line for line in session.console.history)
    assert session.saw("OFF") and session.saw("BADGE")


def test_config_shows_one_description_for_each_option():
    session = Session("c", *"j" * 17, "k", "q", "q", cols=80, lines=26).run()
    pages = [page for page in session.pages if "KURO-VEIL :: CONFIG" in page]
    order = [*tui.OPTIONS, "STRICT PII", "SECRET"]
    assert len(pages) == len(order) == 19
    for page, name in zip(pages, order, strict=True):
        [pointed] = [line for line in page.split("\n") if line.startswith("▸")]
        assert name in pointed.split("│")[0]
        assert all(line in page for line in tui.OPTIONS[name])
    assert all(mark in pages[0] for mark in ("[p] Apply", "[s] Save", "[r] Restore"))


def test_a_draft_changes_nothing_until_it_is_applied(tmp_path):
    session = Session("7", " ", "q", "n", "q").run()
    assert session.saw("[ON]  STRICT PII     *") and session.saw("neither applied nor saved")
    assert session.console.config.detectors == BUILTIN
    assert not session.console.config.strict_pii
    assert list(tmp_path.iterdir()) == []


def test_leaving_with_changes_can_apply_them_or_go_back():
    session = Session("7", " ", "q", "\x1b", "q", "y", "q").run()
    assert session.console.config.detectors == (*BUILTIN, *STRICT)
    home = session.pages[-1]
    assert f"DETECTORS :: {len(BUILTIN) + len(STRICT)} ACTIVE, STRICT PII ON" in home
    assert "CONFIG    :: THIS SESSION, NOT SAVED" in home


def test_applied_settings_reach_every_module(board, tmp_path):
    ssn = "219-09-" + "1234"
    board.append(f"mail {s.EMAIL} ssn: {ssn}")
    (tmp_path / "a.txt").write_text(f"ssn: {ssn}\n{s.EMAIL}\n")
    off = "j" * list(tui.OPTIONS).index("EMAIL")
    script = ("7", " ", *off, "\r", "p", "q", "1", "\r", "5", *"a.txt", "\r", "\r", "q")
    session = Session(*script)
    session.console.run()
    assert board[-1] == f"mail {s.EMAIL} ssn: [US_SSN_1]"
    assert session.saw("LEAKS DETECTED (1)") and session.saw("US_SSN")
    assert ssn not in theme.strip_ansi(session.out.getvalue())
    assert sorted(path.name for path in tmp_path.iterdir()) == ["a.txt"]


def test_saved_settings_are_read_again(tmp_path):
    down = "j" * list(tui.OPTIONS).index("IP")
    session = Session("c", " ", *down, " ", "s", "q", "q").run()
    path = tmp_path / CONFIG_NAME
    assert path.read_bytes() == dump_config(session.console.config).encode()
    assert session.console.config.settings == Settings(("IP",), True, False)
    active = len(BUILTIN) + len(STRICT) - 2
    assert f"DETECTORS :: {active} ACTIVE" in session.pages[-1]
    assert f"CONFIG    :: {CONFIG_NAME}" in session.pages[-1]
    again = Session("q", animate=True).run()
    assert again.console.config.settings == Settings(("IP",), True, False)
    assert not again.console.animate


def test_defaults_come_back_and_the_rest_of_the_file_stays(tmp_path):
    path = tmp_path / CONFIG_NAME
    path.write_text(
        "# mine\nstrict_pii: true\ndisable: [CPF, IP]\nallow: [ok@example.com]\n"
        "rules: [{name: BADGE, pattern: 'B-[0-9]{4}'}]\n"
    )
    session = Session("c", "r", "s", "\x1b", "s", "y", "q", "q", animate=True).run()
    assert session.saw("1 allowed value(s) and 1 rule(s) stay")
    assert session.saw("Comments in it are not kept")
    saved = parse_config(path.read_text())
    assert saved.settings == Settings()
    assert saved.allow == ("ok@example.com",) and [r.name for r in saved.rules] == ["BADGE"]
    assert len(saved.detectors) == len(BUILTIN) + 1


def test_a_change_undone_by_hand_is_no_change():
    session = Session("c", " ", " ", "q", "q").run()
    assert not session.saw("neither applied")
    session = Session("c", " ", "p", " ", "p", "q", "q", animate=True).run()
    assert "CONFIG    :: DEFAULT" in session.pages[-1]


def test_the_animation_key_works_on_the_config_screen():
    session = Session("c", "a", "j", "j", "q", "q", animate=True).run()
    assert not session.console.animate
    assert not session.saw("neither applied") and session.saw("[OFF] ANIMATION")


def test_an_invalid_file_is_never_replaced(tmp_path):
    path = tmp_path / CONFIG_NAME
    path.write_text("unknown: 1\n")
    session = Session("c", "\r", "q").run()
    assert session.saw("BLOCKED") and session.saw("accepts only")
    assert path.read_text() == "unknown: 1\n"

    path.unlink()
    session = Session("c", " ", "s", "\r", "q", "n", "q")
    ask = session.console._save_settings

    def broken_meanwhile(*args):
        path.write_text("unknown: 1\n")
        return ask(*args)

    session.console._save_settings = broken_meanwhile
    session.run()
    assert session.saw("BLOCKED") and path.read_text() == "unknown: 1\n"


def test_a_file_that_cannot_be_written_is_reported(tmp_path):
    path = tmp_path / CONFIG_NAME
    path.write_text("disable: [IP]\n")
    path.chmod(0o444)
    try:
        session = Session("c", " ", "s", "y", "\r", "q", "n", "q").run()
        assert session.saw("read-only") and path.read_text() == "disable: [IP]\n"
        assert session.console.config.settings.disabled == ("IP",)
        assert sorted(p.name for p in tmp_path.iterdir()) == [CONFIG_NAME]
    finally:
        path.chmod(0o666)


def test_gallery_runs_at_full_speed():
    session = Session("6", *[""] * 40, "q", "q", animate=True)
    session.run()
    shown = {page for page in session.pages if "Speed" in page}
    assert len(shown) > 5
    session = Session(animate=True)
    drawn = []
    session.console.keys.poll = lambda: "q" if session.now >= 1 else None
    session.console.key(lambda: drawn.append(session.now) or [], frame=1 / mascot.art.FPS)
    assert 16 <= len(drawn) <= 18


def test_gallery_controls():
    session = Session("6", " ", "+", "-", "-", "\t", "\x1b", "q", lines=40).run()
    assert session.saw("Pause") and session.saw("Play")
    assert session.saw("Speed 2x") and session.saw("Speed 0.5x")
    assert session.saw("network prefix, length, Luhn")


def test_long_results_scroll(tmp_path):
    (tmp_path / "in").mkdir()
    for index in range(60):
        (tmp_path / f"in/f{index:02}.txt").write_text(s.EMAIL)
    session = Session("5", *"in", "\r", *"j" * 60, "k", "\r", "q").run()
    assert session.saw("f00.txt") and session.saw("f59.txt")


def test_sweep_animation_lasts_a_moment_and_can_be_skipped(board):
    session = Session("1", "\r", "q", animate=True).run()
    assert "VEIL SWEEP" in theme.strip_ansi(session.out.getvalue())
    assert session.now >= tui.SWEEP
    quick = Session(animate=True)
    quick.console.keys = keyboard.Keyboard(lambda: "a")
    assert quick.console.attempt("T", "T", lambda: 7) == 7
    assert not quick.console.animate and quick.now < tui.SWEEP


class Screen(io.StringIO):
    def fileno(self):
        return 1


@pytest.mark.parametrize("error", [KeyboardInterrupt, RuntimeError])
def test_terminal_is_restored_when_the_console_dies(monkeypatch, error):
    def broken():
        raise error

    @contextmanager
    def session(_):
        yield keyboard.Keyboard(broken)

    out = Screen()
    monkeypatch.setattr(keyboard, "session", session)
    with pytest.raises(error):
        tui.run(None, out, color=True, animate=True)
    assert out.getvalue().startswith("\x1b[?1049h" + mascot.HIDE_CURSOR)
    assert out.getvalue().endswith(tui.LEAVE)
    assert all(code in tui.LEAVE for code in ("\x1b[0m", "\x1b[?25h", "\x1b[?1049l", "\x1b[?7h"))


def test_ctrl_c_during_a_sweep_restores_the_streams(board):
    session = Session(animate=True)

    def interrupt():
        raise KeyboardInterrupt

    session.console.keys = keyboard.Keyboard(interrupt)
    before = sys.stderr
    with pytest.raises(KeyboardInterrupt):
        session.console.clipboard()
    assert sys.stderr is before
    assert board == [TEXT]


if os.name == "nt":

    def test_real_windows_console(tmp_path):
        drive_windows_console(tmp_path)

    def drive_windows_console(tmp_path, **settings):
        report = tmp_path / "report.json"
        (tmp_path / "bad.txt").write_text(TEXT)
        hidden = subprocess.STARTUPINFO()
        hidden.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        driver = os.path.join(os.path.dirname(__file__), "windows_console.py")
        environ = {k: v for k, v in os.environ.items() if k not in ("COLUMNS", "LINES", "NO_COLOR")}
        done = subprocess.run(
            [sys.executable, driver, str(report)],
            creationflags=subprocess.CREATE_NEW_CONSOLE,
            startupinfo=hidden,
            cwd=tmp_path,
            env={**environ, **settings},
            timeout=90,
        )
        result = json.loads(report.read_text("utf-8"))
        assert done.returncode == 0, result
        assert "ZERO EGRESS" in result["home"]
        assert "12000 characters" in result["paste"]
        assert "[EMAIL_1]" in result["masked"]
        assert "LEAKS DETECTED" in result["audit"]
        pages = [page for page in result.values() if isinstance(page, str)]
        assert not any(value in page for page in pages for value in RAW)
        assert result["after"] == result["before"]
        assert result["before"][-3:] == [850, 850, "before"]
        assert result["during"][-3:] == [65001, 65001, tui.TITLE]
        assert "AIR-GAPPED" in result["home"] and "\ufffd" not in result["home"]
        assert result["interrupted"] == result["before"]
        assert result["mascot"][-3:] == [65001, 65001, "before"]
        assert result["mascot after"] == result["before"]
        assert "MODULES" not in result["left"]


if os.name == "posix":

    def test_real_terminal(tmp_path):
        import pty
        import select
        import signal
        import termios

        leader, follower = pty.openpty()
        before = termios.tcgetattr(follower)
        (tmp_path / "bad.txt").write_text(TEXT)
        process = subprocess.Popen(
            [sys.executable, "-m", "kuro_veil"],
            stdin=follower,
            stdout=follower,
            stderr=follower,
            cwd=tmp_path,
            env={**os.environ, "TERM": "xterm-256color", "COLUMNS": "100", "LINES": "30"},
        )
        shown = b""

        def read(done, seconds=30):
            """The animation never goes quiet, so only a deadline can end a failed wait."""
            nonlocal shown
            start, limit = len(shown), time.monotonic() + seconds
            while not done(text := theme.strip_ansi(shown[start:].decode("utf-8", "ignore"))):
                assert time.monotonic() < limit, text[-3000:]
                if select.select([leader], [], [], 0.1)[0]:
                    shown += os.read(leader, 65536)

        try:
            read(lambda text: "MODULES" in text)
            os.write(leader, b"5")
            read(lambda text: "File or directory" in text)
            os.write(leader, b"bad.txt\r")
            read(lambda text: "LEAKS DETECTED" in text)
            os.write(leader, b"\r")
            read(lambda text: "MODULES" in text)
            # This terminal controls no session, so a typed Ctrl+C would not become a signal.
            process.send_signal(signal.SIGINT)
            read(lambda _: process.poll() is not None)
            while select.select([leader], [], [], 0.5)[0]:
                shown += os.read(leader, 65536)
        finally:
            process.kill()
            process.wait()
        assert process.returncode == 130
        assert shown.endswith(tui.LEAVE.encode())
        assert termios.tcgetattr(follower) == before
        assert not any(value.encode() in shown for value in RAW)
        os.close(leader)
        os.close(follower)
