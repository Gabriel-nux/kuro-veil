import json
import os

import pytest
import samples as s
from test_guard_setup import write
from test_tui import TEXT, Session

from kuro_veil import cli, clipboard, duo, guard_setup, private_state, theme, tui
from kuro_veil.errors import KuroVeilError


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)


@pytest.fixture
def board(monkeypatch):
    held = [TEXT]
    monkeypatch.setattr(clipboard, "read", lambda: held[-1])
    monkeypatch.setattr(clipboard, "write", held.append)
    return held


@pytest.fixture
def quick(monkeypatch):
    monkeypatch.setattr(guard_setup, "check", lambda command: None)


def state(scope):
    return guard_setup.status(guard_setup.settings_path(scope)).state


def corner(session):
    return session.screen().split("\n")[0].split("GUARD ")[-1]


def test_turning_it_on_and_off_shows_the_file_and_the_state(quick):
    path = guard_setup.settings_path("folder")
    session = Session("g", "1", "y", "q", "g", "1", "r", "q", "q", cols=120, lines=40).run()
    pages = session.pages
    assert "[g] GUARD OFF" in pages[0].split("\n")[0]
    assert "OFF" in pages[1] and "ALL PROJECTS" in pages[1] and "[v] Veil" in pages[1]
    joined = pages[2].replace("\n    ", "")
    assert str(path) in joined and "Two entries are added" in joined
    assert "READY" in pages[3] and pages[3].split("\n")[0].endswith("GUARD READY")
    assert pages[4].split("\n")[0].endswith("[g] GUARD READY")
    assert "Only the entries added by Kuro Veil" in pages[6]
    assert pages[-1].split("\n")[0].endswith("[g] GUARD OFF")
    assert not path.exists()


@pytest.mark.parametrize("script", [("g", "1", "\x1b"), ("g", "2", "b"), ("g", "1", "x", "\x1b")])
def test_nothing_changes_without_a_confirmation(quick, script):
    Session(*script, "q", "q").run()
    assert state("folder") == state("user") == guard_setup.OFF
    assert not guard_setup.settings_path("folder").exists()
    assert not guard_setup.settings_path("user").exists()


def test_all_projects_uses_the_settings_of_the_user(quick):
    write(guard_setup.settings_path("user"), '{"theme": "m"}\n')
    Session("g", "2", "y", "q", "q").run()
    assert (state("user"), state("folder")) == (guard_setup.READY, guard_setup.OFF)
    Session("g", "2", "r", "q", "q").run()
    assert guard_setup.settings_path("user").read_text() == '{"theme": "m"}\n'


def test_a_failed_activation_is_shown_and_undone(monkeypatch):
    def fail(command):
        raise KuroVeilError("the Guard did not answer as it should")

    monkeypatch.setattr(guard_setup, "check", fail)
    session = Session("g", "1", "y", "\r", "q", "q").run()
    assert session.saw("BLOCKED") and session.saw("did not answer as it should")
    assert session.pages[-1].split("\n")[0].endswith("GUARD OFF")
    assert not guard_setup.settings_path("folder").exists()


def test_invalid_settings_show_a_failure_and_are_kept(quick):
    path = guard_setup.settings_path("user")
    write(path, "{")
    session = Session("g", "2", "y", "\r", "q", "q").run()
    assert session.pages[0].split("\n")[0].endswith("GUARD FAILED")
    assert session.saw("not valid JSON")
    assert path.read_text() == "{"


def test_the_badge_follows_a_session(quick):
    path = guard_setup.settings_path("folder")
    session = Session(cols=120, lines=30)

    def shown():
        session.now += tui.GUARD_EVERY
        session.console.draw(session.console.home())
        return corner(session)

    assert shown() == "OFF"
    guard_setup.turn_on(path)
    assert shown() == "READY"
    [record] = private_state.folder().glob("guard-*.json")
    for channel in guard_setup.CHANNELS:
        assert shown() != "VERIFIED"
        private_state.mark(record.stem.removeprefix("guard-"), channel)
        assert shown() != "READY"
    assert shown() == "VERIFIED"
    guard_setup.turn_off(path)
    assert shown() == "OFF"


def test_the_state_is_not_read_for_every_frame(monkeypatch):
    calls = []
    real = guard_setup.status
    monkeypatch.setattr(guard_setup, "status", lambda path: calls.append(path) or real(path))
    session = Session(animate=True)
    for step in range(20):
        session.now = step * 0.04
        session.console.draw(session.console.home())
    assert len(calls) == len(tui.GUARD_SCOPES)


@pytest.mark.parametrize("color", [True, False])
@pytest.mark.parametrize("animate", [True, False])
@pytest.mark.parametrize(
    "size",
    [(120, 30), (119, 30), (200, 60), (100, 30), (80, 24), (60, 16), (40, 12), (9, 3), (1, 1)],
)
def test_every_size_fits(quick, size, color, animate):
    guard_setup.turn_on(guard_setup.settings_path("folder"))
    session = Session("q", cols=size[0], lines=size[1], color=color, animate=animate)
    console = session.console
    for session.now in (0.0, 0.7, 1.3, 1.9, 7.7):
        console.draw(console.home())
        assert len(console._shown) <= size[1]
        assert max(map(theme.width, console._shown)) <= max(1, size[0] - 1)
        assert color or not any("\x1b" in line for line in console._shown)
    console.guard()
    assert max(map(theme.width, console._shown)) <= max(1, size[0] - 1)
    if size[0] >= 80:
        assert "GUARD READY" in session.screen().split("\n")[0]
        assert "Coverage is partial" in session.screen()


def partners(session):
    """The pose on the home screen, or None. Only the colors tell some of them apart."""
    shown = session.console._shown[2 : 2 + duo.SMALL.rows]
    for index in range(len(duo.SMALL.frames)):
        pose = duo.SMALL.frame(index, True)
        if all(row in line for row, line in zip(pose, shown, strict=True)):
            assert theme.strip_ansi(shown[5]).rstrip().endswith(theme.strip_ansi(pose[5]))
            return index
    return None


def test_partners_appear_only_while_it_is_on_and_there_is_room(quick):
    session = Session(cols=120, lines=30)
    session.console.draw(session.console.home())
    assert partners(session) is None
    guard_setup.turn_on(guard_setup.settings_path("folder"))
    session = Session(cols=120, lines=30)
    session.console.draw(session.console.home())
    assert partners(session) == len(duo.SMALL.frames) - 1  # still, without animation
    narrow = Session(cols=110, lines=30)
    narrow.console.draw(narrow.console.home())
    assert partners(narrow) is None


def test_poses_go_in_order_and_only_changed_rows_are_sent(quick):
    guard_setup.turn_on(guard_setup.settings_path("folder"))
    session = Session(cols=120, lines=30, animate=True)
    seen = []
    for step in range(48):
        session.now = step * tui.TICK
        session.console.draw(session.console.home())
        pose = partners(session)
        if not seen or seen[-1] != pose:
            seen.append(pose)
    assert seen[:17] == [*range(16), 0]
    before = len(session.out.getvalue())
    session.console.draw(session.console.home())
    assert len(session.out.getvalue()) == before


def test_the_clipboard_is_veiled_for_a_session(board):
    session = Session("g", "v", "\r", "q", "q").run()
    clean = board[-1]
    assert clean == "cpf [CPF_1]\nkey [API_KEY_1]\nmail [EMAIL_1]\nurl [DB_URL_1]\n"
    assert session.saw("ready to paste") and session.saw(f"restore --vault {tui.VAULT} --clip")
    saved = private_state.vault(tui.VAULT)
    assert json.loads(saved.read_text())["entries"]["[CPF_1]"] == s.CPF

    # The answer brings the placeholders back, along with something new to hide.
    board.append(f"answer about [CPF_1] and {s.CNPJ}, {s.EMAIL}")
    Session("g", "v", "\r", "q", "q").run()
    assert board[-1] == "answer about [CPF_1] and [CNPJ_1], [EMAIL_1]"
    assert cli.main(["restore", "--vault", tui.VAULT, "--clip"]) == 0
    assert board[-1] == f"answer about {s.CPF} and {s.CNPJ}, {s.EMAIL}"


def test_the_clipboard_keeps_its_text_if_the_vault_cannot_be_saved(board, monkeypatch):
    def fail(*_, **__):
        raise KuroVeilError("cannot write the file: disk full")

    monkeypatch.setattr(cli.io_safety, "write_atomic", fail)
    session = Session("g", "v", "\r", "q", "q").run()
    assert session.saw("BLOCKED")
    assert board == [TEXT]
    assert not private_state.vault(tui.VAULT).exists()


def test_a_failed_copy_takes_the_vault_back(board, monkeypatch):
    Session("g", "v", "\r", "q", "q").run()
    saved = private_state.vault(tui.VAULT).read_bytes()
    board.append(f"now {s.CNPJ}")

    def fail(text):
        raise OSError

    monkeypatch.setattr(clipboard, "write", fail)
    assert Session("g", "v", "\r", "q", "q").run().saw("BLOCKED")
    assert private_state.vault(tui.VAULT).read_bytes() == saved
    assert os.listdir(private_state.folder()) == [private_state.vault(tui.VAULT).name]
