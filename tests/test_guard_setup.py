import json
import os
import shutil
import sys
from pathlib import Path

import pytest
import samples as s

from kuro_veil import cli, guard_setup, private_state, processes
from kuro_veil.errors import KuroVeilError
from kuro_veil.guard_hook import HOOK

OTHERS = {
    "theme": "some-theme",
    "env": {"TOKEN": "keep me", "N": "\u00e7"},
    "permissions": {"allow": ["Bash(ls)"], "deny": ["Read(./x)"]},
    "hooks": {
        "PreToolUse": [
            {"matcher": "Bash", "hooks": [{"type": "command", "command": "mine.exe"}]},
            {"matcher": "Read|Bash", "hooks": [{"type": "command", "command": "other"}]},
        ],
        "Stop": [{"hooks": [{"type": "command", "command": "bye", "args": ["hook", HOOK]}]}],
    },
    "last": 1.5,
}


@pytest.fixture
def path(profile):
    return guard_setup.settings_path("user")


@pytest.fixture
def quick(monkeypatch):
    """Without starting the program each time. The tests that need the real check do not use it."""
    monkeypatch.setattr(guard_setup, "check", lambda command: None)


def write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.encode() if isinstance(text, str) else text)


def private_files():
    return sorted(p.name for p in private_state.folder().glob("*"))


def test_on_and_off_leave_no_trace(path):
    before = json.dumps(OTHERS, indent=2, ensure_ascii=False) + "\n"
    write(path, before)
    assert guard_setup.status(path).state == guard_setup.OFF
    assert guard_setup.turn_on(path) == "on"  # with the real check

    values = json.loads(path.read_text("utf-8"))
    assert list(values) == list(OTHERS)
    assert {k: v for k, v in values.items() if k != "hooks"} == {
        k: v for k, v in OTHERS.items() if k != "hooks"
    }
    assert values["hooks"]["PreToolUse"][:2] == OTHERS["hooks"]["PreToolUse"]
    assert values["hooks"]["Stop"] == OTHERS["hooks"]["Stop"]
    [prompt] = values["hooks"]["UserPromptSubmit"]
    tool = values["hooks"]["PreToolUse"][2]
    assert "matcher" not in prompt
    assert tool["matcher"] == "Read|Bash|Grep|PowerShell"
    [handler] = tool["hooks"]
    assert prompt["hooks"] == [handler]
    assert handler["type"] == "command" and handler["onFailure"] == "block"
    assert handler["command"] == os.path.abspath(sys.executable)
    assert handler["args"][:6] == ["-I", "-m", "kuro_veil", "hook", HOOK, "--receipt"]
    assert "--strict-pii" not in handler["args"]
    assert guard_setup.status(path).state == guard_setup.READY
    # The check delivers events too, and they prove nothing about the client.
    assert guard_setup.turn_on(path) == "already on"
    assert guard_setup.status(path).state == guard_setup.READY
    assert len(private_files()) == 1

    assert guard_setup.turn_off(path) == "off"
    assert path.read_bytes() == before.encode()
    assert guard_setup.status(path).state == guard_setup.OFF
    assert private_files() == []


@pytest.mark.parametrize(
    "before",
    [
        "{}",
        "{}\n",
        '{"a":1}',
        '{\r\n\t"a": 1,\r\n\t"b": [1, 2]\r\n}\r\n',
        '\ufeff{\n    "a": "\u00e9"\n}',
        '{\n  "hooks": {}\n}\n',
        '{\n  "disableAllHooks": false\n}\n',
    ],
)
def test_the_style_of_the_file_is_kept(path, quick, before):
    write(path, before)
    guard_setup.turn_on(path)
    text = path.read_bytes().decode("utf-8")
    assert text.startswith("\ufeff") == before.startswith("\ufeff")
    assert ("\r\n" in text) == ("\r\n" in before) and text.endswith("\n") == before.endswith("\n")
    guard_setup.turn_off(path)
    assert path.read_bytes().decode("utf-8") == before


def test_a_file_that_did_not_exist_goes_away_again(tmp_path, quick):
    path = guard_setup.settings_path("folder", tmp_path)
    assert path == tmp_path / ".claude" / "settings.local.json"
    guard_setup.turn_on(path)
    assert guard_setup.status(path).state == guard_setup.READY
    guard_setup.turn_off(path)
    assert list(tmp_path.iterdir()) == []


def test_repeating_changes_nothing(path, quick):
    write(path, json.dumps(OTHERS))
    guard_setup.turn_on(path)
    after, files = path.read_bytes(), private_files()
    assert guard_setup.turn_on(path) == "already on"
    assert (path.read_bytes(), private_files()) == (after, files)
    guard_setup.turn_off(path)
    assert guard_setup.turn_off(path) == "already off"
    assert path.read_bytes() == json.dumps(OTHERS).encode()


def test_other_options_replace_the_entries(path, quick, tmp_path):
    write(path, "{}\n")
    guard_setup.turn_on(path)
    assert guard_setup.turn_on(path, strict=True, roots=[tmp_path]) == "on"
    values = json.loads(path.read_text("utf-8"))
    assert [len(groups) for groups in values["hooks"].values()] == [1, 1]
    arguments = values["hooks"]["PreToolUse"][0]["hooks"][0]["args"]
    assert arguments[-3:] == ["--strict-pii", "--root", str(tmp_path.resolve())]
    assert len(private_files()) == 1
    guard_setup.turn_off(path)
    assert path.read_text("utf-8") == "{}\n"


def test_later_changes_of_the_user_survive(path, quick):
    write(path, json.dumps(OTHERS, indent=2))
    guard_setup.turn_on(path)
    values = json.loads(path.read_text("utf-8"))
    values["added"] = True
    mine = {"type": "command", "command": "added.exe"}
    values["hooks"]["UserPromptSubmit"][0]["hooks"].append(mine)
    write(path, json.dumps(values, indent=2))
    guard_setup.turn_off(path)
    expected = json.loads(json.dumps(OTHERS))
    expected["added"] = True
    expected["hooks"]["UserPromptSubmit"] = [{"hooks": [mine]}]
    assert json.loads(path.read_text("utf-8")) == expected


@pytest.mark.parametrize(
    "text",
    [
        "",
        "{",
        "[]",
        "null",
        '{"a": 1, "a": 2}',
        '{"a": NaN}',
        '{"a": 1e999}',
        "// note\n{}",
        '{"hooks": []}',
        '{"hooks": {"PreToolUse": {}}}',
        '{"hooks": {"PreToolUse": [{"matcher": "x"}]}}',
        '{"disableAllHooks": true}',
        '{"a": "\\ud83d"}',
        b'{"a": "\xff"}',
    ],
)
def test_settings_that_cannot_be_kept_are_refused(path, quick, text):
    write(path, text)
    before = path.read_bytes()
    with pytest.raises(KuroVeilError):
        guard_setup.turn_on(path)
    assert path.read_bytes() == before
    assert private_files() == []


def test_a_change_made_meanwhile_is_not_lost(path, monkeypatch, quick):
    write(path, "{}")
    original = private_state.ensure

    def meanwhile():
        write(path, '{"other": 1}')
        return original()

    monkeypatch.setattr(private_state, "ensure", meanwhile)
    with pytest.raises(KuroVeilError, match="changed meanwhile"):
        guard_setup.turn_on(path)
    assert path.read_text("utf-8") == '{"other": 1}'
    assert private_files() == []


def test_a_guard_that_does_not_answer_is_undone(path, monkeypatch):
    write(path, "{}\n")
    for command in ([sys.executable, "-c", "print(1)"], [str(path.parent / "gone.exe")]):
        monkeypatch.setattr(guard_setup, "program", lambda c=command: c)
        with pytest.raises(KuroVeilError):
            guard_setup.turn_on(path)
        assert path.read_text("utf-8") == "{}\n"
        assert private_files() == []


def test_an_interruption_is_undone_too(path, monkeypatch):
    def interrupt(command):
        raise KeyboardInterrupt

    monkeypatch.setattr(guard_setup, "check", interrupt)
    write(path, "{}\n")
    with pytest.raises(KeyboardInterrupt):
        guard_setup.turn_on(path)
    assert path.read_text("utf-8") == "{}\n"
    assert private_files() == []


def test_a_failed_write_is_undone(path, monkeypatch, quick):
    def fail(*_, **__):
        raise KuroVeilError("cannot write the file: disk full")

    write(path, "{}\n")
    monkeypatch.setattr(guard_setup.io_safety, "write_atomic", fail)
    with pytest.raises(KuroVeilError):
        guard_setup.turn_on(path)
    assert path.read_text("utf-8") == "{}\n"


def test_settings_behind_a_link_are_left_alone(tmp_path, quick):
    if os.name != "nt":
        (tmp_path / "real").mkdir()
        (tmp_path / ".claude").symlink_to(tmp_path / "real")
    else:
        (tmp_path / "real").mkdir()
        command = [
            shutil.which("cmd"),
            "/c",
            "mklink",
            "/J",
            str(tmp_path / ".claude"),
            str(tmp_path / "real"),
        ]
        assert processes.run(command)[0] == 0
    with pytest.raises(KuroVeilError, match="behind a link"):
        guard_setup.turn_on(guard_setup.settings_path("folder", tmp_path))
    assert list((tmp_path / "real").iterdir()) == []


@pytest.mark.parametrize("root", ["missing", os.path.abspath(os.sep)])
def test_roots_that_are_no_boundary_are_refused(path, quick, tmp_path, root):
    with pytest.raises(KuroVeilError):
        guard_setup.turn_on(path, roots=[tmp_path / root])
    assert not path.exists()


def test_programs_are_started_by_their_full_path_only():
    with pytest.raises(KuroVeilError, match="full path"):
        processes.run([Path(sys.executable).name, "-V"])


def test_the_settings_of_the_user_default_to_the_home_folder(monkeypatch, tmp_path):
    monkeypatch.delenv("CLAUDE_CONFIG_DIR")
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    assert guard_setup.settings_path("user") == tmp_path / ".claude" / "settings.json"


def test_states(path, quick):
    guard_setup.turn_on(path)
    [record] = private_state.folder().glob("guard-*.json")
    receipt = record.stem.removeprefix("guard-")
    assert guard_setup.status(path).state == guard_setup.READY
    for number, channel in enumerate(guard_setup.CHANNELS):
        private_state.mark(receipt, channel)
        whole = number == len(guard_setup.CHANNELS) - 1
        expected = guard_setup.VERIFIED if whole else guard_setup.PARTIAL
        assert guard_setup.status(path).state == expected
        assert ("not yet" in guard_setup.status(path).detail) is not whole
    good = path.read_text("utf-8")

    values = json.loads(good)
    del values["hooks"]["PreToolUse"]
    for text in (
        json.dumps(values),
        good.replace('"block"', '"continue"'),
        good.replace("Read|Bash|Grep|PowerShell", "Read|Bash"),
        good.replace('"hooks": {', '"disableAllHooks": true,\n  "hooks": {', 1),
        good.replace(json.dumps(sys.executable)[1:-1], "gone.exe"),
        "{",
    ):
        assert text != good
        write(path, text)
        assert guard_setup.status(path).state == guard_setup.FAILED
    write(path, good)
    assert guard_setup.status(path).state == guard_setup.VERIFIED
    guard_setup.turn_off(path)
    assert guard_setup.status(path).state == guard_setup.OFF


def test_one_state_for_all_scopes(tmp_path, path, quick):
    folder = guard_setup.settings_path("folder", tmp_path)

    def overall():
        return guard_setup.overall(map(guard_setup.status, (path, folder))).state

    assert overall() == guard_setup.OFF
    guard_setup.turn_on(folder)
    assert overall() == guard_setup.READY
    write(path, "{")
    assert overall() == guard_setup.FAILED


def test_entries_of_a_removed_program_go_with_it(tmp_path, path, quick):
    folder = guard_setup.settings_path("folder", tmp_path)
    guard_setup.turn_on(path)
    guard_setup.turn_on(folder)
    assert guard_setup.retire(tmp_path / "another.exe") == []
    assert guard_setup.status(path).state == guard_setup.READY
    assert guard_setup.retire(Path(os.path.abspath(sys.executable))) == []
    assert not path.exists() and not folder.exists()
    guard_setup.turn_on(path)
    write(path, "{")
    assert len(guard_setup.retire(Path(os.path.abspath(sys.executable)))) == 1


if os.name == "posix":

    def test_the_backup_is_private(path, quick):
        write(path, '{"env": {"TOKEN": "x"}}')
        path.chmod(0o600)
        guard_setup.turn_on(path)
        assert path.stat().st_mode & 0o777 == 0o600
        [record] = private_state.folder().glob("guard-*.json")
        assert record.stat().st_mode & 0o777 == 0o600
        assert private_state.folder().stat().st_mode & 0o777 == 0o700


def test_command_line(tmp_path, monkeypatch, capsys, quick):
    monkeypatch.chdir(tmp_path)
    assert cli.main(["guard"]) == 0
    assert "Guard: OFF" in capsys.readouterr().out
    assert cli.main(["guard", "on", "--strict-pii"]) == 0
    assert "Guard: READY" in capsys.readouterr().out
    assert guard_setup.status(guard_setup.settings_path("folder")).state == guard_setup.READY
    assert guard_setup.status(guard_setup.settings_path("user")).state == guard_setup.OFF
    assert cli.main(["guard", "off", "--strict-pii"]) == 2
    assert cli.main(["guard", "off", "-q"]) == 0
    assert capsys.readouterr().out == ""
    assert cli.main(["guard", "maybe " + s.CPF]) == 2
    assert s.CPF not in capsys.readouterr().err
    write(guard_setup.settings_path("user"), "{")
    assert cli.main(["guard", "status", "--scope", "user"]) == 2
    assert "FAILED" in capsys.readouterr().out
