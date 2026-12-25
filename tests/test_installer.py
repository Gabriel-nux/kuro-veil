"""The installer against a system that lives in memory: no registry key or shortcut is touched."""

import ast
import base64
import hashlib
import json
import os
import subprocess
import sys
import zipfile
from contextlib import contextmanager
from pathlib import Path

import install_kuro_veil as setup
import pytest
from conftest import REAL_LOCAL, ROOT

from kuro_veil import guard_setup, private_state

EXPAND, PLAIN = 2, 1
LONG = ";".join(rf"C:\Tools\number {index}\bin" for index in range(120))


class FakeShell:
    def __init__(self, root, path=(LONG, EXPAND)):
        self.root, self.path, self.entry, self.fail = root, path, None, None
        self.local_drive, self.unreachable = True, ()
        for name in ("local", "desktop", "programs", "profile"):
            (root / name).mkdir()

    def _step(self, name):
        if self.fail == name:
            self.fail = None  # what undoes the step works again
            raise OSError(f"{name} failed")

    def folder(self, name):
        if name in self.unreachable:
            raise OSError("the network path was not found")
        if not (self.root / name).is_dir():
            raise FileNotFoundError(name)
        return self.root / name

    def is_local_drive(self, root):
        return self.local_drive

    def read_path(self):
        self._step("read path")
        return self.path

    def write_path(self, value, kind=EXPAND):
        self.path = None if value is None else (value, kind)
        self._step("path")

    def read_entry(self):
        return self.entry

    def write_entry(self, values):
        self.entry = values
        self._step("entry" if values else "remove entry")

    def create_shortcut(self, link, target, icon, folder):
        link.write_text(json.dumps([str(target), str(icon), str(folder)]))
        self._step(link.parent.name)

    @contextmanager
    def alone(self):
        yield self.fail != "alone"

    def owns_console(self):
        return False


@pytest.fixture
def shell(tmp_path):
    return FakeShell(tmp_path)


def make_payload(folder, version, manifest=lambda text: text, spoil=lambda name, data: data):
    folder.mkdir()
    contents = {name: f"{name} {version}".encode() for name in setup.FILES}
    files = {name: hashlib.sha256(data).hexdigest() for name, data in contents.items()}
    with zipfile.ZipFile(folder / setup.PAYLOAD, "w") as archive:
        for name, data in contents.items():
            archive.writestr(name, spoil(name, data))
        text = json.dumps({"app": setup.FOLDER, "files": files})
        archive.writestr(setup.MANIFEST, manifest(text))
    return folder / setup.PAYLOAD


@pytest.fixture
def payload(tmp_path):
    return make_payload(tmp_path / "payload", "new")


def target(shell):
    return shell.root / "local" / setup.FOLDER


def snapshot(shell):
    files = {
        path.relative_to(shell.root).as_posix(): path.read_bytes() if path.is_file() else None
        for name in ("local", "desktop", "programs", "profile")
        for path in (shell.root / name).rglob("*")
    }
    return files, shell.path, shell.entry


def test_install_and_uninstall_leave_no_trace(shell, payload):
    before = snapshot(shell)
    folder = target(shell)
    setup.install(payload, str(target(shell)), shell)
    assert sorted(p.name for p in folder.iterdir()) == sorted([*setup.FILES, setup.MANIFEST])
    assert shell.path == (f"{LONG};{folder}", EXPAND)
    assert shell.entry["UninstallString"] == (f'"{folder / setup.UNINSTALLER}"', setup.REG_SZ)
    for link in (
        shell.root / "desktop" / "Kuro Veil.lnk",
        shell.root / "programs" / "Kuro Veil" / "Kuro Veil.lnk",
    ):
        assert json.loads(link.read_text()) == [
            str(folder / setup.EXE),
            str(folder / setup.ICON),
            str(shell.root / "profile"),
        ]
    assert setup.uninstall(str(folder), shell) == []
    assert snapshot(shell) == before


def test_one_changed_byte_rolls_everything_back(shell, tmp_path):
    def spoil(name, data):
        return bytes([data[0] ^ 1]) + data[1:] if name == setup.UNINSTALLER else data

    payload = make_payload(tmp_path / "payload", "new", spoil=spoil)
    setup.install(make_payload(tmp_path / "old", "old"), str(target(shell)), shell)
    before = snapshot(shell)
    with pytest.raises(setup.SetupError, match="SHA-256"):
        setup.install(payload, str(target(shell)), shell)
    assert snapshot(shell) == before


@pytest.mark.parametrize("upgrade", [True, False])
@pytest.mark.parametrize("step", ["Kuro Veil", "desktop", "entry", "path", "swap", "ctrl-c"])
def test_any_failure_restores_the_previous_state(
    shell, payload, tmp_path, monkeypatch, step, upgrade
):
    if upgrade:
        setup.install(make_payload(tmp_path / "old", "old"), str(target(shell)), shell)
        shell.path = (LONG, EXPAND)
    before = snapshot(shell)
    shell.fail = step
    real, error = os.replace, KeyboardInterrupt if step == "ctrl-c" else OSError

    def replace(source, destination):
        if ".staging-" in str(source) and Path(source).name == setup.ICON:
            raise error("no")
        real(source, destination)

    if step in ("swap", "ctrl-c"):
        monkeypatch.setattr(setup.os, "replace", replace)
    with pytest.raises(error):
        setup.install(payload, str(target(shell)), shell)
    assert snapshot(shell) == before


def test_upgrade_keeps_one_path_entry_and_replaces_the_files(shell, payload, tmp_path):
    folder = target(shell)
    setup.install(make_payload(tmp_path / "old", "old"), str(target(shell)), shell)
    path = shell.path
    setup.install(payload, str(folder), shell)
    assert shell.path == path
    assert (folder / setup.EXE).read_text() == f"{setup.EXE} new"
    assert not [p for p in folder.iterdir() if p.name.startswith(".")]


class PowerCut(BaseException):
    """Ends the setup without giving it a chance to clean up."""


@pytest.mark.parametrize("upgrade", [True, False])
@pytest.mark.parametrize("moves", range(1, 11))
def test_power_cut_at_any_move_is_repaired_as_a_whole(
    shell, payload, tmp_path, monkeypatch, moves, upgrade
):
    folder = target(shell)
    if upgrade:
        setup.install(make_payload(tmp_path / "old", "old"), str(folder), shell)
    before, real, left = snapshot(shell), os.replace, [moves]

    def replace(source, destination):
        real(source, destination)
        left[0] -= 1
        if not left[0]:
            raise PowerCut

    with monkeypatch.context() as patch:
        patch.setattr(setup.os, "replace", replace)
        patch.setattr(setup, "_roll_back", lambda *_: None)
        patch.setattr(setup, "_discard", lambda *_: None)
        if moves <= (10 if upgrade else 5):
            with pytest.raises((PowerCut, setup.SetupError)):
                setup.install(payload, str(folder), shell)
    if folder.exists():
        setup.recover(folder)
        if not upgrade:
            folder.rmdir()
    assert snapshot(shell) == before


def test_failed_rollback_keeps_the_only_copy_and_the_next_setup_uses_it(
    shell, payload, tmp_path, monkeypatch
):
    folder = target(shell)
    setup.install(make_payload(tmp_path / "old", "old"), str(folder), shell)
    before = snapshot(shell)
    shell.fail, real = "path", os.replace
    shell.path = (LONG, EXPAND)

    def replace(source, destination):
        if ".backup-" in str(source) and Path(source).name == setup.EXE:
            raise PermissionError("held by a scanner")
        real(source, destination)

    with monkeypatch.context() as patch:
        patch.setattr(setup.os, "replace", replace)
        patch.setattr(setup.time, "sleep", lambda _: None)
        with pytest.raises(setup.SetupError, match="could not be undone"):
            setup.install(payload, str(folder), shell)
    saved = list(folder.glob(f".backup-*/{setup.EXE}"))
    assert [path.read_text() for path in saved] == [f"{setup.EXE} old"]
    setup.recover(folder)
    assert snapshot(shell)[0] == before[0]


@pytest.mark.parametrize("damage", ["missing", "extra", "escape", "text", "hash", "app"])
def test_unexpected_manifests_are_refused(shell, tmp_path, damage):
    def manifest(text):
        files = json.loads(text)["files"]
        if damage == "missing":
            del files[setup.EXE]
        elif damage == "extra":
            files["extra.dll"] = "0" * 64
        elif damage == "escape":
            files["..\\" + setup.EXE] = files.pop(setup.EXE)
        elif damage == "hash":
            files[setup.EXE] = "0"
        app = "Other" if damage == "app" else setup.FOLDER
        return "{" if damage == "text" else json.dumps({"app": app, "files": files})

    payload = make_payload(tmp_path / "payload", "new", manifest)
    with pytest.raises(setup.SetupError, match="damaged"):
        setup.install(payload, str(target(shell)), shell)
    assert not target(shell).exists()


def test_broken_archives_are_refused(shell, payload):
    data = payload.read_bytes()
    payload.write_bytes(data.replace(b"exe new", b"exe NEW", 1))  # fails the CRC of the archive
    for content in (payload.read_bytes(), data[: len(data) // 2], b""):
        payload.write_bytes(content)
        with pytest.raises(setup.SetupError, match="damaged"):
            setup.install(payload, str(target(shell)), shell)
        assert not target(shell).exists()


@pytest.mark.parametrize(
    "tail",
    [
        r"\..\Other",
        r"\a\..\..\b",
        r"\.",
        r"\Kuro:stream",
        r"\Kuro::$DATA",
        r"\a;b",
        r"\%TEMP%",
        r"\name. ",
        "\\tab\tname",
        r"\NUL",
        r"\com1.txt\a",
    ],
)
def test_unsafe_destinations_are_refused(shell, payload, tail):
    before = snapshot(shell)
    with pytest.raises(setup.SetupError):
        setup.install(payload, str(shell.root / "local") + tail, shell)
    assert snapshot(shell) == before


@pytest.mark.parametrize(
    "folder", ["Kuro", "C:Kuro", "C:\\", "\\Kuro", r"\\server\share\Kuro", r"\\?\C:\Kuro", ""]
)
def test_only_full_local_paths_are_accepted(shell, folder):
    with pytest.raises(setup.SetupError):
        setup.check_destination(folder, shell)


def test_network_drives_are_refused(shell, payload):
    shell.local_drive = False
    with pytest.raises(setup.SetupError, match="local drive"):
        setup.install(payload, str(target(shell)), shell)
    assert not target(shell).exists()


@pytest.mark.parametrize("where", ["itself", "parent", "menu"])
def test_links_are_refused(shell, payload, tmp_path, where):
    outside = tmp_path / "outside"
    outside.mkdir()
    link = {
        "itself": target(shell),
        "parent": tmp_path / "jump",
        "menu": shell.root / "programs" / setup.APP,
    }[where]
    subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(outside)], check=True)
    folder = link / "Kuro" if where == "parent" else target(shell)
    with pytest.raises(setup.SetupError, match="link"):
        setup.install(payload, str(folder), shell)
    assert not list(outside.iterdir())
    assert shell.path == (LONG, EXPAND) and shell.entry is None


def test_folders_with_other_files_are_refused(shell, payload, tmp_path):
    busy = tmp_path / "busy"
    busy.mkdir()
    (busy / "thesis.docx").write_text("mine")
    with pytest.raises(setup.SetupError, match="other files"):
        setup.install(payload, str(busy), shell)
    with pytest.raises(setup.SetupError):
        setup.uninstall(str(busy), shell)
    assert [p.name for p in busy.iterdir()] == ["thesis.docx"]


@pytest.mark.parametrize("default", [True, False])
@pytest.mark.parametrize("manifest", ["{}", '{"app": "Other", "files": {}}', "[]", None])
def test_files_with_the_same_names_are_not_taken_over(shell, payload, tmp_path, manifest, default):
    folder = target(shell) if default else tmp_path / "mine"
    folder.mkdir()
    (folder / setup.LICENSES).write_text("personal")
    if manifest:
        (folder / setup.MANIFEST).write_text(manifest)
    before = {path.name: path.read_bytes() for path in folder.iterdir()}
    with pytest.raises(setup.SetupError, match="other files"):
        setup.install(payload, str(folder), shell)
    with pytest.raises(setup.SetupError, match="not installed"):
        setup.uninstall(str(folder), shell)
    assert {path.name: path.read_bytes() for path in folder.iterdir()} == before


def test_shortcut_folder_turned_into_a_link_is_left_alone(shell, payload, tmp_path):
    setup.install(payload, str(target(shell)), shell)
    menu, outside = shell.root / "programs" / setup.APP, tmp_path / "outside"
    outside.mkdir()
    (outside / setup.SHORTCUT).write_text("sentinel")
    (menu / setup.SHORTCUT).unlink()
    menu.rmdir()
    subprocess.run(["cmd", "/c", "mklink", "/J", str(menu), str(outside)], check=True)
    problems = setup.uninstall(str(target(shell)), shell)
    assert len(problems) == 1 and "link" in problems[0]
    assert (outside / setup.SHORTCUT).read_text() == "sentinel"


@pytest.mark.parametrize("desktop", [True, False])
def test_shortcut_of_the_user_survives(shell, payload, desktop):
    link = shell.root / "desktop" / setup.SHORTCUT
    link.write_text("mine")
    for _ in range(2):
        notes = setup.install(payload, str(target(shell)), shell, desktop=desktop)
        assert len(notes) == desktop
    assert setup.uninstall(str(target(shell)), shell) == []
    assert link.read_text() == "mine"


@pytest.mark.parametrize("files_only", [True, False])
@pytest.mark.parametrize("form", ["{}", '"{}"', "{}\\"])
def test_path_entry_of_the_user_survives(shell, payload, form, files_only):
    entry = form.format(target(shell))
    shell.path = (rf"C:\a;{entry};C:\b;{entry}", PLAIN)
    before = shell.path
    setup.install(payload, str(target(shell)), shell, files_only=files_only)
    setup.uninstall(str(target(shell)), shell)
    assert shell.path == before


def test_upgrade_remembers_what_the_first_setup_added(shell, payload):
    before = snapshot(shell)
    setup.install(payload, str(target(shell)), shell)
    setup.install(payload, str(target(shell)), shell, desktop=False)
    assert setup.uninstall(str(target(shell)), shell) == []
    assert snapshot(shell) == before


def test_uninstall_checks_first_and_reports_what_fails_later(shell, payload):
    setup.install(payload, str(target(shell)), shell)
    before = snapshot(shell)
    shell.fail = "read path"
    with pytest.raises(OSError):
        setup.uninstall(str(target(shell)), shell)
    assert snapshot(shell) == before
    shell.fail = "remove entry"
    problems = setup.uninstall(str(target(shell)), shell)
    assert problems == ["the entry in the list of apps could not be removed"]
    assert not target(shell).exists()


def remove(shell, capsys):
    """The exit status and the words of a silent uninstall."""
    options = ["--silent", "--uninstall", "--dir", str(target(shell))]
    code = setup.main(options, shell)
    return code, capsys.readouterr().out


@pytest.mark.parametrize("missing", [("programs",), ("desktop",), ("programs", "desktop")])
@pytest.mark.parametrize("halfway", [True, False])
def test_uninstall_ends_without_the_folders_of_the_shortcuts(
    shell, payload, capsys, missing, halfway
):
    before = shell.path
    setup.install(payload, str(target(shell)), shell)
    for name in missing:
        setup.shutil.rmtree(shell.root / name)
    if halfway:
        (target(shell) / setup.EXE).unlink()  # where 0.2.0 used to stop
    assert remove(shell, capsys) == (0, "  Kuro Veil was removed.\n")
    assert not target(shell).exists()
    assert (shell.path, shell.entry) == (before, None)
    assert not list(shell.root.rglob("*.lnk"))
    for _ in range(2):
        code, said = remove(shell, capsys)
        assert code == 0 and "not installed" in said and "removed" not in said


def test_uninstall_says_which_shortcut_it_could_not_reach(shell, payload, capsys):
    setup.install(payload, str(target(shell)), shell)
    shell.unreachable = ("programs",)
    code, said = remove(shell, capsys)
    assert code == 0 and "Nothing was changed" not in said
    assert "Note: the Start menu shortcut could not be removed." in said
    assert not target(shell).exists() and shell.entry is None


@pytest.mark.parametrize("step", ["path", "remove entry", "retire", "sweep", "rmdir"])
def test_uninstall_never_denies_what_it_removed(shell, payload, capsys, monkeypatch, step):
    setup.install(payload, str(target(shell)), shell)
    (target(shell) / f".staging-{'0' * 32}").mkdir()

    def fail(*_):
        raise OSError(step)

    shell.fail = step
    if step == "retire":
        monkeypatch.setattr(setup.guard_setup, "retire", fail)
    elif step == "sweep":
        monkeypatch.setattr(setup, "_discard", fail)
    elif step == "rmdir":
        (target(shell) / "mine.txt").write_text("keep")
    code, said = remove(shell, capsys)
    assert not (target(shell) / setup.EXE).exists()
    assert code == 0 and "Note: " in said and "Nothing was changed" not in said


def test_uninstall_clears_the_rest_when_the_folder_was_deleted_by_hand(shell, payload, capsys):
    before = shell.path
    setup.install(payload, str(target(shell)), shell)
    setup.shutil.rmtree(target(shell))
    assert remove(shell, capsys) == (0, "  Kuro Veil was removed.\n")
    assert (shell.path, shell.entry) == (before, None)
    assert not list(shell.root.rglob("*.lnk"))


def test_uninstall_keeps_files_it_did_not_create(shell, payload):
    folder = target(shell)
    setup.install(payload, str(target(shell)), shell)
    (folder / "notes.map.json").write_text("{}")
    problems = setup.uninstall(str(folder), shell)
    assert len(problems) == 1 and "kept" in problems[0]
    assert [p.name for p in folder.iterdir()] == ["notes.map.json"]
    setup.install(payload, str(folder), shell)


def test_uninstall_changes_nothing_while_the_program_is_open(shell, payload):
    folder = target(shell)
    setup.install(payload, str(target(shell)), shell)
    before = snapshot(shell)
    with (folder / setup.EXE).open("rb"), pytest.raises(setup.SetupError, match="open"):
        setup.uninstall(str(folder), shell)
    assert snapshot(shell) == before


def test_a_second_copy_does_not_own_the_shortcuts(shell, payload, tmp_path):
    main = target(shell)
    setup.install(payload, str(main), shell)
    before = snapshot(shell)
    copy = tmp_path / "copy"
    setup.install(payload, str(copy), shell, files_only=True)
    assert snapshot(shell) == before
    setup.uninstall(str(copy), shell)
    assert snapshot(shell) == before and main.exists() and not copy.exists()


def test_uninstaller_moves_its_own_file_away(shell, payload, tmp_path, monkeypatch):
    monkeypatch.setattr(setup.tempfile, "gettempdir", lambda: str(tmp_path))
    folder = target(shell)
    setup.install(payload, str(target(shell)), shell)
    assert setup.uninstall(str(folder), shell, folder / setup.UNINSTALLER) == []
    assert not folder.exists()
    assert len(list(tmp_path.glob("kuro-veil-*.old"))) == 1
    setup._sweep_temporary()
    assert not list(tmp_path.glob("kuro-veil-*.old"))


FOLDER = r"C:\Users\ana\AppData\Local\KuroVeil"


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("", FOLDER),
        (r"%USERPROFILE%\bin", rf"%USERPROFILE%\bin;{FOLDER}"),
        (r"C:\a;", rf"C:\a;{FOLDER}"),
        (rf"C:\a;{FOLDER.upper()}\;C:\b", rf"C:\a;{FOLDER.upper()}\;C:\b"),
        (rf'"{FOLDER}";C:\b', rf'"{FOLDER}";C:\b'),
        (rf"{FOLDER}Extra", rf"{FOLDER}Extra;{FOLDER}"),
        (LONG, f"{LONG};{FOLDER}"),
    ],
)
def test_path_gains_one_entry_and_keeps_the_rest(value, expected):
    assert setup.with_entry(value, FOLDER) == expected
    assert setup.with_entry(expected, FOLDER) == expected


def test_path_loses_only_its_own_entry():
    assert len(LONG) > 1024
    others = rf"{FOLDER}\bin;{FOLDER}Extra;%PATHEXT%;;C:\x"
    value = f"{LONG};{FOLDER.lower()}\\;{others}"
    assert setup.without_entry(value, FOLDER) == f"{LONG};{others}"
    assert setup.without_entry(others, FOLDER) == others


def test_path_entry_written_with_a_variable_is_recognized(monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", r"C:\Users\ana\AppData\Local")
    assert setup.with_entry(r"%LOCALAPPDATA%\KuroVeil", FOLDER) == r"%LOCALAPPDATA%\KuroVeil"


@pytest.mark.parametrize("path", [None, (r"C:\only", PLAIN)])
def test_missing_and_plain_paths_keep_their_kind(shell, payload, path):
    shell.path = path
    folder = target(shell)
    setup.install(payload, str(target(shell)), shell)
    assert shell.path[1] == (path[1] if path else EXPAND)
    setup.uninstall(str(folder), shell)
    assert shell.path == path


def test_path_that_cannot_grow_is_refused(shell, payload):
    shell.path = ("x" * setup.MAX_PATH_VALUE, EXPAND)
    before = snapshot(shell)
    with pytest.raises(setup.SetupError, match="too long"):
        setup.install(payload, str(target(shell)), shell)
    assert snapshot(shell) == before


@pytest.mark.parametrize(
    ("answers", "installed", "desktop"),
    [(["", ""], True, True), (["y", "n"], True, False), (["n"], False, False), ([], False, False)],
)
def test_questions(shell, payload, monkeypatch, capsys, answers, installed, desktop):
    asked = []

    def answer(question):
        asked.append(question)
        if not answers:
            raise EOFError
        return answers.pop(0)

    monkeypatch.setattr("builtins.input", answer)
    monkeypatch.setattr(setup.sys, "_MEIPASS", str(payload.parent), raising=False)
    assert setup.main([], shell) == (0 if installed else 1)
    assert "Install Kuro Veil to %LOCALAPPDATA%\\KuroVeil? [Y/n]" in asked[0]
    assert target(shell).exists() is installed
    assert (shell.root / "desktop" / "Kuro Veil.lnk").exists() is desktop
    assert "No administrator rights" in capsys.readouterr().out


def test_silent_run_and_a_second_setup(shell, payload, monkeypatch, capsys):
    monkeypatch.setattr("builtins.input", lambda _: pytest.fail("asked a question"))
    monkeypatch.setattr(setup.sys, "_MEIPASS", str(payload.parent), raising=False)
    assert setup.main(["--silent", "--no-desktop"], shell) == 0
    assert not (shell.root / "desktop" / "Kuro Veil.lnk").exists()
    assert setup.main(["--silent", "--uninstall"], shell) == 0
    assert not target(shell).exists()
    shell.fail = "alone"
    assert setup.main(["--silent"], shell) == 2
    assert "another setup" in capsys.readouterr().out
    assert not target(shell).exists()


class FakeRegistry:
    """winreg in memory. Like the real one, writing a value leaves the others in place."""

    HKEY_CURRENT_USER, KEY_SET_VALUE = "HKCU", 2
    REG_SZ, REG_EXPAND_SZ, REG_BINARY = 1, 2, 3

    def __init__(self):
        self.keys = {}

    @contextmanager
    def OpenKey(self, root, name):
        assert root == "HKCU"
        if name not in self.keys:
            raise FileNotFoundError
        yield self.keys[name]

    @contextmanager
    def CreateKeyEx(self, root, name, reserved, access):
        assert (root, reserved, access) == ("HKCU", 0, 2)
        yield self.keys.setdefault(name, {})

    def DeleteKey(self, root, name):
        if name not in self.keys:
            raise FileNotFoundError
        del self.keys[name]

    def QueryInfoKey(self, key):
        return 0, len(key), 0

    def EnumValue(self, key, index):
        name = list(key)[index]
        return name, *key[name]

    def QueryValueEx(self, key, name):
        if name not in key:
            raise FileNotFoundError
        return key[name]

    def SetValueEx(self, key, name, reserved, kind, value):
        key[name] = (value, kind)

    def DeleteValue(self, key, name):
        del key[name]


@pytest.fixture
def registry(monkeypatch):
    import windows_shell

    fake, sent = FakeRegistry(), []
    monkeypatch.setattr(windows_shell, "winreg", fake)
    monkeypatch.setattr(
        windows_shell._user32, "SendMessageTimeoutW", lambda *arguments: sent.append(arguments[:4])
    )
    fake.shell, fake.sent = windows_shell.Shell(), sent
    return fake


def test_registry_path_keeps_its_type_and_tells_other_programs(registry):
    shell = registry.shell
    registry.keys["Environment"] = {"TEMP": ("x", 2)}
    assert shell.read_path() is None
    shell.write_path(LONG, PLAIN)
    assert shell.read_path() == (LONG, PLAIN)
    shell.write_path(LONG)
    assert shell.read_path() == (LONG, EXPAND)
    shell.write_path(None)
    assert registry.keys["Environment"] == {"TEMP": ("x", 2)}
    assert registry.sent == [(0xFFFF, 0x001A, 0, "Environment")] * 3
    registry.keys["Environment"]["Path"] = (b"\0", registry.REG_BINARY)
    with pytest.raises(OSError, match="type"):
        shell.read_path()


def test_registry_entry_is_restored_with_its_types_and_nothing_else(registry):
    shell = registry.shell
    old = {"DisplayName": ("Old", 1), "Folder": ("%TEMP%", 2)}
    shell.write_entry(old)
    before = shell.read_entry()
    shell.write_entry({"DisplayName": ("New", 1), "NoModify": (1, 4)})
    shell.write_entry(before)
    assert shell.read_entry() == old
    shell.write_entry(None)
    shell.write_entry(None)
    assert shell.read_entry() is None


def read_shortcut(link):
    """Target, arguments, icon, and working folder, as Windows itself reads them."""
    script = (
        "$l = (New-Object -ComObject WScript.Shell).CreateShortcut($env:KURO_LINK);"
        "$t = $l.TargetPath, $l.Arguments, $l.IconLocation, $l.WorkingDirectory -join '|';"
        "[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($t))"
    )
    done = subprocess.run(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
        env={**os.environ, "KURO_LINK": str(link)},
        capture_output=True,
        check=True,
    )
    return base64.b64decode(done.stdout).decode().casefold().split("|")


def test_real_shortcut_points_to_the_program(tmp_path):
    from windows_shell import Shell

    folder = tmp_path / "caf\u00e9 & (x86) 'q'"
    folder.mkdir()
    program, link = folder / "kuro-veil.exe", tmp_path / "Kuro Veil.lnk"
    program.write_bytes(b"")
    Shell().create_shortcut(link, program, folder / "kuro_veil.ico", tmp_path)
    expected = [str(program), "", f"{folder / 'kuro_veil.ico'},0", str(tmp_path)]
    assert read_shortcut(link) == [text.casefold() for text in expected]


@pytest.fixture
def guarded(shell, payload, monkeypatch):
    """An installed program that was turned on for one user, next to an entry of someone else."""
    setup.install(payload, str(target(shell)), shell)
    program = target(shell) / setup.EXE
    monkeypatch.setattr(guard_setup, "program", lambda: [str(program)])
    monkeypatch.setattr(guard_setup, "check", lambda command: None)
    path = guard_setup.settings_path("user")
    path.write_bytes(b'{"theme": "m"}\n')
    guard_setup.turn_on(path)
    assert setup.EXE in path.read_text("utf-8")
    return path


def test_uninstall_turns_the_guard_off(shell, guarded):
    assert setup.uninstall(str(target(shell)), shell) == []
    assert guarded.read_bytes() == b'{"theme": "m"}\n'
    assert not list(private_state.folder().glob("guard-*"))


def test_uninstall_reports_a_guard_it_cannot_turn_off(shell, guarded):
    guarded.write_text("{")
    [problem] = setup.uninstall(str(target(shell)), shell)
    assert str(guarded) in problem and guarded.read_text() == "{"
    assert not target(shell).exists()


def test_a_refused_uninstall_leaves_the_guard_on(shell, guarded, monkeypatch):
    before = guarded.read_bytes()

    def refuse(path, missing_ok=False):
        raise PermissionError

    with monkeypatch.context() as patch:
        patch.setattr(Path, "unlink", refuse)
        with pytest.raises(setup.SetupError, match="is open"):
            setup.uninstall(str(target(shell)), shell)
    assert guarded.read_bytes() == before


def test_uninstall_keeps_private_maps_and_says_so(shell, payload):
    setup.install(payload, str(target(shell)), shell)
    private_state.ensure()
    vault = private_state.vault("work")
    vault.write_text("{}")
    [note] = setup.uninstall(str(target(shell)), shell)
    assert str(private_state.folder()) in note and vault.exists()


def test_real_folders_are_found():
    from windows_shell import Shell

    shell = Shell()
    assert os.path.normcase(shell.folder("local")) == os.path.normcase(REAL_LOCAL)
    assert shell.folder("programs").name == "Programs"
    assert shell.is_local_drive(os.environ["SYSTEMDRIVE"] + "\\")
    assert not shell.is_local_drive("\\\\localhost\\nothing\\")


def test_a_missing_known_folder_is_a_missing_file(tmp_path):
    # Windows expands these folders from USERPROFILE, so another process can have an empty profile.
    code = (
        "import windows_shell\n"
        "try:\n"
        "    windows_shell.Shell().folder('programs')\n"
        "except FileNotFoundError:\n"
        "    print('missing')\n"
    )
    environ = {**os.environ, "USERPROFILE": str(tmp_path), "PYTHONPATH": str(ROOT / "installer")}
    done = subprocess.run([sys.executable, "-c", code], env=environ, capture_output=True, text=True)
    assert (done.stdout, done.stderr) == ("missing\n", "")


def test_installer_sources_take_no_shortcuts():
    allowed = {"setx", "shell", "upx"}
    for path in (ROOT / "installer").glob("*.py"):
        tree = ast.parse(path.read_text("utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.keyword):
                assert node.arg != "shell", path
            if isinstance(node, ast.Attribute):
                assert node.attr not in {"system", "popen", "startfile", "ShellExecuteW"}, path
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                assert node.value.casefold() not in allowed, path
        users = "subprocess" in path.read_text("utf-8")
        assert users is (path.name == "build_windows.py")
    assert "--noupx" in (ROOT / "installer/build_windows.py").read_text("utf-8")
