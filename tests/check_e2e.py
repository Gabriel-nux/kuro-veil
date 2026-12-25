"""The real setup with the real registry, PATH, and shortcuts of the current user.

Only for a machine that can be thrown away. It does not start unless KURO_VEIL_DISPOSABLE is 1.
"""

import json
import os
import subprocess
import tempfile
import winreg
from pathlib import Path

import install_kuro_veil as setup
import pytest
from check_artifacts import SETUP, run
from test_installer import read_shortcut
from windows_shell import Shell

from kuro_veil import __version__

if os.environ.get("KURO_VEIL_DISPOSABLE") != "1":
    pytest.exit("this changes the profile of the user; see the first lines of the file", 2)

SHELL = Shell()
FOLDER = SHELL.folder("local") / setup.FOLDER
DESKTOP, PROGRAMS = SHELL.folder("desktop"), SHELL.folder("programs")
APPS = r"Software\Microsoft\Windows\CurrentVersion\Uninstall"
MACHINE = r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment"


def user_path():
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment") as key:
        try:
            return winreg.QueryValueEx(key, "Path")
        except FileNotFoundError:
            return "", winreg.REG_EXPAND_SZ


def apps():
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, APPS) as key:
            return sorted(winreg.EnumKey(key, i) for i in range(winreg.QueryInfoKey(key)[0]))
    except FileNotFoundError:
        return []


def app_entry():
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, rf"{APPS}\{setup.FOLDER}") as key:
        values = [winreg.EnumValue(key, i) for i in range(winreg.QueryInfoKey(key)[1])]
    return {name: value for name, value, _ in values}


def state():
    value, kind = user_path()
    return {
        "path": [entry for entry in value.split(";") if entry],
        "path type": kind,
        "apps": apps(),
        "desktop": sorted(path.name for path in DESKTOP.iterdir()),
        "programs": sorted(p.relative_to(PROGRAMS).as_posix() for p in PROGRAMS.rglob("*")),
        "folder": FOLDER.exists(),
    }


def new_shells(folder, line, data=b""):
    """Run a line as terminals opened now would, with the PATH that the registry holds."""
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, MACHINE) as key:
        machine = winreg.QueryValueEx(key, "Path")[0]
    environ = {**os.environ, "PATH": winreg.ExpandEnvironmentStrings(f"{machine};{user_path()[0]}")}
    for shell in (["cmd", "/d", "/c"], ["powershell", "-NoProfile", "-Command"]):
        yield subprocess.run(
            [*shell, line], input=data, capture_output=True, cwd=folder, env=environ, timeout=120
        )


def test_setup_installs_repeats_and_leaves_no_trace(tmp_path):
    before = state()
    assert not before["folder"] and setup.FOLDER not in before["apps"]
    assert all(done.returncode for done in new_shells(tmp_path, "where.exe kuro-veil"))

    entries = []
    for _ in range(2):
        done = run(SETUP, "--silent", cwd=tmp_path)
        assert done.returncode == 0, done.stdout
        # Exact lists, so a second entry or shortcut would show.
        assert state() == {
            **before,
            "path": [*before["path"], str(FOLDER)],
            "apps": sorted([*before["apps"], setup.FOLDER]),
            "desktop": sorted([*before["desktop"], setup.SHORTCUT]),
            "programs": sorted([*before["programs"], setup.APP, f"{setup.APP}/{setup.SHORTCUT}"]),
            "folder": True,
        }
        entries.append(app_entry())
        assert {path.name for path in FOLDER.iterdir()} == set(setup.NAMES)
        expected = json.loads((FOLDER / setup.MANIFEST).read_bytes())["files"]
        assert {name: setup.digest(FOLDER / name) for name in setup.FILES} == expected
        for link in (DESKTOP / setup.SHORTCUT, PROGRAMS / setup.APP / setup.SHORTCUT):
            icon, home = f"{FOLDER / setup.ICON},0", SHELL.folder("profile")
            wanted = [str(FOLDER / setup.EXE), "", icon, str(home)]
            assert read_shortcut(link) == [text.casefold() for text in wanted]
        for done in new_shells(tmp_path, "where.exe kuro-veil"):
            found = done.stdout.decode().casefold().splitlines()
            assert found == [str(FOLDER / setup.EXE).casefold()]
        for done in new_shells(tmp_path, "kuro-veil --version"):
            assert (done.returncode, done.stdout.split()) == (
                0,
                [b"kuro-veil", __version__.encode()],
            )
    assert entries[0] == entries[1]
    assert entries[0]["DisplayVersion"] == __version__
    assert Path(entries[0]["InstallLocation"]) == FOLDER

    # The same line that Settings > Apps would run.
    done = subprocess.run(
        entries[0]["QuietUninstallString"], capture_output=True, cwd=tmp_path, timeout=120
    )
    assert done.returncode == 0, done.stdout
    assert b"Note:" not in done.stdout, done.stdout
    assert state() == before
    assert all(done.returncode for done in new_shells(tmp_path, "where.exe kuro-veil"))

    # Once more with nothing to remove. The setup also clears what the uninstaller left in TEMP.
    done = run(SETUP, "--silent", "--uninstall", cwd=tmp_path)
    assert done.returncode == 0, done.stdout
    assert state() == before
    assert list(Path(tempfile.gettempdir()).glob("kuro-veil-*.old")) == []
