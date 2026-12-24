"""Checks on the packed setup, inside a temporary folder and without touching the registry."""

import os

import install_kuro_veil as setup
import pytest
from check_artifacts import PROGRAM, SETUP, run


def test_setup_installs_updates_and_removes_files(tmp_path):
    folder = tmp_path / "Kuro Veil"
    options = ("--silent", "--files-only", "--dir", str(folder))
    for _ in range(2):
        done = run(SETUP, *options)
        assert done.returncode == 0, done.stdout
        assert {path.name for path in folder.iterdir()} == {*setup.FILES, setup.MANIFEST}
    assert setup.digest(folder / setup.EXE) == setup.digest(PROGRAM)
    assert "PyYAML" in (folder / setup.LICENSES).read_text("utf-8")
    done = run(folder / setup.UNINSTALLER, "--silent", cwd=tmp_path)
    assert done.returncode == 0, done.stdout
    assert not folder.exists()


@pytest.mark.parametrize("tail", ["\\..\\x", "\\a:b"])
def test_setup_refuses_unsafe_folders(tmp_path, tail):
    done = run(SETUP, "--silent", "--files-only", "--dir", str(tmp_path) + tail)
    assert done.returncode == 2
    assert os.listdir(tmp_path) == []
