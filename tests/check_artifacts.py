"""Checks on the executables in dist/. Run by scripts/check_all.ps1 after a build."""

import os
import subprocess

import install_kuro_veil as setup
import pytest
import test_tui
from conftest import ROOT

DIST = ROOT / "dist"
PROGRAM, SETUP = DIST / setup.EXE, DIST / "kuro-veil-setup.exe"


def run(program, *arguments, **options):
    return subprocess.run(
        [str(program), *arguments], capture_output=True, timeout=120, check=False, **options
    )


def test_sums_match_and_the_build_is_newer_than_the_source():
    lines = (DIST / "SHA256SUMS.txt").read_text("ascii").splitlines()
    assert dict(reversed(line.split("  ")) for line in lines) == {
        path.name: setup.digest(path) for path in (PROGRAM, SETUP)
    }
    sources = [*ROOT.glob("src/kuro_veil/*.py"), *ROOT.glob("installer/*.py")]
    newest = max(path.stat().st_mtime for path in sources)
    assert PROGRAM.stat().st_mtime > newest, "run installer/build_windows.py again"


def test_program_reports_its_version_and_filters_a_pipe():
    done = run(PROGRAM, "--version")
    assert (done.returncode, done.stdout.split()) == (0, [b"kuro-veil", b"0.2.0"])
    done = run(PROGRAM, input=b"cpf 529.982.247-25\r\n")
    assert (done.returncode, done.stdout) == (0, b"cpf [CPF_1]\r\n")


def test_program_reads_a_config_file(tmp_path):
    (tmp_path / ".kuroveil.yaml").write_text("version: 1\nallow: [a@example.com]\n")
    done = run(PROGRAM, "-q", input=b"a@example.com b@example.com", cwd=tmp_path)
    assert done.stdout == b"a@example.com [EMAIL_1]"


def test_program_works_in_a_real_console(tmp_path):
    test_tui.drive_windows_console(tmp_path, KURO_VEIL_EXE=str(PROGRAM))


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
