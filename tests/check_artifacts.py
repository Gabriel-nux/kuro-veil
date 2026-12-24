"""Checks on the executables in dist/. Run by scripts/check_all.ps1 after a build."""

import subprocess

import install_kuro_veil as setup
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
