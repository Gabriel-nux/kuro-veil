"""Checks on the sdist and the wheel. Needs the "release" extra and builds in a temporary folder."""

import os
import re
import shutil
import subprocess
import sys
import tarfile
import venv
import zipfile
from email import message_from_bytes
from pathlib import Path

import pytest
import samples as s
from conftest import ROOT

from kuro_veil import __version__

NAME = f"kuro_veil-{__version__}"
MODULES = {
    f"kuro_veil/{path.name}" for path in (ROOT / "src/kuro_veil").iterdir() if path.is_file()
}
METADATA = {"METADATA", "WHEEL", "RECORD", "entry_points.txt", "top_level.txt", "licenses/LICENSE"}
# What a working copy gathers. None of it may leave the machine inside a package.
LITTER = (
    "dist/kuro-veil.exe",
    "backups/old.txt",
    "notes.local.md",
    "scratch.txt",
    "prompt.map.json",
    ".env",
    "src/kuro_veil/preview.png",
    "src/kuro_veil/prompt.map.json",
    "tests/test_scratch.py",
)


def python(*arguments):
    done = subprocess.run([sys.executable, "-m", *map(str, arguments)], capture_output=True)
    assert done.returncode == 0, (done.stdout + done.stderr).decode(errors="replace")


@pytest.fixture(scope="module")
def built(tmp_path_factory):
    tree, output = tmp_path_factory.mktemp("tree"), tmp_path_factory.mktemp("packages")
    for name in ("pyproject.toml", "MANIFEST.in", "README.md", "LICENSE"):
        shutil.copyfile(ROOT / name, tree / name)
    for name in ("src/kuro_veil", "docs", "tests", "installer", "scripts", "tools"):
        shutil.copytree(ROOT / name, tree / name, ignore=shutil.ignore_patterns("__pycache__"))
    # An older build leaves its list of files behind, and setuptools reads it again.
    stale = tree / "src/kuro_veil.egg-info/SOURCES.txt"
    stale.parent.mkdir()
    stale.write_text("\n".join(LITTER))
    for name in LITTER:
        (tree / name).parent.mkdir(exist_ok=True)
        (tree / name).write_text("private")
    # The wheel is built from the sdist, so this also proves that nothing is missing in it.
    python("build", "--outdir", output, tree)
    assert {path.name for path in output.iterdir()} == {
        f"{NAME}.tar.gz",
        f"{NAME}-py3-none-any.whl",
    }
    return output


def test_wheel_holds_the_package_and_nothing_else(built):
    with zipfile.ZipFile(built / f"{NAME}-py3-none-any.whl") as wheel:
        names = {name for name in wheel.namelist() if not name.endswith("/")}
        assert names == MODULES | {f"{NAME}.dist-info/{name}" for name in METADATA}
        license_text = wheel.read(f"{NAME}.dist-info/licenses/LICENSE").decode()
    assert license_text.split() == (ROOT / "LICENSE").read_text("utf-8").split()


def test_sdist_holds_the_source_and_nothing_else(built):
    with tarfile.open(built / f"{NAME}.tar.gz") as sdist:
        names = {member.name.removeprefix(f"{NAME}/") for member in sdist if member.isfile()}
    names = {name for name in names if ".egg-info/" not in name}
    top = {"LICENSE", "MANIFEST.in", "PKG-INFO", "README.md", "pyproject.toml", "setup.cfg"}
    assert names == top | {f"src/{name}" for name in MODULES}


def test_metadata_is_complete(built):
    with zipfile.ZipFile(built / f"{NAME}-py3-none-any.whl") as wheel:
        found = message_from_bytes(wheel.read(f"{NAME}.dist-info/METADATA"))
    assert (found["Name"], found["Version"]) == ("kuro-veil", __version__)
    assert (found["Author"], found["License-Expression"]) == ("Gabriel-nux", "MIT")
    assert found["License-File"] == "LICENSE"
    assert found["Requires-Python"] == ">=3.10"
    assert found["Description-Content-Type"] == "text/markdown"
    assert found["Summary"] and found["Keywords"] and found.get_all("Classifier")
    urls = {line.split(", ")[0] for line in found.get_all("Project-URL")}
    assert urls == {"Homepage", "Repository", "Issues", "Changelog"}
    # Whatever the package needs is behind an extra: a plain install brings nothing else.
    assert all(re.search(r"; extra ==", line) for line in found.get_all("Requires-Dist"))


def test_twine_accepts_both(built):
    python("twine", "check", "--strict", *built.iterdir())


@pytest.fixture(scope="module")
def command(built, tmp_path_factory):
    folder = tmp_path_factory.mktemp("clean") / "venv"
    venv.create(folder, with_pip=True)
    scripts = folder / ("Scripts" if os.name == "nt" else "bin")
    wheel = built / f"{NAME}-py3-none-any.whl"
    # Without an index, a dependency that slipped in could not be found, and this would fail.
    options = ("--no-index", "--disable-pip-version-check", "--quiet")
    subprocess.run([scripts / "python", "-m", "pip", "install", *options, wheel], check=True)
    return scripts / "kuro-veil"


@pytest.fixture
def run(command, tmp_path):
    def run(*arguments, data=""):
        environ = {k: v for k, v in os.environ.items() if not k.startswith("PYTHON")}
        done = subprocess.run(
            [command, *arguments],
            input=data.encode(),
            capture_output=True,
            cwd=tmp_path,
            env=environ,
            timeout=60,
        )
        assert done.returncode == 0, done.stderr.decode(errors="replace")
        return done.stdout.decode()

    return run


def test_wheel_runs_away_from_the_source(command, run):
    script = "import kuro_veil; print(kuro_veil.__file__)"
    done = subprocess.run(
        [command.parent / "python", "-I", "-c", script], capture_output=True, text=True, check=True
    )
    assert Path(done.stdout.strip()).is_relative_to(command.parent.parent)
    assert run("--version").split() == ["kuro-veil", __version__]
    assert run("--help").startswith("usage: kuro-veil")


def test_wheel_masks_text(run):
    text = f"cpf {s.CPF} mail {s.EMAIL} tel +55 (11) 91234-5678"
    assert run(data=text) == "cpf [CPF_1] mail [EMAIL_1] tel +55 (11) 91234-5678"
    assert run("--strict-pii", data=text) == "cpf [CPF_1] mail [EMAIL_1] tel [PHONE_1]"


def test_wheel_restores_from_a_vault(run):
    text = f"cpf {s.CPF}"
    assert run("--vault", "work", data=text) == "cpf [CPF_1]"
    assert run("--vault", "work", data=f"{s.EMAIL} {s.CPF}") == "[EMAIL_1] [CPF_1]"
    assert run("restore", "--vault", "work", data="[CPF_1] [EMAIL_1]") == f"{s.CPF} {s.EMAIL}"
    run("vault", "--delete", "work")
