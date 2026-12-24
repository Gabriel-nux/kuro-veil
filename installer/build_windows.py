"""Build kuro-veil.exe and the one-file installer.

    pip install -e ".[build]"
    python installer/build_windows.py

Leaves kuro-veil.exe, kuro-veil-setup.exe, and SHA256SUMS.txt in dist/.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import zipfile
from concurrent.futures import ThreadPoolExecutor
from importlib import metadata
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))

import install_kuro_veil as setup  # noqa: E402

SETUP = "kuro-veil-setup.exe"
SUMS = "SHA256SUMS.txt"
ICON = HERE / "assets" / setup.ICON
# None of these is used. Leaving the network modules out also keeps the promise of the package.
EXCLUDED = (
    "_socket",
    "socket",
    "_hashlib",
    "_ssl",
    "ssl",
    "http",
    "urllib.request",
    "ftplib",
    "smtplib",
    "asyncio",
    "multiprocessing",
    "tkinter",
    "unittest",
    "pydoc",
    "sqlite3",
    "numpy",
    "PIL",
)


def source_date() -> str:
    """The time of the last change to the program, so the same source gives the same bytes."""
    git = shutil.which("git")
    if not git:
        raise SystemExit("git was not found")
    command = [git, "-C", str(ROOT), "log", "-1", "--format=%ct", "--", "src", "installer"]
    return subprocess.run(command, check=True, capture_output=True, text=True).stdout.strip()


def pack(script: Path, name: str, work: Path, output: Path, *options: str) -> Path:
    command = [
        sys.executable,
        "-m",
        "PyInstaller",
        str(script),
        "--name",
        Path(name).stem,
        "--onefile",
        "--console",
        "--noupx",
        "--noconfirm",
        "--log-level",
        "WARN",
        "--icon",
        str(ICON),
        "--paths",
        str(ROOT / "src"),
        "--paths",
        str(HERE),
        "--distpath",
        str(output),
        "--workpath",
        str(work / "work"),
        "--specpath",
        str(work),
        *(f"--exclude-module={module}" for module in EXCLUDED),
        *options,
    ]
    environ = {
        **os.environ,
        "PYTHONHASHSEED": "0",
        "SOURCE_DATE_EPOCH": source_date(),
        "PYINSTALLER_CONFIG_DIR": str(work / f"cache-{name}"),
    }
    subprocess.run(command, check=True, env=environ, cwd=ROOT)
    return output / name


def licenses() -> str:
    """The notices that have to travel with the executables."""
    yaml = metadata.distribution("pyyaml")
    notice = next(f for f in yaml.files or () if f.name == "LICENSE")
    python = next(
        path
        for path in (Path(sys.base_prefix) / "LICENSE.txt", Path(sys.base_prefix) / "LICENSE")
        if path.is_file()
    )
    parts = {
        "Kuro Veil": (ROOT / "LICENSE").read_text("utf-8"),
        f"Python {sys.version.split()[0]}": python.read_text("utf-8"),
        f"PyYAML {yaml.version}": Path(str(notice.locate())).read_text("utf-8"),
    }
    return "\n\n".join(f"{name}\n{'=' * len(name)}\n\n{text}" for name, text in parts.items())


def main() -> int:
    dist = ROOT / "dist"
    dist.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="kuro-veil-build-") as folder:
        work = Path(folder)
        payload = work / "payload"
        payload.mkdir()
        launcher = work / "launcher.py"
        launcher.write_text("from kuro_veil.cli import main\n\nraise SystemExit(main())\n", "utf-8")
        with ThreadPoolExecutor(2) as pool:
            jobs = [
                pool.submit(
                    pack, launcher, setup.EXE, work, payload, "--collect-submodules", "kuro_veil"
                ),
                pool.submit(pack, HERE / "install_kuro_veil.py", setup.UNINSTALLER, work, payload),
            ]
        for job in jobs:
            job.result()
        shutil.copyfile(ICON, payload / setup.ICON)
        (payload / setup.LICENSES).write_text(licenses(), encoding="utf-8", newline="\n")
        files = {name: setup.digest(payload / name) for name in setup.FILES}
        manifest = {"app": setup.FOLDER, "files": files}
        (payload / setup.MANIFEST).write_text(json.dumps(manifest, indent=1), encoding="utf-8")
        # One archive starts much faster than loose programs, which antivirus software scans
        # again every time the setup unpacks itself.
        bundle = work / setup.PAYLOAD
        with zipfile.ZipFile(bundle, "w", zipfile.ZIP_DEFLATED) as archive:
            for name in (*setup.FILES, setup.MANIFEST):
                archive.writestr(zipfile.ZipInfo(name), (payload / name).read_bytes())
        built = pack(
            HERE / "install_kuro_veil.py",
            SETUP,
            work,
            work / "out",
            "--add-data",
            f"{bundle}{os.pathsep}.",
        )
        shutil.copyfile(payload / setup.EXE, dist / setup.EXE)
        shutil.copyfile(built, dist / SETUP)
    lines = [f"{setup.digest(dist / name)}  {name}\n" for name in (setup.EXE, SETUP)]
    (dist / SUMS).write_text("".join(lines), encoding="ascii", newline="\n")
    print("".join(lines), end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
