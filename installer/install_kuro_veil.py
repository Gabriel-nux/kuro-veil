"""Per-user installer for Windows. It is packed as kuro-veil-setup.exe and kuro-veil-uninstall.exe.

Everything stays in the profile of the current user, so no administrator rights are needed. Any
failure puts back what was there before.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import stat
import sys
import tempfile
import time
import uuid
import zipfile
from collections.abc import Callable, Sequence
from contextlib import suppress
from pathlib import Path, PureWindowsPath
from typing import Any

from kuro_veil import __version__, guard_setup, mascot, private_state

APP = "Kuro Veil"
FOLDER = "KuroVeil"
EXE = "kuro-veil.exe"
UNINSTALLER = "kuro-veil-uninstall.exe"
ICON = "kuro_veil.ico"
LICENSES = "LICENSES.txt"
MANIFEST = "manifest.json"
PAYLOAD = "payload.zip"
FILES = (EXE, UNINSTALLER, ICON, LICENSES)
NAMES = (*FILES, MANIFEST)
JOURNAL = "journal.json"
SHORTCUT = f"{APP}.lnk"
MAX_PATH_VALUE = 32_767
LEFTOVER = re.compile(r"\.(staging|backup)-[0-9a-f]{32}")
RESERVED = re.compile(r"(con|prn|aux|nul|com[0-9]|lpt[0-9])(\..*)?", re.IGNORECASE)
REG_SZ, REG_DWORD = 1, 4
# Marks of what this installer added, kept with its entry in the list of installed apps.
MENU_MARK, DESKTOP_MARK, PATH_MARK = "AddedMenuShortcut", "AddedDesktopShortcut", "AddedPath"
LINK_TAGS = (stat.IO_REPARSE_TAG_SYMLINK, stat.IO_REPARSE_TAG_MOUNT_POINT)

Undo = list[Callable[[], object]]


class SetupError(Exception):
    """A failure whose message is safe and useful to show."""


class NotInstalledError(SetupError):
    """There is nothing to remove, which is what an uninstall wants."""


def is_link(path: Path) -> bool:
    try:
        return getattr(os.lstat(path), "st_reparse_tag", 0) in LINK_TAGS or path.is_symlink()
    except FileNotFoundError:
        return False


def check_destination(text: str, shell: Any) -> Path:
    """Accept only a plain absolute folder that no link can send somewhere else."""
    pure = PureWindowsPath(text)
    parts = re.split(r"[\\/]+", text.rstrip("\\/"))
    if ".." in parts or "." in parts:
        raise SetupError("the folder must not contain '..'")
    if not re.fullmatch(r"[A-Za-z]:", pure.drive) or not pure.root or len(pure.parts) < 2:
        raise SetupError("the folder must be a full path on a local drive")
    for part in parts[1:]:
        if re.search(r'[:;%"<>|?*\x00-\x1f]', part) or part.endswith((" ", ".")):
            raise SetupError("the folder name has a character that is not allowed")
        if RESERVED.fullmatch(part):
            raise SetupError("the folder name is reserved by Windows")
    if not shell.is_local_drive(pure.anchor):
        raise SetupError("the folder must be a full path on a local drive")
    path, local = Path(text), shell.folder("local")
    for place in (path, *path.parents):
        if place == local:
            break  # where Windows keeps the profile is not up to the installer
        if is_link(place):
            raise SetupError("the folder must not go through a link")
    if path.exists() and not path.is_dir():
        raise SetupError("the folder is a file")
    return path


def _parse(text: str | bytes) -> dict[str, str]:
    """The hashes in a manifest of this program, or an error that ValueError covers."""
    content = json.loads(text)
    if not isinstance(content, dict) or content.get("app") != FOLDER:
        raise ValueError("not a manifest of this program")
    files = content.get("files")
    if not isinstance(files, dict) or set(files) != set(FILES):
        raise ValueError("unexpected files")
    if not all(re.fullmatch(r"[0-9a-f]{64}", str(value)) for value in files.values()):
        raise ValueError("unexpected hash")
    return files


def is_installed(folder: Path) -> bool:
    try:
        return bool(_parse((folder / MANIFEST).read_bytes()))
    except (OSError, ValueError):
        return False


def _check_contents(destination: Path, default: bool) -> None:
    """Never write over files that did not come from this installer."""
    if is_installed(destination):
        return
    present = {path.name for path in destination.iterdir()}
    if present & set(NAMES) if default else present:
        raise SetupError("the folder holds other files; choose an empty one")


def digest(path: Path) -> str:
    total = hashlib.sha256()
    with path.open("rb") as file:
        while block := file.read(1 << 20):
            total.update(block)
    return total.hexdigest()


def read_manifest(payload: Path) -> dict[str, str]:
    try:
        with zipfile.ZipFile(payload) as archive:
            return _parse(archive.read(MANIFEST))
    except (OSError, ValueError, KeyError, zipfile.BadZipFile):
        raise SetupError("the installer is damaged; download it again") from None


def _same_entry(entry: str, folder: str) -> bool:
    plain = os.path.expandvars(entry.strip().strip('"')).replace("/", "\\").rstrip("\\")
    return plain.casefold() == folder.rstrip("\\").casefold()


def with_entry(value: str, folder: str) -> str:
    """Add a folder to a PATH value. Everything already there stays as it was."""
    if any(_same_entry(entry, folder) for entry in value.split(";")):
        return value
    return value + (";" if value and not value.endswith(";") else "") + folder


def without_entry(value: str, folder: str) -> str:
    return ";".join(entry for entry in value.split(";") if not _same_entry(entry, folder))


def _patiently(work: Callable[[], Any]) -> Any:
    """Antivirus software may hold a new executable for a moment."""
    for _ in range(20):
        try:
            return work()
        except PermissionError:
            time.sleep(0.1)
    return work()


def _discard(folder: Path) -> None:
    """Remove a working folder, taking only names the installer creates."""
    for name in (*NAMES, JOURNAL):
        with suppress(OSError):
            (folder / name).unlink()
    with suppress(OSError):
        folder.rmdir()


def _roll_back(backup: Path, destination: Path) -> None:
    """Put back the files of an unfinished swap. The journal goes last, so this can be repeated."""
    try:
        existed = json.loads((backup / JOURNAL).read_bytes())
    except (OSError, ValueError):
        existed = None  # nothing was moved yet, or everything had been finished
    if not isinstance(existed, list):
        _discard(backup)
        return
    failed = False
    for name in NAMES:
        target, saved = destination / name, backup / name
        try:
            if os.path.lexists(saved):
                _patiently(lambda t=target, s=saved: os.replace(s, t))
            elif name not in existed:
                _patiently(lambda t=target: t.unlink(missing_ok=True))
        except OSError:
            failed = True
    if failed:
        raise OSError("some files are still in the backup")
    _discard(backup)


def recover(destination: Path) -> None:
    """Undo what an interrupted setup left halfway, and clear its working folders."""
    for folder in list(destination.iterdir()):
        if not LEFTOVER.fullmatch(folder.name) or is_link(folder) or not folder.is_dir():
            continue
        if folder.name.startswith(".backup-"):
            _roll_back(folder, destination)
        else:
            _discard(folder)


def _stage(payload: Path, staging: Path, files: dict[str, str]) -> None:
    staging.mkdir()
    try:
        # Only known names are asked for, so an entry cannot choose where it is written.
        with zipfile.ZipFile(payload) as archive:
            for name in NAMES:
                with archive.open(name) as source, (staging / name).open("xb") as copy:
                    shutil.copyfileobj(source, copy)
    except (KeyError, zipfile.BadZipFile):
        raise SetupError("the installer is damaged; download it again") from None
    # The copies are checked, not the sources: they are what ends up installed.
    if any(digest(staging / name) != expected for name, expected in files.items()):
        raise SetupError("a file does not match its SHA-256; download the installer again")


def _swap(staging: Path, backup: Path, destination: Path, undo: Undo) -> None:
    for name in NAMES:
        target = destination / name
        if os.path.lexists(target) and (is_link(target) or not target.is_file()):
            raise SetupError(f"{name} in the folder is not a regular file")
    backup.mkdir()
    undo.append(lambda: _roll_back(backup, destination))
    existed = [name for name in NAMES if (destination / name).exists()]
    with (backup / JOURNAL).open("x", encoding="utf-8") as journal:
        json.dump(existed, journal)
        journal.flush()
        os.fsync(journal.fileno())
    for name in NAMES:
        target, saved = destination / name, backup / name
        if name in existed:
            # A program that is running can be moved, though not replaced.
            _patiently(lambda t=target, s=saved: os.replace(t, s))
        _patiently(lambda t=target, n=name: os.replace(staging / n, t))


def _add_to_path(destination: Path, shell: Any, undo: Undo) -> bool:
    before = shell.read_path()
    value, *kind = before or ("",)
    updated = with_entry(value, str(destination))
    if updated == value:
        return False
    if len(updated) > MAX_PATH_VALUE:
        raise SetupError("the user PATH is too long to take another folder")
    undo.append(lambda: shell.write_path(*(before or (None,))))
    shell.write_path(updated, *kind)
    return True


def _shortcut(shell: Any, mark: str) -> Path:
    if mark == DESKTOP_MARK:
        return Path(shell.folder("desktop") / SHORTCUT)
    return Path(shell.folder("programs") / APP / SHORTCUT)


def _is_redirected(link: Path) -> bool:
    return is_link(link) or (link.parent.name == APP and is_link(link.parent))


def _add_shortcut(link: Path, destination: Path, shell: Any, undo: Undo) -> None:
    if _is_redirected(link):
        raise SetupError("the place of the shortcut is a link")
    if not link.parent.exists():
        link.parent.mkdir(parents=True)
        undo.append(link.parent.rmdir)
    previous = link.read_bytes() if link.exists() else None
    undo.append(lambda: link.unlink(True) if previous is None else link.write_bytes(previous))
    # Maps and clean copies saved by relative name must not land in the program folder.
    shell.create_shortcut(link, destination / EXE, destination / ICON, shell.folder("profile"))


def _is_registered(entry: Any, destination: Path) -> bool:
    location = str(entry.get("InstallLocation", ("",))[0]) if entry else ""
    return _same_entry(location, str(destination))


def _marks(entry: Any, destination: Path) -> set[str]:
    """What an earlier setup added for this folder."""
    if not _is_registered(entry, destination):
        return set()
    return {mark for mark in (MENU_MARK, DESKTOP_MARK, PATH_MARK) if mark in entry}


def _register(destination: Path, shell: Any, marks: set[str], before: Any, undo: Undo) -> None:
    command = f'"{destination / UNINSTALLER}"'
    values: dict[str, str | int] = {
        "DisplayName": APP,
        "DisplayVersion": __version__,
        "Publisher": "Gabriel-nux",
        "DisplayIcon": str(destination / ICON),
        "InstallLocation": str(destination),
        "UninstallString": command,
        "QuietUninstallString": f"{command} --silent",
        "URLInfoAbout": "https://github.com/Gabriel-nux/kuro-veil",
        "EstimatedSize": sum((destination / n).stat().st_size for n in FILES) // 1024,
        "NoModify": 1,
        "NoRepair": 1,
        **dict.fromkeys(sorted(marks), 1),
    }
    undo.append(lambda: shell.write_entry(before))
    shell.write_entry(
        {k: (v, REG_DWORD if isinstance(v, int) else REG_SZ) for k, v in values.items()}
    )


def _integrate(destination: Path, shell: Any, desktop: bool, undo: Undo) -> list[str]:
    before, notes = shell.read_entry(), []
    marks = _marks(before, destination)
    for mark in (MENU_MARK, DESKTOP_MARK) if desktop else (MENU_MARK,):
        link = _shortcut(shell, mark)
        if os.path.lexists(link) and mark not in marks and not _is_redirected(link):
            notes.append(f"{link} was already there and was left alone")
            continue
        _add_shortcut(link, destination, shell, undo)
        marks.add(mark)
    if _add_to_path(destination, shell, undo):
        marks.add(PATH_MARK)
    _register(destination, shell, marks, before, undo)
    return notes


def install(
    payload: Path, folder: str, shell: Any, desktop: bool = True, files_only: bool = False
) -> list[str]:
    """Install or update as one transaction. Returns what the user should know."""
    files = read_manifest(payload)
    destination = check_destination(folder, shell)
    mark = uuid.uuid4().hex
    staging, backup = destination / f".staging-{mark}", destination / f".backup-{mark}"
    undo: Undo = []
    notes: list[str] = []
    try:
        if not destination.exists():
            destination.mkdir(parents=True)
            undo.append(destination.rmdir)
        recover(destination)
        _check_contents(destination, destination == shell.folder("local") / FOLDER)
        undo.append(lambda: _discard(staging))
        _stage(payload, staging, files)
        _swap(staging, backup, destination, undo)
        if not files_only:
            notes = _integrate(destination, shell, desktop, undo)
        # Without its journal the backup is only garbage: from here on the setup is done.
        _patiently((backup / JOURNAL).unlink)
    except BaseException:
        failed = False
        for step in reversed(undo):
            try:
                step()
            except OSError:
                failed = True
        if failed:
            raise SetupError(
                "the setup failed and part of it could not be undone; run it again to repair it"
            ) from None
        raise
    _discard(staging)
    _discard(backup)  # a copy of kuro-veil still open keeps its old file until the next setup
    return notes


def uninstall(folder: str, shell: Any, running: Path | None = None) -> list[str]:
    """Remove what install added and nothing else. Returns what had to stay.

    An OSError means that nothing was changed. After the first removal, failures are only noted.
    """
    destination = check_destination(folder, shell)
    path, entry = shell.read_path(), shell.read_entry()
    marks = _marks(entry, destination)
    if not is_installed(destination):
        if destination.exists() and any(destination.iterdir()):
            raise SetupError("Kuro Veil is not installed there")
        if not _is_registered(entry, destination):
            raise NotInstalledError("Kuro Veil is not installed there")
    try:
        (destination / EXE).unlink(missing_ok=True)
    except PermissionError:
        raise SetupError("Kuro Veil is open; close it and try again") from None

    problems: list[str] = []

    def attempt(work: Callable[[], object], what: object) -> None:
        try:
            work()
        except OSError:
            problems.append(f"{what} could not be removed")

    def remove_shortcut(mark: str) -> None:
        try:
            link = _shortcut(shell, mark)
        except FileNotFoundError:
            return  # the folder is gone, and the shortcut with it
        if _is_redirected(link):
            problems.append(f"{link} is behind a link and was left alone")
            return
        link.unlink(missing_ok=True)
        if link.parent.name == APP:
            with suppress(OSError):
                link.parent.rmdir()

    def sweep() -> None:
        for leftover in [p for p in destination.iterdir() if LEFTOVER.fullmatch(p.name)]:
            if not is_link(leftover):
                _discard(leftover)

    # An entry left behind would point to nothing, and the client would block every prompt.
    attempt(lambda: problems.extend(guard_setup.retire(destination / EXE)), "the Guard")
    if private_state.vaults():
        problems.append(f"{private_state.folder()} was kept, because it holds your private maps")
    if path and PATH_MARK in marks:
        value = without_entry(path[0], str(destination))
        if value != path[0]:
            attempt(lambda: shell.write_path(value or None, path[1]), "the PATH entry")
    for mark, what in ((MENU_MARK, "Start menu"), (DESKTOP_MARK, "Desktop")):
        if mark in marks:
            attempt(lambda mark=mark: remove_shortcut(mark), f"the {what} shortcut")
    if _is_registered(entry, destination):
        attempt(lambda: shell.write_entry(None), "the entry in the list of apps")

    if running == destination / UNINSTALLER:
        # A running program cannot delete its own file, but it can move it out of the way.
        with suppress(OSError):
            os.replace(running, Path(tempfile.gettempdir()) / f"kuro-veil-{uuid.uuid4().hex}.old")
    if destination.exists():
        attempt(sweep, "a working folder of the setup")
    for name in NAMES:
        attempt(lambda path=destination / name: path.unlink(missing_ok=True), destination / name)
    try:
        destination.rmdir()
    except FileNotFoundError:
        pass
    except OSError:
        problems.append(f"{destination} was kept, because it is in use or holds other files")
    return problems

def _sweep_temporary() -> None:
    for old in Path(tempfile.gettempdir()).glob("kuro-veil-*.old"):
        if re.fullmatch(r"kuro-veil-[0-9a-f]{32}\.old", old.name):
            with suppress(OSError):
                old.unlink()


def _confirmed(question: str) -> bool:
    try:
        return input(f"  {question} [Y/n] ").strip().lower() in ("", "y", "yes", "s", "sim")
    except EOFError:
        return False


def _run(options: argparse.Namespace, payload: Path | None, shell: Any) -> int:
    default = shell.folder("local") / FOLDER
    running = Path(sys.executable) if getattr(sys, "frozen", False) else None
    folder = options.dir or str(default)
    if payload is None and options.dir is None and running and running.name == UNINSTALLER:
        folder = str(running.parent)
    shown = f"%LOCALAPPDATA%\\{FOLDER}" if folder == str(default) else folder
    removing = options.uninstall or payload is None

    if not options.silent:
        mascot.show(
            sys.stdout,
            [
                f"KURO VEIL {__version__}",
                "Mask secrets before they leave this machine",
                "For this user only. No administrator rights.",
            ],
            mascot.supports_color(sys.stdout),
        )
        print()
        verb = "Remove Kuro Veil from" if removing else "Install Kuro Veil to"
        if not _confirmed(f"{verb} {shown}?"):
            print("  Nothing was changed.")
            return 1
    if removing:
        try:
            problems = uninstall(folder, shell, running)
        except NotInstalledError as error:
            print(f"  {error}. Nothing was changed.")
            return 0
        print("  Kuro Veil was removed.")
        for problem in problems:
            print(f"  Note: {problem}.")
        return 0

    desktop = not options.no_desktop and not options.files_only
    if desktop and not options.silent:
        desktop = _confirmed("Create a Desktop shortcut?")
    notes = install(payload, folder, shell, desktop, options.files_only)
    print(f"  Installed in {folder}")
    for note in notes:
        print(f"  Note: {note}.")
    if not options.files_only:
        print("  Open a new terminal and type: kuro-veil")
    return 0


def main(argv: Sequence[str] | None = None, shell: Any = None) -> int:
    parser = argparse.ArgumentParser(description="Install Kuro Veil for the current user.")
    parser.add_argument("--silent", action="store_true", help="ask nothing, accept the defaults")
    parser.add_argument("--uninstall", action="store_true", help="remove instead of installing")
    parser.add_argument("--dir", metavar="FOLDER", help=f"default: %%LOCALAPPDATA%%\\{FOLDER}")
    parser.add_argument("--no-desktop", action="store_true", help="skip the Desktop shortcut")
    parser.add_argument(
        "--files-only", action="store_true", help="skip PATH, shortcuts, and the apps list"
    )
    parser.add_argument("--version", action="version", version=f"{APP} {__version__}")
    options = parser.parse_args(argv)
    if shell is None:
        from windows_shell import Shell

        shell = Shell()

    packed = Path(getattr(sys, "_MEIPASS", Path(__file__).parent)) / PAYLOAD
    with mascot.utf8_terminal(sys.stdout, f"{APP} Setup"), shell.alone() as alone:
        try:
            if not alone:
                raise SetupError("another setup of Kuro Veil is running")
            _sweep_temporary()
            code = _run(options, packed if packed.is_file() else None, shell)
        except SetupError as error:
            print(f"  Error: {error}.")
            code = 2
        except KeyboardInterrupt:
            print("\n  Cancelled.")
            code = 130
        except OSError as error:
            print(f"  Error: {error.strerror or type(error).__name__}. Nothing was changed.")
            code = 2
        if not options.silent and shell.owns_console():
            with suppress(EOFError, KeyboardInterrupt):
                input("\n  Press Enter to close ")
    return code


if __name__ == "__main__":
    raise SystemExit(main())
