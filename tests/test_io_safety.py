import os
import stat
import subprocess
from pathlib import Path, PurePath

import pytest

from kuro_veil import io_safety
from kuro_veil.errors import KuroVeilError
from kuro_veil.io_safety import BinaryInputError


def link_directory(link: Path, target: Path) -> None:
    if os.name == "nt":
        import _winapi

        _winapi.CreateJunction(str(target), str(link))  # needs no privilege, unlike a symlink
    else:
        link.symlink_to(target, target_is_directory=True)


@pytest.mark.parametrize(
    "name", ["file.txt:hidden.exe", "C:\\logs\\a.txt:x", "\\\\.\\PhysicalDrive0", "\\\\?\\C:\\a"]
)
def test_streams_and_device_paths_are_refused(name):
    with pytest.raises(KuroVeilError):
        io_safety.check_path(Path(name), windows=True)


@pytest.mark.parametrize("name", ["NUL", "logs\\con.txt", "C:\\x\\Lpt1 ", "COM1.a.b"])
def test_reserved_device_names_are_refused(name):
    with pytest.raises(KuroVeilError, match="reserved"):
        io_safety.check_path(Path(name), windows=True)
    assert io_safety.check_path(Path(name), windows=False)


def test_ordinary_windows_paths_are_accepted():
    assert io_safety.check_path(Path("C:\\logs\\a.txt"), windows=True)


@pytest.mark.parametrize("relative", ["../x", "a/../../x", "a/.."])
def test_traversal_is_refused(tmp_path, relative):
    with pytest.raises(KuroVeilError, match="escapes"):
        io_safety.contained(tmp_path, PurePath(relative))


def test_absolute_path_is_refused(tmp_path):
    with pytest.raises(KuroVeilError, match="escapes"):
        io_safety.contained(tmp_path / "base", tmp_path / "x")


def test_linked_output_directory_is_refused(tmp_path):
    outside, base = tmp_path / "outside", tmp_path / "base"
    outside.mkdir()
    base.mkdir()
    link_directory(base / "sub", outside)
    with pytest.raises(KuroVeilError, match="escapes"):
        io_safety.contained(base, PurePath("sub/x.txt"))


def test_link_back_inside_from_an_outside_directory_is_refused(tmp_path, monkeypatch):
    base, outside = tmp_path / "base", tmp_path / "outside"
    resolved = {base / "sub/x.txt": base / "real.txt", base / "sub": outside}
    monkeypatch.setattr(Path, "resolve", lambda self: resolved.get(self, self))
    with pytest.raises(KuroVeilError, match="escapes"):
        io_safety.contained(base, PurePath("sub/x.txt"))


def test_walk_refuses_links(tmp_path):
    outside, base = tmp_path / "outside", tmp_path / "base"
    outside.mkdir()
    (outside / "secret.txt").write_text("x")
    base.mkdir()
    link_directory(base / "sub", outside)
    with pytest.raises(KuroVeilError, match="links"):
        list(io_safety.walk(base))


def test_walk_is_ordered_and_recursive(tmp_path):
    for name in ("b.txt", "a.txt", "d/c.txt"):
        path = tmp_path / name
        path.parent.mkdir(exist_ok=True)
        path.write_text("x")
    assert [p.as_posix() for p in io_safety.walk(tmp_path)] == ["a.txt", "b.txt", "d/c.txt"]


def test_oversized_input_is_refused(tmp_path):
    path = tmp_path / "big.log"
    path.write_bytes(b"x" * 101)
    assert io_safety.read_file(path, 101)
    with pytest.raises(KuroVeilError, match="larger than 100"):
        io_safety.read_file(path, 100)


@pytest.mark.parametrize(
    "data", [b"a\0b", "ok\0end".encode("utf-16"), b"\xff\xfe\0\0a\0\0\0", b"\xff\xfea"]
)
def test_undecodable_input_is_refused(data):
    with pytest.raises(BinaryInputError):
        io_safety.decode(data)


@pytest.mark.parametrize(
    "data",
    [b"plain\r\n", b"\xef\xbb\xbfbom", b"bad \xe9\xff bytes", "caf\u00e9".encode("utf-16")],
)
def test_decoding_is_lossless(data):
    document = io_safety.decode(data)
    assert document.encode(document.text) == data


def test_private_file_is_only_open_to_its_owner(tmp_path):
    path = tmp_path / "map.json"
    io_safety.write_atomic(path, b"{}", private=True)
    assert path.read_bytes() == b"{}"
    if os.name == "nt":
        listing = subprocess.run(
            ["icacls", str(path)], capture_output=True, text=True, errors="replace", check=True
        ).stdout
        entries = [line for line in listing.splitlines() if ":(" in line]
        assert len(entries) == 1
        trustee = entries[0].replace(str(path), "").split(":(")[0].strip()
        assert trustee.lower().endswith("\\" + os.environ["USERNAME"].lower())
        assert "(I)" not in entries[0]
    else:
        assert stat.S_IMODE(path.stat().st_mode) == 0o600


@pytest.mark.parametrize("private", [True, False])
def test_failed_replace_keeps_the_target_and_cleans_up(tmp_path, monkeypatch, private):
    path = tmp_path / "out.txt"
    path.write_bytes(b"before")

    def fail(*_):
        raise PermissionError(13, "denied")

    monkeypatch.setattr(io_safety.os, "replace", fail)
    with pytest.raises(KuroVeilError, match="denied"):
        io_safety.write_atomic(path, b"after", private)
    assert path.read_bytes() == b"before"
    assert [p.name for p in tmp_path.iterdir()] == ["out.txt"]


def test_existing_target_survives_without_overwrite(tmp_path):
    path = tmp_path / "map.json"
    io_safety.write_atomic(path, b"first", private=True, overwrite=False)
    with pytest.raises(KuroVeilError):
        io_safety.write_atomic(path, b"second", private=True, overwrite=False)
    assert path.read_bytes() == b"first"
    assert [p.name for p in tmp_path.iterdir()] == ["map.json"]


def test_foreign_temporary_file_is_not_removed(tmp_path, monkeypatch):
    monkeypatch.setattr(io_safety.secrets, "token_hex", lambda _: "taken")
    (tmp_path / ".out.txt.taken.tmp").write_bytes(b"theirs")
    with pytest.raises(KuroVeilError):
        io_safety.write_atomic(tmp_path / "out.txt", b"x")
    assert (tmp_path / ".out.txt.taken.tmp").read_bytes() == b"theirs"


def test_interrupted_write_cleans_up(tmp_path, monkeypatch):
    def interrupt(_):
        raise KeyboardInterrupt

    monkeypatch.setattr(io_safety.os, "fsync", interrupt)
    with pytest.raises(KeyboardInterrupt):
        io_safety.write_atomic(tmp_path / "out.txt", b"x", private=True)
    assert list(tmp_path.iterdir()) == []
