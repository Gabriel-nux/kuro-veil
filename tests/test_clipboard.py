import os
import subprocess
import sys

import pytest

from kuro_veil import clipboard
from kuro_veil.errors import KuroVeilError

if os.name == "nt":
    # A window station has its own clipboard, so the desktop one is never touched. It can
    # outlive the process, so nothing is assumed about what it holds at first.
    ISOLATED = """
import ctypes
user32 = ctypes.WinDLL("user32", use_last_error=True)
user32.CreateWindowStationW.restype = ctypes.c_void_p
user32.SetProcessWindowStation.argtypes = [ctypes.c_void_p]
station = user32.CreateWindowStationW(None, 0, 0x37F, None)
assert station and user32.SetProcessWindowStation(station), ctypes.get_last_error()
from kuro_veil import win32
for text in ("plain", "caf\\u00e9 \\U0001f408\\r\\n", "x" * 100_000):
    win32.write_clipboard(text)
    assert win32.read_clipboard() == text
"""

    def test_native_clipboard_round_trip():
        done = subprocess.run([sys.executable, "-c", ISOLATED], capture_output=True, text=True)
        assert done.returncode == 0, done.stderr

else:

    def test_tool_round_trip(tmp_path, monkeypatch):
        board = tmp_path / "board"
        for name, script in (("pbcopy", f"cat > '{board}'"), ("pbpaste", f"cat '{board}'")):
            (tmp_path / name).write_text(f"#!/bin/sh\n{script}\n")
            (tmp_path / name).chmod(0o755)
        monkeypatch.setenv("PATH", str(tmp_path), prepend=os.pathsep)
        clipboard.write("caf\u00e9\n")
        assert clipboard.read() == "caf\u00e9\n"


def test_missing_tool_is_reported(monkeypatch):
    monkeypatch.setattr(clipboard.shutil, "which", lambda _: None)
    with pytest.raises(KuroVeilError, match="unavailable"):
        clipboard._tools()
