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
"""
    ROUND_TRIP = """
for text in ("plain", "caf\\u00e9 \\U0001f408\\r\\n", "x" * 100_000):
    win32.write_clipboard(text)
    assert win32.read_clipboard() == text
"""
    REFUSED = """
class Refusing:
    calls = 0
    def __getattr__(self, name):
        return getattr(user32_of_module, name)
    def SetClipboardData(self, *arguments):
        self.calls += 1
        if self.calls == 1:
            ctypes.set_last_error(5)
            return None
        return user32_of_module.SetClipboardData(*arguments)
win32.write_clipboard("original")
user32_of_module, win32._user32 = win32._user32, Refusing()
try:
    win32.write_clipboard("masked")
except OSError as error:
    assert error.winerror == 5, error
else:
    raise AssertionError("the refusal went unnoticed")
assert win32._user32.calls == 2
assert win32.read_clipboard() == "original"
"""

    @pytest.mark.parametrize("script", [ROUND_TRIP, REFUSED], ids=["round trip", "refused"])
    def test_native_clipboard(script):
        # -E: PYTHONOPTIMIZE would drop the asserts, and the isolation with them.
        command = [sys.executable, "-E", "-c", ISOLATED + script]
        done = subprocess.run(command, capture_output=True, text=True)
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
