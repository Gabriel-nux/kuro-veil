"""Drives kuro-veil in a real Windows console. Run by test_tui.py in a hidden window."""

import ctypes
import json
import msvcrt
import os
import subprocess
import sys
import time
from contextlib import contextmanager
from ctypes import wintypes

from kuro_veil.win32 import _InputRecord

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)


class ScreenInfo(ctypes.Structure):
    _fields_ = (
        ("size", wintypes._COORD),
        ("cursor", wintypes._COORD),
        ("attributes", wintypes.WORD),
        ("window", wintypes.SMALL_RECT),
        ("maximum", wintypes._COORD),
    )


class CursorInfo(ctypes.Structure):
    _fields_ = (("size", wintypes.DWORD), ("visible", wintypes.BOOL))


@contextmanager
def console(name):
    """CONOUT$ is the active buffer, which changes while the alternate screen is on."""
    descriptor = os.open(name, os.O_RDWR | os.O_BINARY)
    try:
        yield descriptor, wintypes.HANDLE(msvcrt.get_osfhandle(descriptor))
    finally:
        os.close(descriptor)


def screen():
    with console("CONOUT$") as (_, handle):
        info = ScreenInfo()
        kernel32.GetConsoleScreenBufferInfo(handle, ctypes.byref(info))
        cols, lines = info.size.X, info.window.Bottom - info.window.Top + 1
        buffer, count = ctypes.create_unicode_buffer(cols * lines + 1), wintypes.DWORD()
        origin = wintypes._COORD(0, info.window.Top)
        kernel32.ReadConsoleOutputCharacterW(
            handle, buffer, cols * lines, origin, ctypes.byref(count)
        )
        text = buffer[: count.value]
        return "\n".join(text[i : i + cols].rstrip() for i in range(0, len(text), cols))


def state(stdin):
    with console("CONOUT$") as (_, handle):
        cursor, modes = CursorInfo(), []
        kernel32.GetConsoleCursorInfo(handle, ctypes.byref(cursor))
        for target in (handle, stdin):
            mode = wintypes.DWORD()
            kernel32.GetConsoleMode(target, ctypes.byref(mode))
            modes.append(mode.value)
        title = ctypes.create_unicode_buffer(200)
        kernel32.GetConsoleTitleW(title, 200)
        pages = [kernel32.GetConsoleOutputCP(), kernel32.GetConsoleCP()]
        return [bool(cursor.visible), *modes, *pages, title.value]


def press(stdin, text):
    for start in range(0, len(text), 500):
        part = text[start : start + 500]
        records = (_InputRecord * (2 * len(part)))()
        for index, char in enumerate(part):
            for down in (1, 0):
                records[2 * index + 1 - down] = _InputRecord(1, down, 1, 0, 0, ord(char), 0)
        count = wintypes.DWORD()
        kernel32.WriteConsoleInputW(stdin, records, len(records), ctypes.byref(count))


def wait(text):
    deadline = time.monotonic() + 15
    while text not in (shown := screen()):
        if time.monotonic() > deadline:
            raise TimeoutError(f"{text!r} never appeared in:\n{shown}")
        time.sleep(0.05)
    return shown


def drive(report, keys, stdin):
    subprocess.run(["cmd", "/c", "mode con cols=100 lines=30"], check=True)
    # A parent that ignores Ctrl+C passes that on, and the programs started here must hear it.
    kernel32.SetConsoleCtrlHandler(None, False)
    kernel32.SetConsoleOutputCP(850)
    kernel32.SetConsoleCP(850)
    kernel32.SetConsoleTitleW("before")
    report["before"] = state(stdin)
    app = start(keys)
    report["home"] = wait("MODULES")
    report["during"] = state(stdin)
    press(stdin, "2")
    wait("Paste or type")
    line = "\u00e0H caf\u00e9 jane.doe@example.com ok\r"
    press(stdin, (line * 1000)[:12000])
    report["paste"] = wait("12000 characters")
    press(stdin, "\rEND\r")
    report["masked"] = wait("[EMAIL_1]")
    press(stdin, "\r")
    wait("MODULES")
    press(stdin, "5")
    wait("File or directory")
    press(stdin, "bad.txt\r")
    report["audit"] = wait("LEAKS DETECTED")
    press(stdin, "\r")
    wait("MODULES")
    press(stdin, "q")
    code = app.wait(timeout=15)
    report["after"] = state(stdin)
    report["left"] = screen()

    # The legacy setting makes Python encode for the code page instead of using the wide functions.
    app = start(keys, PYTHONLEGACYWINDOWSSTDIO="1")
    wait("AIR-GAPPED")
    interrupt(app, 130)
    report["interrupted"] = state(stdin)
    app = start(keys, "mascot")
    wait("\u2580")
    report["mascot"] = state(stdin)
    interrupt(app, 0)
    report["mascot after"] = state(stdin)
    return code


def start(keys, *arguments, **environ):
    packed = os.environ.get("KURO_VEIL_EXE")
    command = [*([packed] if packed else [sys.executable, "-m", "kuro_veil"]), *arguments]
    with console("CONOUT$") as (out, _):
        return subprocess.Popen(
            command, stdin=keys, stdout=out, stderr=out, env={**os.environ, **environ}
        )


def interrupt(app, expected):
    """Press Ctrl+C for the whole console, while this process ignores it."""
    kernel32.SetConsoleCtrlHandler(None, True)
    kernel32.GenerateConsoleCtrlEvent(0, 0)
    code = app.wait(timeout=15)
    kernel32.SetConsoleCtrlHandler(None, False)
    if code != expected:
        raise RuntimeError(f"exit status {code} after Ctrl+C")


if __name__ == "__main__":
    pages = {}
    try:
        with console("CONIN$") as (source, source_handle):
            status = drive(pages, source, source_handle)
    except Exception as error:
        pages["error"], status = repr(error), 1
    with open(sys.argv[1], "w", encoding="utf-8") as file:
        json.dump(pages, file)
    raise SystemExit(status)
