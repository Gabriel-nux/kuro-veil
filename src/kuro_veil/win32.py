"""Thin ctypes bindings for the Windows console, clipboard, and file security."""

from __future__ import annotations

import atexit
import ctypes
import os
import sys
import time
from collections.abc import Iterator
from contextlib import contextmanager

if sys.platform != "win32":
    raise ImportError("win32 is only available on Windows")

import msvcrt
from ctypes import wintypes

_kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
_advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
_user32 = ctypes.WinDLL("user32", use_last_error=True)

_INVALID_HANDLE = ctypes.c_void_p(-1).value
_GENERIC_WRITE = 0x40000000
_CREATE_NEW = 1
_FILE_ATTRIBUTE_NORMAL = 0x80
_TOKEN_QUERY = 0x0008
_TOKEN_USER = 1
_SDDL_REVISION_1 = 1
_ENABLE_VT = 0x0004
_CF_UNICODETEXT = 13
_GMEM_MOVEABLE = 0x0002
_KEY_EVENT = 1
_VK_MENU = 0x12
_READ_BATCH = 4096
_UTF8 = 65001
_TITLE_CHARS = 32_768


class _SecurityAttributes(ctypes.Structure):
    _fields_ = (
        ("length", wintypes.DWORD),
        ("descriptor", wintypes.LPVOID),
        ("inherit", wintypes.BOOL),
    )


class _InputRecord(ctypes.Structure):
    """INPUT_RECORD seen as a key event; the union of the other kinds has the same size."""

    _fields_ = (
        ("kind", wintypes.WORD),
        ("down", wintypes.BOOL),
        ("repeat", wintypes.WORD),
        ("key", wintypes.WORD),
        ("scan", wintypes.WORD),
        ("unit", wintypes.WORD),
        ("state", wintypes.DWORD),
    )


def _declare(function, result, *arguments):  # type: ignore[no-untyped-def]
    function.restype, function.argtypes = result, arguments


_LPVOID_P = ctypes.POINTER(wintypes.LPVOID)
_declare(_kernel32.GetCurrentProcess, wintypes.HANDLE)
_declare(_kernel32.CloseHandle, wintypes.BOOL, wintypes.HANDLE)
_declare(_kernel32.LocalFree, wintypes.HLOCAL, wintypes.HLOCAL)
_declare(
    _kernel32.CreateFileW, wintypes.HANDLE, wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
    ctypes.POINTER(_SecurityAttributes), wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE,
)  # fmt: skip
_declare(_kernel32.GetConsoleMode, wintypes.BOOL, wintypes.HANDLE, wintypes.LPDWORD)
_declare(_kernel32.SetConsoleMode, wintypes.BOOL, wintypes.HANDLE, wintypes.DWORD)
_declare(_kernel32.GetConsoleOutputCP, wintypes.UINT)
_declare(_kernel32.SetConsoleOutputCP, wintypes.BOOL, wintypes.UINT)
_declare(_kernel32.GetConsoleCP, wintypes.UINT)
_declare(_kernel32.SetConsoleCP, wintypes.BOOL, wintypes.UINT)
_declare(_kernel32.GetConsoleTitleW, wintypes.DWORD, wintypes.LPWSTR, wintypes.DWORD)
_declare(_kernel32.SetConsoleTitleW, wintypes.BOOL, wintypes.LPCWSTR)
_declare(_kernel32.GetNumberOfConsoleInputEvents, wintypes.BOOL, wintypes.HANDLE, wintypes.LPDWORD)
_declare(
    _kernel32.ReadConsoleInputW, wintypes.BOOL, wintypes.HANDLE, ctypes.POINTER(_InputRecord),
    wintypes.DWORD, wintypes.LPDWORD,
)  # fmt: skip
_declare(_kernel32.GlobalAlloc, wintypes.HGLOBAL, wintypes.UINT, ctypes.c_size_t)
_declare(_kernel32.GlobalFree, wintypes.HGLOBAL, wintypes.HGLOBAL)
_declare(_kernel32.GlobalLock, wintypes.LPVOID, wintypes.HGLOBAL)
_declare(_kernel32.GlobalUnlock, wintypes.BOOL, wintypes.HGLOBAL)
_declare(_kernel32.GlobalSize, ctypes.c_size_t, wintypes.HGLOBAL)
_declare(
    _advapi32.OpenProcessToken, wintypes.BOOL, wintypes.HANDLE, wintypes.DWORD,
    ctypes.POINTER(wintypes.HANDLE),
)  # fmt: skip
_declare(
    _advapi32.GetTokenInformation, wintypes.BOOL, wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID,
    wintypes.DWORD, wintypes.LPDWORD,
)  # fmt: skip
_declare(_advapi32.ConvertSidToStringSidW, wintypes.BOOL, wintypes.LPVOID, _LPVOID_P)
_declare(
    _advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW, wintypes.BOOL,
    wintypes.LPCWSTR, wintypes.DWORD, _LPVOID_P, wintypes.LPVOID,
)  # fmt: skip
_declare(_user32.OpenClipboard, wintypes.BOOL, wintypes.HWND)
_declare(_user32.CloseClipboard, wintypes.BOOL)
_declare(_user32.EmptyClipboard, wintypes.BOOL)
_declare(_user32.GetClipboardData, wintypes.HANDLE, wintypes.UINT)
_declare(_user32.SetClipboardData, wintypes.HANDLE, wintypes.UINT, wintypes.HANDLE)


def _check(result: int | None) -> int:
    if not result:
        raise ctypes.WinError(ctypes.get_last_error())
    return result


def _current_user_sid() -> str:
    token = wintypes.HANDLE()
    _check(
        _advapi32.OpenProcessToken(_kernel32.GetCurrentProcess(), _TOKEN_QUERY, ctypes.byref(token))
    )
    try:
        size = wintypes.DWORD()
        _advapi32.GetTokenInformation(token, _TOKEN_USER, None, 0, ctypes.byref(size))
        buffer = ctypes.create_string_buffer(size.value)
        _check(_advapi32.GetTokenInformation(token, _TOKEN_USER, buffer, size, ctypes.byref(size)))
        text = wintypes.LPVOID()
        sid = ctypes.cast(buffer, _LPVOID_P)[0]
        _check(_advapi32.ConvertSidToStringSidW(sid, ctypes.byref(text)))
        try:
            return ctypes.wstring_at(text.value or 0)
        finally:
            _kernel32.LocalFree(text)
    finally:
        _kernel32.CloseHandle(token)


def create_private_file(path: str) -> int:
    """Create a file only the current user can open, and return its descriptor."""
    descriptor = wintypes.LPVOID()
    # P drops inherited entries. Setting the ACL at creation leaves no window with a wider one.
    _check(
        _advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
            f"D:P(A;;FA;;;{_current_user_sid()})", _SDDL_REVISION_1, ctypes.byref(descriptor), None
        )
    )
    try:
        attributes = _SecurityAttributes(
            ctypes.sizeof(_SecurityAttributes), descriptor.value, False
        )
        handle = _kernel32.CreateFileW(
            path, _GENERIC_WRITE, 0, ctypes.byref(attributes), _CREATE_NEW,
            _FILE_ATTRIBUTE_NORMAL, None,
        )  # fmt: skip
        if handle in (None, _INVALID_HANDLE):
            raise ctypes.WinError(ctypes.get_last_error())
    finally:
        _kernel32.LocalFree(descriptor)
    try:
        return msvcrt.open_osfhandle(handle, os.O_WRONLY | os.O_BINARY)
    except OSError:
        _kernel32.CloseHandle(handle)
        os.unlink(path)
        raise


def enable_vt(descriptor: int) -> bool:
    try:
        handle = msvcrt.get_osfhandle(descriptor)
    except OSError:
        return False
    mode = wintypes.DWORD()
    if not _kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
        return False
    if mode.value & _ENABLE_VT:
        return True
    if not _kernel32.SetConsoleMode(handle, mode.value | _ENABLE_VT):
        return False
    # The mode belongs to the console and would outlive this process.
    atexit.register(_kernel32.SetConsoleMode, handle, mode.value)
    return True


def is_console(descriptor: int) -> bool:
    try:
        handle = msvcrt.get_osfhandle(descriptor)
    except OSError:
        return False
    return bool(_kernel32.GetConsoleMode(handle, ctypes.byref(wintypes.DWORD())))


@contextmanager
def utf8_console(title: str | None = None) -> Iterator[None]:
    """Switch the console to UTF-8, and put its code pages and title back at the end."""
    pages = (
        (_kernel32.SetConsoleOutputCP, _kernel32.GetConsoleOutputCP()),
        (_kernel32.SetConsoleCP, _kernel32.GetConsoleCP()),
    )
    before = ctypes.create_unicode_buffer(_TITLE_CHARS)
    ctypes.set_last_error(0)
    length = _kernel32.GetConsoleTitleW(before, _TITLE_CHARS)
    # An empty title also counts as zero. One that cannot be read is not replaced either.
    named = title is not None and (length > 0 or ctypes.get_last_error() == 0)
    try:
        for change, page in pages:
            if page not in (0, _UTF8):  # 0 means there is no console
                change(_UTF8)
        if named:
            _kernel32.SetConsoleTitleW(title)
        yield
    finally:
        for change, page in pages:
            if page not in (0, _UTF8):
                change(page)
        if named:
            _kernel32.SetConsoleTitleW(before.value)


def read_keys(descriptor: int) -> list[tuple[int, str]]:
    """Take the waiting key presses as (virtual key, character), without blocking."""
    handle = msvcrt.get_osfhandle(descriptor)
    waiting, taken = wintypes.DWORD(), wintypes.DWORD()
    _check(_kernel32.GetNumberOfConsoleInputEvents(handle, ctypes.byref(waiting)))
    if not waiting.value:
        return []
    size = min(waiting.value, _READ_BATCH)
    records = (_InputRecord * size)()
    _check(_kernel32.ReadConsoleInputW(handle, records, size, ctypes.byref(taken)))
    keys = []
    for record in records[: taken.value]:
        # Pasted characters missing from the keyboard layout arrive when Alt is released.
        pressed = record.down or (record.key == _VK_MENU and record.unit)
        if record.kind == _KEY_EVENT and pressed:
            keys += [(record.key, chr(record.unit))] * max(1, record.repeat if record.down else 1)
    return keys


@contextmanager
def _clipboard() -> Iterator[None]:
    for _ in range(20):
        if _user32.OpenClipboard(None):
            break
        time.sleep(0.02)  # another process may hold it for a moment
    else:
        raise OSError("clipboard is busy")
    try:
        yield
    finally:
        _user32.CloseClipboard()


def read_clipboard() -> str:
    with _clipboard():
        return _held_text()


def write_clipboard(text: str) -> None:
    replacement = _global_text(text)
    previous = 0
    try:
        with _clipboard():
            previous = _global_text(_held_text())
            _check(_user32.EmptyClipboard())
            # Once set, the system owns the memory.
            if _user32.SetClipboardData(_CF_UNICODETEXT, replacement):
                replacement = 0
                return
            error = ctypes.get_last_error()
            if _user32.SetClipboardData(_CF_UNICODETEXT, previous):
                previous = 0
            raise ctypes.WinError(error)
    finally:
        for handle in filter(None, (replacement, previous)):
            _kernel32.GlobalFree(handle)


def _held_text() -> str:
    handle = _user32.GetClipboardData(_CF_UNICODETEXT)
    if not handle:
        return ""
    pointer = _check(_kernel32.GlobalLock(handle))
    try:
        raw = ctypes.string_at(pointer, _kernel32.GlobalSize(handle))
    finally:
        _kernel32.GlobalUnlock(handle)
    return raw.decode("utf-16-le", "surrogatepass").split("\0", 1)[0]


def _global_text(text: str) -> int:
    data = text.encode("utf-16-le", "surrogatepass") + b"\0\0"
    handle = _check(_kernel32.GlobalAlloc(_GMEM_MOVEABLE, len(data)))
    pointer = _kernel32.GlobalLock(handle)
    if not pointer:
        error = ctypes.get_last_error()
        _kernel32.GlobalFree(handle)
        raise ctypes.WinError(error)
    ctypes.memmove(pointer, data, len(data))
    _kernel32.GlobalUnlock(handle)
    return handle
