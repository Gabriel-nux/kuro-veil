"""The few parts of Windows the installer touches: PATH, shortcuts, and the installed apps list."""

from __future__ import annotations

import ctypes
import sys
import uuid
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from pathlib import Path
from typing import Any

if sys.platform != "win32":
    raise ImportError("windows_shell is only available on Windows")

import winreg
from ctypes import wintypes

ENVIRONMENT = "Environment"
UNINSTALL = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\KuroVeil"
FOLDERS = {
    "local": "{F1B32785-6FBA-4FCF-9D55-7B8E7F157091}",
    "desktop": "{B4BFCC3A-DB2C-424C-B029-7FE99A87C641}",
    "programs": "{A77F5D77-2E2B-44C3-A6A2-ABA601054A51}",
    "profile": "{5E6C858F-0E22-4760-9AFE-EA3317B67173}",
}

_CLSID_SHELL_LINK = "{00021401-0000-0000-C000-000000000046}"
_IID_SHELL_LINK_W = "{000214F9-0000-0000-C000-000000000046}"
_IID_PERSIST_FILE = "{0000010B-0000-0000-C000-000000000046}"
_CLSCTX_INPROC_SERVER = 1
_COINIT_APARTMENTTHREADED = 2
_ERROR_ALREADY_EXISTS = 183
_DRIVE_REMOVABLE, _DRIVE_FIXED = 2, 3
_HWND_BROADCAST, _WM_SETTINGCHANGE, _SMTO_ABORTIFHUNG = 0xFFFF, 0x001A, 0x0002

# Positions in the method tables of IUnknown, IShellLinkW, and IPersistFile.
_QUERY_INTERFACE, _RELEASE = 0, 2
_SET_DESCRIPTION, _SET_WORKING_DIRECTORY, _SET_ICON_LOCATION, _SET_PATH = 7, 9, 17, 20
_SAVE = 6

_kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
_user32 = ctypes.WinDLL("user32", use_last_error=True)
_shell32 = ctypes.WinDLL("shell32")
_ole32 = ctypes.WinDLL("ole32")


class _Guid(ctypes.Structure):
    _fields_ = (("data", ctypes.c_ubyte * 16),)

    @classmethod
    def parse(cls, text: str) -> _Guid:
        return cls.from_buffer_copy(uuid.UUID(text).bytes_le)


_GUID_P = ctypes.POINTER(_Guid)
_VOID_PP = ctypes.POINTER(ctypes.c_void_p)
_user32.SendMessageTimeoutW.restype = wintypes.LPARAM
_user32.SendMessageTimeoutW.argtypes = (
    wintypes.HWND,
    wintypes.UINT,
    wintypes.WPARAM,
    wintypes.LPCWSTR,
    wintypes.UINT,
    wintypes.UINT,
    ctypes.POINTER(ctypes.c_size_t),
)
_kernel32.CreateMutexW.restype = wintypes.HANDLE
_kernel32.CreateMutexW.argtypes = (wintypes.LPVOID, wintypes.BOOL, wintypes.LPCWSTR)
_kernel32.GetDriveTypeW.argtypes = (wintypes.LPCWSTR,)
_kernel32.CloseHandle.argtypes = (wintypes.HANDLE,)
_kernel32.GetConsoleProcessList.argtypes = (wintypes.LPDWORD, wintypes.DWORD)
_shell32.SHGetKnownFolderPath.restype = ctypes.HRESULT
_shell32.SHGetKnownFolderPath.argtypes = (_GUID_P, wintypes.DWORD, wintypes.HANDLE, _VOID_PP)
_ole32.CoTaskMemFree.argtypes = (ctypes.c_void_p,)
_ole32.CoTaskMemFree.restype = None
_ole32.CoInitializeEx.argtypes = (ctypes.c_void_p, wintypes.DWORD)
_ole32.CoCreateInstance.restype = ctypes.HRESULT
_ole32.CoCreateInstance.argtypes = (
    _GUID_P,
    ctypes.c_void_p,
    wintypes.DWORD,
    _GUID_P,
    _VOID_PP,
)


def _call(item: ctypes.c_void_p, position: int, *arguments: tuple[object, object]) -> None:
    """Call a COM method by its position. Every argument is a (ctypes type, value) pair."""
    table = ctypes.cast(item, ctypes.POINTER(_VOID_PP))[0]
    kinds = [kind for kind, _ in arguments]
    prototype = ctypes.WINFUNCTYPE(ctypes.HRESULT, ctypes.c_void_p, *kinds)
    prototype(table[position])(item, *(value for _, value in arguments))


class Shell:
    """The real system. Tests replace it with one that lives in memory."""

    def folder(self, name: str) -> Path:
        found = ctypes.c_void_p()
        guid = _Guid.parse(FOLDERS[name])
        _shell32.SHGetKnownFolderPath(ctypes.byref(guid), 0, None, ctypes.byref(found))
        try:
            return Path(ctypes.wstring_at(found.value or 0))
        finally:
            _ole32.CoTaskMemFree(found)

    def read_path(self) -> tuple[str, int] | None:
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, ENVIRONMENT) as key:
                value, kind = winreg.QueryValueEx(key, "Path")
        except FileNotFoundError:
            return None
        if kind not in (winreg.REG_SZ, winreg.REG_EXPAND_SZ):
            raise OSError("the user PATH has an unexpected type")
        return value, kind

    def write_path(self, value: str | None, kind: int = winreg.REG_EXPAND_SZ) -> None:
        with winreg.CreateKeyEx(
            winreg.HKEY_CURRENT_USER, ENVIRONMENT, 0, winreg.KEY_SET_VALUE
        ) as key:
            if value is None:
                winreg.DeleteValue(key, "Path")
            else:
                winreg.SetValueEx(key, "Path", 0, kind, value)
        answer = ctypes.c_size_t()
        _user32.SendMessageTimeoutW(
            _HWND_BROADCAST,
            _WM_SETTINGCHANGE,
            0,
            ENVIRONMENT,
            _SMTO_ABORTIFHUNG,
            2000,
            ctypes.byref(answer),
        )

    def read_entry(self) -> dict[str, tuple[Any, int]] | None:
        """Every value of the entry in the list of apps, with its registry type."""
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, UNINSTALL) as key:
                values = [winreg.EnumValue(key, i) for i in range(winreg.QueryInfoKey(key)[1])]
        except FileNotFoundError:
            return None
        return {name: (value, kind) for name, value, kind in values}

    def write_entry(self, values: dict[str, tuple[Any, int]] | None) -> None:
        """Replace the whole entry, so nothing of the previous one stays behind."""
        with suppress(FileNotFoundError):
            winreg.DeleteKey(winreg.HKEY_CURRENT_USER, UNINSTALL)
        if values is None:
            return
        with winreg.CreateKeyEx(
            winreg.HKEY_CURRENT_USER, UNINSTALL, 0, winreg.KEY_SET_VALUE
        ) as key:
            for name, (value, kind) in values.items():
                winreg.SetValueEx(key, name, 0, kind, value)

    def is_local_drive(self, root: str) -> bool:
        return _kernel32.GetDriveTypeW(root) in (_DRIVE_REMOVABLE, _DRIVE_FIXED)

    def create_shortcut(self, link: Path, target: Path, icon: Path, folder: Path) -> None:
        started = _ole32.CoInitializeEx(None, _COINIT_APARTMENTTHREADED)
        item, file = ctypes.c_void_p(), ctypes.c_void_p()
        text = wintypes.LPCWSTR
        try:
            _ole32.CoCreateInstance(
                ctypes.byref(_Guid.parse(_CLSID_SHELL_LINK)),
                None,
                _CLSCTX_INPROC_SERVER,
                ctypes.byref(_Guid.parse(_IID_SHELL_LINK_W)),
                ctypes.byref(item),
            )
            _call(item, _SET_PATH, (text, str(target)))
            _call(item, _SET_WORKING_DIRECTORY, (text, str(folder)))
            _call(item, _SET_ICON_LOCATION, (text, str(icon)), (ctypes.c_int, 0))
            _call(item, _SET_DESCRIPTION, (text, "Mask PII and secrets, 100% offline"))
            wanted = _Guid.parse(_IID_PERSIST_FILE)
            _call(
                item,
                _QUERY_INTERFACE,
                (_GUID_P, ctypes.byref(wanted)),
                (_VOID_PP, ctypes.byref(file)),
            )
            _call(file, _SAVE, (text, str(link)), (wintypes.BOOL, True))
        finally:
            for held in (file, item):
                if held:
                    _call(held, _RELEASE)
            if started >= 0:
                _ole32.CoUninitialize()

    @contextmanager
    def alone(self) -> Iterator[bool]:
        """Hold a mutex, and say whether no other setup was holding it."""
        handle = _kernel32.CreateMutexW(None, False, r"Local\KuroVeilSetup")
        try:
            yield bool(handle) and ctypes.get_last_error() != _ERROR_ALREADY_EXISTS
        finally:
            if handle:
                _kernel32.CloseHandle(handle)

    def owns_console(self) -> bool:
        """Whether the window closes with this program, as after a double click."""
        # A one-file executable is two processes: the one that unpacks it and the program.
        return 0 < _kernel32.GetConsoleProcessList((wintypes.DWORD * 4)(), 4) <= 2
