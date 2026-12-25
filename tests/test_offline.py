import ast
import subprocess
import sys
from pathlib import Path

import kuro_veil

PACKAGE = Path(kuro_veil.__file__).parent
MODULES = {
    path.relative_to(PACKAGE).as_posix(): ast.parse(path.read_text("utf-8"))
    for path in PACKAGE.rglob("*.py")
}

# An allowlist, so a new networking module fails here even if nobody thought of naming it.
ALLOWED_IMPORTS = {
    "__future__", "argparse", "atexit", "base64", "bisect", "codecs", "collections", "contextlib",
    "copy", "ctypes", "dataclasses", "datetime", "functools", "io", "ipaddress", "itertools",
    "json", "math", "msvcrt", "os", "pathlib", "re", "secrets", "select", "shutil", "signal",
    "sre_constants", "sre_parse", "stat", "subprocess", "sys", "termios", "threading", "time",
    "tty", "typing", "unicodedata", "yaml", "zlib",
}  # fmt: skip
FORBIDDEN_CALLS = {"eval", "exec", "compile", "__import__"}


def imports(tree):
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            yield from (alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0:
            yield node.module.split(".")[0]


def test_only_allowlisted_modules_are_imported():
    assert "cli.py" in MODULES
    found = {name for tree in MODULES.values() for name in imports(tree)}
    assert found <= ALLOWED_IMPORTS


def test_no_dynamic_code():
    for name, tree in MODULES.items():
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                assert node.func.id not in FORBIDDEN_CALLS, name
            if isinstance(node, ast.keyword):
                assert node.arg != "shell", name
            if isinstance(node, ast.Attribute):
                assert node.attr not in {"system", "popen", "unsafe_load", "full_load"}, name


def test_processes_and_libraries_are_confined():
    users = {name for name, tree in MODULES.items() if "subprocess" in set(imports(tree))}
    assert users == {"processes.py"}
    loaded = {
        node.args[0].value
        for tree in MODULES.values()
        for node in ast.walk(tree)
        if isinstance(node, ast.Call) and getattr(node.func, "attr", "") == "WinDLL"
    }
    assert loaded == {"kernel32", "advapi32", "user32"}
    libraries = {"CDLL", "OleDLL", "PyDLL", "LoadLibrary", "windll", "cdll", "oledll", "pydll"}
    attributes = {
        node.attr
        for tree in MODULES.values()
        for node in ast.walk(tree)
        if isinstance(node, ast.Attribute)
    }
    assert not attributes & libraries


def test_no_socket_is_touched_at_runtime(tmp_path):
    source, clean, saved = tmp_path / "in.txt", tmp_path / "out.txt", tmp_path / "m.map.json"
    source.write_text("mail jane@example.com")
    script = f"""
import sys
def hook(event, args):
    if event.startswith(("socket.", "urllib.", "http.", "ftplib.", "smtplib.")):
        print(event)
        sys.stdout.flush()
        __import__("os")._exit(9)
sys.addaudithook(hook)
from kuro_veil.cli import main
assert main([{str(source)!r}, "-o", {str(clean)!r}, "--map", {str(saved)!r}, "--stats"]) == 0
assert main(["restore", "--map", {str(saved)!r}, {str(clean)!r}]) == 0
assert main(["mascot"]) == 0
import io, os
from kuro_veil import keyboard, tui
typed = iter(["6", "\\t", "q", "5", *{str(source)!r}, "\\r", *[""] * 12, "\\r", "q"])
def read():
    sweeping = any("VEIL SWEEP" in line for line in console._shown)
    return [] if sweeping or keys._pending else [next(typed)]
size = os.terminal_size((100, 30))
keys = keyboard.Keyboard(read)
console = tui.Console(io.StringIO(), keys, color=False, animate=False, size=lambda: size)
console.run()
assert "LEAKS DETECTED (1)" in console.out.getvalue()
assert "socket" not in sys.modules
"""
    command = [sys.executable, "-c", script]
    done = subprocess.run(command, capture_output=True, text=True, cwd=tmp_path)
    assert done.returncode == 0, done.stdout + done.stderr
    assert done.stdout == "mail jane@example.com"
