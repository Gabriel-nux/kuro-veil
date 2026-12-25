import json
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
import samples as s
import yaml
from test_io_safety import link_directory
from test_mascot import Terminal

from kuro_veil import cli, clipboard, io_safety, mascot, theme

ROOT = Path(__file__).parents[1]

TEXT = f"cpf {s.CPF}\nmail {s.EMAIL}\nurl {s.DB_URL}\n"
MASKED = "cpf [CPF_1]\nmail [EMAIL_1]\nurl [DB_URL_1]\n"
RAW_VALUES = (s.CPF, s.EMAIL, s.DB_URL, "s3cr3t")


def run(*args, data=b"", cwd=None, **env):
    return subprocess.run(
        [sys.executable, "-m", "kuro_veil", *map(str, args)],
        input=data,
        capture_output=True,
        cwd=cwd,
        # Windows words some errors in the language of the user, so the encoding has to be known.
        env={**os.environ, "PYTHONIOENCODING": "utf-8", **env},
    )


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("NO_COLOR", raising=False)


@pytest.mark.parametrize("flags", [(), ("--animate",), ("-q",), ("--no-color",), ("--stats",)])
def test_pipe_output_is_pure(flags):
    done = run(*flags, data=TEXT.encode())
    assert done.returncode == 0
    assert done.stdout == MASKED.encode()
    assert b"\x1b" not in done.stderr
    assert (done.stderr == b"") == (flags != ("--stats",))


def test_stats_on_stderr():
    done = run("--stats", data=TEXT.encode(), NO_COLOR="1")
    assert done.stderr.decode().strip() == "masked: 1 CPF | 1 EMAIL | 1 DB_URL | 100% offline"


def test_bytes_survive_untouched():
    data = b"\xef\xbb\xbfa\r\nb\xff\xe9\tc\n\n"
    assert run(data=data).stdout == data


@pytest.mark.parametrize("encoding", ["utf-8-sig", "utf-16"])
def test_byte_order_mark_does_not_hide_the_first_line(encoding):
    done = run(data="password=first second".encode(encoding))
    assert done.stdout.decode(encoding) == "password=[SECRET_1]"


def test_map_cannot_replace_an_input_document(tmp_path):
    (tmp_path / "in").mkdir()
    (tmp_path / "in/a.txt").write_text(TEXT)
    done = run("--in-dir", "in", "--out-dir", "out", "--map", "in/a.txt", "--force")
    assert done.returncode == 2
    assert (tmp_path / "in/a.txt").read_text() == TEXT


def test_linked_map_is_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(cli.Path, "is_symlink", lambda self: self.name == "m.json")
    monkeypatch.setattr(cli, "_read_input", lambda *_: pytest.fail("ran past validation"))
    assert cli.main(["--map", "m.json", "--force"]) == 2


def test_restored_file_is_private(tmp_path, monkeypatch):
    stored = []
    monkeypatch.setattr(
        cli, "_store", lambda path, data, private, overwrite: stored.append(private)
    )
    (tmp_path / "m.json").write_text('{"version": 1, "entries": {}}')
    (tmp_path / "in.txt").write_text("x")
    assert cli.main(["restore", "--map", "m.json", "in.txt", "-o", "out.txt"]) == 0
    assert stored == [True]


def test_small_limit_does_not_block_the_map():
    data = b"a@b.co"
    masked = run("--max-bytes", "6", "--map", "m.json", data=data).stdout
    assert run("restore", "--map", "m.json", "--max-bytes", "9", data=masked).stdout == data


def test_clipboard_without_text_is_left_alone(monkeypatch):
    written = []
    monkeypatch.setattr(clipboard, "read", lambda: "")
    monkeypatch.setattr(clipboard, "write", written.append)
    assert cli.main(["--clip"]) == 2
    assert written == []


def test_binary_clipboard_is_refused(monkeypatch):
    monkeypatch.setattr(clipboard, "read", lambda: "a\0@\0b")
    monkeypatch.setattr(clipboard, "write", lambda _: pytest.fail("clipboard was overwritten"))
    assert cli.main(["--clip"]) == 2
    assert cli.main(["--clip", "--check"]) == 2


def test_utf16_input_is_scanned():
    done = run(data=TEXT.encode("utf-16"))
    assert done.stdout.decode("utf-16") == MASKED


def test_file_map_and_restore_round_trip(tmp_path):
    source = tmp_path / "in.log"
    source.write_bytes(TEXT.encode())
    done = run("in.log", "-o", "out.log", "--map", "m.map.json")
    assert (done.returncode, done.stdout) == (0, b"")
    assert b"keep it private" in done.stderr
    assert (tmp_path / "out.log").read_bytes() == MASKED.encode()
    restored = run("restore", "--map", "m.map.json", data=MASKED.encode())
    assert (restored.stdout, restored.stderr) == (TEXT.encode(), b"")


def test_existing_map_is_not_overwritten(tmp_path):
    (tmp_path / "m.json").write_text("precious")
    done = run("--map", "m.json", data=TEXT.encode())
    assert (done.returncode, done.stdout) == (2, b"")
    assert (tmp_path / "m.json").read_text() == "precious"
    assert run("--map", "m.json", "--force", data=TEXT.encode()).returncode == 0
    assert json.loads((tmp_path / "m.json").read_text())["entries"]["[CPF_1]"] == s.CPF


def test_failed_output_brings_the_previous_map_back(tmp_path):
    (tmp_path / "m.json").write_bytes(b"previous")
    done = run("--map", "m.json", "--force", "-o", "missing/out.txt", data=TEXT.encode())
    assert done.returncode == 2
    assert (tmp_path / "m.json").read_bytes() == b"previous"


def test_outputs_that_would_overwrite_each_other_are_refused(tmp_path):
    (tmp_path / "in/sub").mkdir(parents=True)
    (tmp_path / "in/a.txt").write_text("first")
    (tmp_path / "in/sub/a.txt").write_text("second")
    (tmp_path / "out/real").mkdir(parents=True)
    (tmp_path / "in/real").mkdir()
    (tmp_path / "in/real/a.txt").write_text("third")
    link_directory(tmp_path / "out/sub", tmp_path / "out/real")
    done = run("--in-dir", "in", "--out-dir", "out")
    assert done.returncode == 2
    assert b"same output path" in done.stderr
    assert not (tmp_path / "out/a.txt").exists()


def test_hook_scans_files_named_like_options(tmp_path):
    hook = yaml.safe_load((ROOT / ".pre-commit-hooks.yaml").read_text("utf-8"))[0]
    (tmp_path / "--version").write_text("x")
    (tmp_path / "bad.txt").write_text(TEXT)
    command = [*hook["entry"].split()[1:], *hook["args"], "--version", "bad.txt"]
    done = run(*command)
    assert done.returncode == 1
    assert b"bad.txt:1: CPF" in done.stderr


def test_partial_writes_are_completed(monkeypatch):
    class Raw:
        taken = b""

        def write(self, data):
            self.taken += bytes(data[:3])
            return len(data[:3])

        def flush(self):
            pass

    raw = Raw()
    monkeypatch.setattr(cli.sys, "stdout", SimpleNamespace(buffer=raw))
    cli._write_output(io_safety.Document(""), "abcdefgh", SimpleNamespace(clip=False, output=None))
    assert raw.taken == b"abcdefgh"


def test_broken_or_closed_stderr_still_ends_in_an_error(monkeypatch, capsys):
    class Broken:
        def write(self, _):
            raise BrokenPipeError(32, "closed")

        def fileno(self):
            raise ValueError("no descriptor")

    monkeypatch.setattr(cli.sys, "stdout", SimpleNamespace(fileno=Broken().fileno))
    monkeypatch.setattr(cli.sys, "stderr", Broken())
    assert cli.main(["missing.txt"]) == 2


def test_missing_stderr_does_not_pollute_stdout(monkeypatch, capsys):
    monkeypatch.setattr(cli.sys, "stderr", None)
    assert cli.main(["missing.txt"]) == 2
    assert capsys.readouterr().out == ""


def test_directory_shares_one_map(tmp_path):
    (tmp_path / "in/sub").mkdir(parents=True)
    (tmp_path / "in/a.txt").write_text(f"{s.EMAIL} c@example.com")
    (tmp_path / "in/sub/b.txt").write_text(f"[EMAIL_1] {s.EMAIL}")
    (tmp_path / "in/logo.bin").write_bytes(b"\0\1")
    done = run("--in-dir", "in", "--out-dir", "out", "--map", "m.json")
    assert done.returncode == 0
    assert b"skipped" in done.stderr
    assert (tmp_path / "out/a.txt").read_text() == "[EMAIL_2] [EMAIL_3]"
    assert (tmp_path / "out/sub/b.txt").read_text() == "[EMAIL_1] [EMAIL_2]"
    assert not (tmp_path / "out/logo.bin").exists()


def test_directory_with_link_writes_nothing(tmp_path):
    (tmp_path / "outside").mkdir()
    (tmp_path / "outside/x.txt").write_text(s.EMAIL)
    (tmp_path / "in").mkdir()
    (tmp_path / "in/a.txt").write_text("a")
    link_directory(tmp_path / "in/link", tmp_path / "outside")
    done = run("--in-dir", "in", "--out-dir", "out")
    assert done.returncode == 2
    assert not (tmp_path / "out").exists()


def test_check_reports_position_without_values(tmp_path):
    (tmp_path / "bad.txt").write_text(TEXT)
    (tmp_path / "good.txt").write_text("nothing here")
    done = run("--check", "bad.txt", "good.txt")
    assert (done.returncode, done.stdout) == (1, b"")
    assert done.stderr.decode().split() == [
        "bad.txt:1:", "CPF", "bad.txt:2:", "EMAIL", "bad.txt:3:", "DB_URL",
    ]  # fmt: skip
    assert run("--check", "good.txt").returncode == 0
    assert run("--check", "--in-dir", ".").returncode == 1
    assert run("--check", "-q", data=TEXT.encode()).stderr == b""


@pytest.mark.parametrize(
    "args",
    [
        ("missing.txt",),
        (f"my cpf is {s.CPF}",),
        ("password={plain}s3cr3t",),
        ("--bogus", s.EMAIL),
        (f"--{s.EMAIL}",),
        ("--max-bytes", s.EMAIL),
        ("--max-bytes", "my s3cr3t note"),
        ("--quiet=s3cr3t",),
        ("--s3cr3t",),
        ("--max-bytes", "10"),
        ("--map", "nowhere/m.json"),
        ("-o", "nowhere/out.txt"),
        ("--in-dir", "."),
        ("--in-dir", "a", "--out-dir", "a/b"),
        ("--in-dir", "missing", "--out-dir", "out"),
        ("-o", "x", "--map", "x"),
        ("--check", "-o", "x"),
        ("--config", "missing.yaml"),
        ("a", "b"),
        ("restore",),
        ("restore", "--map", "missing.json"),
        ("mascot", "--fps", "0"),
    ],
)
def test_errors_never_leak(tmp_path, args):
    done = run(*args, data=TEXT.encode())
    assert (done.returncode, done.stdout) == (2, b"")
    message = done.stderr.decode()
    assert message.startswith("kuro-veil: error: ")
    assert "Traceback" not in message
    assert not any(value in message for value in RAW_VALUES)
    assert list(tmp_path.iterdir()) == []


def test_translated_argument_errors_do_not_leak(monkeypatch, capsys):
    monkeypatch.setattr("argparse._", lambda text: text.replace("invalid", "ungueltig"))
    assert cli.main(["--max-bytes", "my s3cr3t note"]) == 2
    assert capsys.readouterr().err == (
        "kuro-veil: error: invalid or missing arguments near --max-bytes (see --help)\n"
    )


def test_unexpected_failure_hides_the_text(monkeypatch, capsys):
    def explode(self, text):
        raise RuntimeError(text)

    monkeypatch.setattr(cli.Sanitizer, "scan", explode)
    monkeypatch.setattr(cli, "_read_input", lambda *_: cli.Document(TEXT))
    assert cli.main([]) == 2
    out, err = capsys.readouterr()
    assert out == ""
    assert err == "kuro-veil: error: details withheld, they could not be redacted\n"

    monkeypatch.setattr(cli, "redact", str)
    assert cli.main([]) == 2
    err = capsys.readouterr().err
    assert "internal error (RuntimeError)" in err
    assert not any(value in err for value in RAW_VALUES)


def test_broken_map_is_not_quoted(tmp_path):
    (tmp_path / "m.json").write_text(f'{{"version": 1, "entries": {{"{s.EMAIL}": 1}}}}')
    done = run("restore", "--map", "m.json", data=b"x")
    assert done.returncode == 2
    assert s.EMAIL not in done.stderr.decode()


def test_input_file_is_never_the_output(tmp_path):
    (tmp_path / "in.txt").write_text(TEXT)
    assert run("in.txt", "-o", "./in.txt").returncode == 2
    assert (tmp_path / "in.txt").read_text() == TEXT


def test_project_config_that_weakens_detection_is_announced(tmp_path):
    (tmp_path / ".kuroveil.yaml").write_text("disable: [EMAIL]\nallow: ['x']\n")
    done = run("-q", data=TEXT.encode())
    assert s.EMAIL.encode() in done.stdout
    assert b"disables EMAIL" in done.stderr
    assert b"1 allowed value" in done.stderr
    assert run("--no-config", data=TEXT.encode()).stdout == MASKED.encode()


def test_malicious_config_stops_the_run(tmp_path):
    (tmp_path / ".kuroveil.yaml").write_text(
        "!!python/object/apply:os.mkdir ['pwned']", encoding="utf-8"
    )
    done = run(data=TEXT.encode())
    assert (done.returncode, done.stdout) == (2, b"")
    assert not (tmp_path / "pwned").exists()


def test_clipboard_is_replaced_in_place(monkeypatch, capsys):
    board = [TEXT]
    monkeypatch.setattr(clipboard, "read", lambda: board[-1])
    monkeypatch.setattr(clipboard, "write", board.append)
    assert cli.main(["--clip"]) == 0
    assert board[-1] == MASKED
    assert capsys.readouterr().out == ""


def test_interactive_summary_and_animation(monkeypatch, tmp_path):
    (tmp_path / "in.txt").write_text(TEXT)
    screen = Terminal()
    played = []
    monkeypatch.setattr(cli.sys, "stderr", screen)
    monkeypatch.setattr(mascot, "supports_escapes", lambda *_: True)
    monkeypatch.setattr(mascot, "play", lambda *args, **options: played.append(options))
    monkeypatch.setenv("COLUMNS", "120")
    monkeypatch.setenv("LINES", "40")
    assert cli.main(["in.txt", "-o", "a.txt"]) == 0
    assert "masked: 1 CPF | 1 EMAIL | 1 DB_URL" in theme.strip_ansi(screen.getvalue())
    assert "\x1b[38;2;" in screen.getvalue()
    assert cli.main(["in.txt", "-o", "a.txt", "--animate"]) == 0
    assert played == [{"seconds": 3}]


def test_no_color_and_quiet_on_a_terminal(monkeypatch, tmp_path):
    (tmp_path / "in.txt").write_text(TEXT)
    screen = Terminal()
    monkeypatch.setattr(cli.sys, "stderr", screen)
    monkeypatch.setenv("NO_COLOR", "1")
    assert cli.main(["in.txt", "-o", "a.txt"]) == 0
    assert screen.getvalue()
    assert "\x1b" not in screen.getvalue()
    screen.truncate(0)
    screen.seek(0)
    assert cli.main(["in.txt", "-o", "a.txt", "-q"]) == 0
    assert screen.getvalue() == ""


@pytest.mark.parametrize("args", [("menu",), ("console",), ("--no-anim",), ("menu", "--no-color")])
def test_console_never_opens_on_a_pipe(args):
    done = run(*args, data=TEXT.encode())
    assert (done.returncode, done.stdout) == (2, b"")
    assert done.stderr.strip() == b"kuro-veil: error: the console needs an interactive terminal"


def test_null_device_is_not_a_terminal():
    command = [sys.executable, "-m", "kuro_veil"]
    null = subprocess.DEVNULL
    assert subprocess.run(command, stdin=null, stdout=null, stderr=null, timeout=30).returncode == 0


def test_console_opens_only_without_arguments(monkeypatch):
    opened = []
    monkeypatch.setattr(cli, "_console_ready", lambda: True)
    monkeypatch.setattr(cli.mascot, "supports_color", lambda *_: True)
    monkeypatch.setattr("kuro_veil.tui.run", lambda *_, **options: opened.append(options))
    monkeypatch.setattr(cli, "_read_input", lambda *_: cli.Document(""))
    monkeypatch.setattr(cli, "_write_output", lambda *_: None)
    for args in ([], ["menu"], ["console"]):
        assert cli.main(args) == 0
        assert opened.pop() == {"color": True, "animate": True}
    assert cli.main(["--no-anim", "--no-color"]) == 0
    assert opened.pop() == {"color": False, "animate": False}
    for args in (["-"], ["-q"], ["--no-color"], ["--check"], ["--stats"], ["--animate"]):
        assert cli.main(args) == 0
    assert opened == []


def test_version_and_help():
    done = run("--version")
    assert (done.returncode, done.stderr) == (0, b"")
    assert done.stdout.decode().strip() == f"kuro-veil {cli.__version__}"
    assert b"restore --map" in run("--help").stdout


def test_mascot_without_a_terminal_prints_one_plain_frame():
    done = run("mascot")
    assert (done.returncode, done.stdout) == (0, b"")
    assert len(done.stderr.splitlines()) == mascot.COMPACT.rows
    assert b"\x1b" not in done.stderr
    drawn = run("mascot", PYTHONIOENCODING="utf-8").stderr.decode()
    assert run("mascot", PYTHONIOENCODING="cp850").stderr.decode("cp850") == drawn
    plain = drawn.translate(str.maketrans("\u2580\u2584\u2588", "'.:"))
    for encoding in ("ascii", "cp1252"):
        assert run("mascot", PYTHONIOENCODING=encoding).stderr.decode("ascii") == plain
    assert run("mascot", "-q").stderr == b""


if os.name == "posix":

    def test_mascot_on_a_real_terminal():
        import pty
        import select

        leader, follower = pty.openpty()
        process = subprocess.Popen(
            [sys.executable, "-m", "kuro_veil", "mascot", "--seconds", "1"],
            stdout=subprocess.PIPE,
            stderr=follower,
            env={**os.environ, "TERM": "xterm-256color", "COLUMNS": "100", "LINES": "40"},
        )
        os.close(follower)
        shown = b""
        # The terminal buffer is a few KB: unless something reads it, the process blocks.
        while select.select([leader], [], [], 30)[0]:
            try:
                chunk = os.read(leader, 65536)
            except OSError:  # how Linux reports that the other end closed
                break
            if not chunk:
                break
            shown += chunk
        os.close(leader)
        stdout, _ = process.communicate(timeout=30)
        assert (process.returncode, stdout) == (0, b"")
        assert shown.startswith(mascot.HIDE_CURSOR.encode())
        assert shown.endswith(mascot.SHOW_CURSOR.encode())
