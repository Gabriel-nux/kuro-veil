import json
import os
import subprocess
import sys

import pytest
import samples as s
from test_io_safety import link_directory
from test_mascot import Terminal

from kuro_veil import cli, clipboard, mascot

TEXT = f"cpf {s.CPF}\nmail {s.EMAIL}\nurl {s.DB_URL}\n"
MASKED = "cpf [CPF_1]\nmail [EMAIL_1]\nurl [DB_URL_1]\n"
RAW_VALUES = (s.CPF, s.EMAIL, s.DB_URL, "s3cr3t")


def run(*args, data=b"", cwd=None, **env):
    return subprocess.run(
        [sys.executable, "-m", "kuro_veil", *map(str, args)],
        input=data,
        capture_output=True,
        cwd=cwd,
        env={**os.environ, **env},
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


def test_directory_shares_one_map(tmp_path):
    (tmp_path / "in/sub").mkdir(parents=True)
    (tmp_path / "in/a.txt").write_text(f"{s.EMAIL} [EMAIL_2]")
    (tmp_path / "in/sub/b.txt").write_text(f"b@example.com {s.EMAIL}")
    (tmp_path / "in/logo.bin").write_bytes(b"\0\1")
    done = run("--in-dir", "in", "--out-dir", "out", "--map", "m.json")
    assert done.returncode == 0
    assert b"skipped" in done.stderr
    assert (tmp_path / "out/a.txt").read_text() == "[EMAIL_1] [EMAIL_2]"
    assert (tmp_path / "out/sub/b.txt").read_text() == "[EMAIL_3] [EMAIL_1]"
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
        ("--bogus", s.EMAIL),
        (f"--{s.EMAIL}",),
        ("--max-bytes", s.EMAIL),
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


def test_unexpected_failure_hides_the_text(monkeypatch, capsys):
    def explode(self, text):
        raise RuntimeError(text)

    monkeypatch.setattr(cli.Sanitizer, "scan", explode)
    monkeypatch.setattr(cli, "_read_input", lambda *_: cli.Document(TEXT))
    monkeypatch.setattr(cli, "redact", str)
    assert cli.main([]) == 2
    out, err = capsys.readouterr()
    assert out == ""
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
    assert "masked: 1 CPF | 1 EMAIL | 1 DB_URL" in screen.getvalue()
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


def test_version_and_help():
    done = run("--version")
    assert (done.returncode, done.stderr) == (0, b"")
    assert done.stdout.decode().strip() == f"kuro-veil {cli.__version__}"
    assert b"restore --map" in run("--help").stdout


def test_mascot_without_a_terminal_prints_one_plain_frame():
    done = run("mascot")
    assert (done.returncode, done.stdout) == (0, b"")
    assert len(done.stderr.splitlines()) == mascot.art.HEIGHT
    assert b"\x1b" not in done.stderr
    assert run("mascot", "-q").stderr == b""


if os.name == "posix":

    def test_mascot_on_a_real_terminal():
        import pty

        leader, follower = pty.openpty()
        done = subprocess.run(
            [sys.executable, "-m", "kuro_veil", "mascot", "--seconds", "1"],
            stdout=subprocess.PIPE,
            stderr=follower,
            env={**os.environ, "TERM": "xterm-256color", "COLUMNS": "100", "LINES": "40"},
            timeout=30,
        )
        os.close(follower)
        shown = os.read(leader, 65536).decode()
        os.close(leader)
        assert (done.returncode, done.stdout) == (0, b"")
        assert shown.startswith(mascot.HIDE_CURSOR)
