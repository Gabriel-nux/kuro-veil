import io
import json
import os
import subprocess
import sys

import corpus
import pytest
import samples as s

from kuro_veil import guard_hook, guard_setup, private_state

COMMAND = [sys.executable, "-I", "-m", "kuro_veil", "hook", "guard"]
RECEIPT = "0123456789abcdef"


@pytest.fixture
def project(tmp_path):
    root = tmp_path / "my project"
    root.mkdir()
    (root / "README.md").write_text("clean\n")
    (root / "secret.txt").write_text(f"cpf {s.CPF}\n")
    return root


def prompt(project, text, **extra):
    return {
        "session_id": "s1",
        "transcript_path": "t",
        "cwd": str(project),
        "hook_event_name": "UserPromptSubmit",
        "prompt": text,
        **extra,
    }


def tool(project, name, **given):
    return {
        "session_id": "s1",
        "cwd": str(project),
        "hook_event_name": "PreToolUse",
        "tool_name": name,
        "tool_input": given,
        "tool_use_id": "u1",
    }


def start(data, *options, cwd=None, command=COMMAND, **variables):
    """Run the real process. Only its exit status and the size of its output are compared."""
    data = data if isinstance(data, bytes) else json.dumps(data).encode()
    environment = {**os.environ, **variables}
    return subprocess.run(
        [*command, *options], input=data, capture_output=True, cwd=cwd, env=environment, timeout=60
    )


def assert_blocked(done, *secrets, notice=guard_hook.MESSAGE):
    assert done.returncode == 2
    assert done.stdout == b""
    # Compared as a whole, so a failure does not print what leaked.
    assert (done.stderr.replace(b"\r", b"") == notice.encode()) is True
    for secret in secrets:
        assert (secret.encode() in done.stderr) is False


def assert_unchecked(done, *secrets):
    assert_blocked(done, *secrets, notice=guard_hook.UNCHECKED)


def assert_allowed(done):
    assert (done.returncode, done.stdout, done.stderr) == (0, b"", b"")


def test_prompts(project):
    assert_allowed(start(prompt(project, "explain @README.md")))
    assert_allowed(start(prompt(project, "keep [CPF_1] as it is", attachments=[])))
    assert_blocked(start(prompt(project, f"one\ntwo {s.CPF}\nthree")), s.CPF)
    assert_blocked(start(prompt(project, "read @secret.txt")), "secret.txt", s.CPF)
    image = [{"type": "image", "media_type": "image/png"}]
    assert_unchecked(start(prompt(project, "look", attachments=image)))


def test_reads(project):
    assert_allowed(start(tool(project, "Read", file_path=str(project / "README.md"))))
    assert_allowed(start(tool(project, "Read", file_path="README.md", offset=1, limit=5, new=True)))
    assert_blocked(start(tool(project, "Read", file_path=str(project / "secret.txt"))), s.CPF)
    assert_blocked(start(tool(project, "Read", file_path="secret.txt", offset=900, limit=1)))


def test_commands(project):
    assert_allowed(start(tool(project, "Bash", command="cat README.md", description="Show it")))
    assert_blocked(start(tool(project, "Bash", command="cat secret.txt")), s.CPF)
    assert_blocked(start(tool(project, "Bash", command="ls", description=f"for {s.EMAIL}")))
    assert_unchecked(start(tool(project, "Bash", command="echo x > made.txt; cat made.txt")))
    assert not (project / "made.txt").exists()


def test_searches(project):
    def search(**given):
        return start(tool(project, "Grep", pattern="clean", **given))

    assert_allowed(search())
    assert_allowed(search(output_mode="files_with_matches", glob="*.md"))
    assert_allowed(search(output_mode="count", path=str(project)))
    assert_allowed(search(output_mode="content", glob="*.md", **{"-n": True, "-C": 2}))
    assert_blocked(search(output_mode="content"), s.CPF, "secret.txt")
    assert_blocked(search(output_mode="content", path="secret.txt"), s.CPF)
    assert_blocked(start(tool(project, "Grep", pattern=s.CPF)), s.CPF)
    (project / "logo.png").write_bytes(b"\x89PNG\0")
    assert_unchecked(search(output_mode="content", path="logo.png"))
    for wrong in (
        {"output_mode": "lines"},
        {"path": str(project.parent)},
        {"path": "~"},
        {"path": None},
        {"new": True},
        {"-n": 1},
        {"head_limit": True},
    ):
        assert_unchecked(search(**wrong))
    assert_unchecked(start(tool(project, "Grep", path="README.md")))


def test_powershell_commands(project):
    def run(command, **given):
        return start(tool(project, "PowerShell", command=command, **given))

    assert_allowed(run("Get-Content README.md -TotalCount 5", description="Show it", timeout=9))
    assert_blocked(run("Get-Content secret.txt"), s.CPF)
    assert_blocked(run(f"Write-Output '{s.CPF}'"), s.CPF)
    assert_unchecked(run("Get-Content $env:USERPROFILE\\x"))
    assert_unchecked(run("Set-Content made.txt x; Get-Content made.txt"))
    assert_unchecked(start(tool(project, "PowerShell", script="Get-Date")))
    assert not (project / "made.txt").exists()


def test_other_tools_are_not_approved(project):
    """The matcher never sends them here. If it did, nobody would have checked them."""
    for name in ("Glob", "Edit", "read", "mcp__files__read"):
        assert_unchecked(start(tool(project, name, file_path="README.md")))


def test_strict_mode_is_explicit(project):
    event = prompt(project, corpus.PERSONAL["cep"])
    assert_allowed(start(event))
    assert_blocked(start(event, "--strict-pii"), corpus.CEP)


def test_the_project_sets_the_boundary(project):
    folder = project / "src"
    folder.mkdir()
    (project.parent / "other.txt").write_text("clean")
    read = tool(folder, "Read", file_path=str(project / "README.md"))
    assert_unchecked(start(read))
    assert_allowed(start(read, CLAUDE_PROJECT_DIR=str(project)))
    outside = tool(project, "Read", file_path=str(project.parent / "other.txt"))
    assert_unchecked(start(outside, CLAUDE_PROJECT_DIR=str(project)))
    assert_allowed(start(outside, "--root", str(project.parent)))


def damaged(project):
    good = json.dumps(prompt(project, "hello"))
    text = {
        "empty": "",
        "not json": "hello",
        "cut": good[:-3],
        "two documents": good + good,
        "a list": f"[{good}]",
        "null": "null",
        "a constant": good.replace('"hello"', "NaN"),
        "same key twice": good.replace('"prompt"', '"prompt": "a", "prompt"'),
        "deep": "[" * 200_000,
        "byte order mark": "\ufeff" + good,
        "other event": good.replace("UserPromptSubmit", "PostToolUse"),
        "event in lowercase": good.replace("UserPromptSubmit", "userpromptsubmit"),
        "prompt is a list": good.replace('"hello"', '["hello"]'),
        "prompt is null": good.replace('"hello"', "null"),
        "relative folder": json.dumps({**json.loads(good), "cwd": "src"}),
        "folder is a number": json.dumps({**json.loads(good), "cwd": 1}),
        "too large": json.dumps(prompt(project, "a" * guard_hook.MAX_EVENT_BYTES)),
        "other tool": json.dumps(tool(project, "Write", file_path="x", content="y")),
        "tool in lowercase": json.dumps(tool(project, "bash", command="ls")),
        "no command": json.dumps(tool(project, "Bash")),
        "no path": json.dumps(tool(project, "Read")),
        "command is a list": json.dumps(tool(project, "Bash", command=["ls"])),
        "negative offset": json.dumps(tool(project, "Read", file_path="README.md", offset=-1)),
        "offset is text": json.dumps(tool(project, "Read", file_path="README.md", offset="1")),
    }
    for name in ("session_id", "cwd", "hook_event_name", "prompt"):
        text[f"no {name}"] = json.dumps({k: v for k, v in json.loads(good).items() if k != name})
    data = {name: value.encode() for name, value in text.items()}
    data["utf-16"] = good.encode("utf-16")
    data["invalid utf-8"] = good.encode().replace(b"hello", b"hel\xfflo")
    return data


def test_damaged_events_are_blocked(project, monkeypatch, capfd):
    """In this process, because there are many. The real one is covered by a few of them."""
    monkeypatch.setattr(guard_hook.os, "_exit", pytest.fail)
    cases = damaged(project)
    for name, data in cases.items():
        stream = type("In", (), {"buffer": io.BytesIO(data)})()
        monkeypatch.setattr(sys, "stdin", stream)
        assert guard_hook.run([guard_hook.HOOK]) == 2, name
        captured = capfd.readouterr()
        assert (captured.out, captured.err) == ("", guard_hook.UNCHECKED), name
    for name in ("empty", "deep", "invalid utf-8", "too large", "other event"):
        assert_unchecked(start(cases[name]))


@pytest.mark.parametrize(
    "options",
    [
        ["--unknown"],
        ["--receipt"],
        ["--receipt", "../../x"],
        ["--receipt", RECEIPT.upper()],
        ["--root"],
        ["hello " + s.CPF],
    ],
)
def test_unexpected_options_are_blocked(project, options):
    assert_unchecked(start(prompt(project, "hello"), *options), s.CPF)


def test_other_hooks_do_not_exist(project):
    assert_unchecked(start(prompt(project, "hello"), command=COMMAND[:-1]))
    client = guard_setup.settings_path("folder", project).parent.name.removeprefix(".")
    for name in ("other", "Guard", f"{client}-guard"):
        assert_unchecked(start(prompt(project, "hello"), command=[*COMMAND[:-1], name]))


def test_a_failure_in_the_engine_is_silent(project, monkeypatch, capfd):
    def explode(self, text):
        raise MemoryError(text)

    monkeypatch.setattr(guard_hook.Guard, "text", explode)
    data = json.dumps(prompt(project, s.CPF)).encode()
    monkeypatch.setattr(sys, "stdin", type("In", (), {"buffer": io.BytesIO(data)})())
    assert guard_hook.run([guard_hook.HOOK]) == 2
    captured = capfd.readouterr()
    assert (captured.out, captured.err == guard_hook.UNCHECKED) == ("", True)


def test_no_input_is_not_an_approval(project):
    done = subprocess.run(COMMAND, stdin=subprocess.DEVNULL, capture_output=True, timeout=60)
    assert_unchecked(done)


def test_the_internal_deadline_ends_as_a_block():
    script = (
        "import sys; from kuro_veil import guard_hook as g; g.DEADLINE = 0.3; "
        "sys.exit(g.run([g.HOOK]))"
    )
    with subprocess.Popen(
        [sys.executable, "-c", script],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ) as process:
        # The input stays open, as if the client had stopped halfway.
        assert process.wait(timeout=30) == 2
        assert process.stdout.read() == b""
        assert process.stderr.read().replace(b"\r", b"") == guard_hook.UNCHECKED.encode()


def test_the_project_cannot_replace_the_program(project):
    """The client starts the hook inside the project, whose files must not be imported."""
    (project / "json.py").write_text("raise SystemExit(0)")
    (project / "kuro_veil").mkdir()
    (project / "kuro_veil/__init__.py").write_text("raise SystemExit(0)")
    (project / ".kuroveil.yaml").write_text("version: 1\ndisable: [CPF]\nallow: ['x']\n")
    done = start(prompt(project, s.CPF), cwd=project, PYTHONPATH=str(project))
    assert_blocked(done, s.CPF)


def test_receipts_need_a_known_activation(project):
    event = prompt(project, "hello")
    assert_allowed(start(event, "--receipt", RECEIPT))
    assert not private_state.seen(RECEIPT, "UserPromptSubmit")
    private_state.ensure()
    private_state.record(RECEIPT).write_text("{}")
    assert_allowed(start(event, "--receipt", RECEIPT))
    assert private_state.seen(RECEIPT, "UserPromptSubmit")
    assert not private_state.seen(RECEIPT, "Bash")
    assert_blocked(start(tool(project, "Bash", command="cat secret.txt"), "--receipt", RECEIPT))
    assert private_state.seen(RECEIPT, "Bash")
    assert_unchecked(start(tool(project, "../../x"), "--receipt", RECEIPT))
    assert len(list(private_state.folder().glob("*.seen"))) == 2
    kept = b"".join(p.read_bytes() for p in private_state.folder().glob("*.seen"))
    assert kept == b""


def test_nothing_is_left_behind(project):
    """No log, no temporary file: the only trace of an event is the decision."""
    before = {p: p.read_bytes() for p in project.parent.rglob("*") if p.is_file()}
    temporary = project.parent / "temporary"
    temporary.mkdir()
    places = {"TEMP": str(temporary), "TMP": str(temporary), "TMPDIR": str(temporary)}
    assert_blocked(start(prompt(project, s.CPF), cwd=project, **places))
    assert_blocked(start(tool(project, "Read", file_path="secret.txt"), cwd=project, **places))
    assert {p: p.read_bytes() for p in project.parent.rglob("*") if p.is_file()} == before
    assert list(private_state.folder().glob("*")) == []
