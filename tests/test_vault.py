import json
import os
import shutil

import pytest
import samples as s

from kuro_veil import cli, clipboard, io_safety, private_state
from kuro_veil.errors import KuroVeilError
from kuro_veil.guard import Blocked, Guard
from kuro_veil.sanitizer import Sanitizer, load_mapping, restore


@pytest.fixture(autouse=True)
def folder(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    return tmp_path


def entries(name="work"):
    return load_mapping(private_state.vault(name).read_text("utf-8"))


def mask(folder, text, *options):
    (folder / "in.txt").write_text(text, "utf-8")
    assert cli.main(["in.txt", "-o", "out.txt", "--vault", "work", *options]) == 0
    return (folder / "out.txt").read_text("utf-8")


def test_a_task_of_several_texts_shares_one_map(folder, capfdbinary):
    assert mask(folder, f"{s.CPF} {s.EMAIL}") == "[CPF_1] [EMAIL_1]"
    assert mask(folder, f"{s.EMAIL} {s.CNPJ} [CPF_1]") == "[EMAIL_1] [CNPJ_1] [CPF_1]"
    assert mask(folder, f"bob@example.org {s.EMAIL}") == "[EMAIL_2] [EMAIL_1]"
    assert entries() == {
        "[CPF_1]": s.CPF,
        "[EMAIL_1]": s.EMAIL,
        "[CNPJ_1]": s.CNPJ,
        "[EMAIL_2]": "bob@example.org",
    }
    (folder / "answer.txt").write_text("[EMAIL_2] wrote to [EMAIL_1] about [CPF_1] and [CPF_9]")
    assert cli.main(["restore", "--vault", "WORK", "answer.txt"]) == 0
    expected = f"bob@example.org wrote to {s.EMAIL} about {s.CPF} and [CPF_9]"
    captured = capfdbinary.readouterr()
    assert captured.out.decode() == expected
    assert s.CPF.encode() not in captured.err


def test_the_receiver_only_gets_the_clean_copy(folder):
    """The whole way of a text: blocked, masked here, sent, answered, and restored here."""
    guard = Guard(folder, [folder], private=private_state.folder())
    raw = f"customer {s.CPF}, {s.EMAIL}, password={s.VENDOR_KEY}"
    received = []

    def send(text):
        guard.prompt(text)
        received.append(text)

    with pytest.raises(Blocked):
        send(raw)
    send(mask(folder, raw))
    for value in (s.CPF, s.EMAIL, s.VENDOR_KEY):
        assert not any(value in text for text in received)
    answer = f"done: {received[0]}"
    assert restore(answer, entries())[0] == f"done: {raw}"

    # The map itself is out of reach for the tools, and so is a copy of it.
    for name in (str(private_state.vault("work")), "copy.txt"):
        (folder / "copy.txt").write_bytes(private_state.vault("work").read_bytes())
        with pytest.raises(Blocked):
            guard.file(name)
        with pytest.raises(Blocked):
            guard.command(f"cat '{name}'".replace("\\", "/"))
    assert [p.name for p in folder.iterdir() if p.name.endswith(".map.json")] == []


def test_two_tasks_share_nothing(folder, capfdbinary):
    other = "111.444.777-35"
    clean = {}
    for name, value in (("one", s.CPF), ("two", other)):
        (folder / "in.txt").write_text(f"cpf {value}")
        assert cli.main(["in.txt", "--vault", name]) == 0
        clean[name] = capfdbinary.readouterr().out.decode()
    # Both count from one, so a placeholder does not tell which task it came from.
    assert clean["one"] == clean["two"] == "cpf [CPF_1]"
    assert (entries("one"), entries("two")) == ({"[CPF_1]": s.CPF}, {"[CPF_1]": other})
    (folder / "answer.txt").write_text(f"{clean['one']} and [EMAIL_1]")
    for name, value in (("one", s.CPF), ("two", other)):
        assert cli.main(["restore", "--vault", name, "answer.txt"]) == 0
        assert capfdbinary.readouterr().out.decode() == f"cpf {value} and [EMAIL_1]"
    # What one task keeps cannot be reached through the other, nor by a tool of a session.
    saved = private_state.vault("two").read_bytes()
    (folder / "in.txt").write_text(s.EMAIL)
    assert cli.main(["in.txt", "--vault", "one", "-q"]) == 0
    assert cli.main(["vault", "--delete", "one", "-q"]) == 0
    assert cli.main(["restore", "--vault", "one", "answer.txt"]) == 2
    assert private_state.vault("two").read_bytes() == saved
    guard = Guard(folder, [folder], private=private_state.folder())
    for check, value in (
        (guard.file, str(private_state.vault("two"))),
        (guard.powershell, f"Get-Content '{private_state.vault('two')}'"),
        (guard.powershell, "kuro-veil restore --vault two answer.txt"),
        (guard.command, "kuro-veil restore --vault two answer.txt"),
    ):
        with pytest.raises(Blocked):
            check(value)
    with pytest.raises(Blocked):
        guard.search(str(private_state.folder()), None, True)


def test_an_interruption_keeps_what_the_vault_had(folder, monkeypatch):
    mask(folder, s.CPF)
    (folder / "in.txt").write_text(s.EMAIL)
    real = io_safety.write_atomic

    def interrupt_at(ending):
        def write(path, *rest, **options):
            if str(path).endswith(ending):
                raise KeyboardInterrupt
            real(path, *rest, **options)

        return write

    for ending in (".map.json", "out.txt"):
        (folder / "out.txt").unlink(missing_ok=True)
        monkeypatch.setattr(io_safety, "write_atomic", interrupt_at(ending))
        assert cli.main(["in.txt", "-o", "out.txt", "--vault", "work"]) == 130
        assert entries()["[CPF_1]"] == s.CPF
        assert not (folder / "out.txt").exists()


def test_failures_keep_the_vault_and_send_nothing(folder, monkeypatch, capsys):
    mask(folder, s.CPF)
    saved = private_state.vault("work").read_bytes()
    (folder / "out.txt").unlink()
    (folder / "in.txt").write_text(s.EMAIL)
    real = io_safety.write_atomic

    def fail_on(ending):
        def write(path, *rest, **options):
            if str(path).endswith(ending):
                raise KuroVeilError("cannot write the file: disk full")
            real(path, *rest, **options)

        return write

    for ending in (".map.json", "out.txt"):
        monkeypatch.setattr(io_safety, "write_atomic", fail_on(ending))
        assert cli.main(["in.txt", "-o", "out.txt", "--vault", "work"]) == 2
        assert private_state.vault("work").read_bytes() == saved
        assert not (folder / "out.txt").exists()
    assert s.EMAIL not in capsys.readouterr().err


def test_a_vault_changed_meanwhile_is_left_alone(folder, monkeypatch):
    mask(folder, s.CPF)
    real = cli.mask

    def meanwhile(options, sanitizer):
        results = real(options, sanitizer)
        private_state.vault("work").write_text('{"version": 1, "entries": {"[X_1]": "y"}}')
        return results

    monkeypatch.setattr(cli, "mask", meanwhile)
    (folder / "in.txt").write_text(s.EMAIL)
    assert cli.main(["in.txt", "--vault", "work"]) == 2
    assert entries() == {"[X_1]": "y"}


@pytest.mark.parametrize("name", ["", "../x", "a/b", "a b", "con:", ".x", "x" * 41, "\u00e9"])
def test_names_cannot_leave_the_folder(folder, name):
    (folder / "in.txt").write_text(s.CPF)
    assert cli.main(["in.txt", f"--vault={name}"]) == 2
    assert cli.main(["restore", f"--vault={name}", "in.txt"]) == 2
    assert cli.main(["vault", f"--delete={name}"]) == 2
    assert not private_state.vaults()


@pytest.mark.parametrize(
    "options", [["--map", "m.map.json"], ["--force"], ["--check"], ["--check", "--stats"]]
)
def test_unclear_combinations_are_refused(folder, options):
    (folder / "in.txt").write_text(s.CPF)
    assert cli.main(["in.txt", "--vault", "work", *options]) == 2
    assert not private_state.vaults() and not (folder / "m.map.json").exists()


def test_a_damaged_vault_is_not_replaced(folder):
    private_state.ensure()
    private_state.vault("work").write_text("{")
    (folder / "in.txt").write_text(s.CPF)
    assert cli.main(["in.txt", "--vault", "work"]) == 2
    assert private_state.vault("work").read_text() == "{"


def test_restore_needs_a_vault_or_a_map(folder, capsys):
    (folder / "in.txt").write_text("[CPF_1]")
    assert cli.main(["restore", "in.txt"]) == 2
    assert cli.main(["restore", "--vault", "none", "in.txt"]) == 2
    assert cli.main(["restore", "--vault", "a", "--map", "b", "in.txt"]) == 2
    assert "no vault" in capsys.readouterr().err


def test_list_and_delete(folder, capsys):
    mask(folder, s.CPF)
    capsys.readouterr()
    assert cli.main(["vault"]) == 0
    assert capsys.readouterr().out == "work\n"
    assert cli.main(["vault", "--delete", "work"]) == 0
    assert cli.main(["vault", "--delete", "work"]) == 2
    assert not private_state.vaults()


def test_deleting_also_removes_what_a_killed_run_left(folder):
    mask(folder, s.CPF)
    left = private_state.folder() / ".work.vault.map.json.0123456789abcdef.tmp"
    other = private_state.folder() / ".work2.vault.map.json.0123456789abcdef.tmp"
    for path in (left, other):
        path.write_text(s.CPF)
    assert cli.main(["vault", "--delete", "Work", "-q"]) == 0
    assert list(private_state.folder().iterdir()) == [other]


def test_the_clipboard_never_holds_the_map(folder, monkeypatch):
    held = [f"cpf {s.CPF}"]
    monkeypatch.setattr(clipboard, "read", lambda: held[-1])
    monkeypatch.setattr(clipboard, "write", held.append)
    assert cli.main(["--clip", "--vault", "work"]) == 0
    assert held[1:] == ["cpf [CPF_1]"]
    assert entries() == {"[CPF_1]": s.CPF}


def test_only_this_user_can_read_it(folder):
    mask(folder, s.CPF)
    path = private_state.vault("work")
    if os.name == "posix":
        assert path.stat().st_mode & 0o777 == 0o600
        assert path.parent.stat().st_mode & 0o777 == 0o700
    else:
        from kuro_veil import processes

        _, output, _ = processes.run([shutil.which("icacls"), str(path)], capture=True)
        # One entry, for the user alone, and none inherited.
        assert output.count(b"(F)") == 1 and b"(I)" not in output


def test_resumed_placeholders_keep_their_meaning():
    engine = Sanitizer()
    engine.resume({"[CPF_3]": s.CPF, "[EMAIL_12]": s.EMAIL})
    masked, _ = engine.sanitize(f"[CPF_3] {s.CPF} {s.EMAIL} new@example.org")
    assert masked == "[CPF_3] [CPF_3] [EMAIL_12] [EMAIL_13]"
    assert json.dumps(engine.mapping).count("CPF") == 1
    fresh = Sanitizer()
    fresh.sanitize(s.CPF)
    with pytest.raises(KuroVeilError):
        fresh.sanitize("[CPF_1]")
