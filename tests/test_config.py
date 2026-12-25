import builtins
import os
import random
import time

import pytest
import samples as s
from test_io_safety import link_directory

from kuro_veil import cli
from kuro_veil.config import (
    CONFIG_NAME,
    MAX_STEPS,
    Config,
    Settings,
    compile_rule,
    dump_config,
    parse_config,
    save_config,
)
from kuro_veil.detectors import BUILTIN, LABELS
from kuro_veil.errors import KuroVeilError
from kuro_veil.sanitizer import Sanitizer
from kuro_veil.strict_pii import STRICT


def test_custom_rule_allow_and_disable():
    config = parse_config(
        "version: 1\n"
        "disable: [IP]\n"
        "allow: [noreply@example.com]\n"
        "rules:\n"
        "  - name: TICKET\n"
        "    pattern: 'acme-[0-9]{4,8}'\n"
        "    ignore_case: true\n"
    )
    sanitizer = Sanitizer(config.detectors, config.allow)
    text = f"ACME-12345 from 10.0.0.7 noreply@example.com {s.EMAIL}"
    assert sanitizer.sanitize(text)[0] == "[TICKET_1] from 10.0.0.7 noreply@example.com [EMAIL_1]"
    assert config.disabled == ("IP",)


def test_empty_config_keeps_the_defaults():
    assert parse_config("").detectors == parse_config("version: 1").detectors


@pytest.mark.parametrize(
    "document",
    [
        "!!python/object/apply:os.system ['echo pwned']",
        "rules: !!python/object/new:type [x, [], {}]",
        "allow: [!!python/name:os.system ]",
        "a: [1",
        "- list",
        "unknown: 1",
        "version: 2",
        "disable: [NOPE]",
        "disable: IP",
        "strict_pii: 1",
        "strict_pii: 'yes'",
        "animation: null",
        "allow: ['']",
        "rules: {}",
        "rules: [{name: TICKET}]",
        "rules: [{name: ticket, pattern: abc}]",
        "rules: [{name: EMAIL, pattern: abc}]",
        "rules: [{name: TICKET_1, pattern: abc}]",
        "rules: [{name: TICKET, pattern: 7}]",
        "rules: [{name: TICKET, pattern: abc, extra: 1}]",
        "rules: [{name: TICKET, pattern: '('}]",
        "rules: [" + "{name: TICKET, pattern: abc}," * 51 + "]",
    ],
)
def test_hostile_or_invalid_config_is_rejected(document, capsys):
    with pytest.raises(KuroVeilError):
        parse_config(document)
    assert "pwned" not in "".join(capsys.readouterr())


@pytest.mark.parametrize(
    "pattern",
    [
        "(a+)+b",
        "a*b",
        "a{3,}",
        "(a{1,50}){1,50}b",
        "a{0,64}a{0,64}b",
        "(a|a){1,40}b",
        r"(a)\1",
        "a{0,3}",
        "(?:){30000}a",
        "",
        "x" * 501,
    ],
)
def test_dangerous_patterns_are_rejected(pattern):
    with pytest.raises(KuroVeilError):
        compile_rule(pattern)


def test_costliest_accepted_pattern_is_bounded():
    pattern = compile_rule("a{1,30}a{1,30}b")
    text = "a" * 50_000
    start = time.perf_counter()
    assert pattern.search(text) is None
    assert MAX_STEPS == 2_000
    assert time.perf_counter() - start < 5


def test_yaml_errors_do_not_quote_the_document():
    with pytest.raises(KuroVeilError) as caught:
        parse_config("allow: [hunter2-secret\nrules: {")
    assert "hunter2" not in str(caught.value)
    assert caught.value.__cause__ is None


@pytest.fixture
def without_yaml(monkeypatch):
    real_import = builtins.__import__

    def blocked(name, *args, **kwargs):
        if name == "yaml":
            raise ImportError
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", blocked)


FULL = (
    "strict_pii: true\nanimation: false\ndisable: [IP, CPF]\n"
    "allow: ['a: \"b\" # c', \"\\x1b\\u2028\\U0001F408 \\\\x41 \\ttab\", '- name: x', caf\u00e9]\n"
    "rules:\n  - {name: TICKET, pattern: 'T-\\d{4}\"''[:#]{1,2}', ignore_case: true}\n"
    "  - {name: BADGE, pattern: 'B-[0-9]{4}'}\n"
)


def test_strict_mode_and_animation_are_settings():
    config = parse_config("strict_pii: true\nanimation: false\ndisable: [IP]")
    assert config.settings == Settings(("IP",), True, False)
    assert config.detectors == (*(d for d in BUILTIN if d.label != "IP"), *STRICT)
    assert parse_config("").settings == Settings() == Config().settings


def test_strict_mode_of_the_file_reaches_the_command_line(tmp_path, monkeypatch, capfdbinary):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "a.txt").write_text("titular: Ana Souza")
    assert cli.main(["a.txt", "-q"]) == 0
    save_config(Config().adjusted(Settings(strict_pii=True)), tmp_path)
    for arguments in ([], ["--strict-pii"]):
        assert cli.main(["a.txt", "-q", *arguments]) == 0
    assert cli.main(["a.txt", "-q", "--no-config"]) == 0
    plain, masked = b"titular: Ana Souza", b"titular: [NAME_1]"
    assert capfdbinary.readouterr().out == plain + masked + masked + plain


def test_what_is_saved_reads_back_the_same():
    config = parse_config(FULL)
    text = dump_config(config)
    again = parse_config(text)
    assert text.isascii() and dump_config(again) == text
    assert (again.settings, again.allow, again.rules) == (
        Settings(("CPF", "IP"), True, False),
        config.allow,
        config.rules,
    )
    assert "\x1b\u2028\U0001f408 \\x41 \ttab" in again.allow


def test_a_saved_file_needs_no_yaml_library(without_yaml):
    config = Config(allow=('a: "b" # c', "\x1b\U0001f408 \\x41", "- name: x")).adjusted(
        Settings(("IP",), True, False)
    )
    for end in ("\n", "\r\n"):
        again = parse_config(dump_config(config).replace("\n", end))
        assert (again.settings, again.allow) == (config.settings, config.allow)
        assert again.detectors == config.detectors


def test_both_readers_agree_on_random_settings(monkeypatch):
    from kuro_veil import config as module

    rng = random.Random(5)
    letters = "aZ09 \"'\\#:-,[]{}&*!|>%@`\t\n\r\x00\x7f\x85\u00e9\u2028\ufeff\U0001f408"
    names = ("BADGE", "T", "A_B")
    for _ in range(300):
        words = ("".join(rng.choices(letters, k=rng.randint(1, 12))) for _ in range(3))
        rules = [
            {
                "name": name,
                "pattern": rng.choice(("x{1,3}", '"\\\\\\d', ": #'")),
                "ignore_case": case,
            }
            for name in rng.sample(names, rng.randint(0, 3))
            for case in [rng.random() < 0.5]
        ]
        data = {"allow": list(words)[: rng.randint(0, 3)], "rules": rules}
        data |= {"strict_pii": rng.random() < 0.5, "animation": rng.random() < 0.5}
        data["disable"] = rng.sample(LABELS, rng.randint(0, 4))
        text = dump_config(module._config(data))
        by_yaml, by_hand = parse_config(text), module._parse_saved(text)
        assert by_yaml.rules == by_hand.rules and by_yaml.settings == by_hand.settings
        assert by_yaml.allow == by_hand.allow == tuple(data["allow"])
        assert dump_config(by_hand) == text


@pytest.mark.parametrize(
    "document",
    ["version: 1", "", FULL, "version: 1\nunknown: 1\n", "allow:\n  - hunter2\n", "a\n    b: c\n"],
)
def test_missing_yaml_library_fails_closed(document, without_yaml):
    with pytest.raises(KuroVeilError, match="needs PyYAML") as caught:
        parse_config(document)
    assert "hunter2" not in str(caught.value)


def test_saving_replaces_the_file_in_one_step(tmp_path, monkeypatch):
    path = tmp_path / CONFIG_NAME
    save_config(Config(), tmp_path)
    assert path.read_text() == "version: 1\nstrict_pii: false\nanimation: true\ndisable: []\n"

    def fail(*args):
        raise OSError("no")

    before = path.read_bytes()
    monkeypatch.setattr(os, "replace", fail)
    with pytest.raises(KuroVeilError, match="cannot write"):
        save_config(Config().adjusted(Settings(strict_pii=True)), tmp_path)
    assert path.read_bytes() == before
    assert [entry.name for entry in tmp_path.iterdir()] == [CONFIG_NAME]


@pytest.mark.parametrize("inside", [True, False])
def test_a_link_is_never_written_through(tmp_path, inside):
    folder, outside = tmp_path / "work", tmp_path / "outside"
    folder.mkdir()
    outside.mkdir()
    target = (folder if inside else outside) / "real.yaml"
    target.write_text("version: 1\n")
    try:
        (folder / CONFIG_NAME).symlink_to(target)
    except OSError:  # Windows without the privilege for file links; a junction needs none
        link_directory(folder / CONFIG_NAME, folder if inside else outside)
    with pytest.raises(KuroVeilError, match=r"link|escapes"):
        save_config(Config(), folder)
    assert target.read_text() == "version: 1\n"
    assert (folder / CONFIG_NAME).exists()


def test_only_a_writable_regular_file_is_replaced(tmp_path):
    path = tmp_path / CONFIG_NAME
    path.mkdir()
    with pytest.raises(KuroVeilError, match="not a regular file"):
        save_config(Config(), tmp_path)
    path.rmdir()
    path.write_text("disable: [IP]\n")
    path.chmod(0o444)
    try:
        with pytest.raises(KuroVeilError, match="read-only"):
            save_config(Config(), tmp_path)
        assert path.read_text() == "disable: [IP]\n"
    finally:
        path.chmod(0o666)
    with pytest.raises(KuroVeilError, match="larger than"):
        save_config(Config(allow=("\u2028" * 20_000,)), tmp_path)
