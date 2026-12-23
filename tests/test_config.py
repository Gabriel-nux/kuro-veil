import builtins
import time

import pytest
import samples as s

from kuro_veil.config import MAX_STEPS, compile_rule, parse_config
from kuro_veil.errors import KuroVeilError
from kuro_veil.sanitizer import Sanitizer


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


def test_missing_yaml_library_fails_closed(monkeypatch):
    real_import = builtins.__import__

    def blocked(name, *args, **kwargs):
        if name == "yaml":
            raise ImportError
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", blocked)
    with pytest.raises(KuroVeilError, match="needs PyYAML"):
        parse_config("version: 1")
