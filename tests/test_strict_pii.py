import io
import json
import random
import sys

import corpus
import pytest
import samples as s
from conftest import ROOT

from kuro_veil import cli, tui, validators
from kuro_veil.config import parse_config
from kuro_veil.detectors import BUILTIN, LABELS
from kuro_veil.sanitizer import Sanitizer, restore
from kuro_veil.strict_pii import STRICT, STRICT_LABELS

MODES = {"default": BUILTIN, "strict": (*BUILTIN, *STRICT)}
GOLDEN = json.loads((ROOT / "tests/golden_default.json").read_text("utf-8"))


def clean(text, mode="strict"):
    return Sanitizer(MODES[mode]).sanitize(text)[0]


def test_default_outputs_are_the_ones_frozen_before_the_strict_mode():
    texts = dict(corpus.reference())
    assert texts.keys() == GOLDEN.keys()
    for name, text in texts.items():
        assert clean(text, "default") == (text if GOLDEN[name] is None else GOLDEN[name]), name


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("name", [name for name, _ in corpus.technical()])
def test_technical_text_has_no_false_positives(mode, name):
    lines = dict(corpus.technical())[name]
    assert len(lines) == corpus.PER_CATEGORY
    assert [line for line in lines if clean(line, mode) != line] == []


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("name", corpus.SECRETS)
def test_secrets_keep_their_label_in_both_modes(mode, name):
    text, value, label = corpus.SECRETS[name]
    assert clean(text, mode) == text.replace(value, f"[{label}_1]")


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("ligar (11) 91234-5678 hoje", "ligar [PHONE_1] hoje"),
        ("ligar (11) 3123-4567", "ligar [PHONE_1]"),
        ("ligar (011) 91234 5678", "ligar [PHONE_1]"),
        ("ligar 21 98765-4321.", "ligar [PHONE_1]."),
        ("+55 (11) 91234-5678", "[PHONE_1]"),
        ("+5511912345678", "[PHONE_1]"),
        ("tel:+1-415-555-2671", "tel:[PHONE_1]"),
        ("call +44 20 7946 0958 now", "call [PHONE_1] now"),
        ('{"telefone":"11912345678"}', '{"telefone":"[PHONE_1]"}'),
        ("celular n\u00ba 11 91234 5678", "celular n\u00ba [PHONE_1]"),
        (f"chave pix: {corpus.UUID4}", "chave pix: [PIX_KEY_1]"),
        (f"chave_pix={corpus.UUID4.upper()}", "chave_pix=[PIX_KEY_1]"),
        (f"Pix (chave aleat\u00f3ria): {corpus.UUID4}", "Pix (chave aleat\u00f3ria): [PIX_KEY_1]"),
        ("pix 11912345678", "pix [PIX_KEY_1]"),
        ("pix: +55 11 91234-5678", "pix: [PIX_KEY_1]"),
        (f"pix {s.CPF}", "pix [CPF_1]"),
        (f"pix {s.CNPJ}", "pix [CNPJ_1]"),
        (f"pix {s.EMAIL}", "pix [EMAIL_1]"),
        ("RG 12.345.678-9", "RG [RG_1]"),
        ("RG n\u00ba MG-12.345.678", "RG n\u00ba [RG_1]"),
        ('"rg": "12345678X"', '"rg": "12345678X"'),
        ('"rg": "12345678-X"', '"rg": "[RG_1]"'),
        ("Registro Geral: 1.234.567", "Registro Geral: [RG_1]"),
        ("CNH 12345678900", "CNH [CNH_1]"),
        ("habilita\u00e7\u00e3o: 12345678900", "habilita\u00e7\u00e3o: [CNH_1]"),
        ("CEP 01310-100", "CEP [CEP_1]"),
        ('{"cep":"01310100"}', '{"cep":"[CEP_1]"}'),
        ("Av. Paulista, 1578 - sala 4", "[ADDRESS_1]"),
        ("mora na rua das Flores, n\u00ba 10", "mora na [ADDRESS_1]"),
        ("Rua 15 de Novembro 200, bloco B", "[ADDRESS_1]"),
        ("R. das Flores, 10", "[ADDRESS_1]"),
        ("Endere\u00e7o: Pra\u00e7a Central, 5, Centro", "Endere\u00e7o: [ADDRESS_1]"),
        ("Nome completo: Fulana de Souza Teste", "Nome completo: [NAME_1]"),
        ("nome_completo='Jo\u00e3o D\u2019\u00c1vila Teste'", "nome_completo='[NAME_1]'"),
        ("Titular: FULANO DA SILVA CPF " + s.CPF, "Titular: [NAME_1] CPF [CPF_1]"),
        (
            "Titular: Ana Teste Gerente: Bia Teste Titular: Caio Teste",
            "Titular: [NAME_1] Gerente: Bia Teste Titular: [NAME_2]",
        ),
        ("Titular: Ana Teste: ativa", "Titular: [NAME_1]: ativa"),
        ("Titular da conta - Ana-Maria Teste", "Titular da conta - [NAME_1]"),
        ("Titular:\nFulana Teste\nBanco", "Titular:\n[NAME_1]\nBanco"),
        ("Cardholder: Jane Q Public", "Cardholder: [NAME_1]"),
    ],
)
def test_strict_entities(text, expected):
    assert clean(text) == expected
    engine = Sanitizer(MODES["strict"])
    masked, _ = engine.sanitize(text)
    assert restore(masked, engine.mapping)[0] == text


# Each one looks like personal data and is not, or lacks the context that would tell.
HARMLESS = [
    f"request {corpus.UUID4} done",
    f"pixel {corpus.UUID4}",
    f"pix_total=3 id={corpus.UUID4}",
    "pix 3f2b8c1e-9d4a-1c7b-8e21-5a6f7b8c9d0e",
    "call f(11) 91234-5678",
    "rows 11 91234 5678 kept",
    "ratio 11.91234-5678",
    "(10) 91234-5678",
    "(11) 11234-5678",
    "(11) 91234-56789",
    "phone_id: 11912345678",
    "telefone: 12345678901234567",
    "telefone: 11111111111",
    "+202612231430 INFO retry",
    "+1766500000000",
    "1.4.0+20261223143000",
    "+1 -1 @@ -10,7 +10,9 @@",
    "offset +0300",
    "rg 1234567 src/",
    "rg -n 12.345.678 .",
    "org 12.345.678-9",
    "version 12.345.678-9",
    "CNH 12345678901",
    "id 12345678900",
    "cnh_count=12345678900",
    "part 01310-100",
    "concept 01310-100",
    "cep_total: 01310100",
    "recep: 01310-100",
    "Rua sem numero",
    "a rua tem 3 faixas",
    "Largo espectro de 3 vias",
    "avenida paulista tem 3 faixas",
    "endereco: 0x7ffd1234abcd 8 bytes",
    "endereco: 10.0.0.x porta 80",
    "logradouro: varchar(120) not null",
    "titular = conta.titular",
    "titular: conta corrente ativa",
    "nome completo do usuario e obrigatorio",
    "Nome Completo Obrigatorio",
    "Fulana Teste abriu o chamado",
    "full_name: str",
    "Titular da Conta",
    "SELECT nome_completo, titular FROM Contas Ativas",
    "nome: Servidor Principal",
]


def test_there_are_enough_distinct_harmless_cases():
    assert len(HARMLESS) == len(set(HARMLESS)) >= 30


@pytest.mark.parametrize("text", HARMLESS)
def test_harmless_text_is_left_alone(text):
    assert not [span for span in Sanitizer(STRICT).scan(text)]


def test_overlaps_collapse_and_keep_the_offsets():
    # The labelled address covers the street and the phone. The e-mail ends on its own line.
    text = f"\u00e9 endere\u00e7o: Rua A, 10, tel (11) 91234-5678\n{s.EMAIL} fim"
    engine = Sanitizer(MODES["strict"])
    found = [(span.label, text[span.start : span.end]) for span in engine.scan(text)]
    assert found == [("ADDRESS", "Rua A, 10, tel (11) 91234-5678"), ("EMAIL", s.EMAIL)]
    masked, counts = engine.sanitize(text)
    assert masked == "\u00e9 endere\u00e7o: [ADDRESS_1]\n[EMAIL_1] fim"
    assert counts == {"ADDRESS": 1, "EMAIL": 1}
    assert restore(masked, engine.mapping)[0] == text


def test_equal_values_share_a_placeholder():
    text = "Titular: Ana Teste; nome completo: Ana Teste; tel (11) 91234-5678 ou (11) 91234-5678"
    masked = clean(text)
    assert masked == "Titular: [NAME_1]; nome completo: [NAME_1]; tel [PHONE_1] ou [PHONE_1]"
    assert clean(masked) == masked


def test_random_mixtures_are_reversible_and_never_weaker_than_the_default():
    rng = random.Random("mixtures")
    pool = [*(text for text, _, _ in corpus.SECRETS.values()), *corpus.PERSONAL.values(), *HARMLESS]
    for _ in range(600):
        text = rng.choice(("\n", " ", "; ", ",")).join(rng.sample(pool, 4))
        engine = Sanitizer(MODES["strict"])
        masked, _ = engine.sanitize(text)
        assert restore(masked, engine.mapping)[0] == text
        covered = [(span.start, span.end) for span in engine.scan(text)]
        for span in Sanitizer(BUILTIN).scan(text):
            assert any(start <= span.start and span.end <= end for start, end in covered)


@pytest.mark.parametrize(
    ("digits", "valid"),
    [
        ("12345678900", True),
        ("12345678901", False),
        ("11111111111", False),
        ("123", False),
        # The first digit overflows here, and the second one comes in two accepted forms.
        ("00000000301", False),
    ],
)
def test_cnh_check_digits(digits, valid):
    assert validators.is_cnh(digits) is valid


def test_most_random_numbers_are_not_a_cnh():
    rng = random.Random(5)
    hits = sum(validators.is_cnh(f"{rng.randrange(10**11):011}") for _ in range(20_000))
    assert 0 < hits < 20_000 * 0.02


@pytest.mark.parametrize(
    ("digits", "valid"),
    [
        ("11912345678", True),
        ("1131234567", True),
        ("5511912345678", True),
        ("011912345678", True),
        ("20912345678", False),
        ("11812345678", False),
        ("1191234567", False),
        ("11", False),
        ("", False),
    ],
)
def test_brazilian_phone_numbers(digits, valid):
    assert validators.is_br_phone(digits) is valid


def test_strict_is_off_by_default_everywhere(tmp_path, monkeypatch):
    assert cli.sanitize_options().strict_pii is False
    assert not set(STRICT_LABELS) & set(LABELS)
    engine = cli.new_sanitizer(cli.sanitize_options(), parse_config("version: 1"))
    assert engine.scan("\n".join(corpus.PERSONAL.values())) == []
    monkeypatch.chdir(tmp_path)
    console = tui.Console(io.StringIO(), None)
    job = console._mask(cli.sanitize_options(), "\n".join(corpus.PERSONAL.values()))
    assert not job.counts


def test_command_line_option(tmp_path, monkeypatch, capfdbinary):
    monkeypatch.chdir(tmp_path)
    source, saved = tmp_path / "in.txt", tmp_path / "m.map.json"
    source.write_text("CEP 01310-100, mail " + s.EMAIL)
    assert cli.main([str(source)]) == 0
    assert capfdbinary.readouterr().out == b"CEP 01310-100, mail [EMAIL_1]"
    assert cli.main([str(source), "--strict-pii", "--map", str(saved)]) == 0
    masked = capfdbinary.readouterr().out
    assert masked == b"CEP [CEP_1], mail [EMAIL_1]"
    source.write_bytes(masked)
    assert cli.main(["restore", "--map", str(saved), str(source)]) == 0
    assert capfdbinary.readouterr().out == b"CEP 01310-100, mail " + s.EMAIL.encode()

    source.write_text("CEP 01310-100")
    assert cli.main(["--check", str(source)]) == 0
    assert cli.main(["--check", "--strict-pii", str(source)]) == 1
    captured = capfdbinary.readouterr()
    assert captured.out == b"" and b"01310" not in captured.err and b"CEP" in captured.err


def test_custom_rule_may_share_a_strict_label():
    config = parse_config("rules: [{name: PHONE, pattern: 'ramal [0-9]{4}'}]")
    engine = cli.new_sanitizer(cli.sanitize_options(strict_pii=True), config)
    assert engine.sanitize("ramal 1234 (11) 91234-5678")[0] == "[PHONE_1] [PHONE_2]"


def test_failure_in_strict_mode_writes_nothing(tmp_path, monkeypatch, capfdbinary):
    def explode(text):
        raise RuntimeError(text)

    monkeypatch.setattr(cli, "STRICT", (type(STRICT[0])("PHONE", explode),))
    monkeypatch.chdir(tmp_path)
    (tmp_path / "in.txt").write_text("CEP 01310-100")
    assert cli.main(["in.txt", "--strict-pii"]) == 2
    captured = capfdbinary.readouterr()
    assert captured.out == b"" and b"01310" not in captured.err
    assert "kuro_veil.strict_pii" in sys.modules
