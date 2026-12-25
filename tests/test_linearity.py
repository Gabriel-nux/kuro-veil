import os
import time

import pytest

from kuro_veil.detectors import BUILTIN
from kuro_veil.sanitizer import Sanitizer
from kuro_veil.strict_pii import STRICT
from kuro_veil.validators import IBAN_LENGTHS

SIZE = 50_000
BUDGET_MS = float(os.environ.get("KURO_VEIL_LATENCY_BUDGET_MS", "50"))
# All the detectors together: a 95th percentile of 40 ms on a developer machine. The fastest run,
# which is what the tests compare, leaves out what other programs add.
ENGINE_BUDGET_MS = 0.8 * BUDGET_MS
ADVERSARIAL = {
    "digits": "1" * SIZE,
    "spaced digits": "1 " * (SIZE // 2),
    "card groups": "4111 " * (SIZE // 5),
    "word": "a" * SIZE,
    "dotted": "a." * (SIZE // 2),
    "at signs": "a@" * (SIZE // 2),
    "mail domains": "a@" + "a." * (SIZE // 2),
    "jwt heads": "eyJ" * (SIZE // 3),
    "jwt parts": "eyJaaaaaaaa." * (SIZE // 12),
    "fine grained": "github_pat_" * (SIZE // 11),
    "dashes": "-" * SIZE,
    "pem heads": ("-----BEGIN " + "PRIVATE KEY-----") * (SIZE // 27),
    "pem body": ("-----BEGIN " + "PRIVATE KEY-----") + "\n" * SIZE,
    "colons": "a:" * (SIZE // 2),
    "hex colons": ":" * SIZE,
    "assignments": "password=" * (SIZE // 9),
    "open quotes": 'password="' * (SIZE // 10),
    "escaped quotes": 'password="' + '\\"' * (SIZE // 2),
    "spaces": "password" + " " * SIZE,
    "elements": "<password " * (SIZE // 10),
    "closed elements": "<password>a" * (SIZE // 11),
    "schemes": "http://a:" * (SIZE // 9),
    "databases": "redis://" * (SIZE // 8),
    "bearer": "bearer " * (SIZE // 7),
    "authorization": "authorization:" * (SIZE // 14),
    "octets": "1.1.1." * (SIZE // 6),
    "flags": "--password " * (SIZE // 11),
    "backslashes": "\\" * SIZE,
    "apostrophes": "a'" * (SIZE // 2),
    "encoded at signs": "a%40" * (SIZE // 4),
    "key prefixes": "sk-ant-_" * (SIZE // 8),
    "lists": "password=[" * (SIZE // 10),
    "block scalars": "password: |\n" * (SIZE // 12),
    "deep block": "password: |\n" + " a\n" * (SIZE // 3),
    "named values": "name=password " * (SIZE // 14),
    "user flags": "-u a:" * (SIZE // 5),
    "secret elements": "<secret>" * (SIZE // 8),
    "named fields": "name=token,value=abc," * (SIZE // 21),
    "open cdata": "<secret><![CDATA[" * (SIZE // 17),
    "open lists": "password=['\n" * (SIZE // 12),
    "open objects": "password=[ " * (SIZE // 11),
    "multiline lists": "password=[\n" * (SIZE // 11),
    "escaped quote run": 'password=["' + '\\"' * (SIZE // 2),
    "nested lists": "password=[ " * (SIZE // 14) + "]x " * (SIZE // 14 + 9),
    "nested multiline lists": "password=[\n" * (SIZE // 14) + "]x\n" * (SIZE // 14 + 9),
    "short addresses": " 1::" * (SIZE // 4),
    "clock fragments": "1:'" * (SIZE // 3 + 1),
    "empty yaml keys": "password:\n" * (SIZE // 10),
    "distinct elements": "".join(f"<secret{i}>" for i in range(SIZE // 11)),
    "one late closing": "<secret>" * (SIZE // 8 - 1) + "a" * 8 + "</x>",
    "open cdata elements": "<secret><![CDATA[</secret>" * (SIZE // 26),
    "late cdata": "<secret>" * (SIZE // 8) + "<![CDATA[</secret>",
    "compact lists": '{"pwd":[1]}' * (SIZE // 11),
    "compact strings": '{"pwd":"a"}' * (SIZE // 11),
    "closed headers": "authorization: basic a " * (SIZE // 23),
    "backslash strings": "password='\\' " * (SIZE // 13),
    "quoted keys": '"password"' + " " * SIZE,
    "sql strings": "password '" * (SIZE // 10),
    "user strings": '-u "a:' * (SIZE // 6),
    "doubled quotes": "password '" + "''" * (SIZE // 2),
    "blanks after a list": "password=[a]" + " " * SIZE + "x",
    "comma first lists": "password=[a\n," * (SIZE // 13),
    "named blocks": "name=token\nvalue: |\n a\n" * (SIZE // 23),
    "named containers": "name=token,value=[" * (SIZE // 18),
    "quoted user flags": "-u a:'b" * (SIZE // 7),
    "escaped slashes": "bearer " + "\\/" * (SIZE // 2),
    "switched off": "authorization=none " * (SIZE // 19),
    "glued jwt heads": "\u00e9eyJhbGc" * (SIZE // 8),
    "glued user flags": "-u=" * (SIZE // 3 + 1),
    "glued long user flags": "--user=" * (SIZE // 7),
    "user flags to a colon": "-u=" * (SIZE // 3) + ":a",
    "empty values": "\nPWD=" * (SIZE // 5),
    "empty connection strings": "::;PWD=" * (SIZE // 7),
    "unindented values": "=4-\nPWD" * (SIZE // 7 + 1),
    "empty blocks": "PWD=>-\n" * (SIZE // 7 + 1),
    "encoded assignments": "password%3D" * (SIZE // 11),
    "encoded keys": "key%3dkey%3d" * (SIZE // 12),
    "scopes": "::rg" * (SIZE // 4),
    "glued addresses": "1::\u0660" * (SIZE // 4),
    "escaped digits": "%201" * (SIZE // 4),
    "digits after unicode escapes": "\\u00261" * (SIZE // 7 + 1),
    "keys after escapes": "%3Dapi_key" * (SIZE // 10),
    "flags after escapes": "\\n--token " * (SIZE // 10),
    "numbers after escapes": "%204111 1111" * (SIZE // 12 + 1),
    "glued mail addresses": "a@b.cc-" * (SIZE // 7 + 1),
    "encoded glued mail addresses": "a%40b.cc%2C" * (SIZE // 11 + 1),
    "joints between mail addresses": ("a@b.cc" + "%2C-" * (SIZE // 16)) * 4,
    "digits across blanks": "09\xa030" * (SIZE // 5),
    "iban heads": "DE89" * (SIZE // 4),
    "spaced iban heads": "GT12 " * (SIZE // 5),
    "failed ibans": "GT29TRAJ01020000001210029690 " * (SIZE // 29),
    "distinct ibans": "".join(f"QA58 DOHB {i:04} " for i in range(SIZE // 15)),
    "ibans of every kind": " ".join(
        f"{country}{index % 90 + 10}{'A1' * 15}"
        for index, country in enumerate([*IBAN_LENGTHS] * (SIZE // (35 * len(IBAN_LENGTHS)) + 1))
    ),
}
STRICT_ADVERSARIAL = {
    "pix fields": "pix chave " * (SIZE // 10),
    "pix gaps": 'pix: "' * (SIZE // 6),
    "pix halves": "pix 3f2b8c1e-9d4a-4c7b-" * (SIZE // 23),
    "phone fields": "telefone: 1 " * (SIZE // 12),
    "phone digits": "tel " + "1 " * (SIZE // 2),
    "plus signs": "+1" * (SIZE // 2),
    "plus digits": "+1 1 1 1 1 1 1 1 1 " * (SIZE // 19),
    "area codes": "(11) 9" * (SIZE // 6),
    "mobiles": "11 91234-567 " * (SIZE // 13),
    "rg fields": "RG: 12.345." * (SIZE // 11),
    "cnh fields": "cnh 1234567890 " * (SIZE // 15),
    "cep fields": "cep: 01310-" * (SIZE // 11),
    "streets": "Rua " * (SIZE // 4),
    "street words": "Rua a b c d e f " * (SIZE // 16),
    "street units": "Rua A 1, apto 1, bloco 2" * (SIZE // 24),
    "addresses": "logradouro: " * (SIZE // 12),
    "one address": "logradouro: " + "a" * SIZE,
    "name fields": "nome completo: " * (SIZE // 15),
    "name words": "titular: " + "Aa " * (SIZE // 3),
    "names": "titular Ana de " * (SIZE // 15),
    "ssn fields": "ssn: 219-09-" * (SIZE // 12),
    "ssn gaps": "social security number is: " * (SIZE // 27),
    "nino fields": "nino: AB 12 34 " * (SIZE // 15),
    "nino gaps": "national insurance no. " * (SIZE // 23),
    "fields after escapes": "\\nssn%3D" * (SIZE // 8),
    "escaped gaps": "cep%20%20" * (SIZE // 9 + 1),
    "one escaped gap": "nino" + "%20" * (SIZE // 3),
    "escaped quotes of fields": 'titular\\":\\"' * (SIZE // 12 + 1),
    "hyphenated name": "titular: " + "A-" * (SIZE // 2),
}

# Most detectors give up at once when their hint is missing. With all of the hints, none does.
HINTS = (
    "' @ %40 %3D :// eyJ AKIA ASIA ghp_ github_pat_ ghs_ sk- sk_live_ AIza xox glpat- npm_ pypi- "
    "hf_ SG. -u --user key value name=x password authorization bearer identified by </ ::: 1.1.1.1 "
    "12345678901234 1234 5678 /0001-81 +1 (11) 91234-5678 pix tel rg cnh cep rua endere nome "
    "iban DE89 ssn nino national insurance \u00e9\n"
)


@pytest.mark.parametrize("name", ADVERSARIAL)
def test_builtin_patterns_stay_linear(name):
    text = ADVERSARIAL[name]
    assert len(text) >= SIZE * 0.99
    for index, detector in enumerate(BUILTIN):
        # Other programs can only slow a run down, so the fastest one is the closest to the cost.
        best = BUDGET_MS
        for _ in range(10):
            best = 1000 * _elapsed(detector, text)
            if best < BUDGET_MS:
                break
        assert best < BUDGET_MS, f"{detector.label} #{index} took {best:.1f} ms"


@pytest.mark.parametrize("name", ADVERSARIAL)
def test_time_grows_with_size_not_its_square(name):
    # Four times the input should cost about 4x. Quadratic code would cost 16x on any machine.
    small, large = ADVERSARIAL[name], ADVERSARIAL[name] * 4
    for index, detector in enumerate(BUILTIN):
        before = after = float("inf")
        for _ in range(8):
            after = min(after, _elapsed(detector, large))
            if after <= 0.010:  # below this, timer noise dominates
                break
            before = min(before, *(_elapsed(detector, small) for _ in range(3)))
            if after < before * 9:
                break
        else:
            pytest.fail(f"{detector.label} #{index}: {before:.3f}s -> {after:.3f}s")


@pytest.mark.parametrize("name", [*ADVERSARIAL, *STRICT_ADVERSARIAL])
def test_strict_patterns_stay_linear(name):
    text = {**ADVERSARIAL, **STRICT_ADVERSARIAL}[name]
    assert len(text) >= SIZE * 0.97
    for index, detector in enumerate(STRICT):
        assert _best(detector.find, text, BUDGET_MS) < BUDGET_MS, f"{detector.label} #{index}"
        after = _best(detector.find, text * 4, 10)
        if after > 10:
            assert after < 9 * _best(detector.find, text, 0), f"{detector.label} #{index}"


@pytest.mark.parametrize("hints", ["", HINTS], ids=["plain", "hinted"])
@pytest.mark.parametrize("mode", ["default", "strict"])
@pytest.mark.parametrize("name", [*ADVERSARIAL, *STRICT_ADVERSARIAL])
def test_whole_engine_stays_within_its_budget(mode, name, hints):
    engine = Sanitizer(BUILTIN if mode == "default" else (*BUILTIN, *STRICT))
    text = (hints + {**ADVERSARIAL, **STRICT_ADVERSARIAL}[name])[:SIZE]
    best = _best(engine.scan, text, ENGINE_BUDGET_MS)
    assert best < ENGINE_BUDGET_MS, f"{best:.1f} ms"


def _best(find, text, enough):
    """The fastest of ten runs in ms, or the first one under what is enough."""
    best = float("inf")
    for _ in range(10):
        start = time.perf_counter()
        for _ in find(text):
            pass
        best = min(best, 1000 * (time.perf_counter() - start))
        if best < enough:
            break
    return best


def _elapsed(detector, text):
    start = time.perf_counter()
    for _ in detector.find(text):
        pass
    return time.perf_counter() - start
