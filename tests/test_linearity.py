import os
import time

import pytest

from kuro_veil.detectors import BUILTIN

SIZE = 50_000
BUDGET_MS = float(os.environ.get("KURO_VEIL_LATENCY_BUDGET_MS", "50"))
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
}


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


def _elapsed(detector, text):
    start = time.perf_counter()
    for _ in detector.find(text):
        pass
    return time.perf_counter() - start
