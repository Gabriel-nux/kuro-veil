import random

import pytest
import samples as s

from kuro_veil.errors import KuroVeilError
from kuro_veil.sanitizer import (
    Sanitizer,
    Span,
    dump_mapping,
    load_mapping,
    merge_spans,
    restore,
)

VALUES = [
    s.CPF, s.CPF_BARE, s.CNPJ, s.CNPJ_ALNUM, s.CARD, s.EMAIL, s.AWS, s.GITHUB, s.GITHUB_FINE,
    s.VENDOR_KEY, s.JWT, s.PRIVATE_KEY, s.DB_URL, "10.1.2.3", "2001:db8::1", "password=hunter2",
    "[CPF_1]", "[EMAIL_2]", "[[", "]", "text", "\r\n", '"', "\\n", "\udcff", "=", ":", " ",
]  # fmt: skip


def test_same_value_gets_same_placeholder():
    text, counts = Sanitizer().sanitize(f"{s.EMAIL} b@example.com {s.EMAIL}")
    assert text == "[EMAIL_1] [EMAIL_2] [EMAIL_1]"
    assert counts == {"EMAIL": 3}


def test_numbering_continues_across_documents():
    sanitizer = Sanitizer()
    sanitizer.sanitize(s.EMAIL)
    assert sanitizer.sanitize(f"b@example.com {s.EMAIL}")[0] == "[EMAIL_2] [EMAIL_1]"


def test_database_url_is_not_sliced_by_inner_matches():
    url = "postgresql://" + "jane@example.com:pw@10.1.2.3/db"
    sanitizer = Sanitizer()
    assert sanitizer.sanitize(f"url={url} end")[0] == "url=[DB_URL_1] end"
    assert sanitizer.mapping == {"[DB_URL_1]": url}


def test_partial_overlap_masks_the_union():
    spans = [Span(0, 10, "A", 0), Span(8, 20, "B", 1), Span(20, 22, "C", 2)]
    assert merge_spans(spans) == [Span(0, 20, "B", 1), Span(20, 22, "C", 2)]
    assert merge_spans(reversed(spans)) == merge_spans(spans)


def test_adjacent_placeholders_round_trip():
    original = "\u00a0".join([s.CPF, s.CPF]) + f"({s.CPF})({s.CNPJ})"
    sanitizer = Sanitizer()
    masked, _ = sanitizer.sanitize(original)
    assert "([CPF_1])([CNPJ_1])" in masked
    assert restore(masked, sanitizer.mapping)[0] == original


def test_literal_placeholder_in_input_is_not_hijacked():
    original = f"see [CPF_1] and {s.CPF}"
    sanitizer = Sanitizer()
    masked, _ = sanitizer.sanitize(original)
    assert masked == "see [CPF_1] and [CPF_2]"
    assert restore(masked, sanitizer.mapping)[0] == original


def test_restored_value_is_not_expanded_again():
    mapping = {"[SECRET_1]": "x[EMAIL_1]x", "[EMAIL_1]": s.EMAIL}
    assert restore("[SECRET_1] [EMAIL_1]", mapping) == (f"x[EMAIL_1]x {s.EMAIL}", 2)


def test_unknown_placeholders_are_kept():
    assert restore("[CPF_9] [NOPE]", {"[CPF_1]": s.CPF}) == ("[CPF_9] [NOPE]", 0)


def test_random_documents_round_trip():
    rng, masks = random.Random(20261223), 0
    for _ in range(1500):
        original = "".join(rng.choice(VALUES) for _ in range(rng.randint(1, 14)))
        sanitizer = Sanitizer()
        masked, _ = sanitizer.sanitize(original)
        mapping = load_mapping(dump_mapping(sanitizer.mapping))
        assert restore(masked, mapping)[0] == original
        masks += len(mapping)
    assert masks > 1500


def test_output_has_nothing_left_to_mask():
    sensitive = VALUES[:15]
    masked, counts = Sanitizer().sanitize("\n".join(sensitive))
    assert counts.total() == len(sensitive)
    assert not any(value in masked for value in sensitive)
    assert Sanitizer().sanitize(masked)[1] == {}


def test_late_literal_placeholder_is_refused():
    sanitizer = Sanitizer()
    sanitizer.sanitize(s.EMAIL)
    with pytest.raises(KuroVeilError, match="already issued"):
        sanitizer.sanitize("[EMAIL_1]")


def test_allowed_values_pass_through():
    sanitizer = Sanitizer(allow=[s.EMAIL])
    assert sanitizer.sanitize(f"{s.EMAIL} b@example.com")[0] == f"{s.EMAIL} [EMAIL_1]"


@pytest.mark.parametrize(
    "document",
    [
        "not json",
        "[]",
        '{"version": 2, "entries": {}}',
        '{"version": 1, "entries": []}',
        '{"version": 1, "entries": {"CPF_1": "x"}}',
        '{"version": 1, "entries": {"[CPF_1]": 7}}',
        "[" * 100_000,
    ],
)
def test_malformed_maps_are_rejected(document):
    with pytest.raises(KuroVeilError):
        load_mapping(document)
