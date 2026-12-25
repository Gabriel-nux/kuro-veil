"""After an escape, as \\n in a JSON log or %3D in a query string, a value is found as after a
blank, and what is no secret stays as it is."""

import corpus
import pytest
import samples as s

from kuro_veil.detectors import BUILTIN
from kuro_veil.sanitizer import Sanitizer, restore
from kuro_veil.strict_pii import STRICT

DEFAULT = BUILTIN
BOTH = (*BUILTIN, *STRICT)
ESCAPES = [
    r"\n", r"\r", r"\t", r"\\n", r"\u0026", r"\u003d", r"\u00a0", "%3D", "%3d", "%3A", "%20", "%0A",
    "%22", "%26", "%2C", "%3D%22",
]  # fmt: skip
SEPARATORS = [
    "%3D",
    "%3d",
    "%3A",
    "%3A%20",
    "%20",
    "%22%3A%22",
    r"\u003d",
    r"\":\"",
    r"\": \"",
    r"\n",
]
SSN, NINO = "219-09-" + "1234", "AB" + "123456" + "C"
SECRET = "hunter2" + "xyz"

# What each text hides. The rest of it has to stay.
VALUES = {
    s.CPF: s.CPF,
    "529 982 247 25": "529 982 247 25",
    s.CPF_BARE: s.CPF_BARE,
    s.CNPJ: s.CNPJ,
    s.CNPJ_ALNUM: s.CNPJ_ALNUM,
    "11222333000181": "11222333000181",
    s.CARD: s.CARD,
    s.CARD.replace(" ", ""): s.CARD.replace(" ", ""),
    "3782 822463 10005": "3782 822463 10005",
    "DE89370400440532013000": "DE89370400440532013000",
    "DE89 3704 0044 0532 0130 00": "DE89 3704 0044 0532 0130 00",
    s.AWS: s.AWS,
    s.GITHUB: s.GITHUB,
    s.GITHUB_FINE: s.GITHUB_FINE,
    s.VENDOR_KEY: s.VENDOR_KEY,
    s.JWT: s.JWT,
    s.DB_URL: s.DB_URL,
    f"https://bob:{SECRET}@host/x": f"bob:{SECRET}@host",
    "203.0.113.77": "203.0.113.77",
    "2001:db8::7334": "2001:db8::7334",
    f"Bearer {SECRET}": SECRET,
    f"password={SECRET}": SECRET,
    f"api_key={SECRET}": SECRET,
    f"access_key={SECRET}": SECRET,
    f"token: {SECRET}": SECRET,
    f"--password {SECRET}": SECRET,
    f"-u bob:{SECRET}": f"bob:{SECRET}",
    f"--user bob:{SECRET}": f"bob:{SECRET}",
    f"IDENTIFIED BY '{SECRET}'": SECRET,
    f"PASSWORD '{SECRET}'": SECRET,
    f"name: DB_PASSWORD, value: {SECRET}": SECRET,
    f"key=DB_PASSWORD value={SECRET}": SECRET,
}
STRICT_VALUES = {
    f"ssn={SSN}": SSN,
    f"social security number: {SSN}": SSN,
    f"nino={NINO}": NINO,
    "NI number: AB 12 34 56 C": "AB 12 34 56 C",
    "pix: 3f2b8c1a-9d4e-4f6a-8b7c-1d2e3f4a5b6c": "3f2b8c1a-9d4e-4f6a-8b7c-1d2e3f4a5b6c",
    "pix: 1132345678": "1132345678",
    "+5511912345678": "+5511912345678",
    "(11) 91234-5678": "(11) 91234-5678",
    "11 91234-5678": "11 91234-5678",
    "telefone: 1132345678": "1132345678",
    "RG: 12.345.678-9": "12.345.678-9",
    "cnh: 12345678900": "12345678900",
    "cep: 01310-100": "01310-100",
    "Rua das Flores, 123": "Rua das Flores, 123",
    "logradouro: Alto da Serra 55 fundos": "Alto da Serra 55 fundos",
    "titular: Ana Maria Lima": "Ana Maria Lima",
}


def hidden(detectors, text):
    result, _ = Sanitizer(detectors).sanitize(text)
    return result


@pytest.mark.parametrize("escape", ESCAPES)
@pytest.mark.parametrize(
    ("detectors", "text", "value"),
    [
        *((DEFAULT, text, value) for text, value in VALUES.items()),
        *((BOTH, text, value) for text, value in STRICT_VALUES.items()),
    ],
)
def test_a_value_after_an_escape_is_hidden_as_after_a_blank(detectors, text, value, escape):
    before, after = text.split(value)
    result = hidden(detectors, f"msg {text}")
    label = result.removeprefix(f"msg {before}").removesuffix(after)
    assert label.startswith("[") and label.endswith("_1]")
    assert hidden(detectors, f"msg{escape}{text}") == f"msg{escape}{before}{label}{after}"


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (rf"msg\n{s.CNPJ}", r"msg\n[CNPJ_1]"),
        (f"cnpj%3D{s.CNPJ}", "cnpj%3D[CNPJ_1]"),
        (rf"line\nssn={SSN}", r"line\nssn=[US_SSN_1]"),
        (f"ssn%3D{SSN}", "ssn%3D[US_SSN_1]"),
        (f"a%3Dnino={NINO}", "a%3Dnino=[UK_NINO_1]"),
        (rf"{{\"cep\":\"01310-100\"}} ssn\t{SSN}", r"{\"cep\":\"[CEP_1]\"} ssn\t[US_SSN_1]"),
        (r"\"endereco\":\"Alto da Serra 55\",", r"\"endereco\":\"[ADDRESS_1]\","),
        (f"/pay?doc%3D{s.CPF}%26card%3D{s.CARD}", "/pay?doc%3D[CPF_1]%26card%3D[CREDIT_CARD_1]"),
        (rf"\u0026doc\u003d{s.CPF}\u0026n=1", r"\u0026doc\u003d[CPF_1]\u0026n=1"),
        (f"next=x%3Dapi_key%3D{SECRET}", "next=x%3Dapi_key%3D[SECRET_1]"),
        (f"Authorization%3A%20Bearer%20{SECRET}", "Authorization%3A%20Bearer%20[AUTH_TOKEN_1]"),
        (rf"- name: DB_PASSWORD\n  value: {SECRET}", r"- name: DB_PASSWORD\n  value: [SECRET_1]"),
        (r"env\nPWD=/home/ana\nHOME=/", r"env\nPWD=/home/ana\nHOME=/"),
    ],
)  # fmt: skip
def test_escaped_logs_and_query_strings(text, expected):
    assert hidden(BOTH, text) == expected


@pytest.mark.parametrize("separator", SEPARATORS)
@pytest.mark.parametrize(
    ("field", "value", "label"),
    [
        ("ssn", SSN, "US_SSN"),
        ("social security number", SSN, "US_SSN"),
        ("nino", NINO, "UK_NINO"),
        ("pix", "1132345678", "PIX_KEY"),
        ("telefone", "1132345678", "PHONE"),
        ("RG", "12.345.678-9", "RG"),
        ("cnh", "12345678900", "CNH"),
        ("cep", "01310-100", "CEP"),
    ],
)
def test_an_escaped_separator_joins_a_field_and_its_value(field, value, label, separator):
    text = f"x {field}{separator}{value}"
    assert hidden(BOTH, text) == f"x {field}{separator}[{label}_1]"


@pytest.mark.parametrize("joint", ["-", "_", "+", "%", "%2C", "%20", "--", "-+"])
def test_addresses_glued_to_each_other_are_all_hidden(joint):
    text = f"ana@example.com{joint}bob@example.org{joint}ana@example.com"
    engine = Sanitizer(DEFAULT)
    result, _ = engine.sanitize(text)
    assert result == f"[EMAIL_1]{joint}[EMAIL_2]{joint}[EMAIL_1]"
    assert restore(result, engine.mapping)[0] == text


INNOCENT = [
    "9f2c1e7ab4d05836c1f0a9be27d4835e6c10ff42",
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "3f2b8c1a-9d4e-1f6a-8b7c-1d2e3f4a5b6c",
    "3F2504E0-4F89-11D3-9A0C-0305E82C3301",
    "SKU-529982",
    "12.345.678/0001-96",
    "529.982.247-26",
    "4111 1111 1111 1112",
    "DE89370400440532013001",
    "11222333000182",
    "nino=QQ123456C",
    "nino=AB",
    "lesson=219-09-1234",
    "assn: 219-09-1234",
    "session=219-09-1234",
    "hotel: 1132345678",
    "aluguel 01310-100",
    "max_tokens=4096",
    "monkey=banana",
    "node.name=ruana 12",
    "std::sort(first, last)",
    "2026-12-25T10:00:00Z",
]


@pytest.mark.parametrize("escape", ESCAPES)
def test_an_escape_makes_nothing_look_like_a_secret(escape):
    for text in INNOCENT:
        assert hidden(BOTH, f"msg {text}") == f"msg {text}"
        assert hidden(BOTH, f"msg{escape}{text}") == f"msg{escape}{text}"
        assert hidden(BOTH, f"{text}{escape}msg") == f"{text}{escape}msg"


@pytest.mark.parametrize("name", [name for name, _ in corpus.technical()])
def test_technical_lines_after_an_escape_read_as_before(name):
    for line in dict(corpus.technical())[name]:
        plain = hidden(DEFAULT, f"x {line}").removeprefix("x ")
        for escape in (r"\n", r"\u0026", "%3D", "%20"):
            assert hidden(DEFAULT, f"x{escape}{line}") == f"x{escape}{plain}"


def test_what_is_glued_to_letters_or_digits_is_still_no_value():
    for glue in ("a", "Z", "7", "x3D", "u0026", "3D"):
        for value in (s.CNPJ, s.CNPJ_ALNUM, s.CPF_BARE, s.AWS, s.GITHUB):
            assert hidden(DEFAULT, f"{glue}{value}") == f"{glue}{value}"
        assert hidden(BOTH, f"{glue}ssn={SSN}") == f"{glue}ssn={SSN}"
