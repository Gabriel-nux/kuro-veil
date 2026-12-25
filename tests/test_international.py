"""IBAN in both modes, and US_SSN and UK_NINO in the strict one. Every value is a published example
or is built here."""

import random
import re
import uuid

import pytest
import samples as s

from kuro_veil import cli
from kuro_veil import validators as v
from kuro_veil.detectors import BUILTIN
from kuro_veil.guard import Blocked, Guard
from kuro_veil.sanitizer import Sanitizer, restore
from kuro_veil.strict_pii import STRICT

MODES = {"default": BUILTIN, "strict": (*BUILTIN, *STRICT)}
SSN = "219-09-" + "1234"
NINO = "AB" + "123456" + "C"

# Examples from the IBAN registry of SWIFT.
_REGISTRY = """
AD1200012030200359100100 AE070331234567890123456 AT611904300234573201 BE68539007547034
BG80BNBG96611020345678 BH67BMAG00001299123456 BR1800360305000010009795493C1
CH9300762011623852957 CR05015202001026284066 CY17002001280000001200527600
CZ6508000000192000145399 DE89370400440532013000 DK5000400440116243
DO28BAGR00000001212453611324 EE382200221020145685 ES9121000418450200051332
FI2112345600000785 FO6264600001631634 FR1420041010050500013M02606 GB29NWBK60161331926819
GE29NB0000000101904917 GI75NWBK000000007099453 GL8964710001000206 GR1601101250000000012300695
HR1210010051863000160 HU42117730161111101800000000 IE29AIBK93115212345678
IL620108000000099999999 IS140159260076545510730339 IT60X0542811101000000123456
JO94CBJO0010000000000131000302 KW81CBKU0000000000001234560101 KZ86125KZT5004100100
LB62099900000001001901229114 LC55HEMM000100010012001200023015 LI21088100002324013AA
LT121000011101001000 LU280019400644750000 LV80BANK0000435195001 MC5811222000010123456789030
MD24AG000225100013104168 ME25505000012345678951 MK07250120000058984
MR1300020001010000123456753 MT84MALT011000012345MTLCAST001S MU17BOMM0101101030300200000MUR
NL91ABNA0417164300 NO9386011117947 PK36SCBL0000001123456702 PL61109010140000071219812874
PS92PALS000000000400123456702 PT50000201231234567890154 QA58DOHB00001234567890ABCDEFG
RO49AAAA1B31007593840000 RS35260005601001611379 SA0380000000608010167519
SE4550000000058398257466 SI56263300012039086 SK3112000000198742637541
SM86U0322509800000000270100 TN5910006035183598478831 TR330006100519786457841326
UA213223130000026007233566001 VG96VPVG0000012345678901 XK051212012345678906
"""
IBANS = _REGISTRY.split()


def printed(iban, blank=" "):
    return blank.join(iban[at : at + 4] for at in range(0, len(iban), 4))


def clean(text, mode="strict"):
    engine = Sanitizer(MODES[mode])
    masked, _ = engine.sanitize(text)
    assert restore(masked, engine.mapping)[0] == text
    return masked


def issue(rng, country):
    """A random account of a country, with the check digits it would have."""
    kinds = {"n": "0123456789", "a": "ABCDEFGHIJKLMNOPQRSTUVWXYZ"}
    kinds["c"] = kinds["n"] + kinds["a"]
    parts = re.findall(r"([0-9]+)([nac])", v._IBAN_FORMATS[country])
    account = "".join(rng.choice(kinds[kind]) for count, kind in parts for _ in range(int(count)))
    digits = "".join(str(int(char, 36)) for char in f"{account}{country}00")
    return f"{country}{98 - int(digits) % 97:02}{account}"


def test_the_registry_is_whole():
    assert len(v.IBAN_LENGTHS) == 89
    assert (min(v.IBAN_LENGTHS.values()), max(v.IBAN_LENGTHS.values())) == (15, 33)
    known = {"NO": 15, "BE": 16, "DE": 22, "GB": 22, "FR": 27, "BR": 29, "MT": 31, "RU": 33}
    assert {country: v.IBAN_LENGTHS[country] for country in known} == known


@pytest.mark.parametrize("iban", IBANS)
def test_registry_examples_are_masked_in_both_modes(iban):
    assert v.is_iban(iban) and v.is_iban(printed(iban)) and v.is_iban(printed(iban, "\u00a0"))
    for mode in MODES:
        assert clean(f"to {iban}, {printed(iban)}.", mode) == "to [IBAN_1], [IBAN_2]."


@pytest.mark.parametrize("country", v.IBAN_LENGTHS)
def test_every_country_is_found_and_any_wrong_digit_is_not(country):
    rng = random.Random(country)
    for _ in range(20):
        iban = issue(rng, country)
        if not any(char.isdigit() for char in iban[4:]):
            continue
        assert v.is_iban(iban) and clean(f"x={iban};", "default") == "x=[IBAN_1];"
        at = rng.randrange(2, len(iban))
        if iban[at].isdigit():
            wrong = iban[:at] + str((int(iban[at]) + rng.randint(1, 9)) % 10) + iban[at + 1 :]
            assert not v.is_iban(wrong)
        assert not v.is_iban(iban[:-1]) and not v.is_iban(iban + "0")


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("IBAN:DE89370400440532013000", "IBAN:[IBAN_1]"),
        ('{"iban":"DE89370400440532013000"}', '{"iban":"[IBAN_1]"}'),
        ("a\\nDE89370400440532013000\\n", "a\\n[IBAN_1]\\n"),
        ("iban=%20DE89370400440532013000", "iban=%20[IBAN_1]"),
        ("DE89370400440532013000 DE89370400440532013000", "[IBAN_1] [IBAN_1]"),
        ("iban_DE89370400440532013000.pdf", "iban_[IBAN_1].pdf"),
        ("DE89 3704 0044 0532 0130 00 EUR 10", "[IBAN_1] EUR 10"),
        ("DE89\nNO93 8601 1117 947\n", "DE89\n[IBAN_1]\n"),
    ],
)
def test_where_an_iban_is_found(text, expected):
    assert clean(text, "default") == expected


@pytest.mark.parametrize(
    "text",
    [
        "DE89370400440532013001",  # checksum
        "DE98370400440532013000",
        "DE8937040044053201300",  # length
        "DE893704004405320130000",
        "GB29DE89370400440532013000",
        "XDE89370400440532013000",
        "DE89370400440532013000X",
        "XX89370400440532013000",  # country
        "GB291234601613319268AB",  # format
        "DE00370400440532013000",
        "NO00" + "0" * 11,
        "DE8 9370 4004 4053 2013 000",
        "DE89 3704 0044 0532 0130 0",
        "DE89  3704 0044 0532 0130 00",
        "de89370400440532013000",
        "QA58 TEAM WILL MEET NEXT WEEK HERE A",
        "IBAN",
        "DE89",
        "DE89 ",
    ],
)
def test_what_is_not_an_iban(text):
    assert not v.is_iban(text)
    assert clean(text, "default") == text


def test_identifiers_are_never_an_iban():
    rng, hexa = random.Random(13616), "0123456789ABCDEF"
    lines = []
    for _ in range(4000):
        unique = str(uuid.UUID(int=rng.getrandbits(128), version=4)).upper()
        lines += [unique, unique.replace("-", ""), f"{{{unique}}}"]
        lines += ["".join(rng.choices(hexa, k=size)) for size in (16, 20, 24, 32, 40, 64)]
        lines.append(
            f"{rng.choice(('AD', 'BE', 'DE'))}{rng.randint(0, 99):02}-{rng.randint(1, 9999)}"
        )
        lines.append("".join(rng.choices("0123456789ABCDEFGHJKMNPQRSTVWXYZ", k=26)))  # ULID
        lines.append(f"2026{rng.randint(10**10, 10**11 - 1)}")
    text = "\n".join(lines)
    assert len(lines) == 48_000
    [detector] = [d for d in BUILTIN if d.label == "IBAN"]
    assert [text[a:b] for a, b in detector.find(text)] == []


@pytest.mark.parametrize(
    "field",
    [
        "ssn: {}", "SSN {}", "ssn={}", '"ssn": "{}"', "SSN#{}", "<ssn>{}</ssn>", "us_ssn={}",
        "customer_ssn: '{}'", "social security: {}", "Social Security Number: {}",
        "social_security_number={}", "my SSN is {}.", "Social Security No. {}", "| SSN | {} |",
    ],
)  # fmt: skip
def test_ssn_beside_its_name(field):
    assert clean(field.format(SSN)) == field.format("[US_SSN_1]")
    assert clean(field.format(SSN), "default") == field.format(SSN)


@pytest.mark.parametrize(
    "field",
    [
        "nino: {}", "NINO {}", "nino={}", '"nino":"{}"', "<nino>{}</nino>", "uk_nino: {}",
        "national insurance: {}", "National Insurance Number: {}", "national_insurance_no={}",
        "NI number: {}", "NI No. {}", "my national insurance number is {}.",
    ],
)  # fmt: skip
@pytest.mark.parametrize("value", [NINO, "AB 12 34 56 C", "ab123456c", "AB 123456 C"])
def test_nino_beside_its_name(field, value):
    assert clean(field.format(value)) == field.format("[UK_NINO_1]")
    assert clean(field.format(value), "default") == field.format(value)


@pytest.mark.parametrize(
    "text",
    [
        SSN,
        f"order {SSN} shipped",
        f"part {SSN}",
        "id 219091234",
        "ssn 219091234",  # nine loose digits
        "ssn: 000-09-1234",
        "ssn: 666-09-1234",
        "ssn: 900-09-1234",
        "ssn: 999-09-1234",
        "ssn: 219-00-1234",
        "ssn: 219-09-0000",
        "ssn: 219-09-12345",
        "ssn: 219-09-1234-5",
        "ssn: 2219-09-1234",
        f"session {SSN}",
        f"ssns {SSN}",
        f"ssn_hash: {SSN}",
        f"ssn: str\nrange {SSN}",
        NINO,
        "part AB123456C",
        "AB 12 34 56 C",
        "nino: QQ123456C",
        *(f"nino: {pair}123456C" for pair in ("DA", "FA", "IA", "QA", "UA", "VA")),
        *(f"nino: A{letter}123456C" for letter in "DFIQUVO"),
        *(f"nino: {pair}123456C" for pair in ("BG", "GB", "KN", "NK", "NT", "TN", "ZZ")),
        "nino: AB123456E",
        "nino: AB12345C",
        "nino: AB1234567C",
        "nino: AB123456CD",
        "el nino 2026",
        "unino: AB123456C",
        "omni number: AB123456C",
        "national insurance is due on 12 34 56",
    ],
)
def test_what_is_neither_an_ssn_nor_a_nino(text):
    assert clean(text) == text


def test_identifiers_beside_nothing_are_left_alone():
    rng, lines = random.Random(9), []
    for _ in range(3000):
        a, b, c = rng.randint(0, 999), rng.randint(0, 99), rng.randint(0, 9999)
        lines += [
            f"{a:03}-{b:02}-{c:04}",
            f"lot={a:03}-{b:02}-{c:04}",
            f"{rng.randint(0, 10**9):09}",
        ]
        lines.append(f"{rng.choice('ABCEGH')}{rng.choice('ABCEGH')}{rng.randint(0, 999999):06}A")
        lines += [f"{rng.getrandbits(160):040x}", str(uuid.UUID(int=rng.getrandbits(128)))]
        lines.append(f"{rng.randint(1_600_000_000_000, 1_799_999_999_999)}")
    text = "\n".join(lines)
    new = [d for d in (*BUILTIN, *STRICT) if d.label in ("IBAN", "US_SSN", "UK_NINO")]
    assert len(new) == 3
    assert [text[a:b] for d in new for a, b in d.find(text)] == []


def test_the_guard_blocks_them(tmp_path):
    def stopped(text, strict):
        try:
            Guard(tmp_path, [tmp_path], strict).prompt(text)
        except Blocked:
            return True
        return False

    iban = printed(IBANS[0])
    assert stopped(f"pay {iban}", False) and stopped(f"pay {iban}", True)
    for text in (f"ssn: {SSN}", f"nino: {NINO}"):
        assert stopped(text, True) and not stopped(text, False)


def test_a_vault_keeps_them_for_a_whole_task(tmp_path, monkeypatch, capfdbinary):
    monkeypatch.chdir(tmp_path)
    for name in ("LOCALAPPDATA", "HOME", "USERPROFILE", "XDG_STATE_HOME", "XDG_DATA_HOME"):
        monkeypatch.setenv(name, str(tmp_path / "home"))
    text = f"{IBANS[0]} ssn: {SSN} nino: {NINO} {s.EMAIL}\n"
    (tmp_path / "a.txt").write_bytes(text.encode())
    options = ["--strict-pii", "--vault", "task", "-q"]
    for _ in range(2):  # the same tags in the second run
        assert cli.main(["a.txt", *options]) == 0
        masked = capfdbinary.readouterr().out
        assert masked == b"[IBAN_1] ssn: [US_SSN_1] nino: [UK_NINO_1] [EMAIL_1]\n"
    (tmp_path / "b.txt").write_bytes(masked)
    assert cli.main(["restore", "--vault", "task", "b.txt"]) == 0
    assert capfdbinary.readouterr().out.decode() == text
