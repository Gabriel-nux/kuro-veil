from __future__ import annotations

import ipaddress
import re
from datetime import datetime

_CARD_PREFIXES: tuple[tuple[re.Pattern[str], frozenset[int]], ...] = (
    (re.compile(r"4"), frozenset({13, 16, 19})),
    (re.compile(r"5[1-5]|222[1-9]|22[3-9]|2[3-6]|27[01]|2720"), frozenset({16})),
    (re.compile(r"3[47]"), frozenset({15})),
    (re.compile(r"30[0-5]|3[689]"), frozenset({14, 16})),
    (re.compile(r"6011|64[4-9]|65|62|35"), frozenset({16, 17, 18, 19})),
    (re.compile(r"220[0-4]"), frozenset({16})),
    # Elo, Hipercard, and Maestro
    (re.compile(r"50|5[6-9]|6[037]"), frozenset({16, 18, 19})),
)


_NOT_DIGIT = re.compile(r"[^0-9]")


def _is_uniform(value: str) -> bool:
    return len(set(value)) == 1


# Every second digit is doubled and its digits summed: 7 -> 14 -> 5.
_DOUBLED = dict(zip("0123456789", (0, 2, 4, 6, 8, 1, 3, 5, 7, 9), strict=True))


def luhn_checksum_ok(digits: str) -> bool:
    total = sum(map(int, digits[-1::-2])) + sum(map(_DOUBLED.__getitem__, digits[-2::-2]))
    return total % 10 == 0


def is_card(raw: str) -> bool:
    # The network prefix is what keeps epoch and compact timestamps out: one in ten passes Luhn.
    digits = _NOT_DIGIT.sub("", raw)
    if not digits or _is_uniform(digits):
        return False
    known = any(len(digits) in sizes and prefix.match(digits) for prefix, sizes in _CARD_PREFIXES)
    return known and luhn_checksum_ok(digits)


def _mod11_digit(values: list[int], weights: range | list[int]) -> int:
    remainder = sum(v * w for v, w in zip(values, weights, strict=True)) % 11
    return 0 if remainder < 2 else 11 - remainder


def is_cpf(raw: str) -> bool:
    digits = [int(c) for c in raw if c in "0123456789"]
    if len(digits) != 11 or len(set(digits)) == 1:
        return False
    first = _mod11_digit(digits[:9], range(10, 1, -1))
    second = _mod11_digit(digits[:10], range(11, 1, -1))
    return digits[9:] == [first, second]


_CNPJ_WEIGHTS = [6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2]


def is_cnpj(raw: str) -> bool:
    chars = re.sub(r"[^0-9A-Z]", "", raw.upper())
    if len(chars) != 14 or not chars[12:].isdigit() or _is_uniform(chars):
        return False
    # Alphanumeric CNPJs weigh characters by ASCII code minus 48, so digits keep their value.
    values = [ord(c) - 48 for c in chars]
    first = _mod11_digit(values[:12], _CNPJ_WEIGHTS[1:])
    second = _mod11_digit(values[:13], _CNPJ_WEIGHTS)
    return values[12:] == [first, second]


def is_bare_cnpj(raw: str) -> bool:
    # 0001 is the head office. Any other 14 digits may be a timestamp that happens to validate.
    return is_cnpj(raw) and (raw[8:12] == "0001" or not _is_compact_timestamp(raw))


def _is_compact_timestamp(digits: str) -> bool:
    if not digits.startswith(("19", "20")):
        return False
    try:
        datetime.strptime(digits, "%Y%m%d%H%M%S")
    except ValueError:
        return False
    return True


def is_cnh(raw: str) -> bool:
    digits = [int(c) for c in raw if c in "0123456789"]
    if len(digits) != 11 or len(set(digits)) == 1:
        return False
    first = sum(v * w for v, w in zip(digits, range(9, 0, -1), strict=False)) % 11
    second = sum(v * w for v, w in zip(digits, range(1, 10), strict=False)) % 11
    # When the first digit overflows, issuers differ on taking 2 from the second. Both are accepted.
    seconds = {second, (second - 2) % 11} if first == 10 else {second}
    return digits[9] == first % 10 and digits[10] in {value % 10 for value in seconds}


_BR_AREA = re.compile(r"1[1-9]|2[12478]|3[1-578]|4[1-9]|5[1345]|6[1-9]|7[134579]|8[1-9]|9[1-9]")
# Country codes of two digits. Any other start is a code of three, but for 1 and 7.
_COUNTRY_PAIR = re.compile(r"2[07]|3[0-469]|4[013-9]|5[1-8]|6[0-6]|8[1246]|9[0-58]")


def is_br_phone(digits: str) -> bool:
    """Area code in use, then nine digits from 9 or eight from 2 to 5. Accepts 55 and 0 in front."""
    if len(digits) in (12, 13) and digits.startswith("55"):
        digits = digits[2:]
    elif len(digits) in (11, 12) and digits.startswith("0"):
        digits = digits[1:]
    local = digits[2:]
    if not _BR_AREA.match(digits) or not local or _is_uniform(local):
        return False
    return (len(local) == 9 and local[0] == "9") or (len(local) == 8 and local[0] in "2345")


def is_international_phone(digits: str) -> bool:
    if digits.startswith("1"):
        return len(digits) == 11 and digits[1] in "23456789" and digits[4] in "23456789"
    if digits.startswith("7"):
        return len(digits) == 11
    if digits.startswith("55"):
        return is_br_phone(digits)
    if _COUNTRY_PAIR.match(digits):
        # "+202612231430" is a line added to a log far more often than a number in Egypt.
        return 10 <= len(digits) <= 13 and not re.match(r"20[0-9]{2}(?:0[1-9]|1[0-2])", digits)
    return digits[0] in "23456789" and 10 <= len(digits) <= 13


def is_public_or_private_ip(raw: str) -> bool:
    try:
        address = ipaddress.ip_address(raw)
    except ValueError:
        return False
    if address.is_loopback or address.is_unspecified:
        return False
    return raw != "255.255.255.255"


_SPECIAL_IPV4 = re.compile(r"127\.|(?:0|255)(?:\.(?:0|255)){3}\Z")


def is_public_or_private_ipv4(raw: str) -> bool:
    """For four octets already known to be valid. Loopback, 0.0.0.0, and broadcast stay."""
    return not _SPECIAL_IPV4.match(raw) or (raw[:3] != "127" and len(set(raw.split("."))) > 1)
