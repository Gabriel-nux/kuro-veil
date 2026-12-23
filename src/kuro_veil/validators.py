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
    if not is_cnpj(raw):
        return False
    # 0001 is the head office. Without it, 14 bare characters may be a timestamp or an opaque ID.
    if raw[8:12] == "0001":
        return True
    return raw.isdigit() and not _is_compact_timestamp(raw)


def _is_compact_timestamp(digits: str) -> bool:
    if not digits.startswith(("19", "20")):
        return False
    try:
        datetime.strptime(digits, "%Y%m%d%H%M%S")
    except ValueError:
        return False
    return True


def is_public_or_private_ip(raw: str) -> bool:
    try:
        address = ipaddress.ip_address(raw)
    except ValueError:
        return False
    if address.is_loopback or address.is_unspecified:
        return False
    return raw != "255.255.255.255"
