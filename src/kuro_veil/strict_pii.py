"""Personal data without a checksum of its own, found by context. Only --strict-pii uses this."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator

from . import validators
from .detectors import (
    _BLANK,
    _QUOTE,
    _SIGN,
    Detector,
    Finder,
    Range,
    _free,
    _opening,
    fold,
    remembered,
)


def _value(pattern: str, accept: Callable[[str], bool] = bool) -> Finder:
    """Yield the group named 'value' of each match that passes the check."""
    compiled = re.compile(pattern)

    def find(text: str) -> Iterator[Range]:
        check = remembered(accept)
        for match in compiled.finditer(text):
            if check(match["value"]):
                yield match.span("value")

    return find


def _words(*names: str) -> re.Pattern[str]:
    """Any of these, at the start of a word of the folded text. Each begins with plain letters."""
    heads = ((re.match("[a-z]+", name), name) for name in names)
    return re.compile("|".join(_opening(h[0], r"^\W_") + name[h.end() :] for h, name in heads if h))


def _field(names: re.Pattern[str], pattern: str, accept: Callable[[str], bool] = bool) -> Finder:
    """The same, only where one of the names is. The pattern has to begin with it."""
    compiled = re.compile(pattern)

    def find(text: str) -> Iterator[Range]:
        check, position = remembered(accept), 0
        for name in names.finditer(fold(text)):
            match = compiled.match(text, name.start()) if name.start() >= position else None
            if match:
                position = match.end()
                if check(match["value"]):
                    yield match.span("value")

    return find


# Between a field name and its value: "cep: x", "cep=x", '"cep": "x"', "cep x", "cep%3Dx".
_QUOTED = rf"(?:[\"']|\\{{1,3}}[\"']|{_QUOTE})?"
_SPACES = rf"(?:\s|{_BLANK}){{0,3}}"
_GAP = (
    rf"{_QUOTED}(?:[\s:=#-]|{_BLANK}|{_SIGN}){{1,4}}{_QUOTED}"
    r"(?:(?i:n[\u00ba\u00b0o]?\.?|n\u00famero|numero)[\s:]{1,2})?"
)
_LABELLED = (  # also "<ssn>x", "ssn is x"
    r"(?:(?i:\s{1,2}(?:is|was))(?=[\s:]))?"
    rf"(?:[\s:=#|>\"'-]|\\{{1,3}}[\"']|{_BLANK}|{_SIGN}|{_QUOTE}){{1,6}}"
)
_FIELD = rf"{_QUOTED}{_SPACES}(?:[:=]|{_SIGN}){_SPACES}{_QUOTED}"
_WORD_END = r"(?![^\W_])"

_AREA = (
    r"(?:1[1-9]|2[12478]|3[1-578]|4[1-9]|5[1345]|6[1-9]|7[134579]|8[1-9]|9[1-9])"  # in use today
)
_PLUS = _opening(r"\+", r"\w+.-")
_BRACKET = _opening(r"\(", r"\w)")
_FIRST_DIGIT = _free("[0-9]", r"\w.,/:+-")
_LOOSE_PHONE = r"(?P<value>\+?\(?[0-9](?:[ .()-]{0,2}[0-9]){7,12})(?![\w])"

_PHONE_FIELD = r"(?i:tel|telefone|fone|celular|whatsapp|phone|mobile)"
_PIX_FIELD = (
    r"(?i:pix)(?:[Kk]ey)?(?:[\s:=\"'(_-]{1,4}(?i:chave|key|aleat[o\u00f3]ria|celular|telefone))"
    r"{0,3}\)?"
)
_UUID4 = (
    r"(?P<value>[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-4[0-9A-Fa-f]{3}-[89ABab][0-9A-Fa-f]{3}"
    r"-[0-9A-Fa-f]{12})(?![\w-])"
)

_STREET = (
    r"(?:(?:[Rr]ua|RUA|[Aa]venida|AVENIDA|Av\.?|AV\.?|Alameda|ALAMEDA|Travessa|TRAVESSA"
    r"|Pra[\u00e7c]a|PRA[\u00c7C]A|Rodovia|RODOVIA|Rod\.|Estrada|ESTRADA|Ladeira|Largo)"
    r"|R\.(?=[ ]d[aeo]s?[ ]))"
)
_STREETS = _words(
    "rua", "av", "alameda", "travessa", "pra[\u00e7c]a", "rodovia", r"rod\.", "estrada", "ladeira",
    "largo", r"r\. d",
)  # fmt: skip
_UNIT = (
    r"(?:[ ]?[,-][ ]?(?i:apto?|apartamento|bloco|bl|casa|sala|conjunto|cj|andar|lote|quadra)\.?"
    r"[ ]?[0-9A-Za-z]{1,6}(?![^\W_])){0,3}"
)
_LINKS = frozenset({"da", "das", "de", "do", "dos", "e", "di", "del", "von", "van"})

_FIELD_END = re.compile(r"[ ]?[:=]")
_NAME_FIELD = re.compile(
    r"(?i:nome[ _](?:completo|social)"
    r"|nome[ _]d[aeo][ _](?:titular|cliente|paciente|benefici[a\u00e1]rio|m[a\u00e3]e|pai)"
    r"|titular(?:[ _]d[ao][ _](?:conta|cart[a\u00e3]o))?"
    rf"|full[ _]name|cardholder(?:[ _]name)?|account[ _]holder){_WORD_END}"
    rf"(?:{_FIELD}|[ ]-[ ]|(?P<loose>[ ]))"
)
_NAME_FIELDS = _words("nome[ _]", "titular", "full[ _]name", "cardholder", "account[ _]holder")
_NAME_WORD = re.compile(r"[ ]?([^\W\d_](?:[^\W\d_]|['\u2019.-](?=[^\W\d_])){0,29})(?![\w@])")
_NEXT_FIELD = frozenset(
    {
        "cpf",
        "cnpj",
        "rg",
        "cnh",
        "cep",
        "pix",
        "tel",
        "telefone",
        "celular",
        "email",
        "e-mail",
        "nascimento",
        "data",
    }
)
_MAX_NAME_WORDS = 8


def _is_phone(raw: str) -> bool:
    digits = re.sub(r"[^0-9]", "", raw)
    return validators.is_br_phone(digits) or (
        raw.startswith("+") and validators.is_international_phone(digits)
    )


def _is_street(value: str) -> bool:
    """Without a comma or a number sign, only capitalized words are read as the name of a street."""
    if "," in value or "\u00ba" in value or "\u00b0" in value:
        return True
    return all(w in _LINKS or not w[0].islower() for w in value.split()[1:])


_STREET_ADDRESS = re.compile(
    rf"{_STREET}(?:[ ][^\W_]{{1,20}}\.?){{1,6}}"
    rf"(?:,[ ]?|[ ])(?:n[\u00ba\u00b0o]?\.?[ ]?)?[0-9]{{1,5}}(?![\w]){_UNIT}"
)
_DIGIT = re.compile(r"[0-9]")
_MAX_STREET = 160  # no number can be further from the start


def _find_streets(text: str) -> Iterator[Range]:
    position = number = 0
    for name in _STREETS.finditer(fold(text)):
        start = name.start()
        if number <= start:
            digit = _DIGIT.search(text, start)
            if not digit:
                return
            number = digit.start()
        if start < position or number - start > _MAX_STREET:
            continue
        match = _STREET_ADDRESS.match(text, start)
        if match:
            position = match.end()
            if _is_street(match[0]):
                yield match.span()


def _is_address(value: str) -> bool:
    """A labelled address needs words and a number, unlike a URL or a memory address."""
    return (
        value[0].isalpha()
        and len(value.split()) > 1
        and any(c.isdigit() for c in value)
        and not re.search(r"://|@|\w\(|\b(?:0x|[0-9]{1,3}\.[0-9]{1,3}\.)", value)
    )


def _find_names(text: str) -> Iterator[Range]:
    position = 0
    for name in _NAME_FIELDS.finditer(fold(text)):
        field = _NAME_FIELD.match(text, name.start()) if name.start() >= position else None
        if not field:
            continue
        position = start = end = field.end()
        words = 0
        for index in range(_MAX_NAME_WORDS):
            word = _NAME_WORD.match(text, position)
            if not word or (index == 0) != (word.start(1) == word.start()):
                break
            plain = word[1].casefold()
            if field["loose"] and len(plain) > 1 and word[1].isupper():
                break  # "titular FROM Contas" is a query
            if plain in _NEXT_FIELD or not (word[1][0].isupper() or (index and plain in _LINKS)):
                break
            if words > 1 and _FIELD_END.match(text, word.end()):
                break  # the name of the next field
            position = word.end()
            if plain not in _LINKS:
                words, end = words + 1, position
        if words > 1:
            yield start, end


# The built-in detectors come first, so whatever they already label keeps that label.
STRICT: tuple[Detector, ...] = (
    Detector("PIX_KEY", _field(_words("pix"), rf"{_PIX_FIELD}{_GAP}{_UUID4}")),
    Detector("PIX_KEY", _field(_words("pix"), rf"{_PIX_FIELD}{_GAP}{_LOOSE_PHONE}", _is_phone)),
    Detector(
        "PHONE",
        _value(
            rf"(?P<value>{_PLUS}[1-9](?:[ .-]?\(?[0-9]\)?){{7,14}})(?![\w)])(?![.-][0-9])",
            _is_phone,
        ),
    ),
    Detector(
        "PHONE",
        _value(
            rf"(?P<value>{_BRACKET}0?{_AREA}\)[ ]?(?:9[ .]?[0-9]{{4}}|[2-5][0-9]{{3}})"
            r"[ .-]?[0-9]{4})(?![\w])"
        ),
    ),
    Detector(
        "PHONE",
        _value(
            rf"[0-9](?=[0-9][ -]9[0-9]{{4}}-){_FIRST_DIGIT}"
            rf"(?<=(?=(?P<value>{_AREA}[ -]9[0-9]{{4}}-[0-9]{{4}})(?![\w])(?![.-][0-9]))[0-9])"
        ),
    ),
    Detector(
        "PHONE",
        _field(
            _words("tel", "fone", "celular", "whatsapp", "phone", "mobile"),
            rf"{_PHONE_FIELD}{_WORD_END}{_GAP}{_LOOSE_PHONE}",
            _is_phone,
        ),
    ),
    Detector(
        "RG",
        _field(
            _words("rg", r"r\.g\.", "registro geral"),
            # Lowercase needs a separator, since "rg 1234567" is also a search command.
            rf"(?:RG|R\.G\.|rg(?={_QUOTED}\s?(?:[:=]|{_SIGN}))|(?i:registro[ ]geral))"
            rf"{_WORD_END}{_GAP}(?P<value>(?:[A-Z]{{2}}[ -]?)?"
            r"(?:[0-9]{1,2}\.[0-9]{3}\.[0-9]{3}|[0-9]{7,9})(?:-[0-9Xx])?)(?![\w-])",
        ),
    ),
    Detector(
        "CNH",
        _field(
            _words("cnh", "carteira de motorista", "habilita"),
            r"(?i:cnh|carteira[ ]de[ ]motorista|habilita[\u00e7c][\u00e3a]o)"
            rf"{_WORD_END}{_GAP}(?P<value>[0-9]{{11}})(?![\w])",
            validators.is_cnh,
        ),
    ),
    Detector(
        "CEP",
        _field(
            _words("cep", "c[o\u00f3]digo postal"),
            rf"(?i:cep|c[o\u00f3]digo[ ]postal){_WORD_END}{_GAP}"
            r"(?P<value>[0-9]{2}\.?[0-9]{3}-?[0-9]{3})(?![\w-])",
        ),
    ),
    Detector(
        "US_SSN",
        _field(
            _words("ssn", "social[ _-]?security"),
            r"(?i:ssn|social[ _-]?security)(?i:[ _-]?(?:number|num|no|nbr)\.?)?"
            rf"{_WORD_END}{_LABELLED}(?P<value>[0-9]{{3}}-[0-9]{{2}}-[0-9]{{4}})(?![\w-])",
            validators.is_us_ssn,
        ),
    ),
    Detector(
        "UK_NINO",
        _field(
            _words("nino", "national[ _-]?insurance", "ni[ _-]n(?:umber|o)"),
            r"(?i:nino|national[ _-]?insurance|ni(?=[ _-]n))(?i:[ _-]?(?:number|num|no)\.?)?"
            rf"{_WORD_END}{_LABELLED}"
            r"(?P<value>[A-Za-z]{2}[ ]?[0-9]{2}[ ]?[0-9]{2}[ ]?[0-9]{2}[ ]?[A-Da-d])(?![\w-])",
            validators.is_uk_nino,
        ),
    ),
    Detector("ADDRESS", _find_streets),
    Detector(
        "ADDRESS",
        _field(
            _words("endere[\u00e7c]o", "logradouro"),
            r"(?i:endere[\u00e7c]o|logradouro)"
            rf"(?:[ _](?i:completo|residencial|comercial))?{_FIELD}"
            r"(?P<value>[^\s\"'<>{}|;\\](?:[^\"'<>{}|;\r\n\\]|\\(?![\"'])){7,120})",
            _is_address,
        ),
    ),
    Detector("NAME", _find_names),
)

STRICT_LABELS: tuple[str, ...] = tuple(dict.fromkeys(d.label for d in STRICT))
