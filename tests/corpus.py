"""Synthetic texts for the false positive and regression checks. Nothing here is real data."""

import random
import uuid

import samples as s


def _hex(rng, size):
    return "".join(rng.choices("0123456789abcdef", k=size))


def _uuid4(rng):
    return str(uuid.UUID(int=rng.getrandbits(128), version=4))


def _stamp(rng):
    return (
        rng.randint(2019, 2026),
        rng.randint(1, 12),
        rng.randint(1, 28),
        rng.randint(0, 23),
        rng.randint(0, 59),
        rng.randint(0, 59),
    )


def _git(rng):
    full = _hex(rng, 40)
    return rng.choice(
        [
            f"commit {full}",
            f"{full[:7]} fix: close the stream before the retry",
            f"index {full[:7]}..{_hex(rng, 7)} 100644",
            f"Merge: {full[:7]} {_hex(rng, 7)}",
            f"HEAD is now at {full[:9]} chore: bump",
            f"sha256:{_hex(rng, 64)}",
        ]
    )


def _guid(rng):
    value = _uuid4(rng)
    return rng.choice(
        [
            f"{{{value.upper()}}}",
            f"ProjectGuid = {{{value.upper()}}}",
            f'<Component Id="App" Guid="{value.upper()}"/>',
            f"CLSID\\{{{value}}}\\InprocServer32",
        ]
    )


def _uuid(rng):
    value = _uuid4(rng)
    return rng.choice(
        [
            f"request_id={value} status=200",
            f"trace {value} span {_hex(rng, 16)}",
            f'{{"id":"{value}","kind":"job"}}',
            f"GET /v1/orders/{value} 200 12ms",
        ]
    )


def _version(rng):
    a, b, c = (rng.randint(0, 40) for _ in range(3))
    return rng.choice(
        [
            f"v{a}.{b}.{c}",
            f"{a}.{b}.{c}+2026{rng.randint(1000, 1299)}",
            f"{a}.{b}.{c}-rc.{b}",
            f"libfoo-{a}.{b}.{c}-{c}.el9.x86_64.rpm",
            f"Requires-Dist: numpy (>={a}.{b},<{a + 1})",
            f"npm WARN deprecated glob@{a}.{b}.{c}",
        ]
    )


def _timestamp(rng):
    y, mo, d, h, mi, sec = _stamp(rng)
    return rng.choice(
        [
            f"{y}-{mo:02}-{d:02}T{h:02}:{mi:02}:{sec:02}.{rng.randint(0, 999):03}Z",
            f"{y}{mo:02}{d:02}{h:02}{mi:02}{sec:02}",
            f"[{d:02}/{mo:02}/{y} {h:02}:{mi:02}:{sec:02}] INFO started",
            f"ts={rng.randint(1_600_000_000, 1_799_999_999)}",
            f"at={rng.randint(1_600_000_000_000, 1_799_999_999_999)}",
            f"{y}-{mo:02}-{d:02} {h:02}:{mi:02} -0300",
        ]
    )


def _path(rng):
    name = rng.choice(["main", "rua", "titular", "pix", "cep", "phone_utils", "identidade"])
    return rng.choice(
        [
            f"C:\\work\\app-{rng.randint(1, 99)}\\src\\{name}.py",
            f"/usr/lib/python3.13/site-packages/{name}/__init__.py:{rng.randint(1, 999)}",
            f"src/{name}/index.ts({rng.randint(1, 999)},{rng.randint(1, 80)}): error TS2304",
            f"../{name}/{_hex(rng, 8)}/chunk-{rng.randint(1000, 9999)}.js",
        ]
    )


def _build(rng):
    return rng.choice(
        [
            f"build #{rng.randint(1000, 99999)} finished",
            f"image app:{rng.randint(20250101, 20261231)}.{rng.randint(1, 40)}",
            f"run 2026.{rng.randint(1, 12)}.{rng.randint(1, 28)}.{rng.randint(1, 99)}",
            f"artifact kv-{_hex(rng, 12)}-win-x64.zip {rng.randint(1000, 99999999)} bytes",
            f"job-{rng.randint(100000, 999999)}/attempt-{rng.randint(1, 9)}",
            f'etag W/"{_hex(rng, 10)}-{rng.randint(1000, 9999)}"',
        ]
    )


def _code(rng):
    n = rng.randint(2, 99)
    return rng.choice(
        [
            f"for (let i = 0; i < {n}; i++) {{ total += rows[i].cep; }}",
            f"def titular(self): return self.rows[{n}]",
            "nome_completo = f'{first} {last}'",
            f"@@ -{n},7 +{n},9 @@ class Endereco:",
            f"+    timeout: {n}000",
            f"assert phone_mask('{'9' * 5}') is None",
            f"#define RG_FORMAT 0x{_hex(rng, 8)}",
            f"titulares.filter(lote={n}).count()",
        ]
    )


_MAKERS = {
    "git hash": _git,
    "guid": _guid,
    "uuid without context": _uuid,
    "version": _version,
    "timestamp": _timestamp,
    "path": _path,
    "build id": _build,
    "code": _code,
}
PER_CATEGORY = 250


def technical():
    """Harmless technical lines by category, the same ones on every run."""
    for name, make in _MAKERS.items():
        rng = random.Random(name)
        yield name, [make(rng) for _ in range(PER_CATEGORY)]


# What the default mode already protects, with the label it has to keep.
SECRETS = {
    "cpf": (f"cpf {s.CPF}", s.CPF, "CPF"),
    "bare cpf": (f"cpf={s.CPF_BARE}", s.CPF_BARE, "CPF"),
    "cnpj": (f"cnpj {s.CNPJ}", s.CNPJ, "CNPJ"),
    "new cnpj": (f"cnpj {s.CNPJ_ALNUM}", s.CNPJ_ALNUM, "CNPJ"),
    "card": (f"card {s.CARD}", s.CARD, "CREDIT_CARD"),
    "mail": (f"mail {s.EMAIL}", s.EMAIL, "EMAIL"),
    "ip": ("from 10.0.0.7:8080", "10.0.0.7", "IP"),
    "aws": (f"key {s.AWS}", s.AWS, "AWS_KEY"),
    "github": (f"key {s.GITHUB}", s.GITHUB, "GITHUB_TOKEN"),
    "provider key": (f"key {s.VENDOR_KEY}", s.VENDOR_KEY, "API_KEY"),
    "jwt": (f"jwt {s.JWT}", s.JWT, "JWT"),
    "bearer": (f"Authorization: Bearer {s.ALNUM}", s.ALNUM, "AUTH_TOKEN"),
    "pem": (f"pem\n{s.PRIVATE_KEY}\nend", s.PRIVATE_KEY, "PRIVATE_KEY"),
    "database": (f"url {s.DB_URL}", s.DB_URL, "DB_URL"),
    "url": ("git https://bob:hunter2@example.com/r", "bob:hunter2@example.com", "URL_CREDENTIAL"),
    "password": ("DB_PASSWORD=hunter2", "hunter2", "SECRET"),
    "json password": ('{"password":"hunter2"}', "hunter2", "SECRET"),
}

PHONE = "(11) 91234-5678"
UUID4 = "3f2b8c1e-9d4a-4c7b-8e21-5a6f7b8c9d0e"
RG = "12.345.678-9"
CNH = "12345678900"
CEP = "01310-100"
NAME = "Fulana de Souza Teste"
STREET = "Rua das Flores"

# Personal data the default mode is documented not to find.
PERSONAL = {
    "phone with area code": f"ligar para {PHONE} amanha",
    "phone abroad": "call +1 415 555 2671 now",
    "bare phone with context": "telefone: 11912345678",
    "pix by random key": f"chave pix: {UUID4}",
    "pix by phone": "pix 11912345678",
    "rg": f"RG: {RG}",
    "cnh": f"CNH {CNH}",
    "cep": f"CEP {CEP}",
    "street": f"mora na {STREET}, 123, apto 45",
    "full name": f"nome completo: {NAME}",
    "holder": f"Titular: {NAME}",
}


def reference():
    """Every text of the corpus by name, for the frozen outputs of the default mode."""
    for name, lines in technical():
        yield f"technical/{name}", "\n".join(lines)
    for name, (text, _, _) in SECRETS.items():
        yield f"secret/{name}", text
    for name, text in PERSONAL.items():
        yield f"personal/{name}", text
    everything = [text for text, _, _ in SECRETS.values()]
    yield "mixed", "\n".join([*everything, *PERSONAL.values(), *everything])
