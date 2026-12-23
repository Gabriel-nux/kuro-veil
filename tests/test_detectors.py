import json
import os
import time

import pytest
import samples as s

from kuro_veil.detectors import BUILTIN, is_sensitive_key
from kuro_veil.sanitizer import Sanitizer


def clean(text):
    return Sanitizer().sanitize(text)[0]


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (f"cpf {s.CPF}.", "cpf [CPF_1]."),
        (f"cpf={s.CPF_BARE}", "cpf=[CPF_1]"),
        (f"CPF{s.CPF_BARE}", "CPF[CPF_1]"),
        ("id 529 982 247 25 ok", "id [CPF_1] ok"),
        (f"cnpj {s.CNPJ}", "cnpj [CNPJ_1]"),
        ("cnpj 11222333000181", "cnpj [CNPJ_1]"),
        (f"cnpj {s.CNPJ_ALNUM}", "cnpj [CNPJ_1]"),
        (f"card {s.CARD} 12/28", "card [CREDIT_CARD_1] 12/28"),
        (f"card {s.CARD} 123", "card [CREDIT_CARD_1] 123"),
        (f"order 1234 {s.CARD}", "order 1234 [CREDIT_CARD_1]"),
        ("amex 3782 822463 10005", "amex [CREDIT_CARD_1]"),
        (f"mail <{s.EMAIL}>", "mail <[EMAIL_1]>"),
        ("mail o'brien@example.com", "mail [EMAIL_1]"),
        ("mail jo\u00e3o@example.com.br", "mail [EMAIL_1]"),
        ("mail jos\udce9@example.com", "mail [EMAIL_1]"),
        ("from 10.0.0.7:8080", "from [IP_1]:8080"),
        ("peer [2001:db8::1]:443", "peer [[IP_1]]:443"),
        ("peer 2001:db8::1: refused", "peer [IP_1]: refused"),
        (f"key {s.AWS}", "key [AWS_KEY_1]"),
        (f"key {s.GITHUB}", "key [GITHUB_TOKEN_1]"),
        (f"key {s.GITHUB_FINE}", "key [GITHUB_TOKEN_1]"),
        (f"key {s.LLM_KEY}", "key [API_KEY_1]"),
        (f"key {s.LLM_PROJECT_KEY}", "key [API_KEY_1]"),
        (f"key {s.LEGACY_KEY}", "key [API_KEY_1]"),
        (f"jwt {s.JWT}", "jwt [JWT_1]"),
        (f"pem\n{s.PRIVATE_KEY}\nend", "pem\n[PRIVATE_KEY_1]\nend"),
        (f"url {s.DB_URL}.", "url [DB_URL_1]."),
        ("url redis://:p4ss@cache:6379/0", "url [DB_URL_1]"),
        ("url mysql://root:p4ss@db/x", "url [DB_URL_1]"),
        ("url mongodb+srv://u:p4ss@c.example.net/x", "url [DB_URL_1]"),
        ("git https://bob:hunter2@example.com/r", "git https://[URL_CREDENTIAL_1]/r"),
        (f"Authorization: Bearer {s.ALNUM}", "Authorization: Bearer [AUTH_TOKEN_1]"),
        ('-H "Authorization: Basic Zm9vOmJhcg=="', '-H "Authorization: Basic [AUTH_TOKEN_1]"'),
        ("Authorization: opaque", "Authorization: [AUTH_TOKEN_1]"),
        ('Authorization: Digest nonce="b", x="6"', "Authorization: Digest [AUTH_TOKEN_1]"),
        (f"got bearer {s.ALNUM}", "got bearer [AUTH_TOKEN_1]"),
    ],
)
def test_entity(text, expected):
    assert clean(text) == expected


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("DB_PASSWORD=hunter2", "DB_PASSWORD=[SECRET_1]"),
        ("export API_KEY=abc,def;ghi # prod", "export API_KEY=[SECRET_1] # prod"),
        ("DB_PASSWORD=correct horse battery\r\nX=1", "DB_PASSWORD=[SECRET_1]\r\nX=1"),
        ("  password: hunter2", "  password: [SECRET_1]"),
        ("INFO: password = hunter2", "INFO: password = [SECRET_1]"),
        ('{"password":"hun\\"ter2","n":1}', '{"password":"[SECRET_1]","n":1}'),
        ('"{\\"clientSecret\\":\\"abc\\"}"', '"{\\"clientSecret\\":\\"[SECRET_1]\\"}"'),
        ('log "\\npassword=abc"', 'log "\\npassword=[SECRET_1]"'),
        ("GET /?user=x&token=abc&page=2", "GET /?user=x&token=[SECRET_1]&page=2"),
        ("Server=db;Password=abc;Port=1", "Server=db;Password=[SECRET_1];Port=1"),
        ('password: str = "hunter2"', 'password: str = "[SECRET_1]"'),
        ('PASSWORD = """hunter2"""', 'PASSWORD = """[SECRET_1]"""'),
        ("PGPASSWORD=abc psql", "PGPASSWORD=[SECRET_1]"),
        ("run --db-password hunter2 -v", "run --db-password [SECRET_1] -v"),
        ("run --token=abc", "run --token=[SECRET_1]"),
        ("<password>hunter2</password>", "<password>[SECRET_1]</password>"),
        ("X-Api-Key: abc", "X-Api-Key: [SECRET_1]"),
        ("ALTER ROLE a WITH PASSWORD 'abc';", "ALTER ROLE a WITH PASSWORD '[SECRET_1]';"),
        ("CREATE USER a IDENTIFIED BY 'abc';", "CREATE USER a IDENTIFIED BY '[SECRET_1]';"),
        ("DB_PASS=${DB_PASS:-hunter2}", "DB_PASS=[SECRET_1]"),
    ],
)
def test_sensitive_pairs(text, expected):
    assert clean(text) == expected


@pytest.mark.parametrize(
    "text",
    [
        "order 52998224726 at 1766500000000",
        "job 20261223143000 done",
        "trace 550e8400-e29b-41d4-a716-446655440000",
        "sha 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
        "ratio 0.4111111111111111",
        "max_tokens=4096 total_tokens: 12 token_count=3",
        "tests pass: 12",
        "PWD=/home/jane",
        "password: null",
        "DB_PASSWORD=${DB_PASSWORD}",
        "token = get_token()",
        "std::vector<int> a; ns::call()",
        "at 12:34:56.789 mac 00:1a:2b:3c:4d:5e",
        "listening on 127.0.0.1:80 and [::1]:80",
        "release v1.2.3.4",
        "Bearer authentication required",
        "import sk-learn-compatible-estimator-names",
    ],
)
def test_near_misses_are_left_alone(text):
    assert clean(text) == text


@pytest.mark.parametrize(
    "key", ["dbPassword", "APIKey", "aws.secret-access.key", "TOKEN_2", "smtp_pass"]
)
def test_sensitive_keys(key):
    assert is_sensitive_key(key)


@pytest.mark.parametrize(
    "key", ["public_key", "keyboard", "password_reset_url", "PWD", "monkey", "42"]
)
def test_ordinary_keys(key):
    assert not is_sensitive_key(key)


def test_tokens_survive_json_and_url_escaping():
    logged = json.dumps({"m": f"a\n{s.GITHUB}\n{s.AWS}\n{s.JWT}\n{s.DB_URL}"})
    result = clean(logged)
    assert result == '{"m": "a\\n[GITHUB_TOKEN_1]\\n[AWS_KEY_1]\\n[JWT_1]\\n[DB_URL_1]"}'
    assert clean(f"next=%2F%3Ft%3D{s.GITHUB}") == "next=%2F%3Ft%3D[GITHUB_TOKEN_1]"


def test_single_line_private_key():
    logged = json.dumps(s.PRIVATE_KEY)
    assert clean(logged) == '"[PRIVATE_KEY_1]"'


def test_truncated_private_key_is_still_hidden():
    head = s.PRIVATE_KEY.rsplit("\n", 1)[0]
    result = clean(f"{head}\nnext line")
    assert result.startswith("[PRIVATE_KEY_1]")
    assert s.ALNUM[:20] not in result
    assert result.endswith("next line")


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
}


@pytest.mark.parametrize("name", ADVERSARIAL)
def test_builtin_patterns_stay_linear(name):
    text = ADVERSARIAL[name]
    assert len(text) >= SIZE * 0.99
    for index, detector in enumerate(BUILTIN):
        best = 1000 * min(_elapsed(detector, text) for _ in range(3))
        assert best < BUDGET_MS, f"{detector.label} #{index} took {best:.1f} ms"


def _elapsed(detector, text):
    start = time.perf_counter()
    for _ in detector.find(text):
        pass
    return time.perf_counter() - start
