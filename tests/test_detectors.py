import json
import re
import sys

import pytest
import samples as s

from kuro_veil.detectors import fold, is_sensitive_key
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
        ("?to=jane%40example.com&x=1", "?to=[EMAIL_1]&x=1"),
        (f"key_{s.VENDOR_KEY}", "key_[API_KEY_1]"),
        ("url mysql://root:p'w@db/x", "url [DB_URL_1]"),
        ("from 10.0.0.7:8080", "from [IP_1]:8080"),
        ("peer [2001:db8::1]:443", "peer [[IP_1]]:443"),
        ("peer 2001:db8::1: refused", "peer [IP_1]: refused"),
        (f"key {s.AWS}", "key [AWS_KEY_1]"),
        (f"key {s.GITHUB}", "key [GITHUB_TOKEN_1]"),
        (f"key {s.GITHUB_FINE}", "key [GITHUB_TOKEN_1]"),
        (f"key {s.VENDOR_KEY}", "key [API_KEY_1]"),
        (f"key {s.PROJECT_KEY}", "key [API_KEY_1]"),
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
        ('Authorization: Digest nonce="b", x="6"', "Authorization: [AUTH_TOKEN_1]"),
        (f"got bearer {s.ALNUM}", "got bearer [AUTH_TOKEN_1]"),
        ("got Bearer abcdefghijklmnopqrstuvwx", "got Bearer [AUTH_TOKEN_1]"),
        ("Authorization: OAuth abcdef", "Authorization: [AUTH_TOKEN_1]"),
        ('{"Authorization":"OAuth abc","n":1}', '{"Authorization":"[AUTH_TOKEN_1]","n":1}'),
        ('{"Authorization":"Digest a=\\"b\\""}', '{"Authorization":"[AUTH_TOKEN_1]"}'),
        ("card 6200 0000 0000 0000 05", "card [CREDIT_CARD_1]"),
        ("cnpj 12ABC34501DE35", "cnpj [CNPJ_1]"),
        ("mail \u0915\u093e@example.org", "mail [EMAIL_1]"),
        ("peer fdab::beef", "peer [IP_1]"),
        ("node:2001:db8::1", "node:[IP_1]"),
        ("http://[fdab::a]/", "http://[[IP_1]]/"),
        ("peer fdab::a", "peer [IP_1]"),
        ("got Bearer abc\\/demo1234", "got Bearer [AUTH_TOKEN_1]"),
        ("mail jane!tag@example.org", "mail [EMAIL_1]"),
        ("got Bearer demo1234", "got Bearer [AUTH_TOKEN_1]"),
        ("jwt eyJhbGciOiJub25lIn0.e30.", "jwt [JWT_1]"),
        ("card 4222 2222 2222 2", "card [CREDIT_CARD_1]"),
        ("mail jose\u0301@example.org", "mail [EMAIL_1]"),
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
        (
            "a:\n  password: |\n    one\n\n    two\n  b: 1",
            "a:\n  password: |\n    [SECRET_1]\n  b: 1",
        ),
        ('{"passwords":["one","two"],"n":[1]}', '{"passwords":[[SECRET_1]],"n":[1]}'),
        ('{"secret": {"password": "abc"}}', '{"secret": {[SECRET_1]}}'),
        ('{"password":\n  "abc"}', '{"password":\n  "[SECRET_1]"}'),
        ("<password> abc </password>", "<password>[SECRET_1]</password>"),
        ('{"name":"DB_PASSWORD","value":"abc"}', '{"name":"DB_PASSWORD","value":"[SECRET_1]"}'),
        ("- name: DB_PASSWORD\n  value: abc\n", "- name: DB_PASSWORD\n  value: [SECRET_1]\n"),
        ('<add key="Password" value="abc"/>', '<add key="Password" value="[SECRET_1]"/>'),
        ("password: | # prod\n  abc\nx: 1", "password: | # prod\n  [SECRET_1]\nx: 1"),
        ("PASSWORD 'pa''ss';", "PASSWORD '[SECRET_1]';"),
        ("PASSWORD='pa''ss';", "PASSWORD='[SECRET_1]';"),
        ('{"passwords":["a]b","c"],"n":1}', '{"passwords":[[SECRET_1]],"n":1}'),
        ("Server=db;PWD=demo;", "Server=db;PWD=[SECRET_1];"),
        ("Server=db;PWD=/x;", "Server=db;PWD=[SECRET_1];"),
        ('{"password":"null"}', '{"password":"[SECRET_1]"}'),
        ("<password><![CDATA[a<b]]></password>", "<password>[SECRET_1]</password>"),
        ("password={plain}demo", "password=[SECRET_1]"),
        ("DB_PASSWORD=[abc],xyz", "DB_PASSWORD=[SECRET_1]"),
        ("DB_PASSWORD=[abc] xyz", "DB_PASSWORD=[SECRET_1]"),
        ("f(passwords=['a'], b=1)", "f(passwords=[[SECRET_1]], b=1)"),
        ('{"password":\n  1234}', '{"password":\n  [SECRET_1]}'),
        ('{"password"\n:\n["a"]}', '{"password"\n:\n[[SECRET_1]]}'),
        ('{"password":"$SPRING2026"}', '{"password":"[SECRET_1]"}'),
        ("password: one\n  two\nx: 1", "password: [SECRET_1]\nx: 1"),
        ("- password: one\n  user: bob", "- password: [SECRET_1]\n  user: bob"),
        ("- password: |\n    one\n  user: bob", "- password: |\n    [SECRET_1]\n  user: bob"),
        ('{\n"password": 123, "n": 1}', '{\n"password": [SECRET_1], "n": 1}'),
        ("x PASSWORD=[one]two y", "x PASSWORD=[SECRET_1] y"),
        ("x PASSWORD=[one two]three y", "x PASSWORD=[SECRET_1] y"),
        ("password=[\n one,\n two]three\nx=1", "password=[SECRET_1]\nx=1"),
        ('{"passwords":[["a"],["b"]],"n":1}', '{"passwords":[[SECRET_1]],"n":1}'),
        ('{"passwords": [\n "a",\n "b"\n], "n": 1}', '{"passwords": [[SECRET_1]], "n": 1}'),
        ("password:\n  demo\nx: 1", "password:\n  [SECRET_1]\nx: 1"),
        ("passwords:\n- one\n- two\nx: 1", "passwords:\n[SECRET_1]\nx: 1"),
        ('password="one\ntwo"\nx=1', 'password="[SECRET_1]"\nx=1'),
        ('password="one\ntoken="two"', 'password="[SECRET_1]\ntoken="[SECRET_2]"'),
        ("PASSWORD 'one\ntwo';", "PASSWORD '[SECRET_1]';"),
        ("password=abc token='one #two'", "password=[SECRET_1]"),
        ('"password":\n  [one\n  two]\nx: 1', '"password":\n  [SECRET_1]\nx: 1'),
        ("export password:\n  one\nx: 1", "export password:\n  [SECRET_1]\nx: 1"),
        ('"password=\\"one\ntwo\\""', '"password=\\"[SECRET_1]\\""'),
        ("<password>one<![CDATA[</password>]]></password>", "<password>[SECRET_1]</password>"),
        ("curl " + '-u "user:two words" x', 'curl -u "[SECRET_1]" x'),
        ("curl " + "-u jane:abc https://x", "curl -u [SECRET_1] https://x"),
        (
            "- name: DB_PASSWORD\n  value: |\n    one\n    two\n- name: B",
            "- name: DB_PASSWORD\n  value: |\n    [SECRET_1]\n- name: B",
        ),
        (
            "- name: DB_PASSWORD\n  value: one two\n- name: B",
            "- name: DB_PASSWORD\n  value: [SECRET_1]\n- name: B",
        ),
        ("Server=db; PWD=/x;", "Server=db; PWD=[SECRET_1];"),
        ("curl " + '-u jane:"one two" x', "curl -u [SECRET_1] x"),
        ("curl " + "-u jane:'one two' x", "curl -u [SECRET_1] x"),
        ("ALTER ROLE a PASSWORD '$WINTER42';", "ALTER ROLE a PASSWORD '[SECRET_1]';"),
        ('{"passwords":["one"\n,"two"]}', '{"passwords":[[SECRET_1]]}'),
        ('{"passwords":["one"\n],"n":1}', '{"passwords":[[SECRET_1]],"n":1}'),
        (
            '{"Authorization":"Bearer abc\\/def\\u003d","n":1}',
            '{"Authorization":"Bearer [AUTH_TOKEN_1]","n":1}',
        ),
        ("Authorization: none-of-these", "Authorization: [AUTH_TOKEN_1]"),
        ("x" * 200 + ".password=abc", "x" * 200 + ".password=[SECRET_1]"),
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
        "OLDPWD=C:\\work",
        "password: null",
        "DB_PASSWORD=${DB_PASSWORD}",
        "GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}",
        "token = get_token()",
        "std::vector<int> a; ns::call()",
        "at 12:34:56.789 mac 00:1a:2b:3c:4d:5e",
        "listening on 127.0.0.1:80 and [::1]:80",
        "release v1.2.3.4",
        "Bearer authentication required",
        "import sk-learn-compatible-estimator-names",
        "docker run -u 1000:1000 image",
        "password=[SECRET_1]",
        "- name: DB_HOST\n  value: db",
        "password:\nnext line",
        "credentials: {}",
        'PASSWORD="$DB_PASSWORD"',
        "usage: tool <file> <token>",
        "ab::cd",
        "requiresAuthorization=false retries=3",
        "- name: DB_PASSWORD\n  value: ${DB_PASSWORD}",
    ],
)
def test_near_misses_are_left_alone(text):
    assert clean(text) == text


@pytest.mark.parametrize(
    "key", ["dbPassword", "APIKey", "aws.secret-access.key", "TOKEN_2", "smtp_pass"]
)
def test_sensitive_keys(key):
    assert is_sensitive_key(key)


@pytest.mark.parametrize("key", ["public_key", "keyboard", "password_reset_url", "monkey", "42"])
def test_ordinary_keys(key):
    assert not is_sensitive_key(key)


def test_tokens_survive_json_and_url_escaping():
    logged = json.dumps({"m": f"a\n{s.GITHUB}\n{s.AWS}\n{s.JWT}\n{s.DB_URL}"})
    result = clean(logged)
    assert result == '{"m": "a\\n[GITHUB_TOKEN_1]\\n[AWS_KEY_1]\\n[JWT_1]\\n[DB_URL_1]"}'
    assert clean(f"next=%2F%3Ft%3D{s.GITHUB}") == "next=%2F%3Ft%3D[GITHUB_TOKEN_1]"


@pytest.mark.parametrize(
    "text",
    [
        "ALTER USER a PASSWORD 'zq7\\'; ALTER USER b PASSWORD 'zq7';",
        "ALTER USER a PASSWORD 'zq7\\'zq7'; ALTER USER b PASSWORD 'zq7';",
        "password='zq7\\' token='zq7'",
    ],
)
def test_backslash_before_a_quote_is_read_both_ways(text):
    assert "zq7" not in clean(text)


def test_single_line_private_key():
    logged = json.dumps(s.PRIVATE_KEY)
    assert clean(logged) == '"[PRIVATE_KEY_1]"'


def test_truncated_private_key_is_still_hidden():
    head = s.PRIVATE_KEY.rsplit("\n", 1)[0]
    result = clean(f"{head}\nnext line")
    assert result.startswith("[PRIVATE_KEY_1]")
    assert s.ALNUM[:20] not in result
    assert result.endswith("next line")


@pytest.mark.parametrize("tail", ["QUJDREVGR0g=", "QUJD"])
def test_short_private_key_fragment_is_hidden(tail):
    head = "-----BEGIN " + "PRIVATE KEY-----"
    assert clean(f"{head}\n{tail}") == "[PRIVATE_KEY_1]"
    assert clean(f"{head}\n{tail}...") == "[PRIVATE_KEY_1]..."
    assert clean(f"{head}\n{tail} [truncated]") == "[PRIVATE_KEY_1] [truncated]"
    assert clean(f"{head}\n{s.ALNUM}\n{tail}\nnext line") == "[PRIVATE_KEY_1]\nnext line"


def test_folding_keeps_offsets_and_agrees_with_ignorecase():
    letter = re.compile("[a-z]", re.IGNORECASE)
    for code in range(sys.maxunicode + 1):
        char = chr(code)
        folded = fold(char)
        assert len(folded) == 1, hex(code)
        assert ("a" <= folded <= "z") == bool(letter.fullmatch(char)), hex(code)


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("next=password%3Dhunter2xyz", "next=password%3D[SECRET_1]"),
        ("token%3Dabc123xyz", "token%3D[SECRET_1]"),
        ("password%3D%3Dhunter2xyz", "password%3D[SECRET_1]"),
        ("1: 2001:db8::7334", "1: [IP_1]"),
        ("1:2001:db8::7334::", "1:2001:db8::7334::"),
        ("std::sort ::rg fdab::a", "std::sort ::rg [IP_1]"),
        ("node:fe80::1:2 //[ab::cd]", "node:[IP_1] //[[IP_2]]"),
    ],
)
def test_keys_and_addresses_next_to_other_tokens(text, expected):
    assert clean(text) == expected


def test_many_starts_before_one_token_do_not_hide_it():
    heads = "\u00e9eyJhbGc" * 50
    assert clean(f"{heads} {s.JWT} {heads}") == f"{heads} [JWT_1] {heads}"
    assert clean(f"{heads}.eyJabc.xyz") != f"{heads}.eyJabc.xyz"
    assert clean("-u=" * 50 + "a:hunter2xyz") == "-u=[SECRET_1]"
    assert clean("curl -u admin -u root:hunter2xyz") == "curl -u admin -u [SECRET_1]"
