"""Random values, written by real serializers, must disappear whole."""

import json
import random
from textwrap import indent
from xml.sax.saxutils import escape

import pytest
import yaml

from kuro_veil.sanitizer import Sanitizer, restore

MARK = "zq7"
PUNCTUATION = [*"[]{}()<>,;:&|=+-_*!?@#$%^~./\\\"'` \n", "''", '""', "\\n", "]]>", "</"]

FORMATS = {
    "json": lambda v: json.dumps({"id": 1, "password": v, "n": 2}),
    "indented json": lambda v: json.dumps({"id": 1, "password": v, "n": 2}, indent=2),
    "json list": lambda v: json.dumps({"passwords": [v, v], "n": 2}),
    "indented json list": lambda v: json.dumps({"passwords": [v, v], "n": 2}, indent=2),
    "nested json": lambda v: json.dumps({"secret": {"a": [{"b": v}], "c": v}, "n": 2}),
    "json in json": lambda v: json.dumps({"body": json.dumps({"password": v, "n": 2})}),
    "json header": lambda v: json.dumps({"Authorization": "Digest " + v, "n": 2}),
    "yaml": lambda v: yaml.safe_dump({"db": {"password": v, "zone": 2}}),
    "yaml list": lambda v: yaml.safe_dump({"db": {"passwords": [v, v], "zone": 2}}),
    "yaml block": lambda v: yaml.safe_dump({"db": {"password": v}}, default_style="|"),
    "yaml quoted key": lambda v: f'"password": {v.split()[0]} {MARK}\nzone: 2',
    "kubernetes": lambda v: json.dumps([{"name": "DB_PASSWORD", "value": v}]),
    "kubernetes yaml": lambda v: yaml.safe_dump([{"name": "DB_PASSWORD", "value": v, "zone": 2}]),
    "kubernetes block": lambda v: (
        "- name: DB_PASSWORD\n" + indent(yaml.safe_dump({"value": v}, default_style="|"), "  ")
    ),
    "leading commas": lambda v: json.dumps(
        {"passwords": [v, v]}, indent=2, separators=("\n,", ":")
    ),
    "env": lambda v: "A=1\nDB_PASSWORD=" + v.replace("\n", "").replace(" #", "") + "\nB=2",
    "python": lambda v: f"connect(host='x', password={v!r}, port=1)",
    "sql": lambda v: "ALTER ROLE a PASSWORD '" + v.replace("\\", "").replace("'", "''") + "';",
    "xml": lambda v: f"<db><password>{escape(v)}</password><n>2</n></db>",
}


@pytest.mark.parametrize("name", FORMATS)
def test_random_secret_never_survives(name):
    rng = random.Random(name)
    for _ in range(400):
        glue = ["".join(rng.choices(PUNCTUATION, k=rng.randint(0, 3))) for _ in range(3)]
        value = MARK + MARK.join(glue) + MARK
        text = FORMATS[name](value)
        sanitizer = Sanitizer()
        masked, _ = sanitizer.sanitize(text)
        assert MARK not in masked, f"{text!r} -> {masked!r}"
        assert restore(masked, sanitizer.mapping)[0] == text
