import re

import pytest
from conftest import ROOT

from kuro_veil import cli
from kuro_veil.config import parse_config
from kuro_veil.detectors import LABELS
from kuro_veil.sanitizer import Sanitizer

README = (ROOT / "README.md").read_text("utf-8")


def test_before_and_after_example_is_real(tmp_path, capfdbinary):
    block = README.split("## Before and after")[1].split("```")[1]
    _, source, masked, restored = re.split(r"^\$ .*\n", block, flags=re.MULTILINE)
    command = re.search(r'echo "(.*)"', block)
    path, saved = tmp_path / "ticket.txt", tmp_path / "ticket.map.json"
    path.write_bytes(source.strip().encode())
    assert cli.main([str(path), "--map", str(saved), "-q"]) == 0
    assert capfdbinary.readouterr().out.decode() == masked.strip()

    path.write_text(command[1])
    assert cli.main(["restore", "--map", str(saved), str(path)]) == 0
    assert capfdbinary.readouterr().out.decode() == restored.strip()


def test_every_label_is_documented():
    documented = re.findall(r"^\| `([A-Z_]+)` \|", README, flags=re.MULTILINE)
    assert sorted(documented) == sorted(LABELS)


@pytest.mark.parametrize(
    ("text", "expected"),
    [("emp-123456", "[EMPLOYEE_ID_1]"), ("+55 (11) 91234-5678", "[PHONE_1]")],
)
def test_config_example_works(text, expected):
    example = README.split("### Configuration")[1].split("```yaml")[1].split("```")[0]
    config = parse_config(example)
    assert Sanitizer(config.detectors, config.allow).sanitize(text)[0] == expected
