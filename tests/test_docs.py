import re

import pytest
from conftest import ROOT

from kuro_veil import cli, guard_hook
from kuro_veil.config import parse_config
from kuro_veil.detectors import LABELS
from kuro_veil.sanitizer import Sanitizer
from kuro_veil.strict_pii import STRICT_LABELS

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


def test_links_work_outside_the_repository():
    # PyPI shows the same text and has no other file of the project.
    links = re.findall(r"\]\(([^)\s]+)\)", README) + re.findall(r'(?:src|href)="([^"]+)"', README)
    assert len(links) > 10
    assert [link for link in links if not link.startswith(("https://", "#"))] == []
    names = re.findall(r"kuro-veil/(?:blob/)?main/([^)#\"\s]+)", README)
    assert len(names) > 5 and [name for name in names if not (ROOT / name).is_file()] == []


def test_every_label_is_documented():
    documented = re.findall(r"^\| `([A-Z_]+)` \|", README, flags=re.MULTILINE)
    assert sorted(documented) == sorted(LABELS)


def test_every_strict_label_is_documented():
    section = README.split("## Personal data: `--strict-pii`")[1].split("\n## ")[0]
    assert sorted(re.findall(r"\| `([A-Z_]+)` \|", section)) == sorted(STRICT_LABELS)


def test_every_event_of_the_guard_is_documented():
    section = README.split("## Guard")[1].split("\n## ")[0]
    assert re.findall(r"^\| `(\w+)` \|", section, flags=re.MULTILINE) == sorted(
        guard_hook.TOOLS, key=("Read", "Grep", "Bash", "PowerShell").index
    )


def test_commands_in_the_readme_exist():
    names = set(re.findall(r"kuro-veil (guard|vault|restore|mascot|menu)\b", README))
    assert names == {"guard", "vault", "restore", "mascot", "menu"}
    for name in sorted(names - {"menu"}):
        with pytest.raises(SystemExit) as finished:
            cli.main([name, "--help"])
        assert finished.value.code == 0


@pytest.mark.parametrize(
    ("text", "expected"),
    [("emp-123456", "[EMPLOYEE_ID_1]"), ("+55 (11) 91234-5678", "[PHONE_1]")],
)
def test_config_example_works(text, expected):
    example = README.split("### Configuration")[1].split("```yaml")[1].split("```")[0]
    config = parse_config(example)
    assert Sanitizer(config.detectors, config.allow).sanitize(text)[0] == expected
