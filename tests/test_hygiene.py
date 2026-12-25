import json
import shutil
import subprocess
from pathlib import Path

from conftest import ROOT

from kuro_veil import guard_setup

SCRIPT = ROOT / "scripts/hygiene.ps1"
SHELL = shutil.which("pwsh") or shutil.which("powershell")
# The client names its own folder. The hook had that name in front of it once, and must not again.
CLIENT = guard_setup.settings_path("folder", Path()).parent.name.removeprefix(".")
OLD_NAME = f"{CLIENT}-guard"


def test_the_old_name_of_the_hook_is_gone():
    names = ("README.md", "SECURITY.md", "CHANGELOG.md", "CONTRIBUTING.md", "pyproject.toml")
    files = [ROOT / name for name in names]
    for folder in ("docs", "src", "tests", "installer", "scripts", "tools"):
        files += [p for p in (ROOT / folder).rglob("*") if p.suffix in (".md", ".py", ".ps1")]
    assert len(files) > 50
    assert [p.name for p in files if OLD_NAME in p.read_text("utf-8").lower()] == []


if SHELL:

    def powershell(folder, line):
        command = f". '{SCRIPT}'; $found = @({line}); ConvertTo-Json -Compress -InputObject $found"
        done = subprocess.run(
            [SHELL, "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", command],
            cwd=folder,
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert done.stderr == ""
        return json.loads(done.stdout)

    def find(folder, imposed=(), words=("acme", "jo do")):
        def listed(values):
            return "@(" + ", ".join("'" + v.replace("'", "''") + "'" for v in values) + ")"

        files = sorted(p.relative_to(folder).as_posix() for p in folder.rglob("*") if p.is_file())
        given = " ".join(map(listed, (files, words, imposed)))
        return powershell(folder, f"Find-PrivateWord {given}")

    def test_an_imposed_name_covers_itself_and_nothing_else(tmp_path):
        (tmp_path / "src").mkdir()
        lines = [
            'get("ACME_DIR")',
            'get("ACME_DIR")  # as Acme asks',
            'get("ACME_DIR_2")',
            'get("MY-ACME_DIR")',
            'get("acme_dir")',
            "nothing here",
            "written by Jo Do",
            'folder = ".acme"',
            'folder = ".acme/x"',
        ]
        (tmp_path / "src/a.py").write_text("\n".join(lines), "utf-8")
        (tmp_path / "src/b.py").write_text(lines[0] + "\n", "utf-8")
        every = [f"src/a.py:{n}" for n in (1, 2, 3, 4, 5, 7, 8, 9)]
        assert find(tmp_path) == [*every, "src/b.py:1"]
        imposed = ["src/a.py: ACME_DIR", 'src/a.py: ".acme"']
        # Not a phrase around it, a longer or a differently written name, nor another file.
        left = [f"src/a.py:{n}" for n in (2, 3, 4, 5, 7, 9)]
        assert find(tmp_path, imposed) == [*left, "src/b.py:1"]
        assert find(tmp_path, ["src: ACME_DIR", "src/*: ACME_DIR", "ACME_DIR"]) == find(tmp_path)

    def test_text_that_is_not_plain_utf_8_with_lf_is_found(tmp_path):
        contents = {
            "good.md": "caf\u00e9 \u25cf \u2588\n".encode(),
            "crlf.md": b"a\r\n",
            "latin.md": b"caf\xe9\n",
            "cat.md": "\U0001f408\n".encode(),
            "logo.png": b"\x89PNG\r\n",
        }
        for name, data in contents.items():
            (tmp_path / name).write_bytes(data)
        listed = ", ".join(f"'{name}'" for name in [*contents, "gone.md"])
        assert powershell(tmp_path, f"Find-BadText @({listed})") == [
            "crlf.md: CR",
            "latin.md: not UTF-8",
            "cat.md: emoji",
        ]

    def test_commits_by_others_are_found(tmp_path):
        commits = [
            "1|Me <m@x>|Me <m@x>|fix: a | b, seen by: nobody",
            "2|Other <o@x>|Me <m@x>|fix",
            "3|Me <m@x>|me <m@x>|fix",
            "4|Me <m@x>|Me <m@x>|fix\n\nCo-Authored" + "-By: Other <o@x>",
        ]
        listed = ", ".join(f"'{commit}'" for commit in commits)
        found = powershell(tmp_path, f"Find-ForeignCommit @({listed}) 'Me <m@x>'")
        assert found == ["2: identity", "3: identity", "4: credit"]

    def test_the_old_name_of_the_hook_would_be_caught(tmp_path):
        variable = f"{CLIENT.upper()}_PROJECT_DIR"
        texts = {
            "README.md": ["kuro-veil hook guard", f"kuro-veil hook {OLD_NAME}"],
            "src/kuro_veil/guard_hook.py": [
                f'HOOK = "{OLD_NAME}"',
                'HOOK = "guard"',
                f'get("{variable}")',
                f'get("{variable}")  # {OLD_NAME}',
            ],
        }
        for name, lines in texts.items():
            (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
            (tmp_path / name).write_text("\n".join(lines), "utf-8")
        # What the client dictates is accepted in its file, and that does not cover the old name.
        imposed = [f'src/kuro_veil/guard_hook.py: "{variable}"']
        caught = [f"src/kuro_veil/guard_hook.py:{n}" for n in (1, 4)]
        assert find(tmp_path, imposed, [CLIENT]) == ["README.md:2", *caught]
