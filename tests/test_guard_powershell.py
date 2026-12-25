import os
import random
from pathlib import Path

import pytest
import samples as s

from kuro_veil import powershell, private_state
from kuro_veil.errors import Blocked
from kuro_veil.guard import Guard


@pytest.fixture
def project(tmp_path):
    root = tmp_path / "my project"
    (root / "src").mkdir(parents=True)
    (root / "README.md").write_text("# Demo\n", "utf-8")
    (root / "src/app.py").write_text("print('hello')\n", "utf-8")
    (root / "a note.txt").write_text("clean\n", "utf-8")
    (root / "secret.txt").write_text(f"cpf {s.CPF}\n", "utf-8")
    (tmp_path / "outside.txt").write_text("clean\n", "utf-8")
    return root


def allowed(project, line):
    try:
        Guard(project, [project], private=private_state.folder()).powershell(line)
    except Blocked:
        return False
    return True


BENIGN = [
    "Get-ChildItem",
    "Get-ChildItem -Path src -Recurse -File -Filter *.py",
    "gci src/*.py -Name",
    "dir | Select-Object -First 5 -Property Name,Length | Format-Table -AutoSize",
    "ls src; Get-Location\nGet-Date -Format 'yyyy-MM-dd'",
    "Get-Content README.md",
    "gc 'a note.txt' | Select-String -Pattern 'cle(a|e)n$' -SimpleMatch",
    'Select-String "print\\(" src/app.py -Context 2,3',
    "Get-Content README.md |\n  Measure-Object -Line",
    "Set-Location src; Get-Content app.py",
    "Test-Path missing.txt -PathType Leaf",
    "Get-Item README.md | Format-List *",
    "New-Item -ItemType Directory -Path build -Force",
    "mkdir build; Copy-Item README.md build/README.md",
    "Remove-Item build -Recurse -Force",
    "Move-Item secret.txt private.txt",
    "Write-Output 'all $done (really)' done",
    "git status --short",
    "git log --oneline -5 2>&1 | Select-String fix",
    'git commit -m "Fix the parser (again) \u2014 it\'s done"',
    "git add *.py",
    "git log '--format=%h %s' 2>$null | Out-String -Width 200",
    "python -m pytest -q tests 2>&1 | Select-Object -Last 20",
    "python src/app.py",
    "npm run build",
    "npm test 2>&1",
    "pip install requests==2.32.0",
    "cargo build --release",
]
# Put together from pieces. Spelled out, an antivirus can take these for a script that steals data
# and lock the file in a new clone.
CALL, DOT, TICK, BLOCK = "&", ".", "`", "{ gc secret.txt }"
EACH, CLIP = "ForEach" + "-Object", "Clip" + "board"
NET, VARIABLE, DRIVE, HIVE = "[IO" + ".File]::Read", "$" + "env:", "Env" + ":", "HK" + "CU:"
SUSPECT = [
    f"Get-Content {VARIABLE}SECRET_FILE",
    f'Write-Output "{VARIABLE}TOKEN"',
    f"{CALL} 'cat' secret.txt",
    f"{DOT} ./script.ps1",
    f"Get-Content sec{TICK}ret.txt",
    f"Get-ChildItem | {EACH} {BLOCK}",
    f"if (1) {BLOCK}",
    f"{NET}AllText('secret.txt')",
    f"Get-ChildItem {DRIVE}",
    f"Get-Content {DRIVE}PATH",
    f"gci {HIVE}/Software",
    f"Get-{CLIP}",
    f"npm run 'a {CALL} type secret.txt'",
]
HOSTILE = [
    *SUSPECT,
    # What the shell would work out by itself.
    "Get-Content $HOME/x",
    'Write-Output "`$x"',
    "Get-Content (Get-ChildItem *.txt)",
    "Get-Content @args",
    "gci | % FullName",
    "gci | ? Name -like s*",
    "'secret.txt' | gc",
    "$x = 1",
    "@'\nsecret.txt\n'@",
    "# comment",
    "<# comment #> Get-Date",
    "git --% log",
    "Write-Output a --% b",
    # Quotes that are not what they seem.
    "Get-Content \u2018README.md\u2019",
    "Write-Output 'a \u2019; gc x; \u2018'",
    'Write-Output "a \u201d; gc x"',
    "Get-Content README.md \u2013Raw",
    "Get-Content\u00a0README.md",
    "Get-Content 'README'.md",
    "Get-Content README'.md'",
    "Get-Content 'it''s'",
    "Get-Content 'README.md",
    "Get-Content README.md\r",
    # Files that are not judged, or not only the ones on the line.
    "Get-Content secret.txt",
    "gc README.md,secret.txt",
    "type -LiteralPath secret.txt",
    "gc *.md",
    "gc 'READ[M]E.md'",
    "Select-String x *.txt",
    "Select-String -Path secret.txt cpf",
    "sls cpf secret.txt",
    "gci | sls cpf",
    "gci *.txt | gc",
    "gci src -Recurse | Select-Object | sls cpf",
    "sls a README.md | sls b",
    "Get-Content README.md | Select-String x secret.txt",
    "Get-Content missing.txt",
    "Get-Content ../outside.txt",
    "Get-ChildItem ../*",
    "Get-ChildItem ..",
    "Set-Location ..; Get-Content outside.txt",
    "Set-Location src; Get-Content ../secret.txt",
    "Set-Location src | Out-String",
    "Get-Content ~/x",
    "Get-Content /README.md",
    "Get-Content \\\\server\\share\\x",
    "Get-Content README.md:hidden",
    "Copy-Item secret.txt README.md; Get-Content README.md",
    "git checkout main; Get-Content README.md",
    "npm test; Get-Content README.md",
    # Stores that are not files.
    "gci Microsoft.PowerShell.Core\\Environment::PATH",
    "Get-Content C:README.md",
    # Parameters that are not spelled in full, unknown, or in the wrong place.
    "Get-Content README.md -Stream x",
    "Get-Content README.md -Tot 5",
    "Get-Content README.md -TotalCount",
    "Get-Content -Path",
    "Get-Content -Path README.md -Path secret.txt",
    "Get-Content README.md secret.txt",
    "Get-Content README.md -LiteralPath README.md",
    "Get-Content -Path:secret.txt",
    "Get-Content README.md -Wait",
    "Get-Content -Raw,secret.txt README.md",
    "Get-Content ,README.md",
    "Get-Content README.md,",
    "Get-ChildItem -s",
    "Get-Date -Format",
    # Commands nobody knows here.
    "Get-Process",
    "Set-Content x.txt y",
    "Microsoft.PowerShell.Management\\Get-Content README.md",
    "Get-Command git",
    "'Get-Content' README.md",
    "./tool.exe",
    "kuro-veil restore x",
    "python -m kuro_veil restore x",
    "python -c 'print(1)'",
    "node -e 1",
    "python secret.txt",
    "git show HEAD",
    "git log -p",
    "git diff",
    # What reaches a program is not what is on the line.
    "git commit -m 'say \"hi\"'",
    "git commit -m ''",
    "git add 'a b\\'",
    "git log -a.b",
    "git add a,b",
    "git log --format='%h %s'",
    "npm run %TOKEN%",
    "pytest *.py",
    # Redirections and separators.
    "Get-Content README.md > copy.txt",
    "Get-Content README.md 2> log.txt",
    "Get-Content < README.md",
    ">$null",
    "2>&1 Get-Date",
    "git status && git log",
    "git status || git log",
    "git status &",
    "| Get-Date",
    "Get-Date |",
    "Get-Date | ; Get-Date",
    f"Write-Output {s.CPF}",
    f"Write-Output '{s.CPF[:7]}' '{s.CPF[7:]}'",
    f"git commit -m 'for {s.EMAIL}'",
]


# Only Windows separates folders this way. Elsewhere it names a file that is not there.
BACKSLASHES = [
    "Get-Content -Path .\\README.md, src/app.py -TotalCount 20 -Encoding utf8",
    "sls hello src\\app.py | Select-Object -Last 3",
]
(BENIGN if os.name == "nt" else HOSTILE).extend(BACKSLASHES)


@pytest.mark.parametrize("line", BENIGN, ids=lambda line: ascii(line)[:50])
def test_plain_lines_go_on(project, line):
    assert allowed(project, line)


@pytest.mark.parametrize("line", HOSTILE, ids=lambda line: ascii(line)[:50])
def test_other_lines_are_blocked(project, line):
    assert not allowed(project, line)


def test_suspect_lines_are_not_spelled_out_here():
    source = Path(__file__).read_text("utf-8")
    assert [line for line in SUSPECT if line in source] == []


def test_words_belong_to_the_parameters_the_shell_gives_them_to():
    def paths(line):
        return [step.paths for steps in powershell.plan(line) for step in steps]

    assert paths("sls a b") == [["b"]]
    assert paths("sls -Path a b") == [["a"]]
    assert paths("sls -Pattern a b,c") == [["b", "c"]]
    assert paths("gc -TotalCount 3 a") == [["a"]]
    assert paths("gc '-Raw'") == [["-Raw"]]
    assert paths("cp a b; gci c/*/d; gci *.py") == [["a", "b"], ["c/"], ["."]]


def test_nothing_is_executed(project):
    for line in ("New-Item made.txt", "mkdir made.txt", "git init made.txt"):
        assert allowed(project, line)
    assert not (project / "made.txt").exists()


def test_lines_have_a_limit(project):
    from kuro_veil.guard import MAX_COMMAND

    assert allowed(project, "Write-Output " + "a " * 100)
    assert not allowed(project, "Write-Output " + "a " * MAX_COMMAND)


def test_random_lines_end_in_a_decision(project):
    rng = random.Random("powershell")
    pieces = [
        "gc", "Get-Content", "sls", "git", "secret.txt", "README.md", "-Path", "-Raw", "2>&1",
        *" \t\n'\"\\$`<>|&;(){}[]*?~#=@:,-/.!0a\u2019\u2013",
    ]  # fmt: skip
    for _ in range(4000):
        line = "".join(rng.choices(pieces, k=rng.randint(1, 14)))
        if allowed(project, line):
            assert not ("gc secret.txt" in line and "'" not in line and '"' not in line), line


if os.name == "nt":

    @pytest.mark.parametrize("name", ["README.md:x", "nul", "con.txt", "C:/Windows/win.ini"])
    def test_names_with_another_meaning_on_windows(project, name):
        assert not allowed(project, f"Get-Content {name}")

    def test_paths_of_git_bash_mean_something_else(project):
        inside = "/" + project.as_posix().replace(":", "", 1)
        assert not allowed(project, f"Get-ChildItem '{inside}'")
        assert not allowed(project, "python --file='/c/Windows/win.ini' x.py")
        assert allowed(project, f"Get-ChildItem '{project}'")
