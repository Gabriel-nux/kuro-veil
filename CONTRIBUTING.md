# Contributing

## Requirements

- Python 3.10 or later, and `git`.
- Windows, Linux, or macOS. The installer and the executables can only be built and tested on Windows.
- For the full gate, also [gitleaks](https://github.com/gitleaks/gitleaks) and
  [actionlint](https://github.com/rhysd/actionlint) on your `PATH`.

## Setup

Windows, in PowerShell:

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"
```

Linux and macOS:

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e ".[dev]"
```

## Tests and the gate

| Command | What it covers | Where |
|---|---|---|
| `python -m pytest` | The whole suite | Anywhere |
| `python -m ruff check .` | Lint | Anywhere |
| `python -m pytest tests/check_package.py` | The sdist and the wheel, built in a temporary folder. Needs `pip install -e ".[dev,release]"` | Anywhere |
| `python installer/build_windows.py` | Builds both executables into `dist/`. Needs `pip install -e ".[dev,build]"` | Windows |
| `powershell -ExecutionPolicy Bypass -File scripts/check_all.ps1` | The full gate: the suite, the lint, the packages, the executables in `dist/`, the scanners, the workflows, and the text format. Needs `pip install -e ".[dev,build,release,audit]"` | Windows |

The gate names every check it could not run. On Linux and macOS, the suite and the lint are enough
before a pull request: CI runs the suite on the three systems, and the rest of the gate once.

The time budget is 50 ms on an idle machine. On a slow or busy one, set
`KURO_VEIL_LATENCY_BUDGET_MS=250`, as CI does.

`tests/check_e2e.py` installs and removes the program for real. It only runs in CI, or on a machine
that can be thrown away.

## Pull requests

- One change each, with a title such as `fix: mask bearer tokens after a tab`. For anything large,
  open an issue first.
- **Every fix ships with a test** that fails without it. Skipped tests are not accepted: a skip
  fails the run, and tests for another system are listed by name.
- **Synthetic data only.** Never paste a real document number, token, or log into an issue, a
  test, or a commit.
- Whatever a user can notice gets a line in `CHANGELOG.md`.
- English, UTF-8, LF line endings, no emoji. Comments explain why, not what, and only where the code
  cannot.
- Something that lets sensitive data through is not a pull request or a public issue. See the
  [security policy](SECURITY.md).

## No runtime dependencies

The package runs on the standard library alone, and a change that adds a dependency is not accepted.
Whoever installs a tool that sees their secrets should only have to trust one project.

- PyYAML is optional, behind the `config` extra, and only reads a `.kuroveil.yaml` written by hand.
- Tools for tests, builds, and artwork go in the other extras of `pyproject.toml`, and never into
  `src/kuro_veil/`.
- **No network code.** A test walks the syntax tree of the package and fails on any import outside a
  fixed list.

## Adding a detector

1. Add the pattern to `src/kuro_veil/detectors.py`. Anchor the left side and keep it
   linear: no nested or overlapping unbounded quantifiers.
2. If the format has a checksum, validate it in `validators.py`.
3. Add positive cases, near misses, and an adversarial input to the tests.
4. Add the entity to the table in `README.md`.
