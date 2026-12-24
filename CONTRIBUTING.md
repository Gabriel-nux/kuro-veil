# Contributing

## Setup

```sh
python -m venv .venv
. .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
pytest
```

On Windows, `scripts/check_all.ps1` runs the full gate: tests, linters, secret scan,
workflow audit, and line endings.

To build the Windows installer, run `pip install -e ".[build]"` and then
`python installer/build_windows.py`. The gate checks whatever is in `dist/`.

## Ground rules

- **Synthetic data only.** Never paste a real document number, token, or log into an
  issue, a test, or a commit.
- **No runtime dependencies.** The package runs on the standard library. PyYAML is
  optional and only reads `.kuroveil.yaml`.
- **No network code.** A test walks the syntax tree of the package and fails on it.
- **Every fix ships with a test** that fails without it. Skipped tests are not accepted.
- **Comments explain why**, not what, and only where the code cannot.

## Adding a detector

1. Add the pattern to `src/kuro_veil/detectors.py`. Anchor the left side and keep it
   linear: no nested or overlapping unbounded quantifiers.
2. If the format has a checksum, validate it in `validators.py`.
3. Add positive cases, near misses, and an adversarial input to the tests.
4. Add the entity to the table in `README.md`.
