# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the
project uses [Semantic Versioning](https://semver.org/).

## [0.2.0] - Unreleased

### Added

- An interactive console. `kuro-veil` with no arguments opens it on a terminal, and so does
  `kuro-veil menu`. It masks the clipboard, pasted text, files, and directories, restores them from
  a map, and audits without changing anything. `--no-anim` keeps the screen still.
- `kuro-veil-setup.exe`, a Windows installer that needs neither Python nor administrator rights. It
  checks every file against its SHA-256, adds shortcuts and a `PATH` entry, and undoes everything if
  any step fails.
- `kuro-veil mascot` shows the largest Kuro that fits, up to 84 x 40 characters.

### Changed

- With no arguments on a terminal, `kuro-veil` no longer waits for typed text. Use `kuro-veil -`
  for that. Pipes and options work as before.
- `menu` and `console` are commands now, so a file with one of those names needs a path, as in
  `kuro-veil ./menu`.
- Kuro is drawn in ASCII at 24 frames per second, with directional outlines and 24-bit color over a
  transparent background. Without color, the characters are the same.
- While the console or an animation is on screen, the Windows console uses UTF-8. The previous code
  pages and window title come back at the end.

## [0.1.1] - 2026-12-23

Upgrade from 0.1.0: it leaves some secrets in clear text.

### Security

- Secrets that were left in clear text are now masked: block and multi-word values under a
  Kubernetes `name`/`value` pair, `; PWD=` in connection strings, `curl -u user:"two words"`,
  SQL passwords starting with `$`, bearer tokens with JSON escapes, and JSON arrays with the
  comma on the next line.
- A long run of blanks after a bracketed value, and many unclosed CDATA sections, no longer
  take quadratic time.
- The pre-commit hook scans files whose names look like options, such as `--version`.

### Fixed

- A failed run with `--map --force` keeps the previous map.
- A failed clipboard write puts the previous text back on Windows.
- Directory mode refuses two outputs that resolve to the same file.
- Output is complete under `python -u`, and a closed `stderr` still ends in exit status 2.
- Clipboard text with NUL characters is refused, like any other binary input.
- `authorization=false` and similar settings are left alone, and digit-free unique local IPv6
  addresses are masked.

## [0.1.0] - 2026-12-23

### Added

- Detection of CPF, CNPJ (numeric and alphanumeric), and payment cards with checksum
  validation.
- Detection of cloud and vendor tokens, JWTs, private keys, database URLs, URL
  credentials, authorization headers, sensitive key/value pairs, e-mails, and IPv4/IPv6.
- Deterministic placeholders, an owner-only `--map` file, and a single-pass `restore`.
- Pipe, file, directory, and clipboard modes, plus `--check` for CI and pre-commit.
- Optional `.kuroveil.yaml` with custom rules under a bounded regex cost.
- Animated terminal mascot, drawn on `stderr` only.
