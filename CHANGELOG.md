# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the
project uses [Semantic Versioning](https://semver.org/).

## [0.2.0] - 2026-12-25

### Added

- An interactive console. `kuro-veil` with no arguments opens it on a terminal, and so does
  `kuro-veil menu`. It masks the clipboard, pasted text, files, and directories, restores them from
  a map, and audits without changing anything. `--no-anim` keeps the screen still.
- `kuro-veil-setup.exe`, a Windows installer that needs neither Python nor administrator rights. It
  checks every file against its SHA-256, adds shortcuts and a `PATH` entry, and undoes everything if
  any step fails.
- A Config screen in the console, on `7` or `c`. It turns `--strict-pii`, the animation, and each
  detector on or off, with a short description of each. Changes apply to the session or are saved to
  `.kuroveil.yaml`, which now takes `strict_pii` and `animation` too. A saved file needs no PyYAML.
- `IBAN`: bank accounts of the 89 countries in the IBAN registry, by country, exact length, format, and
  modulo 97. With it, 26 detectors are on by default.
- `kuro-veil mascot` shows the largest Kuro that fits, up to 53 x 64 pixels.
- `--strict-pii` also masks Pix keys, phone numbers, Brazilian ID cards, driving licenses, and postal
  codes, US Social Security and UK National Insurance numbers, street addresses, and full names. It is
  off by default, and adds 14 detectors.
- The Guard: a hook that blocks prompts, file reads, searches, and Bash and PowerShell commands with
  sensitive data before a coding session sends or runs them. Turn it on with `g` in the console or
  `kuro-veil guard on`. Coverage is partial: the output of commands and other tools are not checked.
- `--vault NAME` keeps the originals of a whole task in a private map, for `kuro-veil` and
  `kuro-veil restore`. `kuro-veil vault` lists and deletes them.
- Each release lists the SHA-256 of all its files, and carries a provenance that
  `gh attestation verify` checks against the commit it was built from.

### Changed

- With no arguments on a terminal, `kuro-veil` no longer waits for typed text. Use `kuro-veil -`
  for that. Pipes and options work as before.
- `menu`, `console`, `guard`, `hook`, and `vault` are commands now, so a file with one of those names
  needs a path, as in `kuro-veil ./menu`.
- Scanning is faster, with the same results. For the slowest 50 KB test inputs, 95% of the runs take
  under 40 ms on a developer machine.
- Uninstalling turns the Guard off first, and says so if private maps stay behind.
- Uninstalling goes on to the end when a folder of the Start menu or the Desktop is missing, and never
  says that nothing was changed after removing something. Doing it again is harmless.
- While the Guard is on, Kuro has company: a fox, drawn with half blocks in 24-bit color.
- Kuro has a new look: pixel art made of half blocks, in 24-bit color over a transparent background,
  at the speed of the original animation. Without color he is an outline, and where block characters
  cannot be written, the outline is plain ASCII.
- The full home screen opens from 80 x 24, instead of 84 x 24.
- While the console or an animation is on screen, the Windows console uses UTF-8. The previous code
  pages and window title come back at the end.

### Fixed

- Values right after an escape, as `\n` in a JSON log, `%3D` in a query string, or `\u0026`, were left in
  clear text by some detectors: CNPJs, numbers printed in groups, command-line flags, SQL passwords,
  and every field that `--strict-pii` looks for. An escaped separator between a field and its value, as in
  `ssn%3D` or `\"cep\":\"`, is read too.
- An e-mail address glued to another one, as in `a@example.com-b@example.com`, was left in clear text.
- A long run of glued JWT openings or `-u=` flags took time that grew with the square of its length.
- The packages hold the program and nothing else. Built from a used working copy, they could also take
  draft tests and any file that an older build had listed.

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
