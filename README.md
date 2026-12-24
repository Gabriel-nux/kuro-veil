# kuro-veil

[![CI](https://github.com/Gabriel-nux/kuro-veil/actions/workflows/ci.yml/badge.svg)](https://github.com/Gabriel-nux/kuro-veil/actions/workflows/ci.yml)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB)
![Runtime dependencies: none](https://img.shields.io/badge/runtime%20dependencies-none-2ea44f)
![Network access: none](https://img.shields.io/badge/network%20access-none-2ea44f)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

**Paste the log, not the secrets.** kuro-veil masks PII and credentials in AI prompts, logs,
CSVs, and SQL dumps before they leave your machine, and puts the original values back when
the answer returns. It never opens a network connection.

<p align="center">
  <img src="docs/assets/kuro-veil-ascii.gif" width="440" alt="Kuro, a black cat with purple eyes, drawn with colored ASCII characters">
</p>

```text
   -        \
   ]-------#|              █ ▄▀  █  █  █▀▀▄  ▄▀▀▄       █   █  █▀▀▀  █  █
   |###~{##)|              █▀▄   █  █  █▀▀▄  █  █  ▀▀▀  ▀▄ ▄▀  █▀▀   █  █
   \\{-}][{f|       /\     ▀  ▀   ▀▀   ▀  ▀   ▀▀          ▀    ▀▀▀▀  ▀  ▀▀▀▀
    |}[j)[}[|      /\
    |_~[_+~+[|    |[       v0.2.0  MASK SECRETS BEFORE THEY LEAVE THIS MACHINE
    |~i~_~i-_)\   |{
    |+_(1?<-?1)\   \|      ENGINE    :: PYTHON 3.13, NO DEPENDENCIES
    |<\  j-][<i>/  |)|     NETWORK   :: ZERO EGRESS (AST-VERIFIED)
    |~|  {?+illl~|  x|     DETECTORS :: 24 ACTIVE
    \+u |]+~__+<{XXr/      CONFIG    :: DEFAULT
   \--rz\-//  -----
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━╸●╺━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
╭─ MODULES ────────────────╮ ╭─ CLIPBOARD VEIL ───────────────────────────────────╮
│ ▸ [01] CLIPBOARD VEIL    │ │ Mask the text you just copied and put the clean    │
│   [02] LIVE SANITIZER    │ │ version back, ready to paste into a prompt.        │
│   [03] FILE / DIR SWEEP  │ │ $ kuro-veil --clip                                 │
│   [04] UNVEIL / RESTORE  │ ├─ SESSION LOG ──────────────────────────────────────┤
│   [05] AUDIT SCAN        │ │ [14:02:11] CLIP :: 2 API_KEY, 1 CPF                │
│   [06] MASCOT & DETECTORS│ │ [14:03:40] AUDIT :: CLEAN                          │
│                          │ │                                                    │
╰──────────────────────────╯ ╰────────────────────────────────────────────────────╯
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━╸●╺
[↑↓/jk] Move  [Enter] Run  [1-6] Quick  [a] Anim Off  [q/Esc] Quit AIR-GAPPED ░▒▓█▓
```

## Install

### Option 1: Windows installer (recommended, no Python required)

1. Download `kuro-veil-setup.exe` from the
   [Releases](https://github.com/Gabriel-nux/kuro-veil/releases) page.
2. Double-click it and press Enter twice.

That adds a Start Menu and a Desktop shortcut, and makes `kuro-veil` available in any new Command
Prompt or PowerShell window. It installs to `%LOCALAPPDATA%\KuroVeil` for the current user, so it
never asks for administrator rights. Remove it from **Settings > Apps** like any other program.

The executables are not code-signed, so Windows SmartScreen may warn about an unknown publisher.
Compare the hash with the one in `SHA256SUMS.txt`, on the same page, before you run it:

```bat
certutil -hashfile kuro-veil-setup.exe SHA256
```

`kuro-veil-setup.exe --silent` asks nothing, and `--help` lists the other options.

### Option 2: Python 3.10+ (Windows, Linux, macOS)

```sh
pipx install git+https://github.com/Gabriel-nux/kuro-veil
```

`pipx` puts the command on your `PATH`. Inside a virtual environment, `pip install` works too.

## Quick start

Run `kuro-veil` with no arguments to open the console. Copy some text, press Enter on
`CLIPBOARD VEIL`, and paste the clean version. Every module shows the command that does the same
thing, so scripts are one step away:

```sh
# PowerShell, bash, zsh
cat app.log | kuro-veil > clean.log
kuro-veil prompt.txt -o safe.txt --map prompt.map.json
kuro-veil restore --map prompt.map.json answer.txt
```

```bat
:: Windows Command Prompt
type app.log | kuro-veil > clean.log
echo cpf 529.982.247-25 | kuro-veil
```

## The console

Run `kuro-veil` with no arguments in a terminal, or `kuro-veil menu` from anywhere.

| Module | What it does |
|---|---|
| `[01]` Clipboard veil | Masks the clipboard in place with one Enter |
| `[02]` Live sanitizer | Masks text pasted into the terminal, without echoing it |
| `[03]` File / dir sweep | Writes a clean copy of a file or directory, with an optional map |
| `[04]` Unveil / restore | Puts the originals back, on the clipboard or in a file |
| `[05]` Audit scan | Lists files, entity types, and counts, and changes nothing |
| `[06]` Mascot & detectors | Shows Kuro up close and every active detector |

Move with the arrows or `j`/`k`, run with Enter or `1` to `6`, and leave with `q`. Press `a` or
pass `--no-anim` for a still screen. `kuro-veil menu --no-color` and `NO_COLOR=1` drop the colors.

- It never shows a value it masked: only types, counts, and placeholders.
- File names and errors lose their escape sequences before they reach the screen.
- It only opens on a real terminal. With a pipe, or any command-line option other than
  `--no-anim`, `kuro-veil` behaves as a plain filter.

## Before and after

```text
$ cat ticket.txt
Customer jane.doe@example.com (CPF 529.982.247-25) cannot check out.
DATABASE_URL=postgresql://app:s3cr3t@10.1.2.3:5432/main
Second report from jane.doe@example.com, card 4111 1111 1111 1111.

$ kuro-veil ticket.txt --map ticket.map.json | tee safe.txt
Customer [EMAIL_1] (CPF [CPF_1]) cannot check out.
DATABASE_URL=[DB_URL_1]
Second report from [EMAIL_1], card [CREDIT_CARD_1].

$ echo "Ask [EMAIL_1] to retry with another card." | kuro-veil restore --map ticket.map.json
Ask jane.doe@example.com to retry with another card.
```

The same value always gets the same placeholder, so the text still makes sense to whoever
reads it. If the input already contains something like `[EMAIL_1]`, that number is skipped.

## What it detects

| Placeholder | Covers | How it is confirmed |
|---|---|---|
| `CPF` | Brazilian individual ID, formatted or bare | Both check digits |
| `CNPJ` | Brazilian company ID, numeric and alphanumeric | Both check digits, timestamp filter |
| `CREDIT_CARD` | 13 to 19 digits, spaced, dashed, or bare | Network prefix, length, and Luhn |
| `EMAIL` | E-mail addresses, including Unicode local parts | Structure |
| `IP` | IPv4 and IPv6, except loopback and unspecified | Address parser |
| `AWS_KEY` | Access key IDs (`AKIA`, `ASIA`, ...) | Prefix and length |
| `GITHUB_TOKEN` | `ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_` | Prefix and length |
| `API_KEY` | `sk-` model provider keys, Stripe, Google, Slack, GitLab, npm, PyPI, SendGrid, Hugging Face | Prefix and length |
| `JWT` | Signed and unsigned tokens | Header shape |
| `AUTH_TOKEN` | `Authorization` headers and `Bearer` tokens | Header context; elsewhere, 20+ characters, or 6+ with a digit |
| `PRIVATE_KEY` | PEM and PGP blocks, including truncated ones | Block markers |
| `DB_URL` | PostgreSQL, MySQL, MariaDB, MongoDB, Redis, AMQP, SQL Server, ... | Scheme |
| `URL_CREDENTIAL` | `user:password@host` in any other URL | Structure |
| `SECRET` | Values next to a telling key: `.env`, JSON, YAML, XML, query strings, CLI flags, SQL `PASSWORD '...'` | Key name |

## Why not just regex?

- **Checksums, not shapes.** Any 11 digits look like a CPF and one number in ten passes Luhn.
  Order IDs, epoch milliseconds, and `20261223143000` stay readable.
- **Overlaps do not leak.** A database URL can contain an e-mail and an IP. Overlapping
  matches collapse into one placeholder that covers all of them, so no fragment survives.
- **Real log formats.** Tokens right after an escaped `\n` or `%3D`, UTF-16 files from
  PowerShell redirects, broken UTF-8, and private keys cut in half are all handled.
- **Reversible.** Undoing a `sed` script is guesswork. `restore` runs in a single pass and
  returns the original bytes.
- **No regex denial of service.** Every built-in pattern is tested against 50 KB hostile
  inputs with a 50 ms budget. Custom patterns must fit a fixed backtracking cost.
- **Fails closed.** On any error nothing is written to `stdout`, and the message never
  contains the text being processed.

## 100% offline guarantee

This is tested, not promised:

- A test parses the **syntax tree** of the package and allows only a fixed list of standard
  library modules. No `socket`, `http`, `urllib`, or third-party client can get in.
- Another test runs the real commands under a Python **audit hook** that aborts the process
  if a socket is ever touched.
- There are no runtime dependencies. PyYAML is optional and only reads `.kuroveil.yaml`.

See [`tests/test_offline.py`](tests/test_offline.py).

## Usage

| Command | Effect |
|---|---|
| `kuro-veil` | Open the console; with a pipe, sanitize `stdin` |
| `kuro-veil file.log -o clean.log` | Sanitize one file |
| `kuro-veil --in-dir logs --out-dir clean --map logs.map.json` | Sanitize a directory with shared placeholders |
| `kuro-veil --clip` | Sanitize the clipboard in place, ready to paste |
| `kuro-veil restore --clip --map m.map.json` | Restore the clipboard in place |
| `kuro-veil --check .env src/settings.py` | Report `file:line: LABEL`, write nothing |
| `kuro-veil --stats < app.log > clean.log` | Print the counts even when not on a terminal |
| `kuro-veil mascot` | Watch Kuro until Ctrl+C |

Outside the console, `stdout` carries **only** sanitized text. The summary, warnings, and the mascot go to
`stderr`, and only when it is a terminal. `-q`, `--no-color`, and `NO_COLOR=1` are respected.

> [!WARNING]
> The `--map` file holds the original values in plain text. It is created with owner-only
> permissions and never overwritten without `--force`, but it is as sensitive as the source.
> Do not commit it, and delete it when you are done.

### In CI and pre-commit

`--check` exits with `0` when clean, `1` when something was found, and `2` on error.

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/Gabriel-nux/kuro-veil
    rev: v0.1.1
    hooks:
      - id: kuro-veil
```

If you set `args`, end the list with `"--"`, so a file named like an option is still scanned.

### Configuration

An optional `.kuroveil.yaml` in the working directory (`pip install "kuro-veil[config]"`):

```yaml
version: 1
allow: [support@example.com]   # values that may pass through
disable: [IP]                  # built-in detectors to turn off
rules:
  - name: EMPLOYEE_ID
    pattern: 'EMP-[0-9]{6}'
    ignore_case: true
  - name: PHONE
    pattern: '\+?[0-9]{2} ?\(?[0-9]{2}\)? ?[0-9]{4,5}-[0-9]{4}'
```

Quantifiers must be bounded (`{1,64}` instead of `+`), so a rule cannot stall the scan. When
a config turns detection down, kuro-veil says so on `stderr`. Use `--no-config` to ignore it.

## Kuro

Kuro is a pixel art animation turned into ASCII: the brightness of each cell picks a character from
a ramp of 70, a Sobel filter draws the outlines with `-`, `|`, `/`, and `\`, and 24-bit color does
the rest. He comes in four sizes, up to 84 x 40, and the largest one that fits is shown at 24 frames
per second. The background stays transparent, and `NO_COLOR=1` keeps the same characters. The frames
ship as plain Python, so no image library is needed at runtime. Add `--animate` to any command to see him move next to the
summary, or run `kuro-veil mascot`. The terminal is restored on exit, Ctrl+C, and `SIGTERM`.

## Limits

- Detection is pattern based. Names, street addresses, phone numbers, and secrets with no
  known format and no telling key next to them are **not** found. Add rules, and review the output.
- CSV and SQL are scanned as text. A password in a bare column, with no key beside it, is
  missed. So is one glued to a short flag, as in `mysql -psecret`.
- A random 11-digit number has about a 1% chance of being a valid CPF, and gets masked.
- E-mail local parts with `/`, `=`, `?`, `&`, `{`, `|`, or `}` are masked only in part.
- File names are masked on screen, but not in the output directory. Files are loaded in memory, at roughly 1 MB per second.
- `--max-bytes` limits what is read. `restore` can write more than that, since an original
  can be longer than its placeholder and appear many times.

- The console shows text no detector recognized, just like the output file would. A path typed
  by hand appears as you type it, and is masked once it looks like a secret.
- The end of a paste is recognized by a pause. If a slow connection stalls for 0.4 s right after a
  line that says `END`, the live sanitizer stops there. Compare the character count, or use a file.
- The console needs a font with block and box characters, such as Consolas or Cascadia Mono. Lucida
  Console lacks the rounded corners.
- The Windows executables carry PyYAML, so `.kuroveil.yaml` works without installing anything. They
  unpack themselves to a temporary folder on each run, which adds about half a second.

## Learn more

[Architecture](docs/ARCHITECTURE.md) | [Security policy](SECURITY.md) |
[Contributing](CONTRIBUTING.md) | [Changelog](CHANGELOG.md)

Released under the [MIT License](LICENSE).
