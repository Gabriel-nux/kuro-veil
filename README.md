# kuro-veil

[![CI](https://github.com/Gabriel-nux/kuro-veil/actions/workflows/ci.yml/badge.svg)](https://github.com/Gabriel-nux/kuro-veil/actions/workflows/ci.yml)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB)
![Runtime dependencies: none](https://img.shields.io/badge/runtime%20dependencies-none-2ea44f)
![Network access: none](https://img.shields.io/badge/network%20access-none-2ea44f)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

**Paste the log, not the secrets.** kuro-veil masks PII and credentials in AI prompts, logs,
CSVs, and SQL dumps before they leave your machine, and puts the original values back when
the answer returns. It never opens a network connection.

```text
 |b\      /i@|
 @!%-@@@@%@x@|
 @.@x....^8^@|
 @Z!8@;.8@8^@|        --
:\\@;:^!.++eO|      /-@@
   @!;o@:^+:@\     /@:/-   kuro-veil 0.1.0
   @|^:..i^:e@\    |.#     masked: 3 CPF | 2 API_KEY | 1 EMAIL
   @|.!nx^.o:c@\   @.@     100% offline
   @!...::^+.:O@\  \O.@
   @.oO^@:!;#O+!r@  @.!+
   @.o/ 8!nx!....;#  @.O
  /@.@  @.r^.....^o /@.Z
 /@r.O./@.;:+ic;;c@@e.o.
 i!^^^nZ!+rc:^!^^::.::
```

<!-- Demo GIF: record `kuro-veil mascot`, save it as docs/demo.gif, and replace the block above with
![kuro-veil masking a log while Kuro watches](docs/demo.gif) -->

## Quick start

```sh
pip install git+https://github.com/Gabriel-nux/kuro-veil
kuro-veil prompt.txt -o safe.txt --map prompt.map.json
kuro-veil restore --map prompt.map.json answer.txt
```

Or as a pipe:

```sh
cat app.log | kuro-veil > clean.log
```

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
| `kuro-veil file.log -o clean.log` | Sanitize one file |
| `kuro-veil --in-dir logs --out-dir clean --map logs.map.json` | Sanitize a directory with shared placeholders |
| `kuro-veil --clip` | Sanitize the clipboard in place, ready to paste |
| `kuro-veil restore --clip --map m.map.json` | Restore the clipboard in place |
| `kuro-veil --check .env src/settings.py` | Report `file:line: LABEL`, write nothing |
| `kuro-veil --stats < app.log > clean.log` | Print the counts even when not on a terminal |
| `kuro-veil mascot` | Watch Kuro until Ctrl+C |

`stdout` carries **only** sanitized text. The summary, warnings, and the mascot go to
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
    rev: v0.1.0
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

Kuro is a real animation baked into text: luminance ramp, 3x3 Sobel edges drawn with
`- | / \`, and 24-bit color. The frames ship as plain Python, so no image library is needed at
runtime. Add `--animate` to any command to see him move next to the summary, or run
`kuro-veil mascot`. The cursor and colors are restored on exit, Ctrl+C, and `SIGTERM`.

## Limits

- Detection is pattern based. Names, street addresses, phone numbers, and secrets with no
  known format and no telling key next to them are **not** found. Add rules, and review the output.
- CSV and SQL are scanned as text. A password in a bare column, with no key beside it, is
  missed. So is one glued to a short flag, as in `mysql -psecret`.
- A random 11-digit number has about a 1% chance of being a valid CPF, and gets masked.
- E-mail local parts with `/`, `=`, `?`, `&`, `{`, `|`, or `}` are masked only in part.
- File names are not sanitized. Files are loaded in memory, at roughly 1 MB per second.
- `--max-bytes` limits what is read. `restore` can write more than that, since an original
  can be longer than its placeholder and appear many times.

## Learn more

[Architecture](docs/ARCHITECTURE.md) | [Security policy](SECURITY.md) |
[Contributing](CONTRIBUTING.md) | [Changelog](CHANGELOG.md)

Released under the [MIT License](LICENSE).
