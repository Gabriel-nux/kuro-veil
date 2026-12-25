# kuro-veil

[![CI](https://github.com/Gabriel-nux/kuro-veil/actions/workflows/ci.yml/badge.svg)](https://github.com/Gabriel-nux/kuro-veil/actions/workflows/ci.yml)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB)
![Runtime dependencies: none](https://img.shields.io/badge/runtime%20dependencies-none-2ea44f)
![Network access: none](https://img.shields.io/badge/network%20access-none-2ea44f)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](https://github.com/Gabriel-nux/kuro-veil/blob/main/LICENSE)

**Paste the log, not the secrets.** kuro-veil masks personal data and credentials in prompts, logs,
CSVs, and SQL dumps before they leave your machine, and puts the originals back when the answer
returns.

- **Offline.** No network code and no telemetry. [Tests prove it](#100-offline-guarantee).
- **Standard library only.** No runtime dependencies. Python 3.10+, or one `.exe` on Windows.
- **26 detectors**, from cards and IBANs to cloud keys. **`--strict-pii`** makes them 40, with names,
  addresses, phones, and Brazilian, US, and UK documents.
- **`--vault NAME`** keeps the originals of a whole task in one private file on your machine.
- **The Guard** stops a prompt, a file read, or a command with sensitive data in a coding session,
  before it is sent. [It has limits](#limits).

<p align="center">
  <img src="https://raw.githubusercontent.com/Gabriel-nux/kuro-veil/main/docs/assets/demo-mask-vault.gif" width="820" alt="A ticket with an e-mail, a CPF, a phone, and an API key is masked with --strict-pii and --vault, and the answer is restored from the vault">
</p>

<p align="center">
  <img src="https://raw.githubusercontent.com/Gabriel-nux/kuro-veil/main/docs/assets/demo-guard.gif" width="820" alt="The Guard is turned on, blocks a prompt with a CPF, and is turned off, which leaves the settings file as it was, byte by byte">
</p>

<p align="center">
  <img src="https://raw.githubusercontent.com/Gabriel-nux/kuro-veil/main/docs/assets/kuro-veil-mascot.gif" width="440" alt="Kuro, a black cat with purple eyes and ears, as pixel art made of half blocks">
</p>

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

## Install

### Windows installer, no Python needed

Download `kuro-veil-setup.exe` from the
[Releases](https://github.com/Gabriel-nux/kuro-veil/releases) page (version 0.2.0 or later),
double-click it, and press Enter twice.

That adds a Start Menu and a Desktop shortcut, and makes `kuro-veil` available in any new Command
Prompt or PowerShell window. It installs to `%LOCALAPPDATA%\KuroVeil` for the current user, so it
never asks for administrator rights. Remove it from **Settings > Apps** like any other program.

The executables are not code-signed, so Windows SmartScreen may warn about an unknown publisher.
Compare the hash with the one in `SHA256SUMS.txt`, on the same page, before you run it:

```bat
certutil -hashfile kuro-veil-setup.exe SHA256
```

`kuro-veil-setup.exe --silent` asks nothing, and `--help` lists the other options.

### pipx or uvx, on Windows, Linux, and macOS

Both need Python 3.10+ and `git`:

```sh
pipx install git+https://github.com/Gabriel-nux/kuro-veil          # puts the command on your PATH
uvx --from git+https://github.com/Gabriel-nux/kuro-veil kuro-veil  # runs it without installing
```

<!-- Once the first version is on PyPI, and not before: `pipx install kuro-veil` and `uvx kuro-veil`. -->

### From source

```sh
git clone https://github.com/Gabriel-nux/kuro-veil
cd kuro-veil
python -m pip install .
```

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

## What it detects

| Placeholder | Covers | How it is confirmed |
|---|---|---|
| `CPF` | Brazilian individual ID, formatted or bare | Both check digits |
| `CNPJ` | Brazilian company ID, numeric and alphanumeric | Both check digits, timestamp filter |
| `CREDIT_CARD` | 13 to 19 digits, spaced, dashed, or bare | Network prefix, length, and Luhn |
| `IBAN` | Bank accounts of the 89 countries in the IBAN registry, bare or in groups of four, in capitals | Country, exact length, format, and modulo 97 |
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

## Personal data: `--strict-pii`

Off by default, because these need context and can be wrong more often:

| Covers | Placeholder | What it needs |
|---|---|---|
| Pix keys, including random ones | `PIX_KEY` | The word Pix next to the key. A bare UUID stays |
| Brazilian and international phone numbers | `PHONE` | A valid area code or country prefix, and a phone shape or a field name |
| Brazilian ID cards | `RG` | The field name |
| Brazilian driving licenses | `CNH` | The field name and both check digits |
| Brazilian postal codes | `CEP` | The field name |
| US Social Security numbers | `US_SSN` | A name such as `ssn` or `social security`, the dashes, and a range in use |
| UK National Insurance numbers | `UK_NINO` | A name such as `nino` or `national insurance`, and letters HMRC uses |
| Street addresses | `ADDRESS` | A street qualifier, a name, and a number |
| Full names | `NAME` | A field such as `nome completo`, `titular`, or `full name` |

Everything the default mode masks stays masked. The console and the Guard never turn it on by
themselves. `strict_pii: true` in [`.kuroveil.yaml`](#configuration) turns it on for a folder.

## Guard

The Guard blocks sensitive data **before** a coding session sends it. It is a hook for command-line
clients that read `hooks` from a settings file, and it runs on this machine for every event:

| Event | Checked | Blocked |
|---|---|---|
| Prompt | The whole text and every `@file` in it | Anything a detector finds |
| `Read` | The path and the file | Findings, private maps, links, files outside the project, binaries, PDFs, over 1 MiB |
| `Grep` | The pattern, the path, and, if lines are to be shown, every file they could come from | The same as `Read`, and searches over more than 500 files or 2 MiB |
| `Bash` | The command, as text; it is never run | Findings, files that hold them, and anything that cannot be judged |
| `PowerShell` | The same, for a list of plain commands such as `Get-Content`, `Select-String`, and `git` | The same, and every other command, variable, or expression |

Press `g` in the console, or run:

```sh
kuro-veil guard on              # this folder; --scope user covers every project
kuro-veil guard                 # OFF, READY, PARTIAL, VERIFIED, or FAILED
kuro-veil guard off
```

Turning it on adds two entries to the settings file you see on the screen, keeps the rest, tests the
hook, and undoes everything if a step fails. `READY` means configured and tested here. `PARTIAL`
means that a real session has delivered some of the events above, and lists the ones still to be seen.
`VERIFIED` means that it has delivered all of them, not that everything a session does is covered.

A refusal says which of two things happened: something was found, or not all of it could be checked.
In the second case, a plainer command, a narrower path, or a glob such as `*.py` is often enough.

When something is blocked, mask it and send the clean version. An interactive client puts the blocked
text back in its input box, so clear the box before you paste. `--vault` keeps the originals of a whole
task in one private map, outside the project and out of reach for the session:

```sh
kuro-veil --clip --vault session            # or press v on the Guard screen
kuro-veil restore --clip --vault session    # the answer, with the originals back
kuro-veil vault --delete session
```

The Guard and the vaults keep their files in `%LOCALAPPDATA%\KuroVeil-state` on Windows. See
[what is in it and when it goes away](https://github.com/Gabriel-nux/kuro-veil/blob/main/SECURITY.md#private-folder).

> [!IMPORTANT]
> Coverage is partial. Only the events above are checked, and only before they happen. What a command
> or a program prints, the names of files, pasted images, and any other tool of the client go through.
> The client also keeps its own history, and a prompt that was blocked can stay in it. This is a
> safety net for mistakes, not a sandbox. See [Limits](#limits).

## The console

Run `kuro-veil` with no arguments in a terminal, or `kuro-veil menu` from anywhere.

<p align="center">
  <img src="https://raw.githubusercontent.com/Gabriel-nux/kuro-veil/main/docs/assets/demo-console.gif" width="820" alt="The console: Kuro moves beside the logo, over the list of modules and the session log. The Config screen turns --strict-pii on, the home screen counts 40 active detectors, and Kuro fills the window">
</p>

| Module | What it does |
|---|---|
| `[01]` Clipboard veil | Masks the clipboard in place with one Enter |
| `[02]` Live sanitizer | Masks text pasted into the terminal, without echoing it |
| `[03]` File / dir sweep | Writes a clean copy of a file or directory, with an optional map |
| `[04]` Unveil / restore | Puts the originals back, on the clipboard or in a file |
| `[05]` Audit scan | Lists files, entity types, and counts, and changes nothing |
| `[06]` Mascot & detectors | Shows Kuro up close and every active detector |
| `[07]` Config | Turns `--strict-pii`, the animation, and each detector on or off |

Move with the arrows or `j`/`k`, run with Enter or `1` to `7`, and leave with `q`. Press `a` or
pass `--no-anim` for a still screen. `kuro-veil menu --no-color` and `NO_COLOR=1` drop the colors.

Press `c` for the Config screen. Space or Enter flips the selected option, and the text beside the list
says what that changes. Nothing changes until you press `p`, for this session only, or `s`, which
writes [`.kuroveil.yaml`](#configuration) in the working directory. `r` selects the defaults. The home
screen always shows how many detectors are active, and where the settings come from.

Press `g` for the [Guard](#guard). Its state stays in the top right corner of every screen.

- It never shows a value it masked: only types, counts, and placeholders.
- File names and errors lose their escape sequences before they reach the screen.
- It only opens on a real terminal. With a pipe, or any command-line option other than
  `--no-anim`, `kuro-veil` behaves as a plain filter.

Good to know:

- The console shows text no detector recognized, just like the output file would. A path typed
  by hand appears as you type it, and is masked once it looks like a secret.
- The end of a paste is recognized by a pause. If a slow connection stalls for 0.4 s right after a
  line that says `END`, the live sanitizer stops there. Compare the character count, or use a file.
- In a Command Prompt on an old code page, such as 850, accents that come through a pipe look wrong on
  the screen. The bytes are the ones that came in, so a file written with `>` is right. Run
  `chcp 65001` first to see them well.
- The console needs a font with block and box characters, such as Consolas or Cascadia Mono. Lucida
  Console lacks the rounded corners.
- The Windows executables carry PyYAML, so `.kuroveil.yaml` works without installing anything. They
  unpack themselves to a temporary folder on each run, which adds about half a second.

## Usage

| Command | Effect |
|---|---|
| `kuro-veil` | Open the console; with a pipe, sanitize `stdin` |
| `kuro-veil file.log -o clean.log` | Sanitize one file |
| `kuro-veil --in-dir logs --out-dir clean --map logs.map.json` | Sanitize a directory with shared placeholders |
| `kuro-veil --clip` | Sanitize the clipboard in place, ready to paste |
| `kuro-veil restore --clip --map m.map.json` | Restore the clipboard in place |
| `kuro-veil --strict-pii file.txt` | Also mask names, addresses, phones, and other personal data |
| `kuro-veil --vault task file.txt` | Keep the originals in a private map shared by a whole task |
| `kuro-veil restore --vault task answer.txt` | Restore from that private map |
| `kuro-veil guard [on\|off\|status]` | Control the [Guard](#guard) |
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
    rev: v0.2.0
    hooks:
      - id: kuro-veil
```

If you set `args`, end the list with `"--"`, so a file named like an option is still scanned.

### Configuration

An optional `.kuroveil.yaml` in the working directory. The Config screen of the console writes it, or
write it by hand:

```yaml
version: 1
strict_pii: false              # true is the same as --strict-pii
animation: true                # false keeps the console still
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

A file saved by the console needs nothing else. One written by hand needs PyYAML: `pip install
"kuro-veil[config]"`. Saving keeps `allow` and `rules`, but not the comments. The Guard ignores this
file, so a project cannot weaken it.

## Why not just regex?

- **Checksums, not shapes.** Any 11 digits look like a CPF and one number in ten passes Luhn.
  Order IDs, epoch milliseconds, and `20261223143000` stay readable.
- **Overlaps do not leak.** A database URL can contain an e-mail and an IP. Overlapping
  matches collapse into one placeholder that covers all of them, so no fragment survives.
- **Real log formats.** Values and field names right after an escaped `\n`, `%3D`, or `\u0026`,
  UTF-16 files from PowerShell redirects, broken UTF-8, and private keys cut in half are all handled.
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
- There are no runtime dependencies. PyYAML is optional and only reads a `.kuroveil.yaml`
  written by hand.

See [`tests/test_offline.py`](https://github.com/Gabriel-nux/kuro-veil/blob/main/tests/test_offline.py).

## Benchmarks

Measured on 2026-12-25 on an 8-core desktop with Windows 10 and Python 3.13, over 244 inputs of
50,000 characters built to be slow, 6 runs each:

| Mode | Median | 95th percentile | Slowest of 1,464 runs |
|---|---|---|---|
| Default | 8.0 ms | 24.6 ms | 36.4 ms |
| `--strict-pii` | 11.3 ms | 25.9 ms | 43.9 ms |

The target is a 95th percentile under 40 ms. When the faster engine replaced a simpler one, both were
compared on 36,153 random texts and in both modes: 0 differences. What it finds after an escape was
added later, with tests of its own. `pytest tests/test_linearity.py` checks the time budget on your
machine.

## Limits

| Where | What to expect |
|---|---|
| Unknown secrets | Detection is pattern based. A secret with no known format and no telling key next to it is **not** found. Add rules, and review the output |
| Names, addresses, phones | Only looked for with `--strict-pii`, and only in the forms listed above |
| CSV and SQL | Scanned as text. A password in a bare column, with no key beside it, is missed. So is one glued to a short flag, as in `mysql -psecret` |
| False positives | A random 11-digit number has about a 1% chance of being a valid CPF, and gets masked |
| E-mails | Local parts with `/`, `=`, `?`, `&`, `{`, `\|`, or `}` are masked only in part |
| Encoded values | A value is found next to an escape, but not when it has one inside, as in `12.345.678%2F0001-95` |
| File names | Masked on screen, but not in the output directory |
| Large files | Loaded in memory, at roughly 1 MB per second. `--max-bytes` limits what is read, and `restore` can write more than that |
| The Guard | It decides before a tool runs. What a command prints, the names of files, pasted images, and a file changed right after the check get through. [Every limit of the Guard](https://github.com/Gabriel-nux/kuro-veil/blob/main/SECURITY.md#limits-of-the-guard) |

## Kuro

Kuro is pixel art made of half blocks: each character holds two square pixels in 24-bit color, one over
the other. He comes in five sizes, from 20 x 24 to 53 x 64 pixels, and the largest one that fits is
shown. The background stays transparent. With `NO_COLOR=1` only the outline and the bright parts are
drawn, and where the output cannot take block characters, the outline uses plain ASCII. The frames ship
compressed in 60 KB of plain Python, so no image library is needed at runtime. Add `--animate` to any
command to see him move next to the summary, or run `kuro-veil mascot`. The terminal is restored on
exit, Ctrl+C, and `SIGTERM`.

While the Guard is on, Kuro and a fox toss a padlock on its screen, and on the home screen from 120
columns. They are drawn the same way, in three sizes up to 80 x 26 characters.

## Learn more

[Architecture](https://github.com/Gabriel-nux/kuro-veil/blob/main/docs/ARCHITECTURE.md) | [Security policy](https://github.com/Gabriel-nux/kuro-veil/blob/main/SECURITY.md) |
[Contributing](https://github.com/Gabriel-nux/kuro-veil/blob/main/CONTRIBUTING.md) | [Changelog](https://github.com/Gabriel-nux/kuro-veil/blob/main/CHANGELOG.md)

Released under the [MIT License](https://github.com/Gabriel-nux/kuro-veil/blob/main/LICENSE).
