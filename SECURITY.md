# Security Policy

## Supported versions

| Version | Security fixes |
|---|---|
| The latest release | Yes |
| Anything older | No, upgrade |

Version 0.1.0 leaves some secrets in clear text. Do not use it.

## Reporting a vulnerability

Open a [private security advisory](https://github.com/Gabriel-nux/kuro-veil/security/advisories/new).
Please do not file a public issue for anything that lets sensitive data through.

Useful reports include the smallest input that reproduces the problem, built from
**synthetic data only**, plus the command line and the output of `kuro-veil --version`.
This is a project of one person, so there is no guaranteed response time and no bounty.

## What counts as a vulnerability

- A supported entity in a documented format that passes through unmasked.
- A raw value printed to `stderr`, a traceback, or any file other than the map you asked for.
- Any network access from the installed package.
- The Guard letting a prompt, a `Read`, a `Grep`, or a `Bash` or `PowerShell` command go on with a value
  a detector finds, or with the content of a private map.
- The Guard printing any part of what it checked.
- Reading or writing outside `--in-dir` / `--out-dir`.
- Input that makes a built-in detector run in super-linear time.
- `restore` producing text that differs from the original input.

## Offline, with no telemetry

kuro-veil opens no connection: no telemetry, no update check, no crash report. The whole text is
processed in memory on this machine. Two tests check that in every run of CI:

- One parses the syntax tree of the package and allows only a fixed list of standard library modules.
- One runs the real commands under an audit hook that ends the process if a socket is touched.

The Windows executables are built without the socket, TLS, and HTTP modules of Python. The promise
covers the installed package. `pip`, `pipx`, `uvx`, and your browser do use the network to download it.

## Threat model

kuro-veil protects against sending sensitive text somewhere by mistake. It trusts this machine and the
user running it: another program with the same rights can already read the same files.

| Threat | Control |
|---|---|
| Information disclosure through errors | Messages are redacted before printing; tracebacks are never shown |
| Information disclosure through the map | Owner-only permissions set when the file is created, atomic replace, never overwritten without `--force` |
| Tampering through project configuration | `yaml.safe_load`, strict schema, warning when a config weakens detection |
| Denial of service through regex | Linear built-in patterns, cost-bounded custom patterns, input size limit |
| Path traversal | Canonical containment check, links refused, NTFS alternate data streams refused |
| Sensitive data in a coding session | The Guard checks prompts, `Read`, `Grep`, `Bash`, and `PowerShell`, and blocks whatever it cannot judge or finish checking |
| A session reading the originals | Vaults live outside the project, and the Guard refuses them by name, folder, and content |
| A repository weakening the Guard | Project configuration is ignored by the hook |
| Supply chain | No runtime dependencies, workflow actions pinned by commit SHA, releases with checksums and signed provenance |

## Checking a download

From version 0.2.0 on, each release has a `SHA256SUMS.txt` that covers its other files. The checksum
shows that a file arrived whole. The provenance shows that this repository built it, and from which commit:

```sh
gh attestation verify kuro-veil-setup.exe --repo Gabriel-nux/kuro-veil
```

Neither one is a code signature, so Windows still shows the publisher as unknown.

## Private folder

`%LOCALAPPDATA%\KuroVeil-state` on Windows, `$XDG_STATE_HOME/kuro-veil` or `~/.local/state/kuro-veil`
elsewhere. Nothing in it leaves this machine. The records and the vaults are created with access for
your user only.

| File | What it holds | Why | When it goes away |
|---|---|---|---|
| `guard-<id>.json` | The path of a settings file, and its whole text before and after the Guard was turned on | To put the file back byte by byte | `kuro-veil guard off`, or uninstalling |
| `guard-<id>.<event>.seen` | Nothing, it is empty | It proves that a real session delivered that event, for `PARTIAL` and `VERIFIED` | The same |
| `<name>.vault.map.json` | Every original value of a task, in plain text | `--vault` and `restore` | `kuro-veil vault --delete <name>` only |

If your settings hold a token, so does the copy in `guard-<id>.json`, for as long as the Guard is on.

The Windows uninstaller turns the Guard off wherever its own program is in use, which removes those
records. It keeps the vaults, and says so. It also leaves the folder itself, and the record of a
settings file that was deleted, or whose entries were taken out by hand. Once you need no vault and the
Guard is off everywhere, you can delete the folder.

## Known limits

Detection is pattern based. Names and street addresses are only looked for with `--strict-pii`, and
only next to a field name or a street qualifier. A secret that has no known format and no telling key
next to it is not recognized. Review the output before you share it.

Two tasks number their placeholders on their own. `[CPF_1]` restored with the vault of another task
gives the value of that other task, so name the right vault.

The map file contains every original value in plain text. Treat it like the source data,
and delete it once you no longer need to restore.

## Limits of the Guard

The Guard is a safety net for mistakes. It is not a sandbox, and it does not stop a program that wants
to get around it.

| Limit | What it means |
|---|---|
| Time of check, time of use | The Guard reads a file and answers, and only then does the client open it. A program that changes the file in between wins. The Guard notices a swap during its own read, not after it |
| The output of commands | The hook runs before a tool, and cannot hold back what the tool returns. A command that looks harmless and prints a secret gets through |
| The names of files | The path of a `Read` is checked. A name that shows up in a listing or in search results is not |
| Images | A prompt or a `Read` that names an image is blocked, because it cannot be judged. A picture pasted straight into the client is not seen at all |
| Other tools | Only prompts, `Read`, `Grep`, `Bash`, and `PowerShell` are checked |
| Disguised values | It sees through spacing, control characters, common escapes, and values split by quotes, but not through encryption, base64, or look-alike letters |
| History of the client | A blocked prompt is not sent, but the client may keep it in its own history on this machine |
| Whoever can edit the settings | Any program running as the same user can turn it off |
| Old or untrusted setups | A client older than 2.1.295 goes on if the hook cannot start. Interactive sessions only run hooks in a folder you trust |
| Harmless commands | It blocks what it cannot judge, so some commands need a plainer form |
| Time | Every event starts the program once: about 0.7 to 0.9 seconds with the executable on a desktop machine. The first run of a new copy takes 3 to 4 seconds, or about 10 when the antivirus takes longer to look at it |
