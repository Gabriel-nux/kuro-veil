# Security Policy

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x | Yes |

## Reporting a vulnerability

Open a [private security advisory](https://github.com/Gabriel-nux/kuro-veil/security/advisories/new).
Please do not file a public issue for anything that lets sensitive data through.

Useful reports include the smallest input that reproduces the problem, built from
**synthetic data only**, plus the command line and the output of `kuro-veil --version`.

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

## Threat model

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
| Supply chain | No runtime dependencies, workflow actions pinned by commit SHA |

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

The Guard covers prompts, `Read`, `Grep`, `Bash`, and `PowerShell`. Other tools, the output of commands,
the names of files, pasted images, and a file changed between the check and the read are out of its
reach. So is the history that the client keeps on this machine, where a blocked prompt can remain. It
is not a sandbox: a program running as the same user can edit the settings and turn it off.

Two tasks number their placeholders on their own. `[CPF_1]` restored with the vault of another task
gives the value of that other task, so name the right vault.

The map file contains every original value in plain text. Treat it like the source data,
and delete it once you no longer need to restore.
