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
| Supply chain | No runtime dependencies, workflow actions pinned by commit SHA |

## Known limits

Detection is pattern based. It does not recognize names, street addresses, or a secret
that has no known format and no telling key next to it. Review the output before you share it.

The map file contains every original value in plain text. Treat it like the source data,
and delete it once you no longer need to restore.
