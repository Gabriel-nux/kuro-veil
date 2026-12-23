# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the
project uses [Semantic Versioning](https://semver.org/).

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
