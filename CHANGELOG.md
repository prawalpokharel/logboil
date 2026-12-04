# Changelog

All notable changes to logboil are recorded here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.0] - 2026-12-04

First release.

### Added

- `logboil` command: reads log lines from files or stdin and prints one row per message template with a count, rarest first.
- Masking of timestamps, UUIDs, IP and MAC addresses, emails, hex IDs and numbers.
- Grouping in the manner of Drain, with one row per value for words that take few values, and a separate row for a value that is rare within a frequent message.
- Recognised status and exit codes are kept as written and never merged.
- Log level detection for common text formats and for JSON logs, with `--level` to filter.
- JSON-lines support: message, level and time fields; status, code and error fields added to the template; `--fields` for more.
- Access logs in common, combined and `vhost_combined` format reduced to method, path and status.
- Output formats: default text with examples and line numbers, `--compact`, and `--json`.
- Gzip and UTF-16 input recognised by content, from files and from stdin.
- `PatternMiner` Python API.

[Unreleased]: https://github.com/prawalpokharel/logboil/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/prawalpokharel/logboil/releases/tag/v0.1.0
