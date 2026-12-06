# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `--only` and `--exclude` label filters for `scan` and `redact`.
- `labels` subcommand to list supported detector labels.
- `--stats` per-label summary for `scan`.
- User-defined detection rules via `masklog.toml` or `.masklog.yml` in the
  current directory (labels and patterns are validated before scanning).

### Fixed

- Directory scans now skip `.git`, `node_modules`, virtualenvs and build output.

## [0.1.0] - 2026-12-06

### Added

- Initial release with `scan` and `redact` commands.
- Detectors for private keys, cloud and chat tokens, JWTs, assigned credentials,
  email addresses, IPv4 addresses, phone numbers and credit cards.
