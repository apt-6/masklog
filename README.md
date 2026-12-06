<div align="center">
  <img src="assets/banner.svg" alt="masklog — mask secrets and PII before you share a log" width="100%">
</div>

# masklog

[![tests](https://github.com/apt-6/masklog/actions/workflows/tests.yml/badge.svg)](https://github.com/apt-6/masklog/actions/workflows/tests.yml)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)](https://www.python.org/)

**Mask secrets and personal data before you paste a log into a ticket, a chat, or a bug report.**

`masklog` scans files (or stdin) for credentials and personally identifiable
information, then writes a redacted copy — or just reports what it found. It runs
entirely on your machine, has **zero runtime dependencies**, and never sends your
data anywhere.

> Masked by default, logged by design.

> **No install?** Use masklog in your browser:
> **[apt-6.github.io/tools/#masklog](https://apt-6.github.io/tools/#masklog)**

---

## Why

Debugging almost always means sharing logs. Logs are also where API keys, session
tokens, email addresses, phone numbers and internal IPs quietly pile up.
`masklog` gives you a fast, local check *before* that data leaves your machine.

## What it detects

| Label | Examples |
|---|---|
| `PRIVATE_KEY` | `-----BEGIN OPENSSH PRIVATE KEY-----` blocks |
| `AWS_ACCESS_KEY` | `AKIA...`, `ASIA...` |
| `GITHUB_TOKEN` | `ghp_...`, `gho_...`, `ghs_...`, `ghu_...` |
| `SLACK_TOKEN` | `xoxb-...`, `xoxp-...` |
| `JWT` | `eyJ...` three-part tokens |
| `BEARER_TOKEN` | `Authorization: Bearer ...` |
| `CREDENTIAL` | `password=...`, `api_key: ...`, `token = ...` |
| `EMAIL` | `alice@example.com` |
| `IPV4` | `203.0.113.42` |
| `CREDIT_CARD` | 13–19 digit numbers that pass the Luhn check |
| `PHONE` | international-format numbers like `+1 415 555 0100` |

Detection is intentionally conservative: `masklog` would rather miss an edge case
than mangle a file.

## Custom rules

Add your own detectors for internal formats (employee IDs, internal hostnames,
ticket numbers) with a `masklog.toml` or `.masklog.yml` file in the directory
you run `masklog` from. Custom rules run alongside the built-in ones, and
`masklog labels` lists them too.

```toml
# masklog.toml
[[rules]]
label = "EMPLOYEE_ID"
pattern = "EMP-\\d{6}"

[[rules]]
label = "INTERNAL_HOST"
pattern = "internal-([a-z0-9-]+)\\.example\\.com"
group = 1
```

```yaml
# .masklog.yml
rules:
  - label: EMPLOYEE_ID
    pattern: 'EMP-\d{6}'
```

Each rule needs a `label` and a `pattern` (a regular expression). The optional
`group` picks which capture group is reported (default `0`, the whole match).
Rules are validated before any scan runs: labels must be uppercase identifiers
like `EMPLOYEE_ID`, must not repeat a built-in label, patterns must be valid
regular expressions, and `group` must exist in the pattern. An invalid config
stops the command with an error instead of silently scanning with fewer rules.

Notes: `masklog.toml` needs Python 3.11+ (it uses `tomllib`) or the `tomli`
package on older Pythons; `.masklog.yml` needs `PyYAML`.

## Install

```bash
git clone https://github.com/apt-6/masklog.git
cd masklog
python3 -m pip install .
```

or run it without installing:

```bash
PYTHONPATH=src python3 -m masklog.cli scan app.log
```

Requires Python 3.9+.

## Usage

### Scan (never changes files)

```bash
masklog scan app.log
masklog scan ./logs
cat app.log | masklog scan -
masklog scan app.log --json
masklog scan app.log --fail-on-find   # exit 1 if anything is found (CI-friendly)
masklog scan app.log --only EMAIL --only IPV4
masklog scan app.log --exclude PHONE --exclude IPV4
masklog labels                          # list detector labels
masklog scan app.log --stats            # per-label summary
```

Directory scans skip noise such as `.git`, `node_modules`, `.venv`,
`__pycache__`, `dist` and `build` by default.

Example output:

```text
app.log:12:24  EMAIL           al***om
app.log:12:24  IPV4            20***42
app.log:47:9   AWS_ACCESS_KEY  AK***LE
```

### Redact (writes a safe copy)

```bash
masklog redact app.log -o app.redacted.log
masklog redact app.log --in-place
masklog redact app.log --style stars     # replace with **** instead of [REDACTED:LABEL]
```

The placeholder style keeps the label so reviewers know *what* was removed:

```text
2026-12-06T10:00:00Z INFO login user=[REDACTED:EMAIL] ip=[REDACTED:IPV4]
```

### Exit codes

| Code | Meaning |
|---|---|
| `0` | success, nothing found (or findings without `--fail-on-find`) |
| `1` | findings were detected and `--fail-on-find` was set |
| `2` | usage or I/O error |

## Safety notes

- Redaction is **irreversible** for the output you write; keep the original if you
  need it.
- `--style stars` preserves length, which can leak the size of a secret. Prefer
  the default placeholder when length matters.
- Detectors are regex/heuristic based. Review the redacted output before sharing.

## Development

```bash
python3 -m pip install -e .
python3 -m unittest discover -s tests -v
```

## Contributing

Issues and pull requests are welcome. Please read `CONTRIBUTING.md` and never
include real secrets or personal data in an issue.

## Security

Please report vulnerabilities privately — see `SECURITY.md`. Do not open a public
issue with sensitive details.

## License

[MIT](LICENSE)
