# Examples

Realistic ways to use `masklog`. All sample values here are fake.

## Before pasting a log into a ticket

```bash
masklog redact app.log -o app.redacted.log
```

Attach `app.redacted.log` instead of the original.

## Check a whole project before a support call

```bash
masklog scan . --stats
```

Directory walks skip `.git`, `node_modules`, virtualenvs and build output.

## Only look for credentials

```bash
masklog scan deploy.log --only AWS_ACCESS_KEY --only GITHUB_TOKEN --only JWT
```

## Detect your own formats

```toml
# masklog.toml, in the directory you run masklog from
[[rules]]
label = "EMPLOYEE_ID"
pattern = "EMP-\\d{6}"
```

```bash
masklog scan app.log --only EMPLOYEE_ID
masklog labels   # lists EMPLOYEE_ID alongside the built-in labels
```

## Ignore noisy detectors

```bash
masklog scan access.log --exclude PHONE --exclude IPV4
```

## Fail a script when anything is found

```bash
if ! masklog scan app.log --fail-on-find --quiet; then
  echo "Sensitive data found; not uploading."
  exit 1
fi
```

## Read from stdin

```bash
kubectl logs deploy/api | masklog scan -
kubectl logs deploy/api | masklog redact - > api.safe.log
```

## Machine-readable output

```bash
masklog scan app.log --json | jq '.counts'
```

```json
{
  "EMAIL": 2,
  "IPV4": 1
}
```

## Use it as a pre-commit hook

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/apt-6/masklog
    rev: main
    hooks:
      - id: masklog
```
