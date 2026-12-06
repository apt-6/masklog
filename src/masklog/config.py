"""User-defined detection rules loaded from a config file.

`masklog` looks for one of these files in the current directory, in order:

- ``masklog.toml``
- ``.masklog.yml``
- ``.masklog.yaml``

Both formats share the same schema: a list of rules, each with a ``label``
and a ``pattern`` (a regular expression). An optional ``group`` selects which
capture group of the pattern is reported (default ``0``, the whole match).

TOML example::

    [[rules]]
    label = "EMPLOYEE_ID"
    pattern = "EMP-\\d{6}"

    [[rules]]
    label = "INTERNAL_HOST"
    pattern = "internal-([a-z0-9-]+)\\.example\\.com"
    group = 1

YAML example::

    rules:
      - label: EMPLOYEE_ID
        pattern: 'EMP-\d{6}'

Labels must look like the built-in ones (``^[A-Z][A-Z0-9_]*$``), must not
repeat a built-in label, and patterns must be valid regular expressions.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Iterable, Optional, Tuple

from .detectors import RULES, Rule

#: Config file names, in lookup order.
CONFIG_FILENAMES = ("masklog.toml", ".masklog.yml", ".masklog.yaml")

#: Labels must match the built-in style: uppercase letters, digits, underscores.
LABEL_RE = re.compile(r"^[A-Z][A-Z0-9_]*$")

_BUILTIN_LABELS = frozenset(rule.label for rule in RULES)


class ConfigError(ValueError):
    """Raised when a config file is present but invalid."""


def find_config(directory: Path) -> Optional[Path]:
    """Return the first config file found in *directory*, or ``None``."""
    directory = Path(directory)
    for name in CONFIG_FILENAMES:
        candidate = directory / name
        if candidate.is_file():
            return candidate
    return None


def _load_toml(path: Path) -> dict:
    try:
        import tomllib
    except ModuleNotFoundError:  # Python < 3.11
        try:
            import tomli as tomllib
        except ModuleNotFoundError:
            raise ConfigError(
                f"{path.name} needs Python 3.11+ or the 'tomli' package"
            ) from None
    try:
        with path.open("rb") as handle:
            data = tomllib.load(handle)
    except (tomllib.TOMLDecodeError, OSError) as exc:
        raise ConfigError(f"cannot read {path.name}: {exc}") from None
    return data


def _load_yaml(path: Path) -> dict:
    try:
        import yaml
    except ModuleNotFoundError:
        raise ConfigError(
            f"{path.name} needs the 'PyYAML' package (pip install pyyaml)"
        ) from None
    try:
        with path.open("r", encoding="utf-8") as handle:
            data = yaml.safe_load(handle)
    except (yaml.YAMLError, OSError) as exc:
        raise ConfigError(f"cannot read {path.name}: {exc}") from None
    return data


def _validate_rules(data: object, source: str) -> Tuple[Rule, ...]:
    if not isinstance(data, dict):
        raise ConfigError(f"{source}: expected a mapping at the top level")
    raw_rules = data.get("rules", [])
    if not isinstance(raw_rules, list):
        raise ConfigError(f"{source}: 'rules' must be a list")
    seen = set()
    rules = []
    for index, raw in enumerate(raw_rules):
        where = f"{source}: rule {index + 1}"
        if not isinstance(raw, dict):
            raise ConfigError(f"{where} must be a mapping")
        label = raw.get("label")
        if not isinstance(label, str) or not LABEL_RE.match(label):
            raise ConfigError(
                f"{where}: 'label' must be an uppercase identifier "
                f"like 'EMPLOYEE_ID', got {label!r}"
            )
        if label in _BUILTIN_LABELS:
            raise ConfigError(f"{where}: label {label!r} is already built in")
        if label in seen:
            raise ConfigError(f"{where}: label {label!r} is defined twice")
        seen.add(label)
        pattern = raw.get("pattern")
        if not isinstance(pattern, str) or not pattern:
            raise ConfigError(f"{where}: 'pattern' must be a non-empty string")
        try:
            compiled = re.compile(pattern)
        except re.error as exc:
            raise ConfigError(f"{where}: invalid pattern {pattern!r}: {exc}") from None
        group = raw.get("group", 0)
        if not isinstance(group, int) or isinstance(group, bool) or group < 0:
            raise ConfigError(f"{where}: 'group' must be a non-negative integer")
        if group > compiled.groups:
            raise ConfigError(
                f"{where}: 'group' {group} is out of range for pattern "
                f"{pattern!r} ({compiled.groups} group(s))"
            )
        rules.append(Rule(label, compiled, group=group))
    return tuple(rules)


def load_rules(directory: Optional[Path] = None) -> Tuple[Rule, ...]:
    """Load user-defined rules from the config file in *directory*.

    Defaults to the current directory. Returns an empty tuple when no config
    file is present. Raises :class:`ConfigError` when a config file exists
    but is invalid.
    """
    directory = Path.cwd() if directory is None else Path(directory)
    path = find_config(directory)
    if path is None:
        return ()
    if path.suffix == ".toml":
        data = _load_toml(path)
    else:
        data = _load_yaml(path)
    return _validate_rules(data, path.name)


def load_all_rules(
    directory: Optional[Path] = None,
) -> Tuple[Rule, ...]:
    """Return the built-in rules plus any user-defined rules."""
    return tuple(RULES) + load_rules(directory)


def iter_config_names() -> Iterable[str]:
    """Yield the config file names masklog looks for, in lookup order."""
    return iter(CONFIG_FILENAMES)
