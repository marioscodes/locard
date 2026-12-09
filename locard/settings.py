"""Sensor settings loader with CLI > env > TOML > default precedence.

Defines the frozen ``Settings`` dataclass, CLI argument definitions shared with
``__main__``, and ``load_settings`` / ``resolve_settings``.
"""

from __future__ import annotations

import argparse
import tomllib
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, NoReturn

ALLOWED_SOURCES: tuple[str, ...] = ("tracee", "proc", "replay", "auto")

DEFAULT_STATE_DIR = Path("/var/lib/locard")
DEFAULT_SOURCE = "tracee"
DEFAULT_REORDER_MS = 100
DEFAULT_TICK_S = 1.0
DEFAULT_PRUNE_GRACE_S = 60
DEFAULT_DRY_RUN = True
DEFAULT_PROC_MIN_GAP_S = 0.05
DEFAULT_PROC_PID1_COMM: str | None = None
CANARY_MANIFEST_FILENAME = "canaries.json"

ENV_PREFIX = "LOCARD_"

_TRUTHY = frozenset({"1", "true", "yes", "on"})
_FALSY = frozenset({"0", "false", "no", "off"})


@dataclass(frozen=True)
class Settings:
    """Resolved runtime configuration for ``locard.runner.run``."""

    state_dir: Path = DEFAULT_STATE_DIR
    config_dir: Path | None = None
    source: str = DEFAULT_SOURCE
    input_path: Path | None = None
    reorder_ms: int = DEFAULT_REORDER_MS
    tick_s: float = DEFAULT_TICK_S
    prune_grace_s: int = DEFAULT_PRUNE_GRACE_S
    dry_run: bool = DEFAULT_DRY_RUN
    proc_min_gap_s: float = DEFAULT_PROC_MIN_GAP_S
    proc_pid1_comm: str | None = DEFAULT_PROC_PID1_COMM
    canary_manifest: Path = DEFAULT_STATE_DIR / CANARY_MANIFEST_FILENAME
    tracee_wait_s: float = 0.0
    tracee_max_age_s: float | None = None
    id_key_file: Path | None = None
    tui_socket: Path | None = None


def _parse_bool(value: Any, name: str) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        low = value.strip().lower()
        if low in _TRUTHY:
            return True
        if low in _FALSY:
            return False
    raise ValueError(f"{name} must be a boolean, got {value!r}")


def _parse_int(value: Any, name: str) -> int:
    if isinstance(value, bool):
        raise ValueError(f"{name} must be an integer, got {value!r}")
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        return int(value.strip())
    raise ValueError(f"{name} must be an integer, got {value!r}")


def _parse_float(value: Any, name: str) -> float:
    if isinstance(value, bool):
        raise ValueError(f"{name} must be a number, got {value!r}")
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        return float(value.strip())
    raise ValueError(f"{name} must be a number, got {value!r}")


def _parse_path(value: Any, name: str) -> Path:
    if isinstance(value, Path):
        return value
    if isinstance(value, str) and value != "":
        return Path(value)
    raise ValueError(f"{name} must be a non-empty path, got {value!r}")


def _parse_str(value: Any, name: str) -> str:
    if isinstance(value, str) and value != "":
        return value
    raise ValueError(f"{name} must be a non-empty string, got {value!r}")


@dataclass(frozen=True)
class _SettingSpec:
    """Declarative definition for one TOML/env/CLI setting."""

    name: str
    parser: Callable[[Any, str], Any]
    default: Any = None
    help: str = ""
    cli: bool = True
    aliases: tuple[str, ...] = ()
    action: Any = None
    choices: tuple[str, ...] | None = None
    metavar: str | None = None


_ARG_TYPES: dict[Callable[[Any, str], Any], type] = {
    _parse_path: Path,
    _parse_int: int,
    _parse_float: float,
}

# Order ensures ``state_dir`` resolves before ``canary_manifest``'s derived default.
_SPECS: tuple[_SettingSpec, ...] = (
    _SettingSpec("state_dir", _parse_path, DEFAULT_STATE_DIR, f"Directory for persisted sensor state (default: {DEFAULT_STATE_DIR})"),
    _SettingSpec("config_dir", _parse_path, None, "Override config directory (default: LOCARD_CONFIG or package config)"),
    _SettingSpec("id_key_file", _parse_path, None, "File containing the deployment identity key (owner permissions only)"),
    _SettingSpec("source", _parse_str, DEFAULT_SOURCE, f"Event source backend ({', '.join(ALLOWED_SOURCES)}; default: {DEFAULT_SOURCE})", choices=ALLOWED_SOURCES),
    _SettingSpec("input_path", _parse_path, None, "Input Tracee stream/FIFO or replay NDJSON file", aliases=("--input",)),
    _SettingSpec("reorder_ms", _parse_int, DEFAULT_REORDER_MS, f"Reorder hold window in milliseconds (default: {DEFAULT_REORDER_MS})"),
    _SettingSpec("tick_s", _parse_float, DEFAULT_TICK_S, f"Loop tick interval in seconds (default: {DEFAULT_TICK_S})"),
    _SettingSpec("prune_grace_s", _parse_int, DEFAULT_PRUNE_GRACE_S, f"Process tree prune grace period in seconds (default: {DEFAULT_PRUNE_GRACE_S})"),
    _SettingSpec("dry_run", _parse_bool, DEFAULT_DRY_RUN, "Keep response in monitor-only mode (default: true)", action=argparse.BooleanOptionalAction),
    _SettingSpec("proc_min_gap_s", _parse_float, DEFAULT_PROC_MIN_GAP_S, f"Minimum /proc poll interval in seconds (default: {DEFAULT_PROC_MIN_GAP_S})"),
    _SettingSpec("proc_pid1_comm", _parse_str, DEFAULT_PROC_PID1_COMM, "Expected /proc/1/comm when --source=auto selects /proc"),
    _SettingSpec("canary_manifest", _parse_path, lambda vals: vals["state_dir"] / CANARY_MANIFEST_FILENAME, f"Canary manifest read in live modes (default: <state-dir>/{CANARY_MANIFEST_FILENAME})"),
    _SettingSpec("tui_socket", _parse_path, None, "Serve live TUI frames on a Unix socket (off by default)", metavar="PATH"),
)

_VALID_TOML_KEYS = frozenset(spec.name for spec in _SPECS)


def add_settings_arguments(parser: argparse.ArgumentParser) -> None:
    """Register flags with None defaults so omitted options defer to env and TOML."""
    parser.allow_abbrev = False
    for spec in _SPECS:
        if not spec.cli:
            continue
        flags = (f"--{spec.name.replace('_', '-')}", *spec.aliases)
        kwargs: dict[str, Any] = {"default": None, "help": spec.help}
        if spec.aliases:
            kwargs["dest"] = spec.name
        if spec.action is not None:
            kwargs["action"] = spec.action
        elif spec.parser in _ARG_TYPES:
            kwargs["type"] = _ARG_TYPES[spec.parser]
        if spec.choices is not None:
            kwargs["choices"] = spec.choices
        if spec.metavar is not None:
            kwargs["metavar"] = spec.metavar
        parser.add_argument(*flags, **kwargs)


def _read_toml(file: Path | None) -> dict[str, Any]:
    if file is None:
        return {}
    raw = tomllib.loads(file.read_text(encoding="utf-8"))
    unknown = set(raw) - _VALID_TOML_KEYS
    if unknown:
        raise ValueError(f"unknown key(s) in {file}: {', '.join(sorted(unknown))}")
    return raw


def _pick(
    field: str,
    args: argparse.Namespace,
    env: Mapping[str, str],
    toml_data: Mapping[str, Any],
    default: Any,
    parser_fn: Callable[[Any, str], Any],
) -> Any:
    """Resolve one setting with precedence: CLI > LOCARD_<FIELD> > TOML > default."""
    cli_val = getattr(args, field, None)
    if cli_val is not None:
        return parser_fn(cli_val, field)

    env_key = f"{ENV_PREFIX}{field.upper()}"
    env_val = env.get(env_key)
    if env_val is not None and env_val != "":
        return parser_fn(env_val, env_key)

    if field in toml_data:
        return parser_fn(toml_data[field], field)

    return default


def _default_error(message: str) -> NoReturn:
    raise SystemExit(message)


def resolve_settings(
    args: argparse.Namespace,
    env: Mapping[str, str],
    file: Path | None,
    *,
    error: Callable[[str], NoReturn] = _default_error,
) -> Settings:
    """Merge already-parsed CLI ``args``, ``env``, and TOML ``file`` into ``Settings``."""
    try:
        toml_data = _read_toml(file)
        values: dict[str, Any] = {}
        for spec in _SPECS:
            default = spec.default(values) if callable(spec.default) else spec.default
            values[spec.name] = _pick(spec.name, args, env, toml_data, default, spec.parser)
        settings = Settings(
            **values,
            tracee_wait_s=getattr(args, "tracee_wait_s", 0.0),
            tracee_max_age_s=getattr(args, "tracee_max_age_s", None),
        )
    except (OSError, tomllib.TOMLDecodeError, ValueError) as exc:
        error(str(exc))

    if settings.source not in ALLOWED_SOURCES:
        error(
            f"invalid source {settings.source!r}; "
            f"choose from {', '.join(ALLOWED_SOURCES)}"
        )
    if settings.reorder_ms < 0:
        error(f"reorder_ms must be >= 0, got {settings.reorder_ms}")
    if settings.tick_s <= 0:
        error(f"tick_s must be > 0, got {settings.tick_s}")
    if settings.prune_grace_s < 0:
        error(f"prune_grace_s must be >= 0, got {settings.prune_grace_s}")
    if settings.proc_min_gap_s <= 0:
        error(f"proc_min_gap_s must be > 0, got {settings.proc_min_gap_s}")
    return settings


def load_settings(
    argv: Sequence[str],
    env: Mapping[str, str],
    file: Path | None,
) -> Settings:
    """Parse CLI ``argv`` and merge with ``env`` and TOML ``file`` into ``Settings``."""
    parser = argparse.ArgumentParser(prog="locard run")
    add_settings_arguments(parser)
    args = parser.parse_args(list(argv))
    return resolve_settings(args, env, file, error=parser.error)
