"""Sensor settings loader with CLI > env > TOML > default precedence (T22, E85).

What: defines the frozen ``Settings`` dataclass, CLI argument definitions shared with
``__main__``, and ``load_settings`` / ``resolve_settings``.

Why it is built this way:
- **Single source of field definitions.** Field names, defaults, env var names
  (``LOCARD_<FIELD>``) and CLI flags (``--<field-with-dashes>``) are derived
  uniformly from one schema (E85), avoiding drift between ``sensor.toml``, env
  overrides, and ``python -m locard run``.
- **Pure and testable.** ``load_settings(argv, env, file)`` takes explicit inputs instead
  of reading ``sys.argv`` or ``os.environ`` directly so tests remain deterministic.
- **Standard library only (E8).** Uses ``tomllib`` and ``argparse``.
"""

from __future__ import annotations

import argparse
import tomllib
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, NoReturn

# T22 / T30 / E79: allowed event source backends ("tracee", "proc", "replay", "auto").
ALLOWED_SOURCES: tuple[str, ...] = ("tracee", "proc", "replay", "auto")

# Defaults match config/sensor.toml and the frozen T22 interface in docs/TASKS.md.
DEFAULT_SERVER_URL = "http://server:8080"  # T22 card / Docker Compose service name
DEFAULT_STATE_DIR = Path("/var/lib/locard")  # locard/client.py docstring
DEFAULT_SOURCE = "tracee"  # E79 level 1
DEFAULT_REORDER_MS = 100  # T21 / sources.py (~3x Fable's 34.8 ms measured max, unverified)
DEFAULT_TICK_S = 1.0  # T22 card
# T73 card / Astra #5: unverified judgement for the replay drain budget.
DEFAULT_EOF_DRAIN_S = 60
DEFAULT_HEARTBEAT_S = 30  # T22 card
DEFAULT_HTTP_TIMEOUT_S = 2.0  # T22 card rule 3 / E53 (unverified)
DEFAULT_PRUNE_GRACE_S = 60  # E16 draft (unverified) / pipeline.py DEFAULT_PRUNE_GRACE_NS
DEFAULT_DRY_RUN = False  # T22 card
DEFAULT_PROC_MIN_GAP_S = 0.05  # T30 card / procsource.DEFAULT_MIN_GAP_S (unverified floor)
DEFAULT_PROC_PID1_COMM: str | None = None  # E111 (2), E114 (2): unset refuses host /proc
# E112 / T42 card: the planter writes the canary manifest as <state_dir>/canaries.json.
CANARY_MANIFEST_FILENAME = "canaries.json"

ENV_PREFIX = "LOCARD_"

_TRUTHY = frozenset({"1", "true", "yes", "on"})
_FALSY = frozenset({"0", "false", "no", "off"})

_VALID_TOML_KEYS = frozenset(
    {
        "server_url",
        "state_dir",
        "config_dir",
        "id_key_file",
        "source",
        "input_path",
        "reorder_ms",
        "tick_s",
        "eof_drain_s",
        "heartbeat_s",
        "http_timeout_s",
        "prune_grace_s",
        "dry_run",
        "proc_min_gap_s",
        "proc_pid1_comm",
        "canary_manifest",
        "tui_socket",
    }
)


@dataclass(frozen=True)
class Settings:
    """Resolved runtime configuration for ``locard.runner.run``."""

    server_url: str = DEFAULT_SERVER_URL
    state_dir: Path = DEFAULT_STATE_DIR
    config_dir: Path | None = None
    source: str = DEFAULT_SOURCE
    input_path: Path | None = None
    reorder_ms: int = DEFAULT_REORDER_MS
    tick_s: float = DEFAULT_TICK_S
    heartbeat_s: int = DEFAULT_HEARTBEAT_S
    http_timeout_s: float = DEFAULT_HTTP_TIMEOUT_S
    prune_grace_s: int = DEFAULT_PRUNE_GRACE_S
    dry_run: bool = DEFAULT_DRY_RUN
    proc_min_gap_s: float = DEFAULT_PROC_MIN_GAP_S
    proc_pid1_comm: str | None = DEFAULT_PROC_PID1_COMM
    # E125: separate path so compose can read agent-sim's manifest from a read-only volume while
    # state.json stays in edr's private state dir. Unset -> <state_dir>/canaries.json (resolved
    # in resolve_settings, so the VM and T42 behaviour are unchanged).
    canary_manifest: Path = DEFAULT_STATE_DIR / CANARY_MANIFEST_FILENAME
    tracee_wait_s: float = 0.0  # T62 card: waiting is opt-in.
    tracee_max_age_s: float | None = None  # T62 card: age filtering is opt-in.
    eof_drain_s: int = DEFAULT_EOF_DRAIN_S
    id_key_file: Path | None = None  # P5: store only the path, keeping the secret out of repr.
    tui_socket: Path | None = None  # E180: local live frames are opt-in.


def add_settings_arguments(parser: argparse.ArgumentParser) -> None:
    """Register flags with None defaults so omitted options defer to env and TOML.

    Require full flag names so ``--id-key`` cannot be treated as a key file path.
    """
    parser.allow_abbrev = False
    parser.add_argument(
        "--server-url",
        default=None,
        help=f"Base URL of a compatible server (default: {DEFAULT_SERVER_URL})",
    )
    parser.add_argument(
        "--state-dir",
        type=Path,
        default=None,
        help=f"Directory for persisted sensor state (default: {DEFAULT_STATE_DIR})",
    )
    parser.add_argument(
        "--config-dir",
        type=Path,
        default=None,
        help="Override config directory (default: LOCARD_CONFIG or package config)",
    )
    parser.add_argument(
        "--id-key-file",
        type=Path,
        default=None,
        help="File containing the deployment identity key (owner permissions only)",
    )
    parser.add_argument(
        "--source",
        choices=ALLOWED_SOURCES,
        default=None,
        help=f"Event source backend ({', '.join(ALLOWED_SOURCES)}; default: {DEFAULT_SOURCE})",
    )
    # T22 card uses field name input_path (--input-path per E85) and tests use --input.
    parser.add_argument(
        "--input-path",
        "--input",
        dest="input_path",
        type=Path,
        default=None,
        help="Input Tracee stream/FIFO or replay NDJSON file",
    )
    parser.add_argument(
        "--reorder-ms",
        type=int,
        default=None,
        help=f"Reorder hold window in milliseconds (default: {DEFAULT_REORDER_MS})",
    )
    parser.add_argument(
        "--tick-s",
        type=float,
        default=None,
        help=f"Loop tick interval in seconds (default: {DEFAULT_TICK_S})",
    )
    parser.add_argument(
        "--heartbeat-s",
        type=int,
        default=None,
        help=f"Heartbeat interval in seconds (default: {DEFAULT_HEARTBEAT_S})",
    )
    parser.add_argument(
        "--http-timeout-s",
        type=float,
        default=None,
        help=f"HTTP request timeout in seconds (default: {DEFAULT_HTTP_TIMEOUT_S})",
    )
    parser.add_argument(
        "--prune-grace-s",
        type=int,
        default=None,
        help=f"Process tree prune grace period in seconds (default: {DEFAULT_PRUNE_GRACE_S})",
    )
    parser.add_argument(
        "--dry-run",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Print JSON payloads to stdout instead of contacting the server",
    )
    parser.add_argument(
        "--proc-min-gap-s",
        type=float,
        default=None,
        help=f"Minimum /proc poll interval in seconds (default: {DEFAULT_PROC_MIN_GAP_S})",
    )
    parser.add_argument(
        "--proc-pid1-comm",
        default=None,
        help="Expected /proc/1/comm when --source=auto selects /proc (E111)",
    )
    parser.add_argument(
        "--canary-manifest",
        type=Path,
        default=None,
        help=f"Canary manifest read in live modes (E125; default: <state-dir>/{CANARY_MANIFEST_FILENAME})",
    )
    parser.add_argument(
        "--tui-socket",
        type=Path,
        metavar="PATH",
        default=None,
        help="Serve live TUI frames on a Unix socket (off by default)",
    )


def _read_toml(file: Path | None) -> dict[str, Any]:
    if file is None:
        return {}
    raw = tomllib.loads(file.read_text(encoding="utf-8"))
    unknown = set(raw) - _VALID_TOML_KEYS
    if unknown:
        raise ValueError(f"unknown key(s) in {file}: {', '.join(sorted(unknown))}")
    return raw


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
        state_dir = _pick("state_dir", args, env, toml_data, DEFAULT_STATE_DIR, _parse_path)
        settings = Settings(
            server_url=_pick("server_url", args, env, toml_data, DEFAULT_SERVER_URL, _parse_str),
            state_dir=state_dir,
            config_dir=_pick(
                "config_dir",
                args,
                env,
                toml_data,
                None,
                lambda v, n: None if v is None else _parse_path(v, n),
            ),
            id_key_file=_pick("id_key_file", args, env, toml_data, None, _parse_path),
            source=_pick("source", args, env, toml_data, DEFAULT_SOURCE, _parse_str),
            input_path=_pick(
                "input_path",
                args,
                env,
                toml_data,
                None,
                lambda v, n: None if v is None else _parse_path(v, n),
            ),
            reorder_ms=_pick("reorder_ms", args, env, toml_data, DEFAULT_REORDER_MS, _parse_int),
            tick_s=_pick("tick_s", args, env, toml_data, DEFAULT_TICK_S, _parse_float),
            eof_drain_s=_pick("eof_drain_s", args, env, toml_data, DEFAULT_EOF_DRAIN_S, _parse_int),
            heartbeat_s=_pick(
                "heartbeat_s", args, env, toml_data, DEFAULT_HEARTBEAT_S, _parse_int
            ),
            http_timeout_s=_pick(
                "http_timeout_s", args, env, toml_data, DEFAULT_HTTP_TIMEOUT_S, _parse_float
            ),
            prune_grace_s=_pick(
                "prune_grace_s", args, env, toml_data, DEFAULT_PRUNE_GRACE_S, _parse_int
            ),
            dry_run=_pick("dry_run", args, env, toml_data, DEFAULT_DRY_RUN, _parse_bool),
            proc_min_gap_s=_pick(
                "proc_min_gap_s", args, env, toml_data, DEFAULT_PROC_MIN_GAP_S, _parse_float
            ),
            proc_pid1_comm=_pick(
                "proc_pid1_comm",
                args,
                env,
                toml_data,
                DEFAULT_PROC_PID1_COMM,
                lambda v, n: None if v is None else _parse_str(v, n),
            ),
            # E125: LOCARD_CANARY_MANIFEST overrides; default follows the resolved state dir.
            canary_manifest=_pick(
                "canary_manifest",
                args,
                env,
                toml_data,
                state_dir / CANARY_MANIFEST_FILENAME,
                _parse_path,
            ),
            tracee_wait_s=getattr(args, "tracee_wait_s", 0.0),  # T62 card: CLI only.
            tracee_max_age_s=getattr(args, "tracee_max_age_s", None),  # T62 card: CLI only.
            tui_socket=_pick("tui_socket", args, env, toml_data, None, _parse_path),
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
    if settings.eof_drain_s < 0:
        error(f"eof_drain_s must be >= 0, got {settings.eof_drain_s}")
    if settings.heartbeat_s < 1:
        error(f"heartbeat_s must be >= 1, got {settings.heartbeat_s}")
    if settings.http_timeout_s <= 0:
        error(f"http_timeout_s must be > 0, got {settings.http_timeout_s}")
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
