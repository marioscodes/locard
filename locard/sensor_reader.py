"""Parse local locard-sensor NDJSON records into events.py objects (Stage K1).

Why built this way:
- Mirrors reader.py's defensive parsing contract (P2): malformed JSON, deeply nested JSON
  (RecursionError), wrong types (such as bool-for-int), out-of-range 64-bit integers,
  missing required fields, and unsupported schema versions increment ``stats.bad_lines``
  and never crash the pipeline.
- Unknown record types under ``v == 1`` are counted in ``stats.skipped`` so newer K2-K6
  sensors remain forward-compatible with older readers.
- Maps supported process/file/network records onto existing ``locard/events.py`` dataclasses
  without modifying ``events.py`` in K1.
- Uses the frozen startup ``boot_epoch_ns`` from ``sensor_hello`` to project both event
  timestamps (``ts_ns``) and process start times (``thread_start_ns``, ``parent_start_ns``,
  ``child_start_ns``) onto the same wall-clock epoch (so ``ts_ns - start_ns`` matches true
  process age), and sorts replay by ``(ts_boot_ns, seq)`` so NTP steps in
  ``sensor_heartbeat`` never perturb event order or process keys.
"""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .events import AnyEvent, Connect, Dns, DnsAnswer, Exec, Exit, FileOpen, Fork

SUPPORTED_VERSION = 1
MAX_LINE_BYTES = 1_048_576  # 1 MiB defensive cap (matches tui_frame.py)
UINT64_MAX = (1 << 64) - 1
INT64_MIN = -(1 << 63)
INT64_MAX = (1 << 63) - 1
UINT32_MAX = (1 << 32) - 1
PID_MAX_LIMIT = 4_194_304  # include/linux/threads.h; sure: verified


@dataclass
class SensorReadStats:
    """Counters and stream metadata collected while reading locard-sensor NDJSON."""

    events: int = 0
    bad_lines: int = 0
    skipped: Counter[str] = field(default_factory=Counter)
    # Stream metadata from sensor_hello (boot_epoch_ns is None until a valid hello arrives)
    boot_epoch_ns: int | None = None
    latest_boot_epoch_ns: int | None = None
    boot_id: str = ""
    stream_id: str = ""
    hooks_ok: tuple[str, ...] = ()
    hooks_failed: tuple[str, ...] = ()
    # Cumulative drop totals from sensor_loss (never double-summed)
    ringbuf_drops: int = 0
    map_drops: int = 0
    socket_drops: int = 0
    packet_drops: int = 0


def _int(
    value: object,
    name: str,
    *,
    minimum: int | None = None,
    maximum: int | None = None,
) -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise TypeError(f"{name} must be an integer")
    if minimum is not None and value < minimum:
        raise ValueError(f"{name} must be >= {minimum}")
    if maximum is not None and value > maximum:
        raise ValueError(f"{name} must be <= {maximum}")
    return value


def _str(value: object, name: str) -> str:
    if not isinstance(value, str):
        raise TypeError(f"{name} must be a string")
    return value


def _bool(value: object, name: str) -> bool:
    if not isinstance(value, bool):
        raise TypeError(f"{name} must be a boolean")
    return value


def _str_list(value: object, name: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise TypeError(f"{name} must be a list of strings")
    return tuple(value)


def _parse_proc(raw: object) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise TypeError("proc must be an object")
    return {
        "pid": _int(raw.get("pid"), "proc.pid", minimum=0, maximum=PID_MAX_LIMIT),
        "tid": _int(raw.get("tid"), "proc.tid", minimum=0, maximum=PID_MAX_LIMIT),
        "ppid": _int(raw.get("ppid"), "proc.ppid", minimum=0, maximum=PID_MAX_LIMIT),
        "proc_start_boot_ns": _int(
            raw.get("proc_start_boot_ns"),
            "proc.proc_start_boot_ns",
            minimum=0,
            maximum=INT64_MAX,
        ),
        "uid": _int(raw.get("uid"), "proc.uid", minimum=0, maximum=UINT32_MAX),
        "euid": _int(raw.get("euid"), "proc.euid", minimum=0, maximum=UINT32_MAX),
        "cgroup_id": _int(raw.get("cgroup_id"), "proc.cgroup_id", minimum=0, maximum=UINT64_MAX),
        "comm": _str(raw.get("comm"), "proc.comm"),
    }


def _header(ts_ns: int, boot_epoch_ns: int, proc: dict[str, Any]) -> dict[str, Any]:
    return {
        "ts_ns": ts_ns,
        "pid": proc["pid"],
        "tid": proc["tid"],
        "ppid": proc["ppid"],
        "uid": proc["uid"],
        "comm": proc["comm"],
        # Shift process start by the same frozen boot_epoch_ns as ts_ns so ts_ns - start_ns
        # gives true process age (matching Tracee events.py and TUI age display).
        "thread_start_ns": boot_epoch_ns + proc["proc_start_boot_ns"],
        "entity_id": 0,
        "parent_entity_id": 0,
        "container_id": "",
    }


def _handle_hello(data: dict[str, Any], stats: SensorReadStats) -> None:
    boot_epoch = _int(data.get("boot_epoch_ns"), "data.boot_epoch_ns", minimum=INT64_MIN, maximum=INT64_MAX)
    _int(data.get("realtime_ns"), "data.realtime_ns", minimum=0, maximum=INT64_MAX)
    boot_id = _str(data.get("boot_id"), "data.boot_id")
    stream_id = _str(data.get("stream_id"), "data.stream_id")
    _str(data.get("sensor_version"), "data.sensor_version")
    _str(data.get("kernel"), "data.kernel")
    _str(data.get("arch"), "data.arch")
    _int(data.get("sensor_pid"), "data.sensor_pid", minimum=0, maximum=PID_MAX_LIMIT)
    _int(data.get("sensor_start_boot_ns"), "data.sensor_start_boot_ns", minimum=0, maximum=INT64_MAX)
    hooks_ok = _str_list(data.get("hooks_ok"), "data.hooks_ok")
    hooks_failed = _str_list(data.get("hooks_failed"), "data.hooks_failed")
    # Freeze the first boot_epoch_ns per stream so replay ts_ns stays monotonic across NTP steps.
    if stats.boot_epoch_ns is None:
        stats.boot_epoch_ns = boot_epoch
    stats.latest_boot_epoch_ns = boot_epoch
    stats.boot_id = boot_id
    stats.stream_id = stream_id
    stats.hooks_ok = hooks_ok
    stats.hooks_failed = hooks_failed


def _handle_heartbeat(data: dict[str, Any], stats: SensorReadStats) -> None:
    boot_epoch = _int(data.get("boot_epoch_ns"), "data.boot_epoch_ns", minimum=INT64_MIN, maximum=INT64_MAX)
    _int(data.get("realtime_ns"), "data.realtime_ns", minimum=0, maximum=INT64_MAX)
    stats.latest_boot_epoch_ns = boot_epoch


def _handle_loss(data: dict[str, Any], stats: SensorReadStats) -> None:
    rb = _int(data.get("ringbuf_drops_total"), "data.ringbuf_drops_total", minimum=0, maximum=UINT64_MAX)
    mp = _int(data.get("map_drops_total"), "data.map_drops_total", minimum=0, maximum=UINT64_MAX)
    sk = _int(data.get("socket_drops_total"), "data.socket_drops_total", minimum=0, maximum=UINT64_MAX)
    pkt = _int(data.get("packet_drops_total", 0), "data.packet_drops_total", minimum=0, maximum=UINT64_MAX)
    _int(data.get("window_ns"), "data.window_ns", minimum=0, maximum=INT64_MAX)
    stats.ringbuf_drops = max(stats.ringbuf_drops, rb)
    stats.map_drops = max(stats.map_drops, mp)
    stats.socket_drops = max(stats.socket_drops, sk)
    stats.packet_drops = max(stats.packet_drops, pkt)


def _parse_record(
    raw: dict[str, Any], stats: SensorReadStats
) -> tuple[int, int, AnyEvent | None]:
    """Parse one decoded JSON object. Returns (ts_boot_ns, seq, event_or_None)."""
    version = _int(raw.get("v"), "v", minimum=1, maximum=UINT32_MAX)
    if version != SUPPORTED_VERSION:
        raise ValueError(f"unsupported sensor schema version {version}")
    rec_type = _str(raw.get("type"), "type")
    seq = _int(raw.get("seq"), "seq", minimum=0, maximum=UINT64_MAX)
    ts_boot_ns = _int(raw.get("ts_boot_ns"), "ts_boot_ns", minimum=0, maximum=INT64_MAX)
    data = raw.get("data")
    if not isinstance(data, dict):
        raise TypeError("data must be an object")

    if rec_type in ("sensor_hello", "sensor_heartbeat", "sensor_loss", "sensor_bye"):
        if "proc" in raw:
            raise ValueError(f"{rec_type} must omit proc")
        if rec_type == "sensor_hello":
            _handle_hello(data, stats)
        elif rec_type == "sensor_heartbeat":
            _handle_heartbeat(data, stats)
        elif rec_type == "sensor_loss":
            _handle_loss(data, stats)
        else:
            _str(data.get("reason"), "data.reason")
        return ts_boot_ns, seq, None

    if rec_type not in ("fork", "exec", "exit", "file_open", "connect", "dns"):
        stats.skipped[rec_type] += 1
        return ts_boot_ns, seq, None

    if stats.boot_epoch_ns is None:
        raise ValueError(f"received {rec_type} before sensor_hello clock anchor")
    boot_epoch = stats.boot_epoch_ns
    ts_ns = boot_epoch + ts_boot_ns

    if rec_type == "fork":
        proc = _parse_proc(raw.get("proc"))
        p_start = _int(data.get("parent_start_boot_ns"), "data.parent_start_boot_ns", minimum=0, maximum=INT64_MAX)
        c_start = _int(data.get("child_start_boot_ns"), "data.child_start_boot_ns", minimum=0, maximum=INT64_MAX)
        return ts_boot_ns, seq, Fork(
            **_header(ts_ns, boot_epoch, proc),
            parent_pid=_int(data.get("parent_pid"), "data.parent_pid", minimum=0, maximum=PID_MAX_LIMIT),
            parent_tid=_int(data.get("parent_tid"), "data.parent_tid", minimum=0, maximum=PID_MAX_LIMIT),
            parent_start_ns=boot_epoch + p_start,
            child_pid=_int(data.get("child_pid"), "data.child_pid", minimum=0, maximum=PID_MAX_LIMIT),
            child_tid=_int(data.get("child_tid"), "data.child_tid", minimum=0, maximum=PID_MAX_LIMIT),
            child_start_ns=boot_epoch + c_start,
        )

    if rec_type == "exec":
        proc = _parse_proc(raw.get("proc"))
        return ts_boot_ns, seq, Exec(
            **_header(ts_ns, boot_epoch, proc),
            pathname=_str(data.get("exe_path"), "data.exe_path"),
            argv=_str_list(data.get("argv"), "data.argv"),
            interpreter=_str(data.get("interpreter", ""), "data.interpreter"),
            cwd=_str(data.get("cwd"), "data.cwd"),
            dev=_int(data.get("dev"), "data.dev", minimum=0, maximum=UINT64_MAX),
            inode=_int(data.get("inode"), "data.inode", minimum=0, maximum=UINT64_MAX),
            ctime=_int(data.get("ctime_ns", 0), "data.ctime_ns", minimum=0, maximum=INT64_MAX),
            sha256=_str(data.get("sha256", ""), "data.sha256"),
        )

    if rec_type == "exit":
        proc = _parse_proc(raw.get("proc"))
        return ts_boot_ns, seq, Exit(
            **_header(ts_ns, boot_epoch, proc),
            exit_code=_int(data.get("exit_code"), "data.exit_code"),
            signal=_int(data.get("signal"), "data.signal", minimum=0),
            process_exit=_bool(data.get("process_exit"), "data.process_exit"),
        )

    if rec_type == "file_open":
        proc = _parse_proc(raw.get("proc"))
        flags_list = _str_list(data.get("flags"), "data.flags")
        return ts_boot_ns, seq, FileOpen(
            **_header(ts_ns, boot_epoch, proc),
            pathname=_str(data.get("pathname"), "data.pathname"),
            flags="|".join(flags_list),
            dev=_int(data.get("dev"), "data.dev", minimum=0, maximum=UINT64_MAX),
            inode=_int(data.get("inode"), "data.inode", minimum=0, maximum=UINT64_MAX),
        )

    if rec_type == "connect":
        proc = _parse_proc(raw.get("proc"))
        return ts_boot_ns, seq, Connect(
            **_header(ts_ns, boot_epoch, proc),
            family=_str(data.get("family"), "data.family"),
            addr=_str(data.get("addr"), "data.addr"),
            port=_int(data.get("port"), "data.port", minimum=0, maximum=65535),
            unix_path=_str(data.get("unix_path", ""), "data.unix_path"),
        )

    # rec_type == "dns"
    # Unattributed AF_PACKET DNS records omit proc; skip for legacy events.Dns until K6 join.
    if raw.get("proc") is None:
        stats.skipped[rec_type] += 1
        return ts_boot_ns, seq, None
    proc = _parse_proc(raw.get("proc"))
    questions = _str_list(data.get("questions"), "data.questions")
    raw_answers = data.get("answers")
    if not isinstance(raw_answers, list):
        raise TypeError("data.answers must be a list")
    answers: list[DnsAnswer] = []
    for item in raw_answers:
        if not isinstance(item, dict):
            raise TypeError("dns answer must be an object")
        answers.append(
            DnsAnswer(
                name=_str(item.get("name"), "answer.name"),
                type=_str(item.get("type"), "answer.type"),
                value=_str(item.get("value"), "answer.value"),
            )
        )
    return ts_boot_ns, seq, Dns(
        **_header(ts_ns, boot_epoch, proc),
        is_response=_bool(data.get("is_response"), "data.is_response"),
        questions=questions,
        answers=tuple(answers),
    )


def parse_sensor_lines(
    lines: Iterable[str], stats: SensorReadStats | None = None
) -> Iterator[AnyEvent]:
    """Yield events.py objects from locard-sensor NDJSON lines in stream order."""
    st = stats if stats is not None else SensorReadStats()
    for _ts_boot, _seq, ev in _parse_with_keys(lines, st):
        yield ev


def _parse_with_keys(
    lines: Iterable[str], stats: SensorReadStats
) -> Iterator[tuple[int, int, AnyEvent]]:
    for line in lines:
        if not line or line.isspace():
            continue
        if len(line.encode("utf-8", errors="replace")) > MAX_LINE_BYTES:
            stats.bad_lines += 1
            continue
        try:
            raw = json.loads(line)
            if not isinstance(raw, dict):
                raise TypeError("record must be a JSON object")
            ts_boot_ns, seq, ev = _parse_record(raw, stats)
        except (ValueError, TypeError, KeyError, RecursionError):
            stats.bad_lines += 1
            continue
        if ev is not None:
            stats.events += 1
            yield ts_boot_ns, seq, ev


def replay_sensor(
    path: str | Path, stats: SensorReadStats | None = None
) -> Iterator[AnyEvent]:
    """Load a locard-sensor NDJSON recording and yield events sorted by (ts_boot_ns, seq)."""
    st = stats if stats is not None else SensorReadStats()
    with Path(path).open("r", encoding="utf-8", errors="replace") as fh:
        keyed = list(_parse_with_keys(fh, st))
    keyed.sort(key=lambda item: (item[0], item[1]))
    for _ts_boot, _seq, ev in keyed:
        yield ev
