"""Turn Tracee's JSON lines into events.py objects.

    from sentinel_edr.reader import replay
    for ev in replay("edr/recordings/benign-01.ndjson"):
        ...

`read_events` yields events in file order (Tracee's order, not quite sorted by time).
`replay` loads a whole recording and yields it sorted by time; use it for tests and replays.
Recordings are a few MB, so loading one into memory is fine.

Unknown event types and broken lines are skipped and counted in `ReadStats`, never raised:
the last line of a live recording is often half-written.

Note: don't use jq for nanosecond timestamps. jq stores numbers as doubles and silently
rounds the last 2-3 digits. Python's json keeps them exact.
"""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .events import AnyEvent, Connect, Dns, DnsAnswer, Exec, Exit, FileOpen, Fork


@dataclass
class ReadStats:
    events: int = 0
    bad_lines: int = 0
    skipped: Counter[str] = field(default_factory=Counter)  # eventName -> count


def iso_to_ns(value: str) -> int:
    """'2026-11-14T12:58:54.472193025Z' -> ns since 1970. Exact (datetime alone stops at µs)."""
    s = value.removesuffix("Z")
    base, _, frac = s.partition(".")
    secs = int(datetime.fromisoformat(base).replace(tzinfo=timezone.utc).timestamp())
    return secs * 1_000_000_000 + int(frac.ljust(9, "0")[:9] or 0)


def _header(raw: dict[str, Any]) -> dict[str, Any]:
    # T73 / Astra #1: reject malformed integer headers before they reach the pipeline.
    for name in (
        "timestamp",
        "hostProcessId",
        "hostThreadId",
        "hostParentProcessId",
        "userId",
        "threadStartTime",
    ):
        value = raw[name]
        if not isinstance(value, int) or isinstance(value, bool):
            raise TypeError(f"{name} must be an integer")

    return {
        "ts_ns": raw["timestamp"],
        "pid": raw["hostProcessId"],
        "tid": raw["hostThreadId"],
        "ppid": raw["hostParentProcessId"],
        "uid": raw["userId"],
        "comm": raw["processName"],
        "thread_start_ns": raw["threadStartTime"],
        "entity_id": raw["processEntityId"],
        "parent_entity_id": raw["parentEntityId"],
        "container_id": raw.get("containerId") or "",
    }


def _fork(h: dict[str, Any], a: dict[str, Any]) -> Fork:
    return Fork(
        **h,
        parent_pid=a["parent_pid"],
        parent_tid=a["parent_tid"],
        parent_start_ns=iso_to_ns(a["parent_start_time"]),
        child_pid=a["child_pid"],
        child_tid=a["child_tid"],
        child_start_ns=iso_to_ns(a["start_time"]),
    )


def _exec(h: dict[str, Any], a: dict[str, Any]) -> Exec:
    return Exec(
        **h,
        pathname=a.get("pathname") or "",
        argv=tuple(a.get("argv") or ()),
        interpreter=a.get("interpreter_pathname") or "",
        cwd=a.get("pwd") or "",
        dev=a.get("dev", 0),
        inode=a.get("inode", 0),
        ctime=a.get("ctime", 0),
        sha256=a.get("sha256") or "",
    )


def _exit(h: dict[str, Any], a: dict[str, Any]) -> Exit:
    return Exit(
        **h,
        exit_code=a.get("exit_code", 0),
        signal=a.get("signal_code", 0),
        process_exit=bool(a.get("process_group_exit", False)),
    )


def _file_open(h: dict[str, Any], a: dict[str, Any]) -> FileOpen:
    return FileOpen(
        **h,
        pathname=a.get("pathname") or "",
        flags=a.get("flags") or "",
        dev=a.get("dev", 0),
        inode=a.get("inode", 0),
    )


def _connect(h: dict[str, Any], a: dict[str, Any]) -> Connect:
    sa = a.get("remote_addr") or {}
    family = sa.get("sa_family", "")
    addr = sa.get("sin_addr") or sa.get("sin6_addr") or ""
    port = sa.get("sin_port") or sa.get("sin6_port") or 0  # a string with parse-arguments
    return Connect(**h, family=family, addr=addr, port=int(port), unix_path=sa.get("sun_path") or "")


def _dns(h: dict[str, Any], a: dict[str, Any]) -> Dns:
    d = a.get("proto_dns") or {}
    answers = []
    for r in d.get("answers") or ():
        rtype = r.get("type", "")
        value = r.get("IP") if rtype in ("A", "AAAA") else r.get("CNAME") if rtype == "CNAME" else ""
        answers.append(DnsAnswer(r.get("name", ""), rtype, value or ""))
    return Dns(
        **h,
        is_response=d.get("QR") == 1,
        questions=tuple(q.get("name", "") for q in d.get("questions") or ()),
        answers=tuple(answers),
    )


_BUILDERS = {
    "sched_process_fork": _fork,
    "sched_process_exec": _exec,
    "sched_process_exit": _exit,
    "security_file_open": _file_open,
    "security_socket_connect": _connect,
    "net_packet_dns": _dns,
}


def parse_event(raw: dict[str, Any]) -> AnyEvent | None:
    """One decoded Tracee JSON object -> event, or None for event types we don't use."""
    build = _BUILDERS.get(raw.get("eventName", ""))
    if build is None:
        return None
    args = {x["name"]: x["value"] for x in raw.get("args") or ()}
    return build(_header(raw), args)


def parse_lines(lines: Iterable[str], stats: ReadStats | None = None) -> Iterator[AnyEvent]:
    """Tracee JSON lines -> events, in input order."""
    stats = stats if stats is not None else ReadStats()
    for line in lines:
        if not line.strip():
            continue
        try:
            raw = json.loads(line)
            ev = parse_event(raw)
        except (ValueError, KeyError, TypeError, AttributeError):
            stats.bad_lines += 1
            continue
        if ev is None:
            stats.skipped[str(raw.get("eventName"))] += 1
            continue
        stats.events += 1
        yield ev


def read_events(path: str | Path, stats: ReadStats | None = None) -> Iterator[AnyEvent]:
    """Events from a recording file, in file order."""
    with open(path, encoding="utf-8") as f:
        yield from parse_lines(f, stats)


def replay(path: str | Path, stats: ReadStats | None = None) -> list[AnyEvent]:
    """All events from a recording, sorted by time. Ties keep file order (the sort is stable)."""
    return sorted(read_events(path, stats), key=lambda e: e.ts_ns)
