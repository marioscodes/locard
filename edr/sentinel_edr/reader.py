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


def _integer(value: object, name: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise TypeError(f"{name} must be an integer")
    return value


def _string(value: object, name: str) -> str:
    if not isinstance(value, str):
        raise TypeError(f"{name} must be a string")
    return value


def _header(raw: dict[str, Any]) -> dict[str, Any]:
    # T73 / Astra #1: reject malformed integer headers before they reach the pipeline.
    for name in (
        "timestamp",
        "hostProcessId",
        "hostThreadId",
        "hostParentProcessId",
        "userId",
        "threadStartTime",
        "processEntityId",
        "parentEntityId",
    ):
        _integer(raw[name], name)

    return {
        "ts_ns": raw["timestamp"],
        "pid": raw["hostProcessId"],
        "tid": raw["hostThreadId"],
        "ppid": raw["hostParentProcessId"],
        "uid": raw["userId"],
        "comm": _string(raw["processName"], "processName"),
        "thread_start_ns": raw["threadStartTime"],
        "entity_id": raw["processEntityId"],
        "parent_entity_id": raw["parentEntityId"],
        "container_id": _string(raw.get("containerId", ""), "containerId"),
    }


def _fork(h: dict[str, Any], a: dict[str, Any]) -> Fork:
    return Fork(
        **h,
        parent_pid=_integer(a["parent_pid"], "parent_pid"),
        parent_tid=_integer(a["parent_tid"], "parent_tid"),
        parent_start_ns=iso_to_ns(_string(a["parent_start_time"], "parent_start_time")),
        child_pid=_integer(a["child_pid"], "child_pid"),
        child_tid=_integer(a["child_tid"], "child_tid"),
        child_start_ns=iso_to_ns(_string(a["start_time"], "start_time")),
    )


def _exec(h: dict[str, Any], a: dict[str, Any]) -> Exec:
    argv = a.get("argv", [])
    if not isinstance(argv, list) or not all(isinstance(arg, str) for arg in argv):
        raise TypeError("argv must be a list of strings")
    # The checked-in Tracee sample uses null for an unavailable hash.
    sha256 = a.get("sha256")
    return Exec(
        **h,
        pathname=_string(a.get("pathname", ""), "pathname"),
        argv=tuple(argv),
        interpreter=_string(a.get("interpreter_pathname", ""), "interpreter_pathname"),
        cwd=_string(a.get("pwd", ""), "pwd"),
        dev=_integer(a.get("dev", 0), "dev"),
        inode=_integer(a.get("inode", 0), "inode"),
        ctime=_integer(a.get("ctime", 0), "ctime"),
        sha256="" if sha256 is None else _string(sha256, "sha256"),
    )


def _exit(h: dict[str, Any], a: dict[str, Any]) -> Exit:
    process_exit = a.get("process_group_exit", False)
    if not isinstance(process_exit, bool):
        raise TypeError("process_group_exit must be a boolean")
    return Exit(
        **h,
        exit_code=_integer(a.get("exit_code", 0), "exit_code"),
        signal=_integer(a.get("signal_code", 0), "signal_code"),
        process_exit=process_exit,
    )


def _file_open(h: dict[str, Any], a: dict[str, Any]) -> FileOpen:
    return FileOpen(
        **h,
        pathname=_string(a.get("pathname", ""), "pathname"),
        flags=_string(a.get("flags", ""), "flags"),
        dev=_integer(a.get("dev", 0), "dev"),
        inode=_integer(a.get("inode", 0), "inode"),
    )


def _connect(h: dict[str, Any], a: dict[str, Any]) -> Connect:
    sa = a.get("remote_addr", {})
    if not isinstance(sa, dict):
        raise TypeError("remote_addr must be an object")
    addr = _string(sa.get("sin_addr", ""), "sin_addr")
    addr6 = _string(sa.get("sin6_addr", ""), "sin6_addr")
    port = sa.get("sin_port") or sa.get("sin6_port") or 0  # a string with parse-arguments
    return Connect(
        **h,
        family=_string(sa.get("sa_family", ""), "sa_family"),
        addr=addr or addr6,
        port=int(port),
        unix_path=_string(sa.get("sun_path", ""), "sun_path"),
    )


def _dns(h: dict[str, Any], a: dict[str, Any]) -> Dns:
    d = a.get("proto_dns", {})
    if not isinstance(d, dict):
        raise TypeError("proto_dns must be an object")
    questions = d.get("questions", [])
    records = d.get("answers", [])
    if not isinstance(questions, list) or not isinstance(records, list):
        raise TypeError("DNS questions and answers must be lists")

    names = []
    for q in questions:
        if not isinstance(q, dict):
            raise TypeError("DNS question must be an object")
        names.append(_string(q.get("name", ""), "DNS question name"))

    answers = []
    for r in records:
        if not isinstance(r, dict):
            raise TypeError("DNS answer must be an object")
        name = _string(r.get("name", ""), "DNS answer name")
        rtype = _string(r.get("type", ""), "DNS answer type")
        ip = _string(r.get("IP", ""), "DNS answer IP")
        cname = _string(r.get("CNAME", ""), "DNS answer CNAME")
        value = ip if rtype in ("A", "AAAA") else cname if rtype == "CNAME" else ""
        answers.append(DnsAnswer(name, rtype, value))
    return Dns(
        **h,
        is_response=_integer(d.get("QR", 0), "QR") == 1,
        questions=tuple(names),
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
        except (ValueError, KeyError, TypeError, AttributeError, OverflowError):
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
