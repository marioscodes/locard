"""Tests for K1 sensor-record.schema.json and locard/sensor_reader.py.

Card: planning/K1-sensor-scaffold.md (items 7-14, hardened after Codex + Claude review).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from locard.events import Connect, Dns, Exec, Exit, FileOpen, Fork
from locard.sensor_reader import SensorReadStats, parse_sensor_lines, replay_sensor
from tests._support import SCHEMA_DIR, get_validator

BOOT_EPOCH_NS = 1_765_000_000_000_000_000
START_BOOT_NS = 100_000_000_123


def _hello(seq: int = 1, boot_epoch_ns: int = BOOT_EPOCH_NS) -> dict[str, Any]:
    return {
        "v": 1,
        "type": "sensor_hello",
        "seq": seq,
        "ts_boot_ns": 50_000_000_000,
        "data": {
            "stream_id": "63a95355-4849-4ad0-8565-d54672b203a8",
            "boot_id": "550e8400-e29b-41d4-a716-446655440000",
            "boot_epoch_ns": boot_epoch_ns,
            "realtime_ns": boot_epoch_ns + 50_000_000_000,
            "sensor_version": "0.1.0-k1",
            "kernel": "7.3.5-100.fc43.x86_64",
            "arch": "x86_64",
            "sensor_pid": 4200,
            "sensor_start_boot_ns": 49_000_000_000,
            "host_ns": {"mnt": 4026531841, "pid": 4026531836, "net": 4026531840, "user": 4026531837},
            "hooks_ok": [],
            "hooks_failed": [],
        },
    }


def _loss(
    seq: int = 2,
    ts_boot_ns: int = 51_000_000_000,
    ringbuf: int = 0,
    maps: int = 0,
    sock: int = 0,
) -> dict[str, Any]:
    return {
        "v": 1,
        "type": "sensor_loss",
        "seq": seq,
        "ts_boot_ns": ts_boot_ns,
        "data": {
            "ringbuf_drops_total": ringbuf,
            "map_drops_total": maps,
            "socket_drops_total": sock,
            "window_ns": 1_000_000_000,
        },
    }


def _proc(pid: int = 1234, tid: int = 1234, ppid: int = 1000, comm: str = "python3") -> dict[str, Any]:
    return {
        "pid": pid,
        "tid": tid,
        "ppid": ppid,
        "proc_start_boot_ns": START_BOOT_NS,
        "uid": 1000,
        "euid": 1000,
        "cgroup_id": 18_446_744_073_709_551_000,
        "comm": comm,
    }


def _lines(*records: dict[str, Any]) -> list[str]:
    return [json.dumps(r) + "\n" for r in records]


# ------------------------------------------------------------------ Schema (items 7-8)


def test_sensor_record_schema_validates_examples() -> None:
    """Item 7: example file and representative K1/K2-K6 records validate against draft 2020-12."""
    validator = get_validator("sensor-record.schema.json")
    example = json.loads((SCHEMA_DIR / "examples" / "sensor-record.json").read_text(encoding="utf-8"))
    validator.validate(example)

    samples = [
        _hello(),
        _loss(ringbuf=3, maps=1, sock=2),
        {
            "v": 1,
            "type": "sensor_heartbeat",
            "seq": 3,
            "ts_boot_ns": 60_000_000_000,
            "data": {"boot_epoch_ns": BOOT_EPOCH_NS, "realtime_ns": BOOT_EPOCH_NS + 60_000_000_000},
        },
        {
            "v": 1,
            "type": "sensor_bye",
            "seq": 4,
            "ts_boot_ns": 70_000_000_000,
            "data": {"reason": "sigterm"},
        },
        {
            "v": 1,
            "type": "exec",
            "seq": 5,
            "ts_boot_ns": 100_000_001_000,
            "proc": _proc(),
            "data": {
                "exe_path": "/usr/bin/python3.11",
                "argv": ["python3", "agent.py"],
                "argc": 2,
                "cwd": "/home/dev/proj",
                "dev": 64768,
                "inode": 998877,
                "ctime_ns": 1_764_000_000_000_000_000,
            },
        },
        {
            "v": 1,
            "type": "file_open",
            "seq": 6,
            "ts_boot_ns": 100_000_002_000,
            "proc": _proc(),
            "data": {
                "pathname": "/home/dev/.ssh/id_ed25519",
                "open_flags": 0,
                "flags": ["O_RDONLY"],
                "path_resolved": True,
                "dev": 64768,
                "inode": 555,
            },
        },
        {
            "v": 1,
            "type": "connect",
            "seq": 7,
            "ts_boot_ns": 100_000_003_000,
            "proc": _proc(),
            "data": {
                "sock_cookie": 424242,
                "family": "AF_INET",
                "proto": "tcp",
                "src_addr": "10.0.0.5",
                "src_port": 51234,
                "addr": "104.18.32.47",
                "port": 443,
                "ret": 0,
            },
        },
        {
            "v": 1,
            "type": "dns",
            "seq": 8,
            "ts_boot_ns": 100_000_004_000,
            "data": {
                "proto": "udp",
                "src_addr": "10.0.0.5",
                "src_port": 51235,
                "dst_addr": "127.0.0.53",
                "dst_port": 53,
                "tx_id": 4123,
                "is_response": True,
                "rcode": 0,
                "questions": ["api.anthropic.com"],
                "answers": [{"name": "api.anthropic.com", "type": "A", "value": "104.18.32.47"}],
            },
        },
        {
            "v": 1,
            "type": "net_turn",
            "seq": 9,
            "ts_boot_ns": 100_000_005_000,
            "data": {
                "sock_cookie": 424242,
                "proto": "tcp",
                "dst_addr": "104.18.32.47",
                "dst_port": 443,
                "turn_index": 1,
                "turn_dir": "rx_start",
            },
        },
    ]
    for sample in samples:
        validator.validate(sample)


@pytest.mark.parametrize(
    "bad_record",
    [
        {"type": "sensor_loss", "seq": 1, "ts_boot_ns": 1, "data": {}},  # missing v
        {"v": 1, "seq": 1, "ts_boot_ns": 1, "data": {}},  # missing type
        {"v": 1, "type": "sensor_loss", "ts_boot_ns": 1, "data": {}},  # missing seq
        {"v": 1, "type": "sensor_loss", "seq": 1, "data": {}},  # missing ts_boot_ns
        {"v": 1, "type": "sensor_loss", "seq": 1, "ts_boot_ns": 1},  # missing data
        {"v": 1, "type": "sensor_loss", "seq": True, "ts_boot_ns": 1, "data": {}},  # bool seq
        {"v": 1, "type": "sensor_loss", "seq": 1, "ts_boot_ns": True, "data": {}},  # bool ts
        {"v": 1, "type": "not_a_real_type", "seq": 1, "ts_boot_ns": 1, "data": {}},  # unknown type
        {**_loss(), "proc": _proc()},  # lifecycle record must omit proc
        {"v": 1, "type": "net_turn", "seq": 1, "ts_boot_ns": 1, "data": {}},  # incomplete net_turn
        {
            "v": 1,
            "type": "file_open",
            "seq": 2,
            "ts_boot_ns": 10,
            "proc": _proc(),
            "data": {
                "pathname": "/tmp/x",
                "pathname_b64": "not!base64!",
                "open_flags": 0,
                "flags": [],
                "path_resolved": True,
                "dev": 1,
                "inode": 1,
            },
        },
        {
            "v": 1,
            "type": "sensor_loss",
            "seq": 2,
            "ts_boot_ns": 10,
            "data": {
                "ringbuf_drops_total": 0,
                "map_drops_total": 0,
                "socket_drops_total": 0,
                "window_ns": 1000,
                "unexpected_extra_field": 1,
            },
        },
    ],
)
def test_sensor_record_schema_rejects_invalid_records(bad_record: dict[str, Any]) -> None:
    """Item 8: schema rejects missing envelope fields, bool ints, unknown types, and invalid payloads."""
    validator = get_validator("sensor-record.schema.json")
    assert not validator.is_valid(bad_record)


# ------------------------------------------------------------------ Reader (items 9-14)


def test_sensor_hello_sets_clock_anchor_and_metadata() -> None:
    """Item 9: sensor_hello populates stats metadata and yields no pipeline event."""
    stats = SensorReadStats()
    events = list(parse_sensor_lines(_lines(_hello()), stats))
    assert events == []
    assert stats.bad_lines == 0
    assert stats.boot_epoch_ns == BOOT_EPOCH_NS
    assert stats.boot_id == "550e8400-e29b-41d4-a716-446655440000"
    assert stats.stream_id == "63a95355-4849-4ad0-8565-d54672b203a8"
    assert stats.hooks_ok == ()
    assert stats.hooks_failed == ()


def test_sensor_loss_tracks_cumulative_totals() -> None:
    """Item 10: cumulative sensor_loss records update totals monotonically without double-summing."""
    stats = SensorReadStats()
    recs = [
        _hello(seq=1),
        _loss(seq=2, ts_boot_ns=51_000_000_000, ringbuf=4, maps=1, sock=2),
        _loss(seq=3, ts_boot_ns=52_000_000_000, ringbuf=7, maps=1, sock=5),
    ]
    events = list(parse_sensor_lines(_lines(*recs), stats))
    assert events == []
    assert stats.bad_lines == 0
    assert stats.ringbuf_drops == 7
    assert stats.map_drops == 1
    assert stats.socket_drops == 5


def test_parse_fork_exec_exit_file_connect_dns() -> None:
    """Item 11: supported types convert to events.py with shifted wall-clock ts_ns and start_ns."""
    ts_base = 200_000_000_001
    recs = [
        _hello(seq=1),
        {
            "v": 1,
            "type": "fork",
            "seq": 2,
            "ts_boot_ns": ts_base,
            "proc": _proc(pid=1000, tid=1000, ppid=1, comm="bash"),
            "data": {
                "parent_pid": 1000,
                "parent_tid": 1000,
                "parent_start_boot_ns": START_BOOT_NS,
                "child_pid": 1234,
                "child_tid": 1234,
                "child_start_boot_ns": START_BOOT_NS + 50,
            },
        },
        {
            "v": 1,
            "type": "exec",
            "seq": 3,
            "ts_boot_ns": ts_base + 1,
            "proc": _proc(pid=1234, tid=1234, ppid=1000, comm="python3"),
            "data": {
                "exe_path": "/usr/bin/python3.11",
                "argv": ["python3", "run.py"],
                "argc": 2,
                "cwd": "/tmp",
                "dev": 64768,
                "inode": 101,
                "ctime_ns": 1_700_000_000_000_000_000,
            },
        },
        {
            "v": 1,
            "type": "file_open",
            "seq": 4,
            "ts_boot_ns": ts_base + 2,
            "proc": _proc(pid=1234, tid=1234, ppid=1000, comm="python3"),
            "data": {
                "pathname": "/home/dev/.ssh/id_rsa",
                "open_flags": 0,
                "flags": ["O_RDONLY", "O_CLOEXEC"],
                "path_resolved": True,
                "dev": 64768,
                "inode": 202,
            },
        },
        {
            "v": 1,
            "type": "connect",
            "seq": 5,
            "ts_boot_ns": ts_base + 3,
            "proc": _proc(pid=1234, tid=1234, ppid=1000, comm="python3"),
            "data": {
                "sock_cookie": 777,
                "family": "AF_INET",
                "proto": "tcp",
                "src_addr": "10.0.0.5",
                "src_port": 51000,
                "addr": "104.18.32.47",
                "port": 443,
                "ret": 0,
            },
        },
        # Attributed DNS (with proc) -> events.Dns
        {
            "v": 1,
            "type": "dns",
            "seq": 6,
            "ts_boot_ns": ts_base + 4,
            "proc": _proc(pid=1234, tid=1234, ppid=1000, comm="python3"),
            "data": {
                "proto": "udp",
                "src_addr": "10.0.0.5",
                "src_port": 51001,
                "dst_addr": "127.0.0.53",
                "dst_port": 53,
                "tx_id": 99,
                "is_response": True,
                "rcode": 0,
                "questions": ["api.anthropic.com"],
                "answers": [{"name": "api.anthropic.com", "type": "A", "value": "104.18.32.47"}],
            },
        },
        # Unattributed AF_PACKET DNS (no proc) -> skipped cleanly for legacy events.Dns
        {
            "v": 1,
            "type": "dns",
            "seq": 7,
            "ts_boot_ns": ts_base + 5,
            "data": {
                "proto": "udp",
                "src_addr": "10.0.0.5",
                "src_port": 51002,
                "dst_addr": "127.0.0.53",
                "dst_port": 53,
                "tx_id": 100,
                "is_response": True,
                "rcode": 0,
                "questions": ["example.com"],
                "answers": [],
            },
        },
        {
            "v": 1,
            "type": "exit",
            "seq": 8,
            "ts_boot_ns": ts_base + 6,
            "proc": _proc(pid=1234, tid=1234, ppid=1000, comm="python3"),
            "data": {"exit_code": 0, "signal": 0, "process_exit": True},
        },
    ]
    stats = SensorReadStats()
    events = list(parse_sensor_lines(_lines(*recs), stats))
    assert stats.bad_lines == 0
    assert stats.skipped["dns"] == 1
    assert len(events) == 6
    fork_ev, exec_ev, open_ev, conn_ev, dns_ev, exit_ev = events

    assert isinstance(fork_ev, Fork)
    assert fork_ev.ts_ns == BOOT_EPOCH_NS + ts_base
    assert fork_ev.parent_start_ns == BOOT_EPOCH_NS + START_BOOT_NS
    assert fork_ev.child_start_ns == BOOT_EPOCH_NS + START_BOOT_NS + 50

    assert isinstance(exec_ev, Exec)
    assert exec_ev.ts_ns == BOOT_EPOCH_NS + ts_base + 1
    assert exec_ev.thread_start_ns == BOOT_EPOCH_NS + START_BOOT_NS
    assert exec_ev.ts_ns - exec_ev.thread_start_ns == (ts_base + 1) - START_BOOT_NS
    assert exec_ev.pathname == "/usr/bin/python3.11"
    assert exec_ev.argv == ("python3", "run.py")

    assert isinstance(open_ev, FileOpen)
    assert open_ev.pathname == "/home/dev/.ssh/id_rsa"
    assert open_ev.flags == "O_RDONLY|O_CLOEXEC"

    assert isinstance(conn_ev, Connect)
    assert conn_ev.addr == "104.18.32.47"
    assert conn_ev.port == 443

    assert isinstance(dns_ev, Dns)
    assert dns_ev.questions == ("api.anthropic.com",)
    assert len(dns_ev.answers) == 1
    assert dns_ev.answers[0].value == "104.18.32.47"

    assert isinstance(exit_ev, Exit)
    assert exit_ev.process_exit is True
    assert exit_ev.exit_code == 0


def test_malformed_and_typed_header_rejection() -> None:
    """Item 12: malformed JSON, deep nesting, bool ints, out-of-range ints, pre-hello events -> bad_lines."""
    # Event before sensor_hello must be rejected (no silent 1970 timestamps).
    pre_hello_stats = SensorReadStats()
    pre_hello_ev = {
        "v": 1,
        "type": "exit",
        "seq": 1,
        "ts_boot_ns": 123,
        "proc": _proc(),
        "data": {"exit_code": 0, "signal": 0, "process_exit": True},
    }
    assert list(parse_sensor_lines(_lines(pre_hello_ev), pre_hello_stats)) == []
    assert pre_hello_stats.bad_lines == 1

    bad_proc_bool_pid = {**_proc(), "pid": True}
    bad_proc_missing_euid = {k: v for k, v in _proc().items() if k != "euid"}

    bad_lines = [
        "{not json\n",
        "[1, 2, 3]\n",
        ("[" * 1500) + ("]" * 1500) + "\n",  # RecursionError guard
        json.dumps({"v": 1, "type": "sensor_loss", "seq": True, "ts_boot_ns": 1, "data": {}}) + "\n",
        json.dumps({"v": 1, "type": "sensor_loss", "seq": 1, "ts_boot_ns": True, "data": {}}) + "\n",
        json.dumps({"v": 1, "type": "sensor_loss", "seq": 1 << 64, "ts_boot_ns": 1, "data": {}}) + "\n",
        json.dumps(_loss(ringbuf=-1)) + "\n",
        json.dumps({"v": 1, "type": "exec", "seq": 2, "ts_boot_ns": 5, "data": {"exe_path": "/bin/sh"}}) + "\n",
        json.dumps({"v": 1, "type": "exit", "seq": 3, "ts_boot_ns": 6, "proc": bad_proc_bool_pid, "data": {"exit_code": 0, "signal": 0, "process_exit": True}}) + "\n",
        json.dumps({"v": 1, "type": "exit", "seq": 4, "ts_boot_ns": 7, "proc": bad_proc_missing_euid, "data": {"exit_code": 0, "signal": 0, "process_exit": True}}) + "\n",
        json.dumps({
            "v": 1,
            "type": "file_open",
            "seq": 5,
            "ts_boot_ns": 8,
            "proc": _proc(),
            "data": {"pathname": 12345, "open_flags": 0, "flags": [], "path_resolved": True, "dev": 1, "inode": 1},
        }) + "\n",
    ]
    stats = SensorReadStats()
    events = list(parse_sensor_lines([*_lines(_hello()), *bad_lines], stats))
    assert events == []
    assert stats.bad_lines == len(bad_lines)


def test_unknown_record_type_skipped_and_counted() -> None:
    """Item 13: unknown type under v==1 counts in stats.skipped; unsupported v counts in bad_lines."""
    recs = [
        _hello(seq=1),
        {"v": 1, "type": "future_hook", "seq": 2, "ts_boot_ns": 60, "data": {"x": 1}},
        {"v": 99, "type": "sensor_loss", "seq": 3, "ts_boot_ns": 61, "data": {}},
    ]
    stats = SensorReadStats()
    events = list(parse_sensor_lines(_lines(*recs), stats))
    assert events == []
    assert stats.skipped["future_hook"] == 1
    assert stats.bad_lines == 1


def test_replay_sorts_by_ts_boot_ns_and_seq(tmp_path: Path) -> None:
    """Item 14: replay_sensor sorts by (ts_boot_ns, seq) with exact ns precision, immune to NTP step."""
    rec_path = tmp_path / "sensor.ndjson"
    recs = [
        _hello(seq=1, boot_epoch_ns=BOOT_EPOCH_NS),
        {
            "v": 1,
            "type": "exit",
            "seq": 4,
            "ts_boot_ns": 300_000_000_009,
            "proc": _proc(pid=200),
            "data": {"exit_code": 0, "signal": 0, "process_exit": True},
        },
        # NTP step backwards in heartbeat must NOT perturb replay ordering or ts_ns projection.
        {
            "v": 1,
            "type": "sensor_heartbeat",
            "seq": 2,
            "ts_boot_ns": 300_000_000_005,
            "data": {
                "boot_epoch_ns": BOOT_EPOCH_NS - 5_000_000_000,
                "realtime_ns": BOOT_EPOCH_NS - 5_000_000_000 + 300_000_000_005,
            },
        },
        {
            "v": 1,
            "type": "exit",
            "seq": 3,
            "ts_boot_ns": 300_000_000_001,
            "proc": _proc(pid=100),
            "data": {"exit_code": 1, "signal": 0, "process_exit": True},
        },
        {
            "v": 1,
            "type": "exit",
            "seq": 5,
            "ts_boot_ns": 300_000_000_001,
            "proc": _proc(pid=101),
            "data": {"exit_code": 2, "signal": 0, "process_exit": True},
        },
    ]
    rec_path.write_text("".join(_lines(*recs)), encoding="utf-8")

    stats = SensorReadStats()
    events = list(replay_sensor(rec_path, stats))
    assert [e.pid for e in events] == [100, 101, 200]
    assert events[0].ts_ns == BOOT_EPOCH_NS + 300_000_000_001
    assert events[2].ts_ns == BOOT_EPOCH_NS + 300_000_000_009
