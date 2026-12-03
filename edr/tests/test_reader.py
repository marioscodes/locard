"""Tests for reader.py. The lines below are trimmed copies of real lines from the `smoke`
recording (Tracee 0.24.1), with unused fields removed."""

import json
from pathlib import Path

import pytest

from sentinel_edr.events import Connect, Dns, Exec, Exit, FileOpen, Fork, ProcKey
from sentinel_edr.reader import ReadStats, iso_to_ns, parse_lines, replay

HDR = {
    "processId": 2120, "threadId": 2120, "parentProcessId": 2119,
    "hostProcessId": 2120, "hostThreadId": 2120, "hostParentProcessId": 2119,
    "userId": 1000, "processName": "bash", "containerId": "",
    "threadStartTime": 1794661128985590739,
    "processEntityId": 2995869064, "parentEntityId": 123789552,
}


def line(event_name, ts, args, **hdr):
    raw = {**HDR, **hdr, "timestamp": ts, "eventName": event_name,
           "args": [{"name": k, "type": "x", "value": v} for k, v in args.items()]}
    return json.dumps(raw)


FORK = line("sched_process_fork", 1794661134472194958, {
    "parent_tid": 2120, "parent_pid": 2120, "parent_start_time": "2026-11-14T12:58:48.985590739Z",
    "child_tid": 2223, "child_pid": 2223, "start_time": "2026-11-14T12:58:54.472193025Z",
})
EXEC = line("sched_process_exec", 1794661134472758280, {
    "pathname": "/usr/bin/docker", "argv": ["docker", "ps", "-q"],
    "interpreter_pathname": "/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2",
    "dev": 265289729, "inode": 86365, "ctime": 1794612210573872098, "pwd": "/home/dev",
}, hostProcessId=2223, hostThreadId=2223, hostParentProcessId=2120,
   threadStartTime=1794661134472193025, processName="docker")
EXIT_THREAD = line("sched_process_exit", 1794661150000000000, {
    "exit_code": 0, "signal_code": 0, "process_group_exit": False}, hostThreadId=2317)
CONNECT_INET = line("security_socket_connect", 1794661136000000000, {
    "sockfd": 3, "type": "SOCK_STREAM",
    "remote_addr": {"sa_family": "AF_INET", "sin_addr": "172.66.147.243", "sin_port": "443"}})
CONNECT_UNIX = line("security_socket_connect", 1794661136000000001, {
    "remote_addr": {"sa_family": "AF_UNIX", "sun_path": "/var/run/docker.sock"}})
OPEN = line("security_file_open", 1794661133336925255, {
    "pathname": "/etc/hosts", "flags": "O_RDONLY|O_CLOEXEC", "dev": 25, "inode": 99})
DNS = line("net_packet_dns", 1794661136700000000, {"proto_dns": {
    "QR": 1, "questions": [{"name": "example.com", "type": "A"}],
    "answers": [{"name": "example.com", "type": "A", "IP": "172.66.147.243", "CNAME": ""},
                {"name": "www.x.com", "type": "CNAME", "IP": "", "CNAME": "x.com"}]}})


def parse_one(text):
    (ev,) = list(parse_lines([text]))
    return ev


def test_iso_to_ns_keeps_nanoseconds():
    assert iso_to_ns("2026-11-14T12:58:48.985590739Z") == 1794661128985590739
    assert iso_to_ns("1970-01-01T00:00:00Z") == 0
    assert iso_to_ns("1970-01-01T00:00:01.5Z") == 1_500_000_000


def test_fork_new_process():
    ev = parse_one(FORK)
    assert isinstance(ev, Fork)
    assert not ev.is_thread
    assert ev.child == ProcKey(2223, 1794661134472193025)
    assert ev.parent_start_ns == ev.thread_start_ns  # forked from the main thread
    assert ev.pid == 2120 and ev.entity_id == 2995869064


def test_fork_from_main_thread_matches_child_exec():
    fork, ex = parse_one(FORK), parse_one(EXEC)
    assert isinstance(ex, Exec)
    assert ProcKey(ex.pid, ex.thread_start_ns) == fork.child
    assert ex.argv == ("docker", "ps", "-q")
    assert ex.cwd == "/home/dev" and ex.inode == 86365


def test_thread_exit_is_not_process_exit():
    ev = parse_one(EXIT_THREAD)
    assert isinstance(ev, Exit) and not ev.process_exit and ev.tid == 2317


def test_connect_inet_port_is_int():
    ev = parse_one(CONNECT_INET)
    assert isinstance(ev, Connect)
    assert (ev.family, ev.addr, ev.port, ev.unix_path) == ("AF_INET", "172.66.147.243", 443, "")


def test_connect_unix():
    ev = parse_one(CONNECT_UNIX)
    assert (ev.family, ev.addr, ev.port, ev.unix_path) == ("AF_UNIX", "", 0, "/var/run/docker.sock")


def test_file_open():
    ev = parse_one(OPEN)
    assert isinstance(ev, FileOpen) and ev.pathname == "/etc/hosts" and not ev.writes


def test_dns_answers():
    ev = parse_one(DNS)
    assert isinstance(ev, Dns) and ev.is_response
    assert ev.questions == ("example.com",)
    assert [(a.type, a.value) for a in ev.answers] == [("A", "172.66.147.243"), ("CNAME", "x.com")]


def test_bad_and_unknown_lines_are_counted_not_raised():
    stats = ReadStats()
    out = list(parse_lines([FORK, "{half a li", "", json.dumps({"eventName": "openat"}), OPEN], stats))
    assert len(out) == 2
    assert stats.events == 2 and stats.bad_lines == 1 and stats.skipped["openat"] == 1


def test_replay_sorts_by_time(tmp_path):
    p = tmp_path / "r.ndjson"
    p.write_text("\n".join([EXEC, FORK, OPEN]) + "\n")  # out of order on purpose
    ts = [e.ts_ns for e in replay(p)]
    assert ts == sorted(ts)


SMOKE = Path(__file__).resolve().parents[1] / "recordings" / "smoke.ndjson"


@pytest.mark.skipif(not SMOKE.exists(), reason="needs edr/recordings/smoke.ndjson (vm.sh fetch)")
def test_smoke_recording_parses_completely():
    stats = ReadStats()
    events = replay(SMOKE, stats)
    assert stats.bad_lines == 0 and not stats.skipped
    assert len(events) == stats.events > 0
    kinds = {type(e) for e in events}
    assert kinds == {Fork, Exec, Exit, FileOpen, Connect, Dns}


# ---- T73: header fields must be integers -------------------------------------------------

OPEN_ARGS = {"pathname": "/etc/hosts", "flags": "O_RDONLY", "dev": 25, "inode": 99}


def test_string_timestamp_is_a_bad_line():
    stats = ReadStats()
    bad = line("security_file_open", "123", OPEN_ARGS)
    out = list(parse_lines([bad, OPEN], stats))
    assert stats.bad_lines == 1
    assert [e.ts_ns for e in out] == [1794661133336925255]


def test_non_int_header_fields_are_bad_lines():
    stats = ReadStats()
    ts = 1794661133336925255
    lines = [
        line("security_file_open", ts, OPEN_ARGS, hostProcessId="7"),
        line("security_file_open", ts, OPEN_ARGS, threadStartTime=1.5),
        line("security_file_open", ts, OPEN_ARGS, userId=None),
        line("security_file_open", True, OPEN_ARGS),
    ]
    out = list(parse_lines(lines, stats))
    assert out == []
    assert stats.bad_lines == 4


def test_bad_timestamp_does_not_crash_live_source():
    import io

    from sentinel_edr.sources import SourceStats, reorder, tracee_source

    first = line("security_file_open", 1_000, OPEN_ARGS)
    bad = line("security_file_open", "2000", OPEN_ARGS)
    last = line("security_file_open", 3_000, OPEN_ARGS)
    data = "\n".join([first, bad, last]).encode() + b"\n"
    stats = SourceStats()
    src = tracee_source(io.BytesIO(data), follow=False, stats=stats)
    out = [e for e in reorder(src, stats=stats) if e is not None]
    assert [e.ts_ns for e in out] == [1_000, 3_000]
    assert stats.bad_lines == 1


# ---- P2: a malformed record is one bad line, never an event with wrong-typed fields --------


def _assert_one_bad_line_then_valid_parsed(bad: str) -> None:
    """``bad`` counts as one bad line and yields nothing; the valid OPEN after it still parses."""
    stats = ReadStats()
    out = list(parse_lines([bad, OPEN], stats))
    assert stats.bad_lines == 1
    assert stats.events == 1
    assert [type(e) for e in out] == [FileOpen]
    assert out[0].ts_ns == 1794661133336925255


def test_file_open_integer_flags_is_bad_line():
    # Tracee emits an integer when run without parse-arguments (P2 card: rejected on purpose).
    _assert_one_bad_line_then_valid_parsed(
        line("security_file_open", 1794661133336925000, {**OPEN_ARGS, "flags": 7}))


def test_file_open_non_string_pathname_is_bad_line():
    _assert_one_bad_line_then_valid_parsed(
        line("security_file_open", 1794661133336925000, {**OPEN_ARGS, "pathname": 123}))


def test_exec_argv_string_is_bad_line():
    # Today tuple("abc") silently becomes ('a', 'b', 'c').
    _assert_one_bad_line_then_valid_parsed(
        line("sched_process_exec", 1794661134472758280, {"pathname": "/usr/bin/docker", "argv": "abc"}))


def test_exec_argv_non_string_item_is_bad_line():
    _assert_one_bad_line_then_valid_parsed(
        line("sched_process_exec", 1794661134472758280,
             {"pathname": "/usr/bin/docker", "argv": ["docker", 5, "-q"]}))


@pytest.mark.parametrize("where", ["question", "answer"])
def test_dns_non_string_name_is_bad_line(where):
    proto = {"QR": 1,
             "questions": [{"name": "example.com", "type": "A"}],
             "answers": [{"name": "example.com", "type": "A", "IP": "172.66.147.243", "CNAME": ""}]}
    if where == "question":
        proto["questions"][0]["name"] = 42
    else:
        proto["answers"][0]["name"] = ["example.com"]
    _assert_one_bad_line_then_valid_parsed(
        line("net_packet_dns", 1794661136700000000, {"proto_dns": proto}))


@pytest.mark.parametrize("inode", [[86365], True], ids=["list", "bool"])
@pytest.mark.parametrize("event", ["file_open", "exec"])
def test_non_integer_inode_is_bad_line(event, inode):
    if event == "file_open":
        bad = line("security_file_open", 1794661133336925000, {**OPEN_ARGS, "inode": inode})
    else:
        bad = line("sched_process_exec", 1794661134472758280,
                   {"pathname": "/usr/bin/docker", "argv": ["docker"], "inode": inode})
    _assert_one_bad_line_then_valid_parsed(bad)


def test_non_string_comm_is_bad_line():
    _assert_one_bad_line_then_valid_parsed(
        line("security_file_open", 1794661133336925000, OPEN_ARGS, processName=123))


def test_connect_non_numeric_port_is_bad_line():
    # Regression: int("https") already raises, so this already worked before P2.
    _assert_one_bad_line_then_valid_parsed(
        line("security_socket_connect", 1794661136000000000, {
            "remote_addr": {"sa_family": "AF_INET", "sin_addr": "1.2.3.4", "sin_port": "https"}}))


def test_missing_optional_fields_keep_defaults():
    # Regression: an exec without pwd / sha256 / interpreter_pathname still parses.
    ev = parse_one(line("sched_process_exec", 1794661134472758280,
                        {"pathname": "/usr/bin/docker", "argv": ["docker", "ps"]}))
    assert isinstance(ev, Exec)
    assert ev.cwd == "" and ev.sha256 == "" and ev.interpreter == ""
    assert ev.pathname == "/usr/bin/docker" and ev.argv == ("docker", "ps")
