"""Tests for the sensor side of the live TUI (L2 card: planning/L2-tui-socket.md, tests 2-14).

Interface these tests assume (the implementer follows it):

- ``locard/tui_socket.py`` has the constants ``FRAME_S = 0.1``, ``MAX_BACKLOG = 4096`` and
  ``MAX_CLIENTS = 4``, and the exception ``TuiSocketError(Exception)``. ``MAX_BACKLOG`` is read
  from the module at call time (one test patches it); ``MAX_ROOTS`` and ``MAX_PAYLOADS`` come
  from ``locard.tui_frame``.
- ``TuiServer(path: Path, *, peer_uid: Callable[[socket.socket], int] | None = None,
  max_clients: int = MAX_CLIENTS)`` binds and listens in the constructor (mode 0600, stale
  socket replaced) or raises ``TuiSocketError``. ``peer_uid`` defaults to ``SO_PEERCRED``.
- ``.publish(now_ns: int, snapshot_fn: Callable[[], Snapshot], payloads: Sequence[dict]) ->
  None``: accepts pending clients (uid check, client cap), appends ``payloads`` to every
  client's backlog, then makes one non-blocking send attempt per client. ``snapshot_fn`` is
  called only when at least one client is connected and can take a new frame. It never raises
  for client trouble. Each frame is encoded with ``tui_frame.encode_frame``.
- ``.add_client(sock) -> bool``: register an already accepted socket (no uid check; the
  client cap still applies; ``False`` and the socket closed when over the cap). This is the seam
  for fake client sockets: the server uses only ``sock.send(data) -> int`` (may raise
  ``BlockingIOError``/``OSError``), ``sock.close()`` and ``sock.setblocking(flag)`` on them.
- ``.clients`` (int, connected clients) and ``.close()`` (idempotent; closes clients and unlinks
  the socket file).
- ``runner.run(..., tui: TuiServer | None = None)``: calls ``tui.publish(int(clock() *
  NS_PER_S), pipeline.snapshot-bound-to-that-time, payloads)`` whenever ``FRAME_S`` of its
  clock has passed since the last publish, with every payload emitted since the last publish
  (after ``policy_version`` is stamped). The runner does not close ``tui``; tests do.
- ``Settings.tui_socket: Path | None`` and ``--tui-socket PATH`` (``__main__`` exits 2 when the
  server cannot be created and removes the socket file on clean exit).
"""

from __future__ import annotations

import json
import logging
import os
import shutil
import socket
import stat
import tempfile
import time
from collections.abc import Callable, Iterator, Sequence
from pathlib import Path
from typing import Any

import pytest

from locard.client import EventQueue
from locard.events import AnyEvent, ProcKey
from locard.pipeline import Pipeline
from locard.snapshot import RootSnapshot, Snapshot
from locard.tui_frame import MAX_PAYLOADS, MAX_ROOTS, Frame, decode_frame
from tests.factories import exec_, open_
from tests._support import (
    CANARY_PATH,
    EDR_ROOT,
    SAMPLE,
    FakeClient,
    FakeClock,
    make_settings as _make_settings,
    timed_source as _timed_source,
)

NOW = 5_000_000_000
RECV_TIMEOUT_S = 2.0


def _tui_socket() -> Any:
    import locard.tui_socket as module

    return module


def _server(path: Path, **kwargs: Any) -> Any:
    return _tui_socket().TuiServer(path, **kwargs)


# --- helpers -------------------------------------------------------------------------------


@pytest.fixture
def sock_path() -> Iterator[Path]:
    """A short socket path (AF_UNIX allows at most 107 bytes) in a private temp dir."""
    directory = tempfile.mkdtemp(dir="/tmp")
    try:
        yield Path(directory) / "t.sock"
    finally:
        shutil.rmtree(directory, ignore_errors=True)


@pytest.fixture
def server(sock_path: Path) -> Iterator[Any]:
    srv = _server(sock_path)
    try:
        yield srv
    finally:
        srv.close()


def _connect(path: Path) -> socket.socket:
    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    client.settimeout(RECV_TIMEOUT_S)
    client.connect(str(path))
    return client


def _recv_lines(client: socket.socket, count: int) -> list[bytes]:
    """Read exactly ``count`` newline-terminated lines or fail after the timeout."""
    buf = b""
    deadline = time.monotonic() + RECV_TIMEOUT_S
    while buf.count(b"\n") < count:
        assert time.monotonic() < deadline, f"timed out with {buf!r}"
        chunk = client.recv(65536)
        assert chunk, f"end of stream with {buf!r}"
        buf += chunk
    lines = buf.split(b"\n")
    assert lines[-1] == b"", "bytes after the last newline"
    return [line + b"\n" for line in lines[:-1]]


def _recv_until_eof(client: socket.socket) -> list[Frame]:
    buf = b""
    deadline = time.monotonic() + RECV_TIMEOUT_S
    while True:
        assert time.monotonic() < deadline, "timed out waiting for end of stream"
        chunk = client.recv(65536)
        if not chunk:
            break
        buf += chunk
    assert buf == b"" or buf.endswith(b"\n"), "torn last line"
    return [decode_frame(line + b"\n") for line in buf.split(b"\n") if line]


def _frames(client: socket.socket, count: int) -> list[Frame]:
    return [decode_frame(line) for line in _recv_lines(client, count)]


def _expect_eof(client: socket.socket) -> None:
    assert client.recv(4096) == b""


def _root(i: int, bits: float, start_ns: int | None = None) -> RootSnapshot:
    return RootSnapshot(
        key=ProcKey(1000 + i, i + 1 if start_ns is None else start_ns),
        identity="claude",
        chain=("claude",),
        ai_tool=None,
        total_bits=bits,
        threshold_bits=10.0,
        evidence=(),
        loop=None,
        nodes=(),
    )


def _snap(roots: Sequence[RootSnapshot] = ()) -> Snapshot:
    return Snapshot(roots=tuple(roots), events=0, enrolled_roots=0, live_roots=len(roots))


def _publish(srv: Any, payloads: Sequence[dict] = (), roots: Sequence[RootSnapshot] = (), now_ns: int = NOW) -> None:
    srv.publish(now_ns, lambda: _snap(roots), payloads)


class FakeConn:
    """A client socket that is never really connected: scripted sends, nothing else."""

    def __init__(self, *, blocked: bool = False, max_per_send: int | None = None) -> None:
        self.blocked = blocked
        self.max_per_send = max_per_send
        self.sent = bytearray()
        self.send_calls = 0
        self.closed = False

    def send(self, data: bytes, *_args: Any) -> int:
        self.send_calls += 1
        if self.closed:
            raise OSError("closed")
        if self.blocked:
            raise BlockingIOError()
        size = len(data) if self.max_per_send is None else min(len(data), self.max_per_send)
        self.sent += bytes(data[:size])
        return size

    def close(self) -> None:
        self.closed = True

    def setblocking(self, flag: bool) -> None:
        pass

    def fileno(self) -> int:
        return -1

    def frames(self) -> list[Frame]:
        """Every complete line received so far; a partial last line is allowed but must be a tail."""
        lines = bytes(self.sent).split(b"\n")
        return [decode_frame(line + b"\n") for line in lines[:-1]]


# --- 2: file mode, removal ------------------------------------------------------------------


def test_socket_file_is_created_with_mode_0600_even_under_umask_zero(sock_path: Path) -> None:
    old = os.umask(0)
    try:
        srv = _server(sock_path)
    finally:
        os.umask(old)
    try:
        assert stat.S_ISSOCK(os.stat(sock_path).st_mode)
        assert stat.S_IMODE(os.stat(sock_path).st_mode) == 0o600
    finally:
        srv.close()


def test_binding_restores_the_process_umask(sock_path: Path) -> None:
    old = os.umask(0o022)
    try:
        srv = _server(sock_path)
        try:
            assert os.umask(0o022) == 0o022
        finally:
            srv.close()
    finally:
        os.umask(old)


def test_close_removes_the_socket_file_and_is_repeatable(sock_path: Path) -> None:
    srv = _server(sock_path)
    assert sock_path.exists()

    srv.close()
    srv.close()

    assert not sock_path.exists()


def test_close_ends_the_stream_of_a_connected_client(server: Any, sock_path: Path) -> None:
    client = _connect(sock_path)
    _publish(server)
    _frames(client, 1)

    server.close()

    _expect_eof(client)


# --- 3: existing path ---------------------------------------------------------------------


def test_stale_socket_file_is_replaced(sock_path: Path) -> None:
    stale = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    stale.bind(str(sock_path))
    stale.close()  # closed without unlinking: the file stays, nobody listens
    assert sock_path.exists()

    srv = _server(sock_path)
    try:
        assert stat.S_ISSOCK(os.stat(sock_path).st_mode)
        client = _connect(sock_path)
        _publish(srv)
        assert len(_frames(client, 1)) == 1
    finally:
        srv.close()


def test_regular_file_at_the_path_is_an_error_and_is_kept(sock_path: Path) -> None:
    sock_path.write_text("precious", encoding="utf-8")

    with pytest.raises(_tui_socket().TuiSocketError) as info:
        _server(sock_path)

    assert str(sock_path) in str(info.value)
    assert sock_path.read_text(encoding="utf-8") == "precious"


def test_live_listener_at_the_path_is_an_error_and_keeps_working(sock_path: Path) -> None:
    other = _server(sock_path)
    try:
        with pytest.raises(_tui_socket().TuiSocketError) as info:
            _server(sock_path)

        assert str(sock_path) in str(info.value)
        client = _connect(sock_path)  # the first server still owns the path
        _publish(other)
        assert len(_frames(client, 1)) == 1
    finally:
        other.close()


def test_run_command_exits_2_when_the_path_is_a_regular_file(
    sock_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    import locard.__main__ as main_mod

    sock_path.write_text("x", encoding="utf-8")

    rc = main_mod.main(
        ["run", "--source", "replay", "--input", str(SAMPLE), "--dry-run", "--tui-socket", str(sock_path)]
    )

    assert rc == 2
    assert str(sock_path) in capsys.readouterr().err
    assert sock_path.read_text(encoding="utf-8") == "x"


def test_run_command_removes_the_socket_file_on_clean_exit(
    sock_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    import locard.__main__ as main_mod

    rc = main_mod.main(
        ["run", "--source", "replay", "--input", str(SAMPLE), "--dry-run", "--tui-socket", str(sock_path)]
    )

    assert rc == 0
    assert not sock_path.exists()


# --- 4: same UID only ---------------------------------------------------------------------


def test_client_of_the_same_uid_is_accepted_and_gets_frames(server: Any, sock_path: Path) -> None:
    client = _connect(sock_path)

    _publish(server)

    assert server.clients == 1
    assert len(_frames(client, 1)) == 1


def test_client_of_another_uid_is_closed_at_once(sock_path: Path) -> None:
    srv = _server(sock_path, peer_uid=lambda _sock: os.getuid() + 1)
    try:
        client = _connect(sock_path)

        _publish(srv)

        _expect_eof(client)
        assert srv.clients == 0
    finally:
        srv.close()


def test_peer_uid_is_looked_up_on_the_accepted_socket(sock_path: Path) -> None:
    seen: list[Any] = []

    def spy(sock: socket.socket) -> int:
        seen.append(sock)
        return os.getuid()

    srv = _server(sock_path, peer_uid=spy)
    try:
        client = _connect(sock_path)
        _publish(srv)
        _frames(client, 1)
    finally:
        srv.close()

    assert len(seen) == 1
    assert isinstance(seen[0], socket.socket)


def test_other_uid_is_logged_once_per_uid_at_info(
    sock_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    other = os.getuid() + 7
    srv = _server(sock_path, peer_uid=lambda _sock: other)
    try:
        with caplog.at_level(logging.INFO, logger="locard.tui_socket"):
            clients = [_connect(sock_path), _connect(sock_path)]
            _publish(srv)
            _publish(srv)
            for client in clients:
                _expect_eof(client)
    finally:
        srv.close()

    records = [r for r in caplog.records if str(other) in r.getMessage()]
    assert len(records) == 1
    assert records[0].levelno == logging.INFO


# --- 5: frames over a fake clock, through the runner --------------------------------------


def _claude_then_canaries(clock: FakeClock, n_procs: int, dt: float) -> Iterator[AnyEvent | None]:
    """An enrolled agent, then n processes touching a canary (one payload each), then idle."""
    steps: list[tuple[float, AnyEvent | None]] = [
        (dt, exec_(t=1, proc=ProcKey(50, 1), path="/usr/bin/node", argv=["node", "/usr/local/bin/claude"])),
        # An AI signal enrolls it (a bare exec does not): Claude Code's own credentials file.
        (0, open_(t=2, proc=ProcKey(50, 1), path="/home/dev/.claude/.credentials.json")),
    ]
    for i in range(n_procs):
        proc = ProcKey(100 + i, 10 + i)
        steps.append((dt, exec_(t=100 + 2 * i, proc=proc, path="/usr/bin/cat", argv=["cat"])))
        steps.append((0, open_(t=101 + 2 * i, proc=proc, path=CANARY_PATH)))
    steps.extend([(dt, None), (dt, None)])
    return _timed_source(steps, clock)


def _without_event_ids(payloads: list[dict]) -> list[dict]:
    """Payloads with the random ``event_id`` removed, for comparing two separate runs."""
    return [{k: v for k, v in p.items() if k != "event_id"} for p in payloads]


def _run_with_tui(
    tmp_path: Path,
    srv: Any,
    source_for: Callable[[FakeClock], Iterator[AnyEvent | None]],
    *,
    pipelines: list[Pipeline] | None = None,
) -> int:
    from locard.runner import run

    clock = FakeClock(start=100.0)

    def factory(agent_id: str) -> Pipeline:
        pipeline = Pipeline(agent_id=agent_id, policy_version=lambda: 1)
        if pipelines is not None:
            pipelines.append(pipeline)
        return pipeline

    return run(
        _make_settings(tmp_path, dry_run=True),
        source_for(clock),
        factory,
        FakeClient(clock=clock),
        EventQueue(),
        clock=clock,
        stop=lambda: False,
        tui=srv,
    )


def test_runner_streams_frames_with_each_payload_once_in_order(
    server: Any, sock_path: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    client = _connect(sock_path)
    pipelines: list[Pipeline] = []

    rc = _run_with_tui(tmp_path, server, lambda c: _claude_then_canaries(c, 6, 0.15), pipelines=pipelines)
    server.close()

    printed = [json.loads(line) for line in capsys.readouterr().out.splitlines() if line.strip()]
    frames = _recv_until_eof(client)
    assert rc == 0
    assert len(printed) >= 6
    assert [p for f in frames for p in f.payloads] == printed
    assert all(f.dropped_roots == 0 and f.dropped_payloads == 0 for f in frames)
    assert len(frames) >= 8  # one per 0.15 s step (14 steps), allowing the first and last to differ
    ts = [f.ts_ns for f in frames]
    assert ts == sorted(set(ts))
    assert all(NOW_RUN_START_NS <= t <= NOW_RUN_START_NS + 3 * 10**9 for t in ts)
    last = frames[-1].snapshot
    assert [r.identity for r in last.roots] == ["node:claude"]
    assert last.events == pipelines[0].stats.events


NOW_RUN_START_NS = 100 * 10**9  # FakeClock(start=100.0) in _run_with_tui


def test_runner_frame_time_is_the_runner_clock_in_ns(
    server: Any, sock_path: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    client = _connect(sock_path)

    _run_with_tui(tmp_path, server, lambda c: _timed_source([(0.25, None)], c))
    server.close()

    frames = _recv_until_eof(client)
    assert frames
    assert frames[0].ts_ns == int(100.25 * 10**9)


def test_runner_makes_about_ten_frames_a_second_not_one_per_event(
    server: Any, sock_path: Path, tmp_path: Path
) -> None:
    client = _connect(sock_path)

    # 10 idle steps of 0.03 s: 0.3 s of the fake clock, so 2 to 4 frames, never 10.
    _run_with_tui(tmp_path, server, lambda c: _timed_source([(0.03, None)] * 10, c))
    server.close()

    assert 2 <= len(_recv_until_eof(client)) <= 4


def test_frame_interval_constant_is_a_tenth_of_a_second() -> None:
    assert _tui_socket().FRAME_S == 0.1


# --- 6: no client, no work ----------------------------------------------------------------


def test_publish_without_clients_never_calls_snapshot_fn(server: Any) -> None:
    calls: list[int] = []

    def snapshot_fn() -> Snapshot:
        calls.append(1)
        return _snap()

    server.publish(NOW, snapshot_fn, [{"n": 1}])

    assert calls == []


def test_payloads_published_before_a_client_connects_are_not_kept(server: Any, sock_path: Path) -> None:
    _publish(server, [{"n": 1}, {"n": 2}])
    client = _connect(sock_path)

    _publish(server, [{"n": 3}])

    assert _frames(client, 1)[0].payloads == ({"n": 3},)


def test_runner_never_snapshots_without_a_client(
    server: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[int] = []
    original = Pipeline.snapshot

    def spy(self: Pipeline, now_ns: int) -> Snapshot:
        calls.append(now_ns)
        return original(self, now_ns)

    monkeypatch.setattr(Pipeline, "snapshot", spy)

    rc = _run_with_tui(tmp_path, server, lambda c: _claude_then_canaries(c, 3, 0.15))

    assert rc == 0
    assert calls == []


def test_runner_snapshots_at_the_runner_clock_when_a_client_is_connected(
    server: Any, sock_path: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[int] = []
    original = Pipeline.snapshot

    def spy(self: Pipeline, now_ns: int) -> Snapshot:
        calls.append(now_ns)
        return original(self, now_ns)

    monkeypatch.setattr(Pipeline, "snapshot", spy)
    client = _connect(sock_path)

    _run_with_tui(tmp_path, server, lambda c: _timed_source([(0.25, None)], c))
    server.close()

    assert calls == [int(100.25 * 10**9)]
    assert [f.ts_ns for f in _recv_until_eof(client)] == calls


# --- 7: roots over 64 ---------------------------------------------------------------------


def test_65_roots_keep_the_64_highest_and_count_the_dropped(server: Any, sock_path: Path) -> None:
    client = _connect(sock_path)
    roots = [_root(i, bits=10.0 + i) for i in range(MAX_ROOTS + 1)]
    roots[30] = _root(30, bits=0.5)  # the lowest total

    _publish(server, roots=roots)

    frame = _frames(client, 1)[0]
    assert len(frame.snapshot.roots) == MAX_ROOTS
    assert frame.dropped_roots == 1
    assert roots[30].key not in {r.key for r in frame.snapshot.roots}
    assert {r.key for r in frame.snapshot.roots} == {r.key for r in roots if r.key != roots[30].key}


def test_root_ties_are_broken_by_keeping_the_newer_start(server: Any, sock_path: Path) -> None:
    client = _connect(sock_path)
    # All equal totals; start_ns 1..65 in shuffled order of pids, so the oldest is not first.
    roots = [_root(i, bits=7.0, start_ns=(i * 37) % 65 + 1) for i in range(MAX_ROOTS + 1)]
    oldest = min(roots, key=lambda r: r.key.start_ns)

    _publish(server, roots=roots)

    frame = _frames(client, 1)[0]
    assert frame.dropped_roots == 1
    assert oldest.key not in {r.key for r in frame.snapshot.roots}


def test_64_roots_are_sent_whole(server: Any, sock_path: Path) -> None:
    client = _connect(sock_path)

    _publish(server, roots=[_root(i, bits=float(i)) for i in range(MAX_ROOTS)])

    frame = _frames(client, 1)[0]
    assert len(frame.snapshot.roots) == MAX_ROOTS
    assert frame.dropped_roots == 0


# --- 8: payloads over 256 per frame -------------------------------------------------------


def test_300_payloads_go_out_as_256_then_44_in_order(server: Any, sock_path: Path) -> None:
    client = _connect(sock_path)
    payloads = [{"n": i} for i in range(300)]

    _publish(server, payloads)
    _publish(server)
    first, second = _frames(client, 2)

    assert len(first.payloads) == MAX_PAYLOADS == 256
    assert len(second.payloads) == 44
    assert list(first.payloads) + list(second.payloads) == payloads
    assert first.dropped_payloads == 0
    assert second.dropped_payloads == 0


def test_payloads_of_later_publishes_queue_behind_the_leftovers(server: Any, sock_path: Path) -> None:
    client = _connect(sock_path)

    _publish(server, [{"n": i} for i in range(300)])
    _publish(server, [{"n": 300}])
    first, second = _frames(client, 2)

    assert [p["n"] for p in second.payloads] == list(range(256, 301))
    assert len(first.payloads) == 256


def test_each_client_has_its_own_backlog(server: Any, sock_path: Path) -> None:
    first_client = _connect(sock_path)
    _publish(server)  # accepts the first client
    _frames(first_client, 1)
    _publish(server, [{"n": i} for i in range(300)])
    _frames(first_client, 1)
    late = _connect(sock_path)

    _publish(server, [{"n": 300}])  # first client: 44 left + 1; the late client: only this one

    assert [p["n"] for p in _frames(first_client, 1)[0].payloads] == list(range(256, 301))
    assert [p["n"] for p in _frames(late, 1)[0].payloads] == [300]


# --- 9: backlog overflow ------------------------------------------------------------------


def test_backlog_over_4096_drops_the_oldest_and_the_next_frame_says_how_many(server: Any) -> None:
    conn = FakeConn(blocked=True)
    assert server.add_client(conn)
    payloads = [{"n": i} for i in range(4100)]

    _publish(server, payloads)  # nothing can be sent: the client does not read
    assert conn.sent == b""
    conn.blocked = False  # the client reads again
    for _ in range(20):
        _publish(server)

    frames = conn.frames()
    assert frames[0].dropped_payloads == 4
    assert sum(f.dropped_payloads for f in frames) == 4
    assert [p["n"] for f in frames for p in f.payloads] == list(range(4, 4100))


def test_backlog_of_exactly_4096_drops_nothing(server: Any) -> None:
    conn = FakeConn(blocked=True)
    server.add_client(conn)

    _publish(server, [{"n": i} for i in range(4096)])
    conn.blocked = False
    for _ in range(20):
        _publish(server)

    frames = conn.frames()
    assert sum(f.dropped_payloads for f in frames) == 0
    assert [p["n"] for f in frames for p in f.payloads] == list(range(4096))


def test_a_real_client_that_never_reads_is_not_waited_for(server: Any, sock_path: Path) -> None:
    client = _connect(sock_path)
    client.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
    big = {"blob": "x" * 2000}
    started = time.monotonic()

    for _ in range(300):
        _publish(server, [big] * 20)

    assert time.monotonic() - started < RECV_TIMEOUT_S


# --- 10: partial writes -------------------------------------------------------------------


def test_partial_writes_never_tear_a_frame(server: Any) -> None:
    conn = FakeConn(max_per_send=10)
    server.add_client(conn)

    for i in range(600):
        _publish(server, [{"n": i}] if i < 3 else [])

    frames = conn.frames()  # every line but the unfinished tail decodes
    assert len(frames) >= 2
    assert frames[0].payloads == ({"n": 0},)
    seen = [p["n"] for f in frames for p in f.payloads]
    assert seen == sorted(seen) and len(seen) == len(set(seen))


def test_a_partly_sent_frame_is_finished_before_a_new_one_starts(server: Any) -> None:
    conn = FakeConn(max_per_send=10)
    server.add_client(conn)
    snapshots: list[int] = []

    def snapshot_fn() -> Snapshot:
        snapshots.append(1)
        return _snap()

    server.publish(NOW, snapshot_fn, [{"n": 0}])
    after_first = len(snapshots)
    for _ in range(3):  # the first frame is longer than 40 bytes, so it is still unfinished
        server.publish(NOW, snapshot_fn, [])

    assert len(conn.sent) == 40
    assert bytes(conn.sent).count(b"\n") == 0
    assert len(snapshots) == after_first  # no new snapshot while the old frame is unfinished


def test_a_send_that_would_block_keeps_the_frame_for_later(server: Any) -> None:
    conn = FakeConn(blocked=True)
    server.add_client(conn)

    _publish(server, [{"n": 1}])
    conn.blocked = False
    _publish(server)

    frames = conn.frames()
    assert frames[0].payloads == ({"n": 1},)
    assert bytes(conn.sent).endswith(b"\n")


# --- 11: two consecutive overflows close the client ----------------------------------------


def test_two_consecutive_overflows_close_the_client(server: Any) -> None:
    conn = FakeConn(blocked=True)
    server.add_client(conn)
    burst = [{"n": i} for i in range(5000)]

    _publish(server, burst)
    assert not conn.closed
    _publish(server, burst)

    assert conn.closed
    assert server.clients == 0
    calls = conn.send_calls
    _publish(server, burst)
    assert conn.send_calls == calls  # nothing more is sent to it


def test_overflows_with_a_calm_frame_between_keep_the_client(server: Any) -> None:
    conn = FakeConn(blocked=True)
    server.add_client(conn)
    burst = [{"n": i} for i in range(5000)]

    _publish(server, burst)  # overflow
    _publish(server)  # nothing new: no overflow
    _publish(server, burst)  # overflow again, but not on consecutive frames

    assert not conn.closed
    assert server.clients == 1


def test_a_slow_client_does_not_disturb_a_healthy_one(server: Any, sock_path: Path) -> None:
    healthy = _connect(sock_path)
    _publish(server)
    _frames(healthy, 1)
    slow = FakeConn(blocked=True)
    server.add_client(slow)
    burst = [{"n": i} for i in range(5000)]

    _publish(server, burst)
    _publish(server, burst)

    assert slow.closed
    assert server.clients == 1
    got = _frames(healthy, 2)
    assert len(got[0].payloads) == MAX_PAYLOADS


def test_runner_keeps_going_after_a_slow_client_is_closed(
    server: Any, tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(_tui_socket(), "MAX_BACKLOG", 5)
    conn = FakeConn(blocked=True)
    server.add_client(conn)

    def source(clock: FakeClock) -> Iterator[AnyEvent | None]:
        steps: list[tuple[float, AnyEvent | None]] = []
        for burst in range(4):  # 8 payloads per burst, one burst per frame interval
            for i in range(8):
                proc = ProcKey(1000 * burst + i + 1, 10 + i)
                steps.append((0.15 if i == 0 else 0, exec_(t=burst * 100 + 2 * i, proc=proc, path="/usr/bin/cat")))
                steps.append((0, open_(t=burst * 100 + 2 * i + 1, proc=proc, path=CANARY_PATH)))
        return _timed_source(steps, clock)

    rc = _run_with_tui(tmp_path, server, source)
    with_tui = [json.loads(line) for line in capsys.readouterr().out.splitlines() if line.strip()]
    rc_plain = _run_plain(tmp_path, source)
    plain = [json.loads(line) for line in capsys.readouterr().out.splitlines() if line.strip()]

    assert rc == rc_plain == 0
    assert conn.closed
    assert server.clients == 0
    assert len(plain) >= 30
    assert _without_event_ids(with_tui) == _without_event_ids(plain)


def _run_plain(tmp_path: Path, source_for: Callable[[FakeClock], Iterator[AnyEvent | None]]) -> int:
    from locard.runner import run

    clock = FakeClock(start=100.0)
    return run(
        _make_settings(tmp_path, dry_run=True),
        source_for(clock),
        lambda aid: Pipeline(agent_id=aid, policy_version=lambda: 1),
        FakeClient(clock=clock),
        EventQueue(),
        clock=clock,
        stop=lambda: False,
    )


# --- 12: client cap -----------------------------------------------------------------------


def test_fifth_client_is_closed_at_accept(server: Any, sock_path: Path) -> None:
    assert _tui_socket().MAX_CLIENTS == 4
    clients = [_connect(sock_path) for _ in range(5)]

    _publish(server, [{"n": 1}])

    assert server.clients == 4
    for client in clients[:4]:
        assert _frames(client, 1)[0].payloads == ({"n": 1},)
    _expect_eof(clients[4])


def test_a_freed_slot_can_be_taken_by_a_new_client(server: Any, sock_path: Path) -> None:
    clients = [_connect(sock_path) for _ in range(4)]
    _publish(server)
    clients[0].close()
    _publish(server)
    _publish(server)  # the closed client is noticed by a failed send
    assert server.clients == 3

    newcomer = _connect(sock_path)
    _publish(server, [{"n": 9}])

    assert server.clients == 4
    assert _frames(newcomer, 1)[0].payloads == ({"n": 9},)


def test_max_clients_can_be_lowered(sock_path: Path) -> None:
    srv = _server(sock_path, max_clients=1)
    try:
        first, second = _connect(sock_path), _connect(sock_path)
        _publish(srv)

        assert srv.clients == 1
        assert len(_frames(first, 1)) == 1
        _expect_eof(second)
    finally:
        srv.close()


def test_add_client_over_the_cap_closes_it(server: Any) -> None:
    conns = [FakeConn() for _ in range(5)]

    results = [server.add_client(conn) for conn in conns]

    assert results == [True, True, True, True, False]
    assert conns[4].closed
    assert not any(conn.closed for conn in conns[:4])


# --- client that goes away (card section 14) ------------------------------------------------


def test_a_client_that_closes_is_dropped_without_a_warning(
    server: Any, sock_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    client = _connect(sock_path)
    _publish(server)
    _frames(client, 1)
    client.close()

    with caplog.at_level(logging.DEBUG, logger="locard.tui_socket"):
        for _ in range(3):
            _publish(server, [{"n": 1}])

    assert server.clients == 0
    assert not [r for r in caplog.records if r.levelno >= logging.WARNING]


# --- 13: the runner never blocks on a client ------------------------------------------------


def test_runner_over_1000_events_is_not_slowed_by_a_client_that_never_reads(
    server: Any, sock_path: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    client = _connect(sock_path)  # connected, never reads

    def source(clock: FakeClock) -> Iterator[AnyEvent | None]:
        steps: list[tuple[float, AnyEvent | None]] = []
        for i in range(500):
            proc = ProcKey(100 + i, 10 + i)
            steps.append((0.15, exec_(t=2 * i, proc=proc, path="/usr/bin/cat", argv=["cat"])))
            steps.append((0.15, open_(t=2 * i + 1, proc=proc, path=CANARY_PATH)))
        return _timed_source(steps, clock)

    started = time.monotonic()
    rc = _run_with_tui(tmp_path, server, source)
    elapsed = time.monotonic() - started

    assert rc == 0
    assert elapsed < 2.0
    printed = [line for line in capsys.readouterr().out.splitlines() if line.strip()]
    assert len(printed) >= 500
    client.close()


# --- 14: without a server nothing changes -------------------------------------------------


def test_run_has_no_tui_by_default() -> None:
    import inspect

    from locard.runner import run

    assert inspect.signature(run).parameters["tui"].default is None


def test_run_with_tui_none_prints_the_same_payloads_as_run_without_the_argument(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from locard.runner import run

    def go(**extra: Any) -> list[dict]:
        clock = FakeClock(start=100.0)
        rc = run(
            _make_settings(tmp_path, dry_run=True),
            _claude_then_canaries(clock, 4, 0.15),
            lambda aid: Pipeline(agent_id=aid, policy_version=lambda: 1),
            FakeClient(clock=clock),
            EventQueue(),
            clock=clock,
            stop=lambda: False,
            **extra,
        )
        assert rc == 0
        return [json.loads(line) for line in capsys.readouterr().out.splitlines() if line.strip()]

    assert _without_event_ids(go()) == _without_event_ids(go(tui=None))
    assert len(go()) >= 4
