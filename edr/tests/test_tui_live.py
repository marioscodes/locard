"""Tests for live mode in the TUI (card L3, items 1-11): ``locard tui --attach PATH``.

These tests are the spec. The implementer must not edit them.

Interface the tests assume (pinned by the test writer; the card leaves the names open)
--------------------------------------------------------------------------------------
- ``locard.tui.app.LocardApp(attach=Path(...))``: keyword-only use for live mode; ``recording``
  becomes optional (first positional, default ``None``). Exactly one of ``recording`` and
  ``attach`` is given. Replay construction ``LocardApp(recording, speed=..., freeze=...)`` is
  unchanged. In live mode the app connects to the Unix socket at ``attach`` on mount.
- CLI: ``locard tui --attach PATH`` calls ``LocardApp(attach=Path(PATH))`` (no recording, no
  ``speed``/``freeze`` needed) and returns ``app.return_code or 0``. ``locard tui RECORDING``
  calls ``LocardApp(Path(RECORDING), ...)`` as today. Both or neither, or ``--speed`` /
  ``--freeze`` together with ``--attach``, exit with code 2 (``SystemExit(2)`` from argparse or a
  returned 2) and never construct the app.
- Clock seam: the app reads time through the module-level name ``locard.tui.app.monotonic``
  (it already imports it). Tests replace that name with ``real + offset``. "Hidden 5 s after the
  last drop" is judged against that name at render time, and a render happens within about a
  second of any time passing without a new frame (a periodic tick, not a one-shot real 5 s timer).
- Widgets (ids as in the replay tests): ``#agents``, ``#evidence``, ``#events``, ``#status``,
  and ``#sent-title`` (the Sent title row; ``⋯ N dropped`` is part of its text). ``+N not shown``
  is plain text somewhere on screen (under the agents column).
- Keys: ``space`` pauses the display, ``r`` reconnects, ``plus`` / ``minus`` do nothing.
- Status texts are the card's: ``connecting…``, ``live``, ``paused (live)``,
  ``disconnected: sensor stopped`` / ``too slow`` / ``bad frame`` (the version-mismatch message
  contains ``version 2``).
- Sent line for a blocked payload contains ``freeze``, the identity ``claude`` and
  ``SIGSTOP sent by the sensor``, and never ``simulated``.
- ``dropped_payloads`` in a frame is that frame's count; the app sums them since attach.
"""

from __future__ import annotations

import asyncio
import json
import queue
import socket
import tempfile
import threading
import time
from pathlib import Path

import pytest

from locard.detectors.agent_loop import LoopState
from locard.events import ProcKey
from locard.report import Evidence
from locard.snapshot import NodeSnapshot, RootSnapshot, Snapshot
from locard.tui_frame import FRAME_VERSION, encode_frame
from tests.test_tui import SIZE, _screen_text, _view, _wait_until

T0 = 1_794_999_099_033_048_604
NS = 1_000_000_000
SCENARIO_TIMEOUT_S = 60.0
WAIT_S = 10.0


# ---------------------------------------------------------------- fake sensor


class FakeSensor:
    """A Unix socket server in a thread that sends queued bytes to its newest client."""

    _CLOSE = object()

    def __init__(self, path: Path) -> None:
        self.path = path
        if path.exists():
            path.unlink()
        self._listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._listener.bind(str(path))
        self._listener.listen(4)
        self._listener.settimeout(0.02)
        self.connections = 0
        self._out: queue.Queue = queue.Queue()
        self._stop = threading.Event()
        self._conn: socket.socket | None = None
        self._thread = threading.Thread(target=self._serve, name="fake-sensor", daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._listener.accept()
            except (TimeoutError, socket.timeout):
                pass
            except OSError:
                return
            else:
                self._drop_conn()
                conn.settimeout(2.0)
                self._conn = conn
                self.connections += 1
            if self._conn is None:
                time.sleep(0.01)
                continue
            try:
                item = self._out.get(timeout=0.02)
            except queue.Empty:
                continue
            if item is self._CLOSE:
                self._drop_conn()
                continue
            try:
                self._conn.sendall(item)
            except OSError:
                self._drop_conn()

    def _drop_conn(self) -> None:
        if self._conn is not None:
            try:
                self._conn.close()
            except OSError:
                pass
            self._conn = None

    def send(self, line: bytes) -> None:
        self._out.put(line)

    def close_connection(self) -> None:
        """End of stream for the current client; the listener keeps running."""
        self._out.put(self._CLOSE)

    def shutdown(self) -> None:
        self._stop.set()
        self._thread.join(timeout=3.0)
        self._drop_conn()
        try:
            self._listener.close()
        except OSError:
            pass
        try:
            self.path.unlink()
        except FileNotFoundError:
            pass


class Sensors:
    """Makes sensors on short paths (AF_UNIX allows 107 bytes) and stops them all in teardown."""

    def __init__(self) -> None:
        self.dir = Path(tempfile.mkdtemp(prefix="locard-l3-", dir="/tmp"))
        self.path = self.dir / "sensor.sock"
        self._made: list[FakeSensor] = []

    def start(self) -> FakeSensor:
        sensor = FakeSensor(self.path)
        self._made.append(sensor)
        return sensor

    def cleanup(self) -> None:
        for sensor in self._made:
            sensor.shutdown()
        for leftover in self.dir.iterdir():
            leftover.unlink()
        self.dir.rmdir()


@pytest.fixture
def sensors():
    made = Sensors()
    try:
        yield made
    finally:
        made.cleanup()


# ---------------------------------------------------------------- frame helpers


def _root(total: float, identity: str = "claude", pid: int = 12616) -> RootSnapshot:
    key = ProcKey(pid, 1_794_999_099_023_958_655)
    return RootSnapshot(
        key=key,
        identity=identity,
        chain=(identity,),
        ai_tool="Claude Code",
        total_bits=total,
        threshold_bits=10.0,
        evidence=(Evidence("taint", total, "customer export"),),
        loop=LoopState(s=1.0, h=4.0, window_count=3, last_alarm_s=None, last_alarm_ns=None),
        nodes=(NodeSnapshot(key, None, identity),),
    )


def _payload(detail: str, action: str = "logged") -> dict:
    return {
        "event_type": "taint_flow",
        "process": "claude",
        "domain": "api.example.com",
        "action_taken": action,
        "evidence": [{"detector": "taint", "bits": 4.5, "detail": detail}],
    }


def _frame(
    total: float = 2.5,
    payloads=(),
    *,
    at_s: float = 0.0,
    dropped_roots: int = 0,
    dropped_payloads: int = 0,
    identity: str = "claude",
) -> bytes:
    snap = Snapshot(roots=(_root(total, identity),), events=100, enrolled_roots=1, live_roots=1)
    return encode_frame(
        T0 + int(at_s * NS),
        snap,
        list(payloads),
        dropped_roots=dropped_roots,
        dropped_payloads=dropped_payloads,
    )


def _app(path: Path):
    pytest.importorskip("textual")
    from locard.tui.app import LocardApp

    return LocardApp(attach=path)


def _run(coro_fn) -> None:
    asyncio.run(asyncio.wait_for(coro_fn(), SCENARIO_TIMEOUT_S))


def _status(app) -> str:
    return _view(app, "#status")


def _lines_with(text: str, needle: str) -> list[str]:
    return [line for line in text.splitlines() if needle in line]


# ---------------------------------------------------------------- 1: CLI


class _FakeApp:
    created: list[tuple[tuple, dict]] = []

    def __init__(self, *args, **kwargs) -> None:
        type(self).created.append((args, kwargs))
        self.return_code = None

    def run(self) -> None:
        return None


def _main_code(argv: list[str], monkeypatch) -> int:
    pytest.importorskip("textual")
    import locard.tui.app as tui_app
    from locard.__main__ import main

    _FakeApp.created = []
    monkeypatch.setattr(tui_app, "LocardApp", _FakeApp)
    try:
        return main(argv)
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else 1


def test_1_cli_attach_alone_builds_a_live_app(monkeypatch) -> None:
    """Card item 1: ``tui --attach PATH`` parses and attaches."""
    assert _main_code(["tui", "--attach", "/tmp/x.sock"], monkeypatch) == 0
    (args, kwargs), = _FakeApp.created
    assert kwargs.get("attach") == Path("/tmp/x.sock")
    assert not args  # no recording


def test_1_cli_recording_alone_builds_a_replay_app(monkeypatch) -> None:
    """Card item 1: ``tui RECORDING`` is unchanged."""
    assert _main_code(["tui", "rec.ndjson", "--speed", "4"], monkeypatch) == 0
    (args, kwargs), = _FakeApp.created
    assert args and Path(args[0]) == Path("rec.ndjson")
    assert kwargs.get("attach") is None


@pytest.mark.parametrize(
    "argv",
    [
        ["tui"],
        ["tui", "rec.ndjson", "--attach", "/tmp/x.sock"],
        ["tui", "--attach", "/tmp/x.sock", "--speed", "2"],
        ["tui", "--attach", "/tmp/x.sock", "--freeze"],
    ],
    ids=["neither", "both", "attach+speed", "attach+freeze"],
)
def test_1_cli_invalid_combinations_exit_2_without_an_app(argv, monkeypatch) -> None:
    """Card item 1: both or neither, and replay-only flags with --attach, exit 2."""
    assert _main_code(argv, monkeypatch) == 2
    assert _FakeApp.created == []


# ---------------------------------------------------------------- 2: connecting


def test_2_connecting_then_live_with_the_snapshot_root(sensors) -> None:
    """Card item 2."""
    sensor = sensors.start()

    async def scenario():
        app = _app(sensors.path)
        async with app.run_test(size=SIZE) as pilot:
            await _wait_until(pilot, lambda: sensor.connections == 1, "connection", WAIT_S)
            await pilot.pause(0.3)
            assert "connecting" in _status(app)
            assert "claude" not in _view(app, "#agents")

            sensor.send(_frame(2.5))
            await _wait_until(pilot, lambda: "live" in _status(app), "live status", WAIT_S)
            await _wait_until(pilot, lambda: "claude" in _view(app, "#agents"), "root", WAIT_S)
            assert "connecting" not in _status(app)
            assert sensors.path.name in _status(app)

    _run(scenario)


# ---------------------------------------------------------------- 3: payload order


def test_3_two_frames_show_their_payloads_in_order_once_each(sensors) -> None:
    """Card item 3."""
    sensor = sensors.start()

    async def scenario():
        app = _app(sensors.path)
        async with app.run_test(size=SIZE) as pilot:
            sensor.send(_frame(2.5, [_payload("label-first")], at_s=0.0))
            sensor.send(_frame(5.0, [_payload("label-second")], at_s=2.0))
            await _wait_until(pilot, lambda: "label-second" in _view(app, "#events"), "payloads", WAIT_S)
            await pilot.pause(0.3)
            text = _view(app, "#events")
            assert text.count("label-first") == 1 and text.count("label-second") == 1
            assert text.index("label-first") < text.index("label-second")
            # Elapsed time is relative to the first frame's ts_ns.
            assert "+2.0 s" in _lines_with(text, "label-second")[0]

    _run(scenario)


# ---------------------------------------------------------------- 4: pause


def test_4_pause_freezes_the_display_then_resume_catches_up(sensors) -> None:
    """Card item 4."""
    sensor = sensors.start()

    async def scenario():
        app = _app(sensors.path)
        async with app.run_test(size=SIZE) as pilot:
            sensor.send(_frame(2.5, [_payload("label-a")], at_s=0.0))
            await _wait_until(pilot, lambda: "label-a" in _view(app, "#events"), "first frame", WAIT_S)
            await _wait_until(pilot, lambda: "2.5 of" in _view(app, "#evidence"), "evidence", WAIT_S)

            await pilot.press("space")
            await pilot.pause(0.2)
            assert "paused" in _status(app)
            sensor.send(_frame(6.0, [_payload("label-b")], at_s=1.0))
            sensor.send(_frame(9.0, [_payload("label-c")], at_s=2.0))
            await pilot.pause(0.8)  # frames keep being read; nothing may reach the screen
            assert "2.5 of" in _view(app, "#evidence")
            assert "9.0 of" not in _view(app, "#evidence")
            assert "label-b" not in _view(app, "#events")
            assert "label-c" not in _view(app, "#events")
            assert "paused" in _status(app)

            await pilot.press("space")
            await _wait_until(pilot, lambda: "9.0 of" in _view(app, "#evidence"), "newest snapshot", WAIT_S)
            await _wait_until(pilot, lambda: "label-c" in _view(app, "#events"), "buffered payloads", WAIT_S)
            text = _view(app, "#events")
            assert text.index("label-a") < text.index("label-b") < text.index("label-c")
            assert all(text.count(name) == 1 for name in ("label-a", "label-b", "label-c"))
            assert "paused" not in _status(app)

    _run(scenario)


# ---------------------------------------------------------------- 5: keys


def test_5_plus_minus_do_nothing_and_r_only_reconnects_after_disconnect(sensors) -> None:
    """Card item 5."""
    first = sensors.start()

    async def scenario():
        app = _app(sensors.path)
        async with app.run_test(size=SIZE) as pilot:
            first.send(_frame(2.5, at_s=0.0))
            await _wait_until(pilot, lambda: "live" in _status(app), "live", WAIT_S)
            await pilot.pause(0.3)
            before = _status(app)

            await pilot.press("plus", "minus")
            await pilot.pause(0.3)
            assert _status(app) == before
            screen = _screen_text(app).lower()
            assert "faster" not in screen and "slower" not in screen

            await pilot.press("r")  # connected: must not open a second connection
            await pilot.pause(0.6)
            assert first.connections == 1
            assert _status(app) == before

            first.close_connection()
            await _wait_until(pilot, lambda: "disconnected" in _status(app), "disconnect", WAIT_S)
            first.shutdown()
            second = sensors.start()  # a new server on the same path
            await pilot.press("r")
            await _wait_until(pilot, lambda: second.connections == 1, "reconnect", WAIT_S)
            second.send(_frame(6.0, at_s=5.0))
            await _wait_until(pilot, lambda: "6.0 of" in _view(app, "#evidence"), "new frame", WAIT_S)
            assert "live" in _status(app) and "disconnected" not in _status(app)

    _run(scenario)


# ---------------------------------------------------------------- 6: end of stream


def test_6_end_of_stream_says_sensor_stopped_and_keeps_the_snapshot(sensors) -> None:
    """Card item 6, normal frame."""
    sensor = sensors.start()

    async def scenario():
        app = _app(sensors.path)
        async with app.run_test(size=SIZE) as pilot:
            sensor.send(_frame(2.5, at_s=0.0))
            await _wait_until(pilot, lambda: "claude" in _view(app, "#agents"), "frame", WAIT_S)
            sensor.close_connection()
            await _wait_until(pilot, lambda: "disconnected" in _status(app), "disconnect", WAIT_S)
            assert "disconnected: sensor stopped" in _status(app)
            assert "claude" in _view(app, "#agents")
            assert "2.5 of" in _view(app, "#evidence")

    _run(scenario)


def test_6_end_of_stream_after_a_drop_says_too_slow_and_keeps_the_snapshot(sensors) -> None:
    """Card item 6, frame with dropped_payloads > 0."""
    sensor = sensors.start()

    async def scenario():
        app = _app(sensors.path)
        async with app.run_test(size=SIZE) as pilot:
            sensor.send(_frame(2.5, at_s=0.0, dropped_payloads=2))
            await _wait_until(pilot, lambda: "claude" in _view(app, "#agents"), "frame", WAIT_S)
            sensor.close_connection()
            await _wait_until(pilot, lambda: "disconnected" in _status(app), "disconnect", WAIT_S)
            assert "disconnected: too slow" in _status(app)
            assert "claude" in _view(app, "#agents")

    _run(scenario)


# ---------------------------------------------------------------- 7: bad input


def test_7_garbage_line_says_bad_frame_and_the_app_survives(sensors) -> None:
    """Card item 7, garbage."""
    sensor = sensors.start()

    async def scenario():
        app = _app(sensors.path)
        async with app.run_test(size=SIZE) as pilot:
            sensor.send(_frame(2.5, at_s=0.0))
            await _wait_until(pilot, lambda: "claude" in _view(app, "#agents"), "frame", WAIT_S)
            sensor.send(b"this is not json\n")
            await _wait_until(pilot, lambda: "disconnected" in _status(app), "disconnect", WAIT_S)
            assert "disconnected: bad frame" in _status(app)
            assert "claude" in _view(app, "#agents")
            assert app.is_running

    _run(scenario)


def test_7_next_version_frame_mentions_its_version_and_the_app_survives(sensors) -> None:
    """Card item 7, a hand-made frame of the next (unsupported) version."""
    sensor = sensors.start()
    obj = json.loads(_frame(2.5, at_s=0.0))
    obj["v"] = FRAME_VERSION + 1

    async def scenario():
        app = _app(sensors.path)
        async with app.run_test(size=SIZE) as pilot:
            sensor.send(json.dumps(obj).encode() + b"\n")
            await _wait_until(pilot, lambda: "disconnected" in _status(app), "disconnect", WAIT_S)
            assert f"version {FRAME_VERSION + 1}" in _status(app)
            assert app.is_running

    _run(scenario)


# ---------------------------------------------------------------- 8: dropped roots


def test_8_dropped_roots_shows_not_shown_and_clears_on_the_next_frame(sensors) -> None:
    """Card item 8."""
    sensor = sensors.start()

    async def scenario():
        app = _app(sensors.path)
        async with app.run_test(size=SIZE) as pilot:
            sensor.send(_frame(2.5, at_s=0.0, dropped_roots=3))
            await _wait_until(pilot, lambda: "+3 not shown" in _screen_text(app), "indicator", WAIT_S)
            sensor.send(_frame(2.5, at_s=1.0, dropped_roots=0))
            await _wait_until(pilot, lambda: "not shown" not in _screen_text(app), "cleared", WAIT_S)
            assert "claude" in _view(app, "#agents")

    _run(scenario)


# ---------------------------------------------------------------- 9: dropped payloads


def test_9_dropped_payloads_total_shows_fades_after_5_s_and_reappears(sensors, monkeypatch) -> None:
    """Card item 9. The app clock is ``locard.tui.app.monotonic`` (see the module docstring)."""
    pytest.importorskip("textual")
    import locard.tui.app as tui_app

    offset = [0.0]
    real = time.monotonic
    monkeypatch.setattr(tui_app, "monotonic", lambda: real() + offset[0])
    sensor = sensors.start()

    async def scenario():
        app = _app(sensors.path)
        async with app.run_test(size=SIZE) as pilot:
            sensor.send(_frame(2.5, at_s=0.0, dropped_payloads=17))
            await _wait_until(pilot, lambda: "17 dropped" in _view(app, "#sent-title"), "shown", WAIT_S)
            assert "Sent" in _view(app, "#sent-title")

            offset[0] += 3.0  # inside the 5 s window: still shown
            await pilot.pause(1.2)
            assert "17 dropped" in _view(app, "#sent-title")

            offset[0] += 2.5  # 5.5 s since the last drop: hidden
            await _wait_until(
                pilot, lambda: "dropped" not in _view(app, "#sent-title"), "hidden", WAIT_S
            )
            # L4: the Sensor panel keeps the running total; only the Sent title fades.
            assert "17 dropped" in _view(app, "#sensor")

            sensor.send(_frame(2.5, at_s=1.0, dropped_payloads=4))  # the total keeps accumulating
            await _wait_until(pilot, lambda: "21 dropped" in _view(app, "#sent-title"), "21", WAIT_S)

    _run(scenario)


# ---------------------------------------------------------------- 10: freeze line


def test_10_blocked_payload_adds_a_real_freeze_line(sensors) -> None:
    """Card item 10."""
    sensor = sensors.start()

    async def scenario():
        app = _app(sensors.path)
        async with app.run_test(size=SIZE) as pilot:
            sensor.send(_frame(2.5, [_payload("label-blocked", "blocked")], at_s=0.0))
            await _wait_until(pilot, lambda: "label-blocked" in _view(app, "#events"), "payload", WAIT_S)
            await _wait_until(
                pilot, lambda: _lines_with(_view(app, "#events"), "freeze"), "freeze line", WAIT_S
            )
            text = _view(app, "#events")
            (line,) = _lines_with(text, "freeze")
            assert "claude" in line and "SIGSTOP sent by the sensor" in line
            assert "simulated" not in text.lower() and "simulated" not in _status(app).lower()
            lines = text.splitlines()
            assert lines.index(line) > lines.index(_lines_with(text, "label-blocked")[0])

    _run(scenario)
