"""Tests for locard.runner and `python -m locard run` (T22 card in docs/TASKS.md)."""

from __future__ import annotations

import json
import logging
import subprocess
import sys
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from locard.client import BatchResult, ClientError, EventQueue, Registration
from locard.events import AnyEvent, ProcKey
from locard.pipeline import Pipeline
from locard.sources import replay_source
from tests.factories import exec_, open_

EDR_ROOT = Path(__file__).resolve().parents[1]
SAMPLE = EDR_ROOT.parent / "eval" / "edr" / "samples" / "claude-taint-sample.ndjson"
AGENT_ID = "c4e8b1d2-7a3f-4e9b-8d1c-5f6a7b8c9d0e"
CANARY_PATH = "/home/dev/.aws/credentials.old"


class FakeClock:
    """Deterministic clock advanced only by test steps or monkeypatched sleeps."""

    def __init__(self, start: float = 1_000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> float:
        self.now += seconds
        return self.now


class FakeClient:
    """In-memory ServerClient stand-in recording all calls and supporting scripted failures."""

    def __init__(
        self,
        *,
        clock: FakeClock,
        agent_id: str = AGENT_ID,
        policy_version: int = 1,
        register_failures: int = 0,
        always_fail_register: bool = False,
        heartbeat_versions: list[int] | None = None,
        policy_body: dict[str, Any] | None = None,
        send_error: Exception | None = None,
        ready: bool = True,
        on_register_attempt: Any = None,
    ) -> None:
        self._clock = clock
        self._agent_id = agent_id
        self._policy_version = policy_version
        self._register_failures = register_failures
        self._always_fail_register = always_fail_register
        self._heartbeat_versions = list(heartbeat_versions or [])
        self._policy_body = policy_body or {"policy_version": policy_version}
        self._send_error = send_error
        self.is_ready = ready
        self._on_register_attempt = on_register_attempt

        self.register_times: list[float] = []
        self.heartbeat_depths: list[int] = []
        self.heartbeat_health: list[dict[str, int]] = []  # W2: keyword counters per heartbeat
        self.policy_calls: int = 0
        self.send_batches: list[list[dict[str, Any]]] = []
        self.sent_events: list[dict[str, Any]] = []
        self.send_attempts: int = 0
        self.registration: Registration | None = None

    @property
    def total_calls(self) -> int:
        return (
            len(self.register_times)
            + len(self.heartbeat_depths)
            + self.policy_calls
            + self.send_attempts
        )

    def ensure_registered(self, info: dict[str, Any]) -> Registration:
        self.register_times.append(self._clock())
        if self._on_register_attempt is not None:
            self._on_register_attempt(len(self.register_times))
        if self._always_fail_register or len(self.register_times) <= self._register_failures:
            raise ClientError("simulated register failure")
        reg = Registration(
            agent_id=self._agent_id,
            token="stk_test_token",
            hash_key="00" * 32,
            policy_version=self._policy_version,
        )
        self.registration = reg
        return reg

    def heartbeat(self, queue_depth: int, **health: int) -> int:
        self.heartbeat_depths.append(queue_depth)
        self.heartbeat_health.append(health)
        if self._heartbeat_versions:
            return self._heartbeat_versions.pop(0)
        return self._policy_version

    def policy(self) -> dict[str, Any]:
        self.policy_calls += 1
        return dict(self._policy_body)

    def ready(self) -> bool:
        return self.is_ready

    def send(self, events: list[dict[str, Any]]) -> BatchResult:
        self.send_attempts += 1
        if self._send_error is not None:
            raise self._send_error
        self.send_batches.append(list(events))
        self.sent_events.extend(events)
        return BatchResult(delivered=len(events))


class SpyQueue(EventQueue):
    """EventQueue that counts flush calls and tracks flushes after a test flag flips."""

    def __init__(self, max_events: int = 10_000) -> None:
        super().__init__(max_events=max_events)
        self.flush_calls = 0
        self.flushes_after_stop = 0
        self.stopped = False

    def flush(self, client: Any) -> int:
        self.flush_calls += 1
        if self.stopped:
            self.flushes_after_stop += 1
        return super().flush(client)


def _make_settings(tmp_path: Path, **overrides: Any) -> Any:
    from locard.settings import Settings

    kwargs: dict[str, Any] = {
        "server_url": "http://server:8080",
        "state_dir": tmp_path / "state",
        "config_dir": None,
        "source": "replay",
        "input_path": None,
    }
    kwargs.update(overrides)
    return Settings(**kwargs)


def _run(*args: Any, **kwargs: Any) -> int:
    from locard.runner import run

    return run(*args, **kwargs)


def _timed_source(
    steps: list[tuple[float, AnyEvent | None]],
    clock: FakeClock,
) -> Iterator[AnyEvent | None]:
    for dt, item in steps:
        if dt:
            clock.advance(dt)
        yield item


def test_register_retries_with_backoff(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clock = FakeClock(start=100.0)
    sleeps: list[float] = []

    def fake_sleep(dt: float) -> None:
        sleeps.append(dt)
        clock.advance(dt)

    monkeypatch.setattr(time, "sleep", fake_sleep)

    client = FakeClient(clock=clock, agent_id=AGENT_ID, register_failures=2)
    built_with: list[str] = []

    def pipeline_factory(agent_id: str) -> Pipeline:
        built_with.append(agent_id)
        return Pipeline(agent_id=agent_id, policy_version=lambda: 1)

    rc = _run(
        _make_settings(tmp_path),
        iter([]),
        pipeline_factory,
        client,
        EventQueue(),
        clock=clock,
        stop=lambda: False,
    )

    assert rc == 0
    assert len(client.register_times) == 3
    assert client.register_times[1] - client.register_times[0] == pytest.approx(1.0)
    assert client.register_times[2] - client.register_times[1] == pytest.approx(2.0)
    assert built_with == [AGENT_ID]


def test_stop_while_registering(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clock = FakeClock(start=100.0)
    monkeypatch.setattr(time, "sleep", clock.advance)

    should_stop = False

    def on_attempt(count: int) -> None:
        nonlocal should_stop
        if count >= 3:
            should_stop = True

    client = FakeClient(
        clock=clock,
        always_fail_register=True,
        on_register_attempt=on_attempt,
    )
    events_read = 0

    def guarded_source() -> Iterator[AnyEvent | None]:
        nonlocal events_read
        events_read += 1
        yield exec_(t=10, proc=ProcKey(100, 1), path="/usr/bin/ls", argv=["ls"])

    pipeline_calls = 0

    def pipeline_factory(agent_id: str) -> Pipeline:
        nonlocal pipeline_calls
        pipeline_calls += 1
        return Pipeline(agent_id=agent_id, policy_version=lambda: 1)

    rc = _run(
        _make_settings(tmp_path),
        guarded_source(),
        pipeline_factory,
        client,
        EventQueue(),
        clock=clock,
        stop=lambda: should_stop,
    )

    assert rc == 0
    assert len(client.register_times) == 3
    assert events_read == 0
    assert pipeline_calls == 0


def test_events_flow_to_queue_and_flush(tmp_path: Path) -> None:
    assert SAMPLE.exists(), f"missing sample recording {SAMPLE}"
    clock = FakeClock(start=100.0)
    client = FakeClient(clock=clock)

    rc = _run(
        _make_settings(tmp_path, input_path=SAMPLE),
        replay_source([SAMPLE]),
        lambda aid: Pipeline(agent_id=aid, policy_version=lambda: 1),
        client,
        EventQueue(),
        clock=clock,
        stop=lambda: False,
    )

    assert rc == 0
    assert any(ev.get("event_type") == "taint_flow" for ev in client.sent_events)


def test_tick_runs_on_idle(tmp_path: Path) -> None:
    clock = FakeClock(start=100.0)
    client = FakeClient(clock=clock)
    queue = SpyQueue()
    tick_calls: list[int] = []

    def pipeline_factory(agent_id: str) -> Pipeline:
        pipe = Pipeline(agent_id=agent_id, policy_version=lambda: 1)
        orig_tick = pipe.tick

        def spy_tick(now_ns: int) -> list[dict]:
            tick_calls.append(now_ns)
            return orig_tick(now_ns)

        pipe.tick = spy_tick  # type: ignore[method-assign]
        return pipe

    source = _timed_source([(0.5, None)] * 6, clock)

    rc = _run(
        _make_settings(tmp_path, tick_s=1.0),
        source,
        pipeline_factory,
        client,
        queue,
        clock=clock,
        stop=lambda: False,
    )

    assert rc == 0
    assert 3 <= len(tick_calls) <= 4
    assert queue.flush_calls >= 3


def test_heartbeat_every_interval(tmp_path: Path) -> None:
    clock = FakeClock(start=100.0)
    client = FakeClient(clock=clock, ready=False)
    queue = EventQueue()
    queue.put({"event_id": "pre-1"})
    queue.put({"event_id": "pre-2"})

    steps: list[tuple[float, AnyEvent | None]] = [(1.0, None)] * 35
    steps.append((0.0, exec_(t=40_000_000_000, proc=ProcKey(101, 1), path="/usr/bin/cat", argv=["cat"])))
    steps.append((0.0, open_(t=40_000_000_100, proc=ProcKey(101, 1), path=CANARY_PATH)))
    steps.extend([(1.0, None)] * 30)

    rc = _run(
        _make_settings(tmp_path, heartbeat_s=30),
        _timed_source(steps, clock),
        lambda aid: Pipeline(agent_id=aid, policy_version=lambda: 1),
        client,
        queue,
        clock=clock,
        # T73: end through stop(); at EOF the replay drain would return 3 with events still queued.
        stop=lambda: clock.now >= 165.0,
    )

    assert rc == 0
    assert client.heartbeat_depths == [2, 3]


class _StatsSource:
    """A source with a `stats` attribute, like the real ones: the runner reads it for health."""

    def __init__(self, steps: Iterator[AnyEvent | None], stats: Any) -> None:
        self._steps = steps
        self.stats = stats

    def __iter__(self) -> Iterator[AnyEvent | None]:
        return self._steps


def test_heartbeat_gets_queue_and_source_counters(tmp_path: Path) -> None:
    from locard.sources import SourceStats

    clock = FakeClock(start=100.0)
    client = FakeClient(clock=clock, ready=False)
    queue = EventQueue(max_events=2)
    for i in range(5):
        queue.put({"event_id": f"pre-{i}"})  # 3 dropped by the full queue
    stats = SourceStats(bad_lines=4, proc_errors=9)

    rc = _run(
        _make_settings(tmp_path, heartbeat_s=30),
        _StatsSource(_timed_source([(1.0, None)] * 35, clock), stats),
        lambda aid: Pipeline(agent_id=aid, policy_version=lambda: 1),
        client,
        queue,
        clock=clock,
        stop=lambda: clock.now >= 135.0,
    )

    assert rc == 0
    assert client.heartbeat_health[0] == {"events_dropped_queue": 3, "bad_lines": 4, "proc_errors": 9}


def test_policy_fetched_on_version_change(tmp_path: Path) -> None:
    clock = FakeClock(start=100.0)
    client = FakeClient(
        clock=clock,
        policy_version=1,
        heartbeat_versions=[1, 1, 2],
        policy_body={"policy_version": 2, "mode": "monitor", "fail_mode": "open"},
    )

    steps: list[tuple[float, AnyEvent | None]] = [
        (1.0, exec_(t=1_000_000_000, proc=ProcKey(101, 1), path="/usr/bin/cat", argv=["cat"])),
        (0.0, open_(t=1_100_000_000, proc=ProcKey(101, 1), path=CANARY_PATH)),
        *([(1.0, None)] * 94),
        (0.0, exec_(t=96_000_000_000, proc=ProcKey(202, 2), path="/usr/bin/cat", argv=["cat"])),
        (0.0, open_(t=96_100_000_000, proc=ProcKey(202, 2), path=CANARY_PATH)),
        (1.0, None),
    ]

    rc = _run(
        _make_settings(tmp_path, heartbeat_s=30),
        _timed_source(steps, clock),
        lambda aid: Pipeline(agent_id=aid, policy_version=lambda: 1),
        client,
        EventQueue(),
        clock=clock,
        stop=lambda: False,
    )

    assert rc == 0
    assert client.policy_calls == 1
    assert len(client.sent_events) == 2
    assert client.sent_events[0]["policy_version"] == 1
    assert client.sent_events[1]["policy_version"] == 2


def test_server_down_does_not_block(tmp_path: Path) -> None:
    clock = FakeClock(start=100.0)
    client = FakeClient(clock=clock, send_error=TimeoutError("server timed out"))
    queue = EventQueue(max_events=2)

    steps: list[tuple[float, AnyEvent | None]] = []
    for idx in range(5):
        pid = 100 + idx
        proc = ProcKey(pid, idx + 1)
        t_ns = (idx + 1) * 1_000_000_000
        steps.append((1.0, exec_(t=t_ns, proc=proc, path="/usr/bin/cat", argv=["cat"])))
        steps.append((0.0, open_(t=t_ns + 100, proc=proc, path=CANARY_PATH)))
    steps.append((1.0, None))

    rc = _run(
        _make_settings(tmp_path, tick_s=1.0),
        _timed_source(steps, clock),
        lambda aid: Pipeline(agent_id=aid, policy_version=lambda: 1),
        client,
        queue,
        clock=clock,
        # T73: end through stop(); at EOF the replay drain would return 3 with events still queued.
        stop=lambda: clock.now >= 106.0,
    )

    assert rc == 0
    assert client.send_attempts >= 1
    assert len(queue) == 2
    assert queue.dropped == 3


def test_final_flush_on_stop(tmp_path: Path) -> None:
    clock = FakeClock(start=100.0)
    client = FakeClient(clock=clock, ready=False)
    queue = SpyQueue()

    def source() -> Iterator[AnyEvent | None]:
        yield exec_(t=10, proc=ProcKey(101, 1), path="/usr/bin/cat", argv=["cat"])
        yield open_(t=11, proc=ProcKey(101, 1), path=CANARY_PATH)
        yield None
        yield None

    def stop() -> bool:
        if len(queue) >= 1:
            queue.stopped = True
            client.is_ready = True
            return True
        return False

    rc = _run(
        _make_settings(tmp_path, tick_s=10.0),
        source(),
        lambda aid: Pipeline(agent_id=aid, policy_version=lambda: 1),
        client,
        queue,
        clock=clock,
        stop=stop,
    )

    assert rc == 0
    assert queue.flushes_after_stop >= 1
    assert len(queue) == 0
    assert len(client.sent_events) == 1


def test_dry_run_prints_payloads(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    clock = FakeClock(start=100.0)
    client = FakeClient(clock=clock)
    events: list[AnyEvent | None] = [
        exec_(t=10, proc=ProcKey(101, 1), path="/usr/bin/cat", argv=["cat"]),
        open_(t=11, proc=ProcKey(101, 1), path=CANARY_PATH),
        None,
    ]

    rc = _run(
        _make_settings(tmp_path, dry_run=True),
        iter(events),
        lambda aid: Pipeline(agent_id=aid, policy_version=lambda: 1),
        client,
        EventQueue(),
        clock=clock,
        stop=lambda: False,
    )

    assert rc == 0
    assert client.total_calls == 0
    lines = [line for line in capsys.readouterr().out.splitlines() if line.strip()]
    assert len(lines) == 1
    payload = json.loads(lines[0])
    assert payload["event_type"] == "canary_touch"


def test_run_command_end_to_end() -> None:
    assert SAMPLE.exists(), f"missing sample recording {SAMPLE}"
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "locard",
            "run",
            "--source",
            "replay",
            "--input",
            str(SAMPLE),
            "--dry-run",
        ],
        cwd=EDR_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )

    assert proc.returncode == 0, proc.stderr
    objs = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
    assert objs
    assert any(obj.get("event_type") == "taint_flow" for obj in objs)


def test_run_replay_is_rebased_to_now(monkeypatch: pytest.MonkeyPatch) -> None:
    import locard.__main__ as main_mod

    assert SAMPLE.exists(), f"missing sample recording {SAMPLE}"
    calls: list[tuple[tuple[Any, ...], dict[str, Any]]] = []

    def spy_replay_source(*args: Any, **kwargs: Any) -> Iterator[AnyEvent | None]:
        calls.append((args, kwargs))
        return iter([])

    monkeypatch.setattr(main_mod, "replay_source", spy_replay_source)
    before_ns = time.time_ns()
    rc = main_mod.main(
        ["run", "--source", "replay", "--input", str(SAMPLE), "--dry-run"]
    )
    after_ns = time.time_ns()

    assert rc == 0
    assert len(calls) == 1
    _, kwargs = calls[0]
    rebase_to_ns = kwargs.get("rebase_to_ns")
    assert isinstance(rebase_to_ns, int)
    five_s_ns = 5 * 1_000_000_000
    assert before_ns - five_s_ns <= rebase_to_ns <= after_ns + five_s_ns
    assert kwargs.get("speed") == 1.0


def test_auto_missing_file_is_clean_error(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # T30 fix round (docs/TASKS.md). The card says tests/test_main.py; that file does not exist,
    # so the row lives here, next to the other `run` command tests.
    import locard.__main__ as main_mod

    # Nothing usable: no Tracee file, no replay file, and /proc is not agent-sim's namespace
    # (E111 (2): PID 1 of the machine running the tests is not called this; E85 env name).
    monkeypatch.setenv("LOCARD_PROC_PID1_COMM", "no-such-pid1")
    # Safety net for code that still picks a source: never poll the real /proc, never loop.
    monkeypatch.setattr(main_mod, "proc_source", lambda *a, **k: iter([]), raising=False)
    monkeypatch.setattr(main_mod, "build_canary_watch", lambda *a, **k: None, raising=False)
    monkeypatch.setattr(main_mod.runner, "run", lambda *a, **k: 0)

    argv = [
        "run",
        "--source",
        "auto",
        "--input",
        str(tmp_path / "missing.ndjson"),
        "--dry-run",
        "--state-dir",
        str(tmp_path / "state"),
    ]
    try:
        rc = main_mod.main(argv)
    except SystemExit as exc:  # argparse-style exit is fine; any other exception is a traceback
        rc = exc.code

    assert rc == 2
    err_lines = [line for line in capsys.readouterr().err.splitlines() if line.strip()]
    assert len(err_lines) == 1, err_lines
    assert "error" in err_lines[0].lower()
    assert "Traceback" not in err_lines[0]


def test_run_passes_reader_only_for_live_sources(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import locard.__main__ as main_mod
    import locard.enroll as enroll_mod

    assert SAMPLE.exists(), f"missing sample recording {SAMPLE}"
    tracee_input = tmp_path / "tracee.ndjson"
    tracee_input.write_text("", encoding="utf-8")

    real_pipeline = main_mod.Pipeline
    recorded_kwargs: list[dict[str, Any]] = []

    def spy_pipeline(*args: Any, **kwargs: Any) -> Any:
        recorded_kwargs.append(kwargs)
        forward = {k: v for k, v in kwargs.items() if k != "read_file"}
        return real_pipeline(*args, **forward)

    def stub_run(
        _settings: Any,
        _source: Any,
        build_pipeline: Any,
        *_args: Any,
        **_kwargs: Any,
    ) -> int:
        build_pipeline("00000000-0000-0000-0000-000000000000")
        return 0

    monkeypatch.setattr(main_mod, "Pipeline", spy_pipeline)
    monkeypatch.setattr(main_mod.runner, "run", stub_run)
    monkeypatch.setattr(main_mod, "proc_source", lambda *a, **k: iter([]))
    monkeypatch.setattr(main_mod, "build_canary_watch", lambda *a, **k: None)

    state_dir = str(tmp_path / "state")
    runs: list[tuple[str, list[str]]] = [
        ("proc", ["run", "--source", "proc", "--dry-run", "--state-dir", state_dir]),
        (
            "tracee",
            [
                "run",
                "--source",
                "tracee",
                "--input",
                str(tracee_input),
                "--dry-run",
                "--state-dir",
                state_dir,
            ],
        ),
        (
            "replay",
            [
                "run",
                "--source",
                "replay",
                "--input",
                str(SAMPLE),
                "--dry-run",
                "--state-dir",
                state_dir,
            ],
        ),
    ]

    by_source: dict[str, dict[str, Any]] = {}
    for source_name, argv in runs:
        recorded_kwargs.clear()
        rc = main_mod.main(argv)
        assert rc == 0
        assert len(recorded_kwargs) == 1
        by_source[source_name] = recorded_kwargs[0]

    expected_reader = getattr(enroll_mod, "read_file_head")
    assert by_source["proc"].get("read_file") is expected_reader
    assert by_source["tracee"].get("read_file") is expected_reader
    assert by_source["replay"].get("read_file") is None


# --- T39b: runner policy mode and thaw (E106, E131) --------------------------------------------


class _PolicyClient(FakeClient):
    """FakeClient whose policy() returns scripted bodies in order and logs call order."""

    def __init__(self, *, bodies: list[dict[str, Any]], **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._bodies = list(bodies)
        self.order: list[str] = []

    def ensure_registered(self, info: dict[str, Any]) -> Registration:
        self.order.append("register")
        return super().ensure_registered(info)

    def policy(self) -> dict[str, Any]:
        self.order.append("policy")
        body = self._bodies.pop(0) if len(self._bodies) > 1 else self._bodies[0]
        self.policy_calls += 1
        return dict(body)


def _idle_steps(n: int) -> list[tuple[float, AnyEvent | None]]:
    return [(1.0, None)] * n


def test_runner_fetches_policy_after_register(tmp_path: Path) -> None:
    clock = FakeClock(start=100.0)
    client = _PolicyClient(
        clock=clock,
        policy_version=1,
        heartbeat_versions=[1, 1, 1],
        bodies=[{"policy_version": 1, "mode": "block", "fail_mode": "open"}],
    )
    thaw_calls: list[int] = []
    during_run: list[int] = []

    def source() -> Iterator[AnyEvent | None]:
        yield from _timed_source(_idle_steps(100), clock)
        during_run.append(len(thaw_calls))  # snapshot just before the source ends

    rc = _run(
        _make_settings(tmp_path, heartbeat_s=30),
        source(),
        lambda aid: Pipeline(agent_id=aid, policy_version=lambda: 1),
        client,
        EventQueue(),
        clock=clock,
        stop=lambda: False,
        thaw=lambda: thaw_calls.append(1),
    )

    assert rc == 0
    assert client.order[:2] == ["register", "policy"]
    assert client.policy_calls == 1
    assert during_run == [0]  # mode stayed block: nothing thawed while running


def test_runner_thaws_when_policy_leaves_block(tmp_path: Path) -> None:
    clock = FakeClock(start=100.0)
    client = _PolicyClient(
        clock=clock,
        policy_version=1,
        heartbeat_versions=[1, 2, 2],
        bodies=[
            {"policy_version": 1, "mode": "block", "fail_mode": "open"},
            {"policy_version": 2, "mode": "monitor", "fail_mode": "open"},
        ],
    )
    thaw_calls: list[int] = []
    during_run: list[int] = []

    def source() -> Iterator[AnyEvent | None]:
        yield from _timed_source(_idle_steps(100), clock)
        during_run.append(len(thaw_calls))  # snapshot after the bump, before clean exit

    rc = _run(
        _make_settings(tmp_path, heartbeat_s=30),
        source(),
        lambda aid: Pipeline(agent_id=aid, policy_version=lambda: 1),
        client,
        EventQueue(),
        clock=clock,
        stop=lambda: False,
        thaw=lambda: thaw_calls.append(1),
    )

    assert rc == 0
    assert client.policy_calls == 2
    assert during_run == [1]


def test_runner_thaws_on_clean_shutdown(tmp_path: Path) -> None:
    clock = FakeClock(start=100.0)
    client = _PolicyClient(
        clock=clock,
        policy_version=1,
        bodies=[{"policy_version": 1, "mode": "block", "fail_mode": "open"}],
    )
    thaw_calls: list[int] = []
    ticks = 0

    def stop() -> bool:
        nonlocal ticks
        ticks += 1
        return ticks > 3

    rc = _run(
        _make_settings(tmp_path),
        _timed_source(_idle_steps(50), clock),
        lambda aid: Pipeline(agent_id=aid, policy_version=lambda: 1),
        client,
        EventQueue(),
        clock=clock,
        stop=stop,
        thaw=lambda: thaw_calls.append(1),
    )

    assert rc == 0
    assert thaw_calls == [1]


# --- T50: runner passes the policy's ai_tool_domains to the pipeline (E133) ----------------------
# Uses Pipeline.set_policy_domains(domains) proposed in the T50 test-writer report.

T50_V2 = {"policy_version": 2, "mode": "monitor", "fail_mode": "open", "ai_tool_domains": {"X": ["x.example"]}}
T50_V1 = {"policy_version": 1, "mode": "monitor", "fail_mode": "open", "ai_tool_domains": {}}


def _t50_events(clock: FakeClock, *, wait_s: float) -> Iterator[AnyEvent | None]:
    """Enrolled agent; idle ``wait_s`` seconds (heartbeats fire); then read customers.csv -> x.example."""
    from tests.factories import connect, dns_answer

    root = ProcKey(100, 1)
    yield exec_(t=10, proc=root, path="/usr/bin/python3", argv=["python3", "agent.py"])
    yield dns_answer(11, root, "api.openai.com", "1.2.3.4")
    yield connect(t=12, proc=root, addr="1.2.3.4", port=443)
    yield from _timed_source([(1.0, None)] * int(wait_s), clock)
    yield dns_answer(13, root, "x.example", "5.6.7.8")
    yield open_(t=14, proc=root, path="/home/dev/work/customers.csv")
    yield connect(t=15, proc=root, addr="5.6.7.8", port=443)


def _t50_run(tmp_path: Path, *, heartbeat_versions: list[int], push_domains: bool) -> list[dict[str, Any]]:
    clock = FakeClock(start=100.0)
    client = _PolicyClient(
        clock=clock,
        policy_version=1,
        heartbeat_versions=heartbeat_versions,
        bodies=[T50_V1, T50_V2],
    )
    pipelines: list[Pipeline] = []

    def factory(aid: str) -> Pipeline:
        pipelines.append(Pipeline(agent_id=aid, policy_version=lambda: 1))
        return pipelines[0]

    # push_domains=False is what __main__ passes for replay: on_policy_domains=None.
    hook = (lambda domains: pipelines[0].set_policy_domains(domains)) if push_domains else None
    rc = _run(
        _make_settings(tmp_path, heartbeat_s=30),
        _t50_events(clock, wait_s=40),
        factory,
        client,
        EventQueue(),
        clock=clock,
        stop=lambda: False,
        on_policy_domains=hook,
    )
    assert rc == 0
    # The openai connection that enrolled the agent also gets a taint_flow; only x.example matters.
    return [
        e for e in client.sent_events if e["event_type"] == "taint_flow" and e["domain"] == "x.example"
    ]


def test_policy_refresh_applies_without_restart(tmp_path: Path) -> None:
    before = _t50_run(tmp_path / "a", heartbeat_versions=[1, 1], push_domains=True)
    after = _t50_run(tmp_path / "b", heartbeat_versions=[2, 2], push_domains=True)

    assert before == []  # policy v1 has no x.example
    assert len(after) == 1  # heartbeat reported v2 -> policy fetched -> x.example is a destination
    assert after[0]["domain"] == "x.example"


def test_replay_ignores_policy(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import locard.__main__ as main_mod

    # (1) Runner level: with on_policy_domains=None a policy bump never pushes domains (E39).
    assert _t50_run(tmp_path / "r", heartbeat_versions=[2, 2], push_domains=False) == []

    # (2) __main__ level: only tracee/proc get a hook; replay gets None.
    seen: dict[str, Any] = {}
    current: list[str] = []

    def stub_run(*_args: Any, **kwargs: Any) -> int:
        seen[current[0]] = kwargs.get("on_policy_domains", "missing")
        return 0

    monkeypatch.setattr(main_mod.runner, "run", stub_run)
    monkeypatch.setattr(main_mod, "proc_source", lambda *a, **k: iter([]))
    monkeypatch.setattr(main_mod, "build_canary_watch", lambda *a, **k: None)
    tracee_input = tmp_path / "tracee.ndjson"
    tracee_input.write_text("", encoding="utf-8")
    state_dir = str(tmp_path / "state")
    runs = {
        "proc": ["run", "--source", "proc", "--dry-run", "--state-dir", state_dir],
        "tracee": ["run", "--source", "tracee", "--input", str(tracee_input), "--dry-run", "--state-dir", state_dir],
        "replay": ["run", "--source", "replay", "--input", str(SAMPLE), "--dry-run", "--state-dir", state_dir],
    }
    for name, argv in runs.items():
        current[:] = [name]
        assert main_mod.main(argv) == 0

    assert seen["replay"] is None
    assert callable(seen["tracee"])
    assert callable(seen["proc"])




# --- T54: retry the policy fetch while the mode is unknown (B26) -------------------------------


class _FlakyPolicyClient(FakeClient):
    """FakeClient whose first ``fail_first`` policy() calls raise ClientError, then return ``body``."""

    def __init__(self, *, fail_first: int, body: dict[str, Any], **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._fail_first = fail_first
        self._body = body

    def policy(self) -> dict[str, Any]:
        self.policy_calls += 1
        if self.policy_calls <= self._fail_first:
            raise ClientError("simulated policy failure (server still starting)")
        return dict(self._body)


def _run_with_policy(
    tmp_path: Path, clock: FakeClock, client: FakeClient, policy: Any
) -> list[str]:
    """Run 100 idle seconds (3 heartbeats at 30 s); return the mode seen just before the end."""
    seen: list[str] = []

    def source() -> Iterator[AnyEvent | None]:
        yield from _timed_source(_idle_steps(100), clock)
        seen.append(policy.mode)

    rc = _run(
        _make_settings(tmp_path, heartbeat_s=30),
        source(),
        lambda aid: Pipeline(agent_id=aid, policy_version=lambda: 1),
        client,
        EventQueue(),
        clock=clock,
        stop=lambda: False,
        thaw=lambda: None,
        policy=policy,
    )
    assert rc == 0
    return seen


def test_policy_fetch_retried_on_heartbeat_while_unknown(tmp_path: Path) -> None:
    from locard.runner import PolicyState

    clock = FakeClock(start=100.0)
    client = _FlakyPolicyClient(
        clock=clock,
        policy_version=1,
        heartbeat_versions=[1, 1, 1],  # version never changes: only the retry can fetch
        fail_first=1,
        body={"policy_version": 1, "mode": "block", "fail_mode": "open"},
    )
    policy = PolicyState()

    seen = _run_with_policy(tmp_path, clock, client, policy)

    assert client.policy_calls == 2  # the failed first GET, then one retry that worked
    assert seen == ["block"]  # __main__ reads policy.mode for freeze_enabled (E131)


def test_no_refetch_after_policy_read(tmp_path: Path) -> None:
    from locard.runner import PolicyState

    clock = FakeClock(start=100.0)
    client = _FlakyPolicyClient(
        clock=clock,
        policy_version=1,
        heartbeat_versions=[1, 1, 1],
        fail_first=0,
        body={"policy_version": 1, "mode": "block", "fail_mode": "open"},
    )
    policy = PolicyState()

    seen = _run_with_policy(tmp_path, clock, client, policy)

    assert client.policy_calls == 1  # only the fetch after register
    assert len(client.heartbeat_depths) == 3
    assert seen == ["block"]


def test_retry_logs_once_per_failure_streak(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    import logging

    from locard.runner import PolicyState

    clock = FakeClock(start=100.0)
    client = _FlakyPolicyClient(
        clock=clock,
        policy_version=1,
        heartbeat_versions=[1, 1, 1],
        fail_first=10**6,  # every policy GET fails
        body={},
    )
    policy = PolicyState()

    with caplog.at_level(logging.WARNING, logger="locard.runner"):
        seen = _run_with_policy(tmp_path, clock, client, policy)

    assert client.policy_calls == 4  # after register + one retry per heartbeat
    assert seen == ["monitor"]
    warnings = [r for r in caplog.records if r.levelno >= logging.WARNING]
    assert len(warnings) == 1  # the streak starts at the failed fetch after register


# ---- T73: replay drains its queue at source EOF -----------------------------------------


class _BackoffClient(FakeClient):
    """Fails the first ``failures`` sends (None = always), then backs off ``backoff_s`` on the
    fake clock like ServerClient: ready() is False until the backoff is over."""

    def __init__(self, *, clock: FakeClock, failures: int | None, backoff_s: float) -> None:
        super().__init__(clock=clock)
        self._failures = failures
        self._backoff_s = backoff_s
        self._next_try_at = 0.0

    def ready(self) -> bool:
        return self._clock() >= self._next_try_at

    def send(self, events: list[dict[str, Any]]) -> BatchResult:
        self.send_attempts += 1
        if self._failures is None or self.send_attempts <= self._failures:
            self._next_try_at = self._clock() + self._backoff_s
            return BatchResult(delivered=0, ok=False)
        self.send_batches.append(list(events))
        self.sent_events.extend(events)
        return BatchResult(delivered=len(events))


def _one_event_source() -> Iterator[AnyEvent | None]:
    yield exec_(t=10, proc=ProcKey(101, 1), path="/usr/bin/cat", argv=["cat"])
    yield open_(t=11, proc=ProcKey(101, 1), path=CANARY_PATH)


def _drain_run(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    client: _BackoffClient,
    clock: FakeClock,
    queue: EventQueue,
    *,
    source: Iterator[AnyEvent | None] | None = None,
    stop: Any = lambda: False,
    thaw: Any = None,
    **settings: Any,
) -> int:
    def fake_sleep(dt: float) -> None:
        clock.advance(dt)
        assert clock.now < 100_000, "runaway wait loop"

    monkeypatch.setattr(time, "sleep", fake_sleep)
    return _run(
        _make_settings(tmp_path, tick_s=10.0, **settings),
        source if source is not None else _one_event_source(),
        lambda aid: Pipeline(agent_id=aid, policy_version=lambda: 1),
        client,
        queue,
        clock=clock,
        stop=stop,
        thaw=thaw,
    )


def test_eof_drain_retries_until_sent(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    clock = FakeClock(start=100.0)
    client = _BackoffClient(clock=clock, failures=1, backoff_s=1.0)
    queue = EventQueue()

    rc = _drain_run(tmp_path, monkeypatch, client, clock, queue, eof_drain_s=60)

    assert rc == 0
    assert len(client.sent_events) == 1
    assert len(queue) == 0


def test_eof_drain_gives_up_and_returns_3(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    clock = FakeClock(start=100.0)
    client = _BackoffClient(clock=clock, failures=None, backoff_s=1.0)
    queue = EventQueue()
    caplog.set_level(logging.INFO)

    rc = _drain_run(tmp_path, monkeypatch, client, clock, queue, eof_drain_s=5)

    assert rc == 3
    assert "undelivered=1" in caplog.text
    assert len(queue) == 1
    # 5 s budget plus at most one backoff step (1 s here).
    assert clock.now - 100.0 <= 5.0 + 1.0


def test_eof_drain_waits_for_backoff(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    clock = FakeClock(start=100.0)
    client = _BackoffClient(clock=clock, failures=None, backoff_s=2.0)
    queue = EventQueue()

    _drain_run(tmp_path, monkeypatch, client, clock, queue, eof_drain_s=5)

    # Tries at 0, 2 and 4 s; a busy retry loop would try far more often.
    assert 1 <= client.send_attempts <= 3


def test_stop_request_does_not_drain(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    clock = FakeClock(start=100.0)
    client = _BackoffClient(clock=clock, failures=None, backoff_s=1.0)
    queue = EventQueue()

    def source() -> Iterator[AnyEvent | None]:
        yield from _one_event_source()
        yield None
        yield None

    rc = _drain_run(
        tmp_path,
        monkeypatch,
        client,
        clock,
        queue,
        source=source(),
        stop=lambda: len(queue) >= 1,
        eof_drain_s=5,
    )

    assert rc == 0
    assert client.send_attempts == 1
    assert len(queue) == 1


# ---- T75: thaw before the EOF drain (E169 (b), E106 (e)) ----------------------------------


def test_eof_thaws_before_drain_wait(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    clock = FakeClock(start=100.0)
    client = _BackoffClient(clock=clock, failures=None, backoff_s=1.0)
    queue = EventQueue()
    thaw_at: list[float] = []
    ended_at: list[float] = []

    def source() -> Iterator[AnyEvent | None]:
        yield from _one_event_source()
        ended_at.append(clock.now)

    rc = _drain_run(
        tmp_path,
        monkeypatch,
        client,
        clock,
        queue,
        source=source(),
        thaw=lambda: thaw_at.append(clock.now),
        eof_drain_s=5,
    )

    assert rc == 3
    assert len(thaw_at) == 1
    # Thawed when the source ended, before the drain slept on the backoff (it ends ~5 s later).
    assert thaw_at[0] - ended_at[0] < 1.0


# --- P2: policy content never stops the runner ---------------------------------------------------


def test_runner_keeps_running_when_domain_hook_raises(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    from locard.runner import PolicyState

    clock = FakeClock(start=100.0)
    client = _PolicyClient(
        clock=clock,
        policy_version=1,
        heartbeat_versions=[1, 1, 1],
        bodies=[{"policy_version": 1, "mode": "block", "fail_mode": "open",
                 "ai_tool_domains": {"Fixture AI": [1, "ai.example"]}}],
    )
    policy = PolicyState()
    hook_calls: list[Any] = []
    seen: list[str] = []

    def raising_hook(domains: Any) -> None:
        hook_calls.append(domains)
        raise AttributeError("'int' object has no attribute 'strip'")

    def source() -> Iterator[AnyEvent | None]:
        yield from _timed_source(_idle_steps(100), clock)
        seen.append(policy.mode)  # just before the source ends

    with caplog.at_level(logging.WARNING, logger="locard"):
        rc = _run(
            _make_settings(tmp_path, heartbeat_s=30),
            source(),
            lambda aid: Pipeline(agent_id=aid, policy_version=lambda: 1),
            client,
            EventQueue(),
            clock=clock,
            stop=lambda: False,
            thaw=lambda: None,
            policy=policy,
            on_policy_domains=raising_hook,
        )

    assert rc == 0
    assert hook_calls  # the hook really was handed the domains
    assert seen == ["block"]  # the mode from the same response still applied
    assert policy.read  # the fetch counts as done: no retry loop on every heartbeat
    assert any(r.levelno == logging.WARNING for r in caplog.records)


def test_register_backoff_survives_refusals_without_logging_code(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """P6 item 11: two refused registers are retried; the third succeeds and no warning has the code."""
    from locard.runner import _register_with_backoff

    code = "s3cr3t-enroll-XYZ"
    monkeypatch.setenv("LOCARD_ENROLL_CODE", code)
    monkeypatch.setenv("LOCARD_OS_USER", "alice")
    sleeps: list[float] = []
    monkeypatch.setattr(time, "sleep", sleeps.append)
    caplog.set_level(logging.DEBUG)
    refused = ClientError(
        "POST /api/agents/register: HTTP 403; the server refused registration "
        "(check LOCARD_ENROLL_CODE)"
    )
    reg = Registration(agent_id=AGENT_ID, token="stk_x", hash_key="9c" * 32, policy_version=1)
    seen: list[dict[str, Any]] = []

    class RefusingClient:
        def ensure_registered(self, info: dict[str, Any]) -> Registration:
            seen.append(dict(info))
            if len(seen) <= 2:
                raise refused
            return reg

    result = _register_with_backoff(RefusingClient(), lambda: False)  # type: ignore[arg-type]

    assert result == reg
    assert sleeps == [1.0, 2.0]
    assert len(seen) == 3
    assert all(info.get("enroll_code") == code for info in seen)
    warnings = [r for r in caplog.records if r.levelno >= logging.WARNING]
    assert len(warnings) == 2
    for rec in caplog.records:
        assert code not in rec.getMessage()


# --- W1: policy modes are monitor | block; anything else keeps the current mode -----------------


@pytest.mark.parametrize("new,current", [("block", "monitor"), ("monitor", "block")])
def test_mode_from_switches_between_monitor_and_block(new: str, current: str) -> None:
    from locard.runner import _mode_from

    assert _mode_from({"mode": new}, current) == new


@pytest.mark.parametrize("dropped", ["warn", "redact"])
def test_mode_from_dropped_mode_keeps_current_and_warns(
    dropped: str, caplog: pytest.LogCaptureFixture
) -> None:
    from locard.runner import _mode_from

    with caplog.at_level(logging.WARNING, logger="locard.runner"):
        assert _mode_from({"mode": dropped}, "block") == "block"
    assert [r for r in caplog.records if r.levelno == logging.WARNING]
