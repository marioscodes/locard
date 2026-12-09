"""Tests for the standalone locard.runner event loop."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

import pytest

from locard.events import ProcKey
from locard.pipeline import Pipeline
from locard.runner import HEALTH_LOG_INTERVAL_S, run
from locard.sources import NS_PER_S, SourceStats
from tests._support import FakeClock, make_settings, timed_source
from tests.factories import connect, dns_answer, exec_, open_


class _StatsIter:
    def __init__(self, inner: Any, stats: SourceStats) -> None:
        self._inner = inner
        self.stats = stats

    def __iter__(self) -> _StatsIter:
        return self

    def __next__(self) -> Any:
        return next(self._inner)


def _taint_events(t0: int) -> list[Any]:
    root = ProcKey(100, t0)
    return [
        exec_(t0, root, "/usr/bin/node", ["node", "/opt/claude"]),
        dns_answer(t0 + 1, root, "api.anthropic.com", "1.2.3.4"),
        connect(t0 + 2, root, "1.2.3.4", 443),
        open_(t0 + 3, root, "/home/dev/.ssh/id_rsa", "O_RDONLY"),
    ]


def test_run_prints_valid_ndjson_payloads_to_stdout(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    clock = FakeClock(start=100.0)
    t0 = int(100.0 * NS_PER_S)
    steps = [(0.1, ev) for ev in _taint_events(t0)]
    settings = make_settings(tmp_path, tick_s=1.0)

    rc = run(
        settings,
        timed_source(steps, clock),
        lambda aid: Pipeline(agent_id=aid, policy_version=lambda: 1),
        clock=clock,
        stop=lambda: False,
    )
    assert rc == 0
    lines = [ln for ln in capsys.readouterr().out.splitlines() if ln.strip()]
    assert len(lines) == 1
    payload = json.loads(lines[0])
    assert payload["event_type"] == "sensitive_exposure"
    assert payload["policy_version"] == 1


def test_run_stops_cleanly_and_calls_thaw_on_shutdown(tmp_path: Path) -> None:
    clock = FakeClock(start=10.0)
    calls = 0
    thawed: list[str] = []

    def stop() -> bool:
        nonlocal calls
        calls += 1
        return calls > 2

    def infinite():
        while True:
            clock.advance(0.1)
            yield None

    rc = run(
        make_settings(tmp_path, tick_s=1.0),
        infinite(),
        lambda aid: Pipeline(agent_id=aid, policy_version=lambda: 1),
        clock=clock,
        stop=stop,
        thaw=lambda: thawed.append("thawed"),
    )
    assert rc == 0
    assert thawed == ["thawed"]


def test_run_logs_thaw_oserror_without_crashing(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    clock = FakeClock(start=10.0)

    def bad_thaw() -> None:
        raise OSError("boom")

    with caplog.at_level(logging.ERROR, logger="locard.runner"):
        rc = run(
            make_settings(tmp_path, tick_s=1.0),
            iter(()),
            lambda aid: Pipeline(agent_id=aid, policy_version=lambda: 1),
            clock=clock,
            stop=lambda: False,
            thaw=bad_thaw,
        )
    assert rc == 0
    assert any("thaw failed" in r.getMessage() for r in caplog.records)


def test_run_emits_periodic_health_log(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    clock = FakeClock(start=100.0)
    stats = SourceStats(lines=5, bad_lines=2, late=1)
    steps: list[tuple[float, Any]] = [(HEALTH_LOG_INTERVAL_S + 1.0, None)]

    with caplog.at_level(logging.INFO, logger="locard.runner"):
        rc = run(
            make_settings(tmp_path, tick_s=1.0),
            _StatsIter(timed_source(steps, clock), stats),
            lambda aid: Pipeline(agent_id=aid, policy_version=lambda: 1),
            clock=clock,
            stop=lambda: False,
        )
    assert rc == 0
    assert any("health:" in r.getMessage() and "bad_lines=2" in r.getMessage() for r in caplog.records)


def test_run_emits_ticks_and_thaws_at_eof(tmp_path: Path) -> None:
    clock = FakeClock(start=100.0)
    ticks: list[int] = []
    thawed: list[str] = []

    class _TickPipeline(Pipeline):
        def tick(self, now_ns: int) -> list[dict[str, Any]]:
            ticks.append(now_ns)
            return super().tick(now_ns)

    steps: list[tuple[float, Any]] = [(1.5, None), (1.5, None)]
    rc = run(
        make_settings(tmp_path, tick_s=1.0),
        timed_source(steps, clock),
        lambda aid: _TickPipeline(agent_id=aid, policy_version=lambda: 1),
        clock=clock,
        stop=lambda: False,
        thaw=lambda: thawed.append("eof"),
    )
    assert rc == 0
    assert len(ticks) == 2
    assert thawed == ["eof"]
