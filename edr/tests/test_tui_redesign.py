"""Focused tests for TUI redesign guarantees: zero-jump layout and multi-agent polish."""

from __future__ import annotations

import re

import pytest

from locard.events import ProcKey
from locard.report import Evidence
from locard.snapshot import NodeSnapshot, Snapshot
from locard.tui_frame import encode_frame
from tests._tui_support import (
    NS,
    STORY,
    T0,
    WAIT_S,
    _live_app,
    _lroot,
    _payload,
    _run_live,
    _show,
    _view,
    _wait_until,
    sensors,  # noqa: F401
)


async def _send_snapshot(pilot, app, sensor, roots, elapsed_s: float, events: int) -> None:
    ts = T0 + int(elapsed_s * NS)
    snap = Snapshot(tuple(roots), events=events, enrolled_roots=len(roots), live_roots=len(roots))
    sensor.send(encode_frame(ts, snap, []))
    await _wait_until(pilot, lambda: app.snapshot_ns == ts, f"frame at {elapsed_s}s", WAIT_S)


def _meter_index(text: str) -> int:
    return next(i for i, ln in enumerate(text.splitlines()) if "│" in ln or "┿" in ln)


def _chart_header_index(text: str) -> int:
    return next(
        i for i, ln in enumerate(text.splitlines())
        if ln.startswith(("Event rate", "Over time"))
    )


# ---------------------------------------------------------------- zero-jump layout stability


def test_zero_jump_idle_to_enrolled_and_breakdown_slot_transitions(sensors) -> None:  # noqa: F811
    """Meter, scale, and chart header stay at fixed row indices across idle -> 1/2/3 detectors."""
    sensor = sensors.start()

    async def scenario():
        app = _live_app(sensors.path, animate=False)
        async with app.run_test(size=STORY) as pilot:
            # 1. Idle with event rate history so the idle Event rate chart is visible.
            for second, events in enumerate([0, 100, 300, 600]):
                await _send_snapshot(pilot, app, sensor, [], float(second), events)
            idle_text = _view(app, "#evidence")
            assert "Watching — no AI agent yet" in idle_text
            idle_meter = _meter_index(idle_text)
            idle_chart = _chart_header_index(idle_text)

            # 2. Enrolled with 1 detector (taint) + idle agent_loop row = 2 breakdown rows (< 3 slot).
            r1 = _lroot(
                "claude", 10, 4.0,
                evidence=(Evidence("sensitive_files", 4.0, "customer export"),),
            )
            await _send_snapshot(pilot, app, sensor, [r1], 4.0, 700)
            await _wait_until(pilot, lambda: "Over time" in _view(app, "#evidence"), "1 detector")
            t1 = _view(app, "#evidence")
            assert _meter_index(t1) == idle_meter
            assert _chart_header_index(t1) == idle_chart

            # 3. Enrolled with 2 active detectors (agent_loop + taint).
            r2 = _lroot(
                "claude", 10, 9.0,
                evidence=(
                    Evidence("agent_loop", 5.0, "12 commands in 10 s"),
                    Evidence("sensitive_files", 4.0, "customer export"),
                ),
            )
            await _send_snapshot(pilot, app, sensor, [r2], 5.0, 800)
            await _wait_until(pilot, lambda: "9.0 of 10.0 bits" in _view(app, "#evidence"), "2 dets")
            t2 = _view(app, "#evidence")
            assert _meter_index(t2) == idle_meter
            assert _chart_header_index(t2) == idle_chart

            # 4. Enrolled with 3 active detectors (fills the full 3-row breakdown slot without shifting).
            r3 = _lroot(
                "claude", 10, 14.0,
                evidence=(
                    Evidence("agent_loop", 5.0, "12 commands in 10 s"),
                    Evidence("sensitive_files", 4.0, "customer export"),
                    Evidence("canary", 5.0, ".env decoy"),
                ),
            )
            await _send_snapshot(pilot, app, sensor, [r3], 6.0, 900)
            await _wait_until(pilot, lambda: "14.0 of 10.0 bits" in _view(app, "#evidence"), "3 dets")
            t3 = _view(app, "#evidence")
            assert _meter_index(t3) == idle_meter
            assert _chart_header_index(t3) == idle_chart

    _run_live(scenario)


# ---------------------------------------------------------------- multi-agent polish


def test_multi_agent_scores_selected_header_and_sent_identities(sensors) -> None:  # noqa: F811
    """Multi-root mode shows per-root scores in #agents, selected agent in header, and process on Sent."""
    sensor = sensors.start()
    alpha = _lroot(
        "claude", 10, 7.5,
        evidence=(Evidence("sensitive_files", 7.5, "customer export"),),
    )
    beta = _lroot(
        "codex", 20, 3.2,
        evidence=(Evidence("canary", 3.2, ".env decoy"),),
    )
    payloads = [
        _payload("sensitive_exposure", "customer export", "claude", domain="api.example.com"),
        _payload("canary_touch", ".env decoy", "codex"),
    ]

    async def scenario():
        app = _live_app(sensors.path, animate=False)
        async with app.run_test(size=STORY) as pilot:
            # Multiple roots: per-root scores appear in #agents, selected agent in Evidence header.
            await _show(pilot, app, sensor, [alpha, beta], 1.0, payloads)
            await _wait_until(pilot, lambda: "codex" in _view(app, "#agents"), "second root")
            agents = _view(app, "#agents")
            assert re.search(r"claude\s+7\.5", agents), agents
            assert re.search(r"codex\s+3\.2", agents), agents

            ev_alpha = _view(app, "#evidence").splitlines()[0]
            assert ev_alpha.startswith("Evidence so far") and "claude" in ev_alpha, ev_alpha

            # Sent rows carry agent/process identity on both taint_flow and canary_touch.
            await _wait_until(pilot, lambda: len(app.payloads) == 2, "sent rows")
            events = _view(app, "#events")
            assert re.search(r"→ sensitive exposure\s+claude\s+customer export", events), events
            assert re.search(r"◇ canary touch\s+codex\s+\.env decoy", events), events

            # Switching selection updates the Evidence so far header.
            await pilot.press("down")
            await _wait_until(
                pilot, lambda: "codex" in _view(app, "#evidence").splitlines()[0], "codex selected"
            )
            ev_beta = _view(app, "#evidence").splitlines()[0]
            assert ev_beta.startswith("Evidence so far") and "codex" in ev_beta, ev_beta

    _run_live(scenario)


def test_auto_select_hysteresis_prevents_ping_pong_and_switches_on_crossing(sensors) -> None:  # noqa: F811
    """Unlocked selection ignores < 1.0-bit leads, switches on >= 1.0-bit lead or threshold crossing."""
    sensor = sensors.start()

    async def scenario():
        app = _live_app(sensors.path, animate=False)
        async with app.run_test(size=STORY) as pilot:
            a1 = _lroot("claude", 10, 5.0)
            b1 = _lroot("codex", 20, 4.0)
            await _show(pilot, app, sensor, [a1, b1], 0.0)
            assert app.selected_key == a1.key

            # Slightly higher (+0.5 < 1.0 hysteresis): stays on claude.
            a2 = _lroot("claude", 10, 5.0)
            b2 = _lroot("codex", 20, 5.5)
            await _show(pilot, app, sensor, [a2, b2], 1.0)
            assert app.selected_key == a1.key

            # Clear lead (+1.2 >= 1.0 hysteresis): switches to codex.
            a3 = _lroot("claude", 10, 5.0)
            b3 = _lroot("codex", 20, 6.2)
            await _show(pilot, app, sensor, [a3, b3], 2.0)
            assert app.selected_key == b1.key

            # Threshold crossing while current is below threshold: switches even if lead < 1.0.
            a4 = _lroot("claude", 10, 10.1)
            b4 = _lroot("codex", 20, 9.6)
            await _show(pilot, app, sensor, [a4, b4], 3.0)
            assert app.selected_key == a1.key

    _run_live(scenario)


def test_arrow_navigation_scrolls_tall_multi_agent_list_into_view(sensors) -> None:  # noqa: F811
    """Down/up navigation scrolls #agent-column to keep the selected root visible."""
    sensor = sensors.start()

    def _root_with_children(name: str, pid: int, bits: float) -> object:
        root_key = ProcKey(pid, T0 - 5 * NS + pid)
        nodes = [NodeSnapshot(root_key, None, name)]
        for i in range(1, 6):
            nodes.append(NodeSnapshot(ProcKey(pid * 100 + i, T0 + i), root_key, f"{name}-c{i}"))
        return _lroot(name, pid, bits, nodes=tuple(nodes))

    roots = [_root_with_children(f"agent{i}", 10 + i, 10.0 - i * 0.2) for i in range(1, 18)]

    async def scenario():
        app = _live_app(sensors.path, animate=False)
        async with app.run_test(size=(120, 24)) as pilot:
            await _show(pilot, app, sensor, roots, 0.0)
            column = app.query_one("#agent-column")
            assert column.scroll_offset.y == 0
            # Press down enough times to reach a root well below the initial viewport.
            for _ in range(14):
                await pilot.press("down")
            await pilot.pause(0.1)
            assert app.selected_key == roots[14].key
            assert column.scroll_offset.y > 0
            # Press up all the way back to the first root: scrolls back to the top.
            for _ in range(14):
                await pilot.press("up")
            await pilot.pause(0.1)
            assert app.selected_key == roots[0].key
            assert column.scroll_offset.y == 0

    _run_live(scenario)
