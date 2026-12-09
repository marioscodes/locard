"""Consolidated Textual TUI app tests: replay, golden screen, interaction, layout, and multi-agent."""

from __future__ import annotations

import os
import re
import subprocess
import sys

import pytest

from locard.events import ProcKey
from locard.report import Evidence
from locard.snapshot import ActivityItem, NodeSnapshot, Snapshot
from locard.tui_frame import encode_frame
from tests._support import EDR_ROOT, GIF_SAMPLE
from tests._tui_support import (
    GOLDEN,
    NS,
    RAW_CONTROL,
    SIZE,
    STORY,
    T0,
    WAIT_S,
    _app_class,
    _live_app,
    _lroot,
    _normalised,
    _payload,
    _rendered_lines_fit,
    _run,
    _run_live,
    _show,
    _view,
    _wait_for,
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
    return next(i for i, ln in enumerate(text.splitlines()) if ln.startswith(("Event rate", "Over time")))


# ---------------------------------------------------------------- CLI without Textual


def test_without_textual_tui_exits_2_with_hint_and_replay_still_works() -> None:
    def _run_without_textual(*argv: str) -> subprocess.CompletedProcess[str]:
        code = (
            "import sys\n"
            "sys.modules['textual'] = None\n"
            "from locard.__main__ import main\n"
            "raise SystemExit(main(sys.argv[1:]))\n"
        )
        env = {**os.environ, "PYTHONPATH": str(EDR_ROOT)}
        return subprocess.run(
            [sys.executable, "-c", code, *argv],
            cwd=EDR_ROOT,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )

    tui = _run_without_textual("tui", str(GIF_SAMPLE), "--speed", "4")
    assert tui.returncode == 2, tui.stdout + tui.stderr
    assert "pip install 'locard[tui]'" in tui.stderr
    assert "Traceback" not in tui.stderr

    replay = _run_without_textual("replay", str(GIF_SAMPLE), "--json")
    assert replay.returncode == 0, replay.stderr


# ---------------------------------------------------------------- replay, golden screen, quit


def test_replay_matches_100x30_golden_screen_and_controls_work() -> None:
    App = _app_class()

    async def scenario():
        app = App(GIF_SAMPLE, speed=None, animate=False)
        async with app.run_test(size=SIZE) as pilot:
            await _wait_until(pilot, lambda: app.finished, "replay to finish")
            await _wait_for(
                pilot,
                lambda: "replay finished" in _view(app, "#status").lower(),
                "replay finished status",
            )
            assert app.is_running
            parts = {
                "#agents": _view(app, "#agents"),
                "#evidence": _view(app, "#evidence"),
                "#events": _view(app, "#events"),
                "#status": _view(app, "#status"),
            }
            assert _normalised(parts) == GOLDEN.read_text(encoding="utf-8")

            # Restart resets and replays cleanly.
            await pilot.press("r")
            await _wait_until(pilot, lambda: app.finished, "replay after restart")

            # Quit exits cleanly (not swallowed).
            await pilot.press("q")
            await _wait_until(pilot, lambda: not app.is_running, "app to stop on q")
            assert not app.is_running
        assert app.return_code in (0, None)

    _run(scenario)


# ---------------------------------------------------------------- consolidated interactive controls


def test_interactive_controls_seek_whatif_filter_search_modals_and_freeze() -> None:
    App = _app_class()

    async def scenario():
        app = App(GIF_SAMPLE, speed=None, animate=False)
        async with app.run_test(size=STORY) as pilot:
            await _wait_until(pilot, lambda: app.finished, "replay to finish")
            assert len(app.payloads) >= 2

            # Pause / resume & speed adjustments do not crash.
            await pilot.press("space")
            await pilot.press("space")
            await pilot.press("plus")
            await pilot.press("minus")

            # What-if threshold adjustment persists across seek and resets on 0.
            await pilot.press("]")
            assert app.what_if_bits == pytest.approx(10.5)
            await pilot.press("left")
            assert app.what_if_bits == pytest.approx(10.5)
            await pilot.press("0")
            assert app.what_if_bits is None
            await pilot.press("right")

            # Event filter cycles cleanly and returns to all.
            await pilot.press("e")
            await pilot.press("e")
            await pilot.press("e")
            await pilot.press("e")

            # Collapse toggle, replay freeze toggle, details/why/help modals.
            await pilot.press("c")
            await pilot.press("c")
            await pilot.press("f")
            await pilot.press("f")
            await pilot.press("enter")
            await pilot.press("escape")
            await pilot.press("w")
            await pilot.press("escape")
            await pilot.press("?")
            await pilot.press("escape")

            # Search owns the keyboard: typing 'q' filters instead of quitting.
            await pilot.press("/")
            await pilot.press("q")
            assert app.is_running
            await pilot.press("escape")
            assert app.is_running

    _run(scenario)


# ---------------------------------------------------------------- responsive layout & resize


def test_responsive_layout_fits_across_terminal_sizes() -> None:
    App = _app_class()

    async def scenario():
        app = App(GIF_SAMPLE, speed=None, animate=False)
        async with app.run_test(size=SIZE) as pilot:
            await _wait_until(pilot, lambda: app.finished, "replay to finish")
            for size in (SIZE, STORY, (160, 45)):
                await pilot.resize_terminal(*size)
                await pilot.pause(0.05)
                _rendered_lines_fit(app)

    _run(scenario)


# ---------------------------------------------------------------- zero-jump idle -> enrolled


def test_zero_jump_idle_to_enrolled_and_breakdown_slot_transitions(sensors) -> None:  # noqa: F811
    sensor = sensors.start()

    async def scenario():
        app = _live_app(sensors.path, animate=False)
        async with app.run_test(size=STORY) as pilot:
            for second, events in enumerate([0, 100, 300, 600]):
                await _send_snapshot(pilot, app, sensor, [], float(second), events)
            idle_text = _view(app, "#evidence")
            assert "Watching — no AI agent yet" in idle_text
            idle_meter = _meter_index(idle_text)
            idle_chart = _chart_header_index(idle_text)

            r1 = _lroot("claude", 10, 4.0, evidence=(Evidence("sensitive_files", 4.0, "customer export"),))
            await _send_snapshot(pilot, app, sensor, [r1], 4.0, 700)
            await _wait_until(pilot, lambda: "Over time" in _view(app, "#evidence"), "1 detector")
            assert _meter_index(_view(app, "#evidence")) == idle_meter
            assert _chart_header_index(_view(app, "#evidence")) == idle_chart

            r3 = _lroot(
                "claude",
                10,
                14.0,
                evidence=(
                    Evidence("agent_loop", 5.0, "12 commands in 10 s"),
                    Evidence("sensitive_files", 4.0, "customer export"),
                    Evidence("canary", 5.0, ".env decoy"),
                ),
            )
            await _send_snapshot(pilot, app, sensor, [r3], 5.0, 900)
            await _wait_until(pilot, lambda: "14.0 of 10.0 bits" in _view(app, "#evidence"), "3 dets")
            assert _meter_index(_view(app, "#evidence")) == idle_meter
            assert _chart_header_index(_view(app, "#evidence")) == idle_chart

    _run_live(scenario)


# ---------------------------------------------------------------- multi-agent & untrusted text


def test_multi_agent_selection_hysteresis_scroll_and_untrusted_text(sensors) -> None:  # noqa: F811
    sensor = sensors.start()

    async def scenario():
        app = _live_app(sensors.path, animate=False)
        async with app.run_test(size=(120, 24)) as pilot:
            # 1. Per-root scores, selected header, Sent identities, and Rich-markup-like activity text.
            evil = ActivityItem(T0 + NS, "exec", ProcKey(10, T0), "claude", "[bold red]boom[/bold red]", None)
            alpha = _lroot(
                "claude",
                10,
                7.5,
                evidence=(Evidence("sensitive_files", 7.5, "customer export"),),
                activity=(evil,),
            )
            beta = _lroot("codex", 20, 3.2, evidence=(Evidence("canary", 3.2, ".env decoy"),))
            payloads = [
                _payload("sensitive_exposure", "customer export", "claude", domain="api.example.com"),
                _payload("canary_touch", ".env decoy", "codex"),
            ]
            await _show(pilot, app, sensor, [alpha, beta], 1.0, payloads)
            await _wait_until(pilot, lambda: "codex" in _view(app, "#agents"), "second root")
            agents = _view(app, "#agents")
            assert re.search(r"claude\s+7\.5", agents), agents
            assert re.search(r"codex\s+3\.2", agents), agents
            assert "claude" in _view(app, "#evidence").splitlines()[0]
            assert not RAW_CONTROL.search(_view(app, "#feed"))

            await _wait_until(pilot, lambda: len(app.payloads) == 2, "sent rows")
            events = _view(app, "#events")
            assert re.search(r"→ sensitive exposure\s+claude\s+customer export", events), events
            assert re.search(r"◇ canary touch\s+codex\s+\.env decoy", events), events

            # 2. Auto-select hysteresis: ignores < 1.0-bit lead, switches on >= 1.0-bit lead.
            await _show(pilot, app, sensor, [_lroot("claude", 10, 5.0), _lroot("codex", 20, 5.5)], 2.0)
            assert app.selected_key == alpha.key
            await _show(pilot, app, sensor, [_lroot("claude", 10, 5.0), _lroot("codex", 20, 6.2)], 3.0)
            assert app.selected_key == beta.key

            # 3. Tall list scrolls into view on down/up navigation.
            def _tall_root(name: str, pid: int, bits: float):
                rk = ProcKey(pid, T0 - 5 * NS + pid)
                nodes = [NodeSnapshot(rk, None, name)] + [
                    NodeSnapshot(ProcKey(pid * 100 + i, T0 + i), rk, f"{name}-c{i}") for i in range(1, 6)
                ]
                return _lroot(name, pid, bits, nodes=tuple(nodes))

            roots = [_tall_root(f"agent{i}", 30 + i, 10.0 - i * 0.2) for i in range(1, 18)]
            await _show(pilot, app, sensor, roots, 4.0)
            column = app.query_one("#agent-column")
            for _ in range(14):
                await pilot.press("down")
            await pilot.pause(0.05)
            assert app.selected_key == roots[14].key
            assert column.scroll_offset.y > 0

    _run_live(scenario)
