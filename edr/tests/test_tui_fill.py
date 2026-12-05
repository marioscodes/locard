"""Tests for filling the TUI (card L4, items 1-10): tree, evidence over time, origin, sensor.

These tests are the spec. The implementer must not edit them.

Interface the tests assume (pinned by the test writer; the card leaves the names open)
--------------------------------------------------------------------------------------
Existing ids kept: ``#agent-column``, ``#agents``, ``#evidence-column``, ``#evidence``,
``#sent-title``, ``#events``, ``#status``. New id, and the only one the tests need:

- ``#sensor``  the Sensor panel (title ``Sensor`` plus its rows, as text in this one widget),
               to the right of the Sent log. Rows, one per line, matched by regex on the
               rendered text: ``events/s  <int>`` (+ sparkline), ``roots  <E> enrolled  <L> live``,
               live only ``frames  <F>/s  <D> dropped``, replay only ``replay  ×<speed:g>``
               (a replay shows no ``frames`` row; a live sensor shows no ``replay`` row).

Everything else is found by text on the whole screen (``_screen_text``) or in ``#evidence`` /
``#agents``:

- Summary line (anywhere in the agents column): ``<N> processes, <D> levels``. N counts the
  nodes of the selected root's snapshot tree (root included); ``50+ processes`` once the tree
  has ``MAX_SNAPSHOT_NODES`` (50) nodes. D counts levels with the root as level 1 (a root
  alone is 1 level, root plus children is 2). The test never builds one-node trees.
- Evidence-over-time row, inside ``#evidence``: a line that starts with ``Evidence`` and then
  whitespace and sparkline cells (``▁▂▃▄▅▆▇█``), i.e. ``^Evidence\\s+[▁-█]+``. That is distinct
  from the header line (``Evidence   25.2 of 10.0 bits``), whose first word is followed by
  digits. The same line carries ``┄ <threshold:.1f>`` and, once crossed, ``crossed at +X.X s``.
  Its sparkline starts in the same column as the ``Loop`` row's sparkline (label alignment).
- ``Loop`` row (label renamed from ``Loop CUSUM``): ``^Loop\\s+`` then sparkline cells or
  ``no turns yet``.
- Origin rows, anywhere on screen: ``Launched  a → b → c`` and
  ``Vendor  <ai_tool or unknown>  started 13.8 s ago`` / ``started 2 m 5 s ago``. Age is
  (snapshot time - root key start_ns) / 1e9: under 60 s one decimal, else ``M m S s`` with
  whole seconds (125 s -> ``2 m 5 s``).
- Evidence time ``+X s``: seconds since the first snapshot/frame of the session (replay: the
  recording's first event, as the Sent clock; live: the first frame's ``ts_ns``).

Injecting synthetic snapshots, no new private hooks:

- live: the fake sensor of test_tui_live.py sends encoded frames (items 2, 4, 5, 7, 9, 3b/3c).
- replay (item 6): the module attributes ``locard.tui.app.replay`` (recording loader) and
  ``locard.replaying.replay_pipeline`` / ``locard.replaying.iter_replay`` are monkeypatched.
  The fake ``iter_replay`` yields ``(ts_ns, None, [])`` ticks every 0.25 s for 10 s of replay
  time and the fake pipeline's ``snapshot(now_ns)`` returns a synthetic Snapshot, so the app
  takes one snapshot per tick through its normal ``_take_snapshot`` path.
- New constructor arguments or parameters are not assumed. Existing calls such as
  ``evidence_text(widget, root, history, first_ns, shown_bits=..., newest_progress=...)`` (P9
  tests) must keep working, so any new parameter of the views needs a default.
"""

from __future__ import annotations

import asyncio
import re
from pathlib import Path
from types import SimpleNamespace

import pytest
from rich.cells import cell_len

from locard.detectors.agent_loop import LoopState
from locard.events import ProcKey
from locard.report import Evidence
from locard.snapshot import MAX_SNAPSHOT_NODES, NodeSnapshot, RootSnapshot, Snapshot
from locard.tui_frame import encode_frame
from tests.test_tui import GIF_SAMPLE, _app_class, _screen_text, _view, _wait_until, _widget_text
from tests.test_tui_live import NS, SCENARIO_TIMEOUT_S, T0, WAIT_S, Sensors, sensors  # noqa: F401
from tests.test_tui_live import _run  # asyncio.wait_for(scenario, SCENARIO_TIMEOUT_S)

SPARK = "▁▂▃▄▅▆▇█"
SPARK_ROW = re.compile(rf"^Evidence\s+([{SPARK}]+)", re.MULTILINE)
LOOP_ROW = re.compile(rf"^Loop\s+([{SPARK}]+)", re.MULTILINE)
SUMMARY = re.compile(r"(\d+\+?) processes, (\d+) levels")


# ---------------------------------------------------------------- synthetic snapshots


def _tree(root_key: ProcKey, count: int) -> tuple[NodeSnapshot, ...]:
    """A root plus ``count - 1`` descendants; node i hangs under node (i - 1) // 3."""
    nodes = [NodeSnapshot(root_key, None, "claude")]
    keys = [root_key]
    for i in range(1, count):
        key = ProcKey(20_000 + i, root_key.start_ns + i * 1_000_000)
        keys.append(key)
        nodes.append(NodeSnapshot(key, keys[(i - 1) // 3], f"child{i}"))
    return tuple(nodes)


def _levels(nodes: tuple[NodeSnapshot, ...]) -> int:
    parent = {node.key: node.parent for node in nodes}

    def depth(key: ProcKey) -> int:
        up = parent[key]
        # The root's launcher is outside the snapshot: the root is level 1.
        return 1 if up is None or up not in parent else 1 + depth(up)

    return max(depth(node.key) for node in nodes)


def _root(
    total: float = 2.0,
    *,
    nodes: int = 5,
    chain: tuple[str, ...] = ("claude",),
    ai_tool: str | None = "Claude Code",
    started_before_s: float = 5.0,
    loop_s: float = 1.0,
) -> RootSnapshot:
    key = ProcKey(12616, T0 - int(started_before_s * NS))
    return RootSnapshot(
        key=key,
        identity="claude",
        chain=chain,
        ai_tool=ai_tool,
        total_bits=total,
        threshold_bits=10.0,
        evidence=(Evidence("taint", total, "customer export"),) if total else (),
        loop=LoopState(s=loop_s, h=4.0, window_count=3, last_alarm_s=None, last_alarm_ns=None),
        nodes=_tree(key, nodes),
    )


def _frame(
    root: RootSnapshot,
    at_s: float = 0.0,
    *,
    events: int = 100,
    enrolled: int = 1,
    live: int = 1,
    dropped_payloads: int = 0,
) -> bytes:
    snap = Snapshot(roots=(root,), events=events, enrolled_roots=enrolled, live_roots=live)
    return encode_frame(
        T0 + int(at_s * NS), snap, [], dropped_roots=0, dropped_payloads=dropped_payloads
    )


def _live_app(path: Path):
    pytest.importorskip("textual")
    from locard.tui.app import LocardApp

    return LocardApp(attach=path)


def _spark_len(text: str, pattern: re.Pattern[str]) -> int:
    match = pattern.search(text)
    return len(match.group(1)) if match else 0


# ---------------------------------------------------------------- 1: tree fills the column


def test_1_tree_shows_every_row_that_fits_then_more_and_the_summary() -> None:
    """Card item 1: real sample at the end, 100x30."""
    App = _app_class()
    SIZE = (100, 30)

    async def scenario():
        app = App(GIF_SAMPLE, speed=None)
        async with app.run_test(size=SIZE) as pilot:
            await _wait_until(pilot, lambda: app.finished, "replay to finish")
            await pilot.pause(0.5)
            snapshot = app.snapshot
            assert snapshot is not None
            root = next(r for r in snapshot.roots if r.key == app.selected_key)
            children = len(root.nodes) - 1
            assert children > 6, "the sample's tree must be bigger than the old 6-row preview"

            agents = _view(app, "#agents")
            rows = [line for line in agents.splitlines() if "├" in line or "└" in line]
            hidden = children - len(rows)
            assert hidden > 0
            assert len(rows) > 6
            more = re.findall(r"\+(\d+) more", agents)
            assert more == [str(hidden)], (more, hidden)

            # The tree uses the column: root line, rows, "+N more" and the summary line
            # together fill the column's height (give or take a spacer line).
            height = pilot.app.query_one("#agent-column").size.height
            assert height - 5 <= len(rows) <= height - 3, (len(rows), height)

            found = SUMMARY.search(_screen_text(app))
            assert found is not None, "no 'N processes, D levels' line"
            assert found.group(1) == str(len(root.nodes))
            assert found.group(2) == str(_levels(root.nodes))

    _run(scenario)


# ---------------------------------------------------------------- 2: node cap


@pytest.mark.parametrize(
    ("count", "expected"),
    [(MAX_SNAPSHOT_NODES - 1, "49"), (MAX_SNAPSHOT_NODES, "50+")],
    ids=["49-nodes", "50-nodes-capped"],
)
def test_2_summary_says_50_plus_when_the_snapshot_hit_the_node_cap(
    sensors, count: int, expected: str  # noqa: F811
) -> None:
    """Card item 2: a synthetic live frame with 49 and with 50 nodes."""
    sensor = sensors.start()
    root = _root(2.0, nodes=count)

    async def scenario():
        app = _live_app(sensors.path)
        async with app.run_test(size=(100, 30)) as pilot:
            sensor.send(_frame(root))
            await _wait_until(
                pilot, lambda: SUMMARY.search(_screen_text(app)) is not None, "summary", WAIT_S
            )
            found = SUMMARY.search(_screen_text(app))
            assert found.group(1) == expected, found.group(0)
            assert found.group(2) == str(_levels(root.nodes))

    _run(scenario)


# ---------------------------------------------------------------- 3: evidence over time


def test_3_replay_sparkline_and_crossed_at_match_the_first_snapshot_above_threshold() -> None:
    """Card item 3: the sample at the end, ``crossed at +X s`` computed independently."""
    from locard.reader import replay
    from locard.replaying import TICK_INTERVAL_NS, iter_replay, replay_pipeline
    from locard.tui.app import TRACE_POINTS

    App = _app_class()

    async def scenario():
        app = App(GIF_SAMPLE, speed=None)
        async with app.run_test(size=(100, 30)) as pilot:
            await _wait_until(pilot, lambda: app.finished, "replay to finish")
            await pilot.pause(0.5)
            selected = app.selected_key
            assert selected is not None

            events = replay(GIF_SAMPLE)
            pipeline = replay_pipeline()
            first_ns = events[0].ts_ns
            crossing_ns = None
            for ts_ns, _event, _payloads in iter_replay(events, pipeline):
                root = next((r for r in pipeline.snapshot(ts_ns).roots if r.key == selected), None)
                if root is not None and root.total_bits >= root.threshold_bits:
                    crossing_ns = ts_ns
                    break
            assert crossing_ns is not None, "the sample must cross its threshold"
            earliest = (crossing_ns - first_ns) / NS
            # The app snapshots at least every recording tick, so it can be late by one tick.
            latest = earliest + TICK_INTERVAL_NS / NS

            text = _view(app, "#evidence")
            row = SPARK_ROW.search(text)
            assert row is not None, text
            assert 1 <= len(row.group(1)) <= TRACE_POINTS
            line = text.splitlines()[text[: row.start()].count("\n")]
            assert "┄ 10.0" in line
            shown = re.search(r"crossed at \+(\d+\.\d) s", line)
            assert shown is not None, line
            assert earliest - 0.05 <= float(shown.group(1)) <= latest + 0.05, (
                shown.group(1), earliest, latest,
            )

    _run(scenario)


def test_3b_live_crossed_time_is_kept_after_the_total_falls_back(sensors) -> None:  # noqa: F811
    """Card item 3 ('kept afterwards'): totals 2, 6, 12, 4 at +0, +1, +2, +3 s -> crossed at +2.0 s."""
    sensor = sensors.start()

    async def scenario():
        app = _live_app(sensors.path)
        async with app.run_test(size=(100, 30)) as pilot:
            for at_s, total in ((0, 2.0), (1, 6.0), (2, 12.0), (3, 4.0)):
                sensor.send(_frame(_root(total), at_s))
            await _wait_until(
                pilot, lambda: "4.0 of 10.0" in _view(app, "#evidence"), "last frame", WAIT_S
            )
            await pilot.pause(0.3)
            text = _view(app, "#evidence")
            row = SPARK_ROW.search(text)
            assert row is not None, text
            assert len(row.group(1)) == 4  # one point per frame
            line = text.splitlines()[text[: row.start()].count("\n")]
            assert "┄ 10.0" in line
            assert "crossed at +2.0 s" in line

    _run(scenario)


def test_3c_live_sparklines_share_width_point_count_and_alignment_and_label_is_loop(
    sensors,  # noqa: F811
) -> None:
    """Card items 2-3 and 8: 40 frames; both rows hold TRACE_POINTS cells, same start column."""
    from locard.tui.app import TRACE_POINTS

    sensor = sensors.start()

    async def scenario():
        app = _live_app(sensors.path)
        async with app.run_test(size=(100, 30)) as pilot:
            for k in range(40):
                sensor.send(_frame(_root(2.0, loop_s=1.0 + (k % 3)), k * 0.1))
            await _wait_until(
                pilot,
                lambda: _spark_len(_view(app, "#evidence"), SPARK_ROW) == TRACE_POINTS
                and _spark_len(_view(app, "#evidence"), LOOP_ROW) == TRACE_POINTS,
                "both sparklines full",
                WAIT_S,
            )
            await pilot.pause(0.3)
            text = _view(app, "#evidence")
            evidence_row, loop_row = SPARK_ROW.search(text), LOOP_ROW.search(text)
            assert len(evidence_row.group(1)) == len(loop_row.group(1)) == TRACE_POINTS
            assert evidence_row.start(1) - evidence_row.start() == loop_row.start(1) - loop_row.start()
            assert "Loop CUSUM" not in text

    _run(scenario)


# ---------------------------------------------------------------- 4: not crossed


def test_4_below_threshold_shows_sparkline_and_threshold_but_no_crossed(sensors) -> None:  # noqa: F811
    """Card item 4."""
    sensor = sensors.start()

    async def scenario():
        app = _live_app(sensors.path)
        async with app.run_test(size=(100, 30)) as pilot:
            for at_s, total in ((0, 1.0), (1, 2.5), (2, 4.0)):
                sensor.send(_frame(_root(total), at_s))
            await _wait_until(
                pilot, lambda: "4.0 of 10.0" in _view(app, "#evidence"), "last frame", WAIT_S
            )
            await pilot.pause(0.3)
            text = _view(app, "#evidence")
            row = SPARK_ROW.search(text)
            assert row is not None, text
            assert len(row.group(1)) == 3
            line = text.splitlines()[text[: row.start()].count("\n")]
            assert "┄ 10.0" in line
            assert "crossed" not in _screen_text(app)

    _run(scenario)


# ---------------------------------------------------------------- 5: origin


@pytest.mark.parametrize(
    ("age_s", "age_text", "ai_tool", "vendor"),
    [
        (13.8, "13.8 s", "Claude Code", "Claude Code"),
        (125.0, "2 m 5 s", "Claude Code", "Claude Code"),
        (13.8, "13.8 s", None, "unknown"),
    ],
    ids=["13.8-s", "125-s-is-2-m-5-s", "no-ai-tool-is-unknown"],
)
def test_5_origin_rows(sensors, age_s, age_text, ai_tool, vendor) -> None:  # noqa: F811
    """Card item 5: chain joined by ' → ', vendor or unknown, age from snapshot time - start_ns."""
    sensor = sensors.start()
    root = _root(
        2.0, chain=("bash", "node", "claude"), ai_tool=ai_tool, started_before_s=age_s
    )

    async def scenario():
        app = _live_app(sensors.path)
        async with app.run_test(size=(100, 30)) as pilot:
            sensor.send(_frame(root, 0.0))
            await _wait_until(
                pilot, lambda: "Launched" in _screen_text(app), "origin rows", WAIT_S
            )
            await pilot.pause(0.3)
            text = _screen_text(app)
            assert re.search(r"Launched\s+bash → node → claude", text), text
            expected = rf"Vendor\s+{re.escape(vendor)}\s+started {re.escape(age_text)} ago"
            assert re.search(expected, text), text

    _run(scenario)


# ---------------------------------------------------------------- 6: sensor panel, replay


def test_6_replay_sensor_panel_events_per_second_roots_and_speed(monkeypatch) -> None:
    """Card item 6: synthetic snapshots through patched replay seams (see module docstring).

    The fake recording lasts 10 s; events grow 50/s for 5 s then 200/s, so the last second of
    replay time holds 200 events, while the whole-run average (the status line) is 125/s.
    """
    pytest.importorskip("textual")
    import locard.replaying as replaying
    import locard.tui.app as tui_app

    def events_at(quarter: int) -> int:  # quarter-seconds of replay time
        return 25 * quarter // 2 if quarter <= 20 else 250 + 50 * (quarter - 20)

    root = _root(5.0)

    class FakePipeline:
        def snapshot(self, now_ns: int) -> Snapshot:
            quarter = (now_ns - T0) // (NS // 4)
            return Snapshot(roots=(root,), events=events_at(quarter), enrolled_roots=3, live_roots=2)

    def fake_iter(recording, pipeline):
        for quarter in range(41):
            yield T0 + quarter * (NS // 4), None, []

    monkeypatch.setattr(tui_app, "replay", lambda path: [SimpleNamespace(ts_ns=T0)])
    monkeypatch.setattr(replaying, "replay_pipeline", lambda *a, **k: FakePipeline())
    monkeypatch.setattr(replaying, "iter_replay", fake_iter)
    assert events_at(40) - events_at(36) == 200

    async def scenario():
        app = tui_app.LocardApp(Path("fake.ndjson"), speed=1000.0)
        async with app.run_test(size=(100, 30)) as pilot:
            await _wait_until(pilot, lambda: app.finished, "fake replay to finish")
            await pilot.pause(0.5)
            assert app.snapshot is not None and app.snapshot.events == events_at(40)
            sensor = _view(app, "#sensor")
            assert "Sensor" in _screen_text(app)
            assert re.search(r"events/s\s+200\b", sensor), sensor
            assert re.search(r"roots\s+3 enrolled\s+2 live", sensor), sensor
            assert re.search(r"replay\s+×1000\b", sensor), sensor
            assert "frames" not in sensor and "dropped" not in sensor

    _run(scenario)


# ---------------------------------------------------------------- 7: sensor panel, live


def test_7_live_sensor_panel_frame_rate_drop_total_and_counters(sensors) -> None:  # noqa: F811
    """Card item 7 (and item 4's live events/s): frames every 0.1 s, 10 events per frame."""
    sensor = sensors.start()
    root = _root(2.0)

    async def scenario():
        app = _live_app(sensors.path)
        async with app.run_test(size=(100, 30)) as pilot:
            loop = asyncio.get_running_loop()
            start = loop.time()
            k = 0
            while loop.time() - start < 3.0:
                drops = {4: 2, 9: 3}.get(k, 0)  # total 5 since attach
                sensor.send(
                    _frame(root, k * 0.1, events=10 * k, enrolled=3, live=2, dropped_payloads=drops)
                )
                k += 1
                await pilot.pause(0.1)
            text = _view(app, "#sensor")
            rate = re.search(r"frames\s+(\d+)/s\s+5 dropped", text)
            assert rate is not None, text
            assert 7 <= int(rate.group(1)) <= 13, text
            assert re.search(r"roots\s+3 enrolled\s+2 live", text), text
            events = re.search(r"events/s\s+(\d+)", text)
            assert events is not None and 80 <= int(events.group(1)) <= 120, text
            assert "replay" not in text

    _run(scenario)


# ---------------------------------------------------------------- 8: Loop label


def test_8_loop_row_is_labelled_loop_not_loop_cusum_in_replay() -> None:
    """Card item 8 (live and view-level checks: test_3c and the edited P9 tests)."""
    App = _app_class()

    async def scenario():
        app = App(GIF_SAMPLE, speed=None)
        async with app.run_test(size=(100, 30)) as pilot:
            await _wait_until(pilot, lambda: app.finished, "replay to finish")
            await pilot.pause(0.5)
            text = _view(app, "#evidence")
            assert "CUSUM" not in _screen_text(app)
            assert re.search(rf"^Loop\s+(?:[{SPARK}]+|no turns yet)", text, re.MULTILINE), text

    _run(scenario)


# ---------------------------------------------------------------- 9: 80x24


@pytest.mark.parametrize("mode", ["replay", "live"])
def test_9_layout_at_80x24_has_no_overlap_overflow_and_keeps_key_texts(mode, sensors) -> None:  # noqa: F811
    """Card item 9: nothing exceeds 80x24, panels do not overlap, key texts are present."""
    size = (80, 24)

    async def check(app, status_word: str) -> None:
        text = _screen_text(app)
        screen_lines = _widget_text(app.screen).splitlines()
        assert len(screen_lines) <= size[1]
        assert all(cell_len(line) <= size[0] for line in screen_lines)
        for needle in ("Evidence", "Sent", "Sensor", status_word, "q quit"):
            assert needle in text, f"{needle!r} missing at 80x24"
        sensor = _view(app, "#sensor")
        assert re.search(r"events/s", sensor) and re.search(r"roots", sensor), sensor
        from textual.geometry import Region

        screen = Region(0, 0, *size)
        ids = ["#agent-column", "#evidence-column", "#sent-title", "#events", "#sensor", "#status"]
        regions = {i: app.query_one(i).region for i in ids}
        for name, region in regions.items():
            assert region.width > 0 and region.height > 0, name
            assert screen.contains_region(region), (name, region)
        names = list(regions)
        for n, first in enumerate(names):
            for second in names[n + 1 :]:
                assert not regions[first].overlaps(regions[second]), (first, second)
        rendered = _view(app, "#sensor").splitlines() + _view(app, "#status").splitlines()
        for line in rendered:
            assert cell_len(line) <= size[0], line

    async def replay_scenario():
        app = _app_class()(GIF_SAMPLE, speed=None)
        async with app.run_test(size=size) as pilot:
            await _wait_until(pilot, lambda: app.finished, "replay to finish")
            await pilot.pause(0.5)
            await check(app, "replay finished")

    async def live_scenario():
        sensor = sensors.start()
        root = _root(25.0, nodes=50, chain=("sudo", "timeout", "bash:run-task", "timeout", "claude"))
        app = _live_app(sensors.path)
        async with app.run_test(size=size) as pilot:
            sensor.send(_frame(root, 0.0, events=10, enrolled=3, live=2, dropped_payloads=7))
            sensor.send(_frame(root, 1.0, events=500, enrolled=3, live=2))
            await _wait_until(pilot, lambda: "50+" in _screen_text(app), "frame shown", WAIT_S)
            await pilot.pause(0.5)
            await check(app, "live")

    _run(replay_scenario if mode == "replay" else live_scenario)
