"""Tests for the TUI idle state, the fixed chart scale and the tree reveal (card L9, items 1-7).

These tests are the spec. The implementer must not edit them.

Interface the tests assume (pinned by the test writer; the card leaves the names open)
--------------------------------------------------------------------------------------
Module ``locard.tui.views``:

- ``CHART_SCALE_FACTOR == 1.5``: the Over time scale top is ``CHART_SCALE_FACTOR * threshold``.
- ``story_chart(values: Sequence[float], width: int, rows: int, threshold: float)
  -> tuple[list[str], int]``: the pure Over time plot. Returns ``(chart, threshold_row)``.
  ``chart`` is ``chart_rows(values, width, rows, 1.5 * threshold, mark=threshold)`` (same
  glyphs, TOP row first, ``min(len(values), width)`` cells per row) with ONE change: a value
  strictly above the scale top (``value > 1.5 * threshold``) is clamped to the full column and
  its top-row cell is ``CLAMP_MARK`` instead of ``"█"``. ``threshold_row`` is the index (top
  first) of the row whose eighth-band holds the threshold level, i.e.
  ``rows - 1 - round(threshold / scale * (rows * 8 - 1)) // 8``; it does not depend on the
  values. (With the 1.5 factor that level is 2/3 of the height, so the row is inside the plot
  and never the top row for ``rows >= 2``.)
- ``CLAMP_MARK``: a one-cell string that is not in ``SPARK``, ``"┄"`` or a space.
- ``REVEAL_MAX_S == 0.5`` and ``REVEAL_ROW_S == 0.03``.
- ``reveal_duration(rows: int) -> float`` is ``min(REVEAL_MAX_S, REVEAL_ROW_S * rows)``.
- ``reveal_rows(total: int, elapsed_s: float) -> int``: how many tree rows (top-down prefix) are
  shown ``elapsed_s`` after a root first appeared. 0 for ``total == 0``; otherwise at least 1,
  never above ``total``, nondecreasing in ``elapsed_s``, 1 at ``elapsed_s <= 0``, fewer than
  ``total`` while ``elapsed_s < reveal_duration(total)`` (for ``total >= 2``) and exactly
  ``total`` from ``reveal_duration(total)`` on.

Module ``locard.tui.app``: the app reads time ONLY through the module-level name ``monotonic``
(``from time import monotonic``, as today). The reveal tests replace ``locard.tui.app.monotonic``
with a fake clock; nothing waits on wall time. While a reveal runs the app keeps its animation
timer, so each timer tick re-renders with the fake clock. With ``animate=False`` there is no
reveal.

Idle state (no enrolled root; widget ids unchanged: ``#evidence``, ``#events``, ``#sensor``):

- ``#evidence`` contains the headline ``Watching — no AI agent yet`` (exact text).
- A counts line in ``#evidence`` matching ``events/s\\s+\\d+``. (The card's example also lists
  ``processes`` and ``AI connections``. ``Snapshot`` carries neither, so the tests only pin
  ``events/s``; see the report.)
- Above 100 columns: the empty meter (one row of ``─`` with the threshold ``│``, no filled
  cell) and its scale row starting with ``0`` and ending with ``10.0 bits`` (the idle threshold
  is the default 10.0), and, when the event rate history exists, a 2-row event-rate sparkline in
  ``#evidence``: two consecutive rows made only of ``SPARK`` glyphs and spaces, both with at
  least one glyph. At <= 100 columns: the headline and the counts, no meter, and at most one
  row that holds sparkline glyphs.
- ``#events`` shows ``nothing sent yet`` while nothing was sent and no longer after the first
  Sent row.
- Once a root exists the headline is gone and the normal evidence view (``Evidence so far`` /
  ``Evidence``) is shown; when the last root is pruned the idle view returns.
"""

from __future__ import annotations

import re
from dataclasses import replace

import pytest

from locard.events import ProcKey
from locard.snapshot import NodeSnapshot, Snapshot
from locard.tui_frame import encode_frame
from tests.test_tui import _app_class, _view, _wait_until
from tests.test_tui_fill import _root
from tests.test_tui_interact import _moved, _replay, _run, _started, _to_the_end
from tests.test_tui_live import NS, T0, WAIT_S, sensors  # noqa: F401
from tests.test_tui_live import _run as _run_live
from tests.test_tui_scale import (
    OVER_TIME_ROWS, SPARK, STORY, WIDE, _levels, _over_time_block, _plot_width,
    _rendered_lines_fit, _threshold_row,
)

HEADLINE = "Watching — no AI agent yet"
NOTHING_SENT = "nothing sent yet"
SPARK_ONLY = re.compile(rf"^[{SPARK} ]*[{SPARK}][{SPARK} ]*$")
BRAILLE_ONLY = re.compile(r"^[\u2800-\u28ff ]*[\u2801-\u28ff][\u2800-\u28ff ]*$")
COUNTS = re.compile(r"events/s\s+\d+")
CHILD = re.compile(r"\bchild(\d+)\b")
OLD = (100, 30)


def _views():
    pytest.importorskip("textual")
    from locard.tui import views

    return views


# ================================================================ 1: the pure chart scale


def _thr_level(rows: int, threshold: float) -> int:
    scale = _views().CHART_SCALE_FACTOR * threshold
    return round(threshold / scale * (rows * 8 - 1))


def test_1_constants() -> None:
    views = _views()
    assert views.CHART_SCALE_FACTOR == 1.5
    assert views.REVEAL_MAX_S == 0.5
    assert views.REVEAL_ROW_S == 0.03
    assert len(views.CLAMP_MARK) == 1 and views.CLAMP_MARK not in SPARK + "┄ "


@pytest.mark.parametrize("rows", [2, 3, 4, 6])
def test_1_threshold_row_is_the_same_below_and_above_the_crossing(rows: int) -> None:
    views = _views()
    low = [1.0, 3.0, 5.0, 8.0, 9.0]  # all below the threshold 10
    high = [1.0, 3.0, 12.0, 18.0, 14.0]  # crosses it, stays below 1.5 x threshold
    _, row_low = views.story_chart(low, 10, rows, 10.0)
    _, row_high = views.story_chart(high, 10, rows, 10.0)
    _, row_none = views.story_chart([], 10, rows, 10.0)
    expected = rows - 1 - _thr_level(rows, 10.0) // 8
    assert row_low == row_high == row_none == expected
    if rows >= 3:
        assert 1 <= row_low < rows  # not the top row


def test_1_threshold_row_does_not_depend_on_the_threshold_value() -> None:
    views = _views()
    for threshold in (2.0, 10.0, 37.5):
        _, row = views.story_chart([0.0, threshold], 4, 4, threshold)
        assert row == 4 - 1 - _thr_level(4, threshold) // 8


def _braille_level(chart: list[str], column: int) -> int:
    """Dot height from the bottom (0 .. 4*rows - 1) of a Braille trajectory column."""
    dot_h = 4 * len(chart)
    best = -1
    for r, row in enumerate(chart):
        code = ord(row[column])
        if 0x2800 <= code <= 0x28FF:
            mask = code - 0x2800
            for cy, right_bit in enumerate((0x08, 0x10, 0x20, 0x80)):
                if mask & right_bit:
                    best = max(best, (dot_h - 1) - (4 * r + cy))
    return best


@pytest.mark.parametrize("rows", [3, 4])
def test_1_a_value_of_point_8_threshold_fills_about_8_over_15_of_the_height(rows: int) -> None:
    views = _views()
    chart, _ = views.story_chart([8.0], 5, rows, 10.0)
    dots = _braille_level(chart, 0)
    top = rows * 4 - 1
    assert abs(dots - 8 / 15 * top) <= 1.0, (dots, chart)
    assert dots < 0.6 * top  # the old scale drew this column about 8/10 high


@pytest.mark.parametrize("rows", [3, 4])
def test_1_the_threshold_value_itself_sits_at_two_thirds_of_the_height(rows: int) -> None:
    views = _views()
    chart, _ = views.story_chart([10.0], 5, rows, 10.0)
    top = rows * 4 - 1
    assert abs(_braille_level(chart, 0) - 2 / 3 * top) <= 1.0, chart


@pytest.mark.parametrize("rows", [3, 4])
def test_1_a_value_of_2_threshold_is_clamped_and_marked_in_the_top_row(rows: int) -> None:
    views = _views()
    chart, _ = views.story_chart([5.0, 20.0, 15.0, 15.1], 6, rows, 10.0)
    mark = views.CLAMP_MARK
    assert chart[0][1] == mark, chart  # peak (2 x threshold) is marked in the top row
    assert chart[0][0] != mark, chart
    assert sum(row.count(mark) for row in chart) == 1, chart  # single peak marker
    # Values at/above scale top (columns 2 and 3) are clamped to the top dot row.
    top = rows * 4 - 1
    assert _braille_level(chart, 2) == top and _braille_level(chart, 3) == top, chart


def test_1_chart_shape_follows_chart_rows() -> None:
    views = _views()
    values = [1.0, 4.0, 7.0, 10.0, 12.0, 3.0, 0.0]
    chart, _ = views.story_chart(values, 5, 3, 10.0)
    reference = list(views.braille_chart(values, 5, 3, 15.0, threshold=10.0).rows)
    assert len(chart) == 3 and all(len(row) == 5 for row in chart)
    assert chart == reference  # delegates directly to braille_chart at 1.5x scale


def test_1_is_pure_and_keeps_only_the_last_width_values() -> None:
    views = _views()
    values = [9.0, 1.0, 2.0, 3.0]
    first = views.story_chart(values, 3, 3, 10.0)
    assert views.story_chart(values, 3, 3, 10.0) == first
    assert values == [9.0, 1.0, 2.0, 3.0]
    assert all(len(row) == 3 for row in first[0])
    assert views.story_chart([1.0, 2.0, 3.0], 3, 3, 10.0) == first


# ================================================================ 2: the chart in the app


async def _over_time_threshold_row(app, size) -> int:
    text = _view(app, "#evidence")
    assert "Over time" in text, text
    block = _over_time_block(text)
    assert len(block) == OVER_TIME_ROWS[size], block
    return _threshold_row(block, _plot_width(text))


@pytest.mark.parametrize("size", [STORY, WIDE], ids=["120x32", "200x55"])
def test_2_threshold_row_is_the_same_before_and_after_the_crossing(size) -> None:
    """The crossing is at +12.9 s: +10 s is before it, the end is after it."""
    async def scenario():
        app = _replay(animate=False)
        async with app.run_test(size=size) as pilot:
            await _started(pilot, app)
            start = app.replay_clock_ns
            await pilot.press("right")
            await _moved(pilot, app, start, forward=True)
            await _wait_until(pilot, lambda: "Over time" in _view(app, "#evidence"), "chart")
            await pilot.pause(0.2)
            assert app.snapshot.roots and app.snapshot.roots[0].total_bits < 10.0
            before = await _over_time_threshold_row(app, size)
            await _to_the_end(pilot, app)
            await pilot.pause(0.2)
            assert app.snapshot.roots[0].total_bits >= 10.0
            after = await _over_time_threshold_row(app, size)
            assert before == after
            assert 1 <= after < OVER_TIME_ROWS[size]

    _run(scenario)


# ================================================================ 3: idle, replay


def _meter_rows(text: str) -> list[str]:
    return [ln for ln in text.splitlines() if "│" in ln]


def _check_idle_story(text: str) -> None:
    assert HEADLINE in text, text
    assert COUNTS.search(text), text
    meters = _meter_rows(text)
    assert len(meters) == 1, text
    assert set(meters[0]) <= set("─│"), meters[0]  # an empty meter: no filled cell
    lines = text.splitlines()
    scale = lines[lines.index(meters[0]) + 1]
    assert re.match(r"^0\s", scale) and scale.rstrip().endswith("10.0 bits"), scale


@pytest.mark.parametrize("size", [STORY, WIDE], ids=["120x32", "200x55"])
def test_3_replay_before_the_first_enrollment_shows_the_idle_view(size) -> None:
    async def scenario():
        app = _replay(animate=False)
        async with app.run_test(size=size) as pilot:
            await _started(pilot, app)
            await pilot.pause(0.3)
            assert app.snapshot.roots == ()  # enrollment is at +2.5 s; the clock is frozen at 0
            _check_idle_story(_view(app, "#evidence"))
            assert NOTHING_SENT in _view(app, "#events")
            assert "Evidence so far" not in _view(app, "#evidence")
            assert _plot_width_ok(app)
            _rendered_lines_fit(app)

    _run(scenario)


def _plot_width_ok(app) -> bool:
    meter = _meter_rows(_view(app, "#evidence"))[0]
    return len(meter) <= app.query_one("#evidence").size.width


def test_3_replay_at_100_columns_shows_the_headline_and_the_counts() -> None:
    async def scenario():
        app = _replay(animate=False)
        async with app.run_test(size=OLD) as pilot:
            await _started(pilot, app)
            await pilot.pause(0.3)
            text = _view(app, "#evidence")
            assert HEADLINE in text and COUNTS.search(text), text
            assert NOTHING_SENT in _view(app, "#events")
            _rendered_lines_fit(app)

    _run(scenario)


def test_3_the_idle_view_goes_when_the_root_is_enrolled_and_sent_gets_its_rows() -> None:
    async def scenario():
        app = _replay(speed=None, animate=False)
        async with app.run_test(size=STORY) as pilot:
            await _wait_until(pilot, lambda: app.finished, "replay to finish")
            await pilot.pause(0.5)
            text = _view(app, "#evidence")
            assert HEADLINE not in text and "Evidence so far" in text, text
            assert NOTHING_SENT not in _view(app, "#events")

    _run(scenario)


# ================================================================ 4 and 5: idle, live


def _frame(roots, at_s: float, events: int = 100) -> bytes:
    snap = Snapshot(roots=tuple(roots), events=events, enrolled_roots=len(roots), live_roots=len(roots))
    return encode_frame(T0 + int(at_s * NS), snap, [])


async def _show(pilot, app, sensor, roots, at_s: float, events: int = 100) -> None:
    sensor.send(_frame(roots, at_s, events))
    await _wait_until(pilot, lambda: app.snapshot_ns == T0 + int(at_s * NS), "frame", WAIT_S)
    await pilot.pause(0.15)


def _live(path, **kwargs):
    return _app_class()(attach=path, **kwargs)


@pytest.mark.parametrize("size", [STORY, WIDE, OLD], ids=["120x32", "200x55", "100x30"])
def test_4_live_idle_then_a_root_then_idle_again(sensors, size) -> None:  # noqa: F811
    sensor = sensors.start()

    async def scenario():
        app = _live(sensors.path, animate=False)
        async with app.run_test(size=size) as pilot:
            await _show(pilot, app, sensor, [], 0.0)
            text = _view(app, "#evidence")
            assert HEADLINE in text and COUNTS.search(text), text
            assert NOTHING_SENT in _view(app, "#events")
            if size != OLD:
                _check_idle_story(text)
            _rendered_lines_fit(app)

            await _show(pilot, app, sensor, [_root(4.0)], 1.0)
            text = _view(app, "#evidence")
            assert HEADLINE not in text and text.startswith("Evidence"), text
            assert "of 10.0 bits" in text, text

            await _show(pilot, app, sensor, [], 2.0)
            text = _view(app, "#evidence")
            assert HEADLINE in text and COUNTS.search(text), text
            assert "of 10.0 bits" not in text, text
            _rendered_lines_fit(app)

    _run_live(scenario)


async def _idle_with_rates(pilot, app, sensor) -> None:
    for second, events in enumerate([0, 100, 300, 600, 1000, 1500, 1600, 1600, 1700]):
        await _show(pilot, app, sensor, [], float(second), events)


def _spark_rows(text: str) -> list[int]:
    return [i for i, ln in enumerate(text.splitlines()) if any(ch in SPARK for ch in ln)]


@pytest.mark.parametrize("size", [STORY, WIDE], ids=["120x32", "200x55"])
def test_5_above_100_columns_the_idle_event_rate_sparkline_has_two_rows(sensors, size) -> None:  # noqa: F811
    sensor = sensors.start()

    async def scenario():
        app = _live(sensors.path, animate=False)
        async with app.run_test(size=size) as pilot:
            await _idle_with_rates(pilot, app, sensor)
            text = _view(app, "#evidence")
            lines = text.splitlines()
            rows = [i for i, ln in enumerate(lines) if BRAILLE_ONLY.match(ln)]
            assert len(rows) == 2 and rows[1] == rows[0] + 1, (rows, text)
            _rendered_lines_fit(app)

    _run_live(scenario)


def test_5_at_100_columns_the_idle_text_has_at_most_one_sparkline_row(sensors) -> None:  # noqa: F811
    sensor = sensors.start()

    async def scenario():
        app = _live(sensors.path, animate=False)
        async with app.run_test(size=OLD) as pilot:
            await _idle_with_rates(pilot, app, sensor)
            text = _view(app, "#evidence")
            assert HEADLINE in text and COUNTS.search(text), text
            assert len(_spark_rows(text)) <= 1, text
            assert not _meter_rows(text), text
            _rendered_lines_fit(app)

    _run_live(scenario)


# ================================================================ 6: tree reveal

CHILDREN = 14
CLOCK_START = 5_000.0


@pytest.fixture
def clock(monkeypatch):
    """A fake ``monotonic`` for the app; tests move it by hand."""
    pytest.importorskip("textual")
    import locard.tui.app as app_module

    now = [CLOCK_START]
    monkeypatch.setattr(app_module, "monotonic", lambda: now[0])
    return now


def _children(app) -> list[int]:
    return [int(m) for m in CHILD.findall(_view(app, "#agents"))]


def _tree_root(count: int):
    """A root with ``count`` direct children ``child1`` ... ``childN`` (shown in that order)."""
    root = _root(4.0, nodes=1)
    nodes = [NodeSnapshot(root.key, None, "claude")]
    for i in range(1, count + 1):
        nodes.append(NodeSnapshot(ProcKey(20_000 + i, root.key.start_ns + i * 1_000_000), root.key, f"child{i}"))
    return replace(root, nodes=tuple(nodes))


def test_6_reveal_rows_is_a_monotone_top_down_prefix() -> None:
    views = _views()
    assert views.reveal_rows(0, 0.3) == 0
    assert views.reveal_rows(1, 0.0) == 1
    for total in (2, 5, 14, 40):
        duration = views.reveal_duration(total)
        assert views.reveal_rows(total, 0.0) == 1
        assert views.reveal_rows(total, -1.0) == 1
        assert views.reveal_rows(total, duration) == total
        assert views.reveal_rows(total, duration * 10) == total
        assert views.reveal_rows(total, duration * 0.99) < total
        counts = [views.reveal_rows(total, duration * step / 50) for step in range(0, 60)]
        assert counts == sorted(counts) and max(counts) == total
        assert all(1 <= count <= total for count in counts)


def test_6_reveal_duration_is_the_capped_per_row_time() -> None:
    views = _views()
    assert views.reveal_duration(0) == 0
    assert views.reveal_duration(10) == pytest.approx(0.3)
    assert views.reveal_duration(16) == pytest.approx(0.48)
    assert views.reveal_duration(17) == 0.5
    assert views.reveal_duration(500) == 0.5


def test_6_with_animation_the_tree_appears_top_down_over_the_reveal_time(sensors, clock) -> None:  # noqa: F811
    sensor = sensors.start()
    size = (120, 45)

    async def scenario():
        app = _live(sensors.path, animate=True)
        async with app.run_test(size=size) as pilot:
            await _show(pilot, app, sensor, [], 0.0)  # idle first: the root is a new appearance
            sensor.send(_frame([_tree_root(CHILDREN)], 1.0))
            await _wait_until(pilot, lambda: "claude" in _view(app, "#agents"), "root row", WAIT_S)
            first = _children(app)
            assert len(first) < CHILDREN, first  # right after the root appeared: not all rows
            assert first == list(range(1, len(first) + 1))  # top-down prefix

            clock[0] += 0.2  # inside the reveal (about 0.45 s for these rows)
            await _wait_until(pilot, lambda: len(_children(app)) > len(first), "more rows", WAIT_S)
            middle = _children(app)
            assert len(first) < len(middle) < CHILDREN, (first, middle)
            assert middle == list(range(1, len(middle) + 1))
            assert middle[: len(first)] == first

            clock[0] += 5.0  # long past the pinned reveal time
            await _wait_until(pilot, lambda: len(_children(app)) == CHILDREN, "all rows", WAIT_S)
            assert _children(app) == list(range(1, CHILDREN + 1))

    _run_live(scenario)


def test_6_a_child_added_after_the_reveal_appears_in_the_next_frame(sensors, clock) -> None:  # noqa: F811
    sensor = sensors.start()

    async def scenario():
        app = _live(sensors.path, animate=True)
        async with app.run_test(size=(120, 45)) as pilot:
            await _show(pilot, app, sensor, [], 0.0)
            sensor.send(_frame([_tree_root(CHILDREN)], 1.0))
            await _wait_until(pilot, lambda: "claude" in _view(app, "#agents"), "root row", WAIT_S)
            clock[0] += 5.0
            await _wait_until(pilot, lambda: len(_children(app)) == CHILDREN, "all rows", WAIT_S)

            sensor.send(_frame([_tree_root(CHILDREN + 1)], 2.0))  # the clock does not move
            await _wait_until(pilot, lambda: app.snapshot_ns == T0 + 2 * NS, "frame", WAIT_S)
            await _wait_until(
                pilot, lambda: len(_children(app)) == CHILDREN + 1, "the new child at once", WAIT_S,
            )
            assert _children(app) == list(range(1, CHILDREN + 2))

    _run_live(scenario)


def test_6_with_no_anim_every_row_is_in_the_first_frame_that_shows_the_root(sensors, clock) -> None:  # noqa: F811
    sensor = sensors.start()

    async def scenario():
        app = _live(sensors.path, animate=False)
        async with app.run_test(size=(120, 45)) as pilot:
            await _show(pilot, app, sensor, [], 0.0)
            sensor.send(_frame([_tree_root(CHILDREN)], 1.0))
            await _wait_until(pilot, lambda: "claude" in _view(app, "#agents"), "root row", WAIT_S)
            assert _children(app) == list(range(1, CHILDREN + 1))
            assert app._animation_timer is None

    _run_live(scenario)


# ================================================================ 8: L7 follow-ups + v2 idle counts


def test_8_idle_counts_line_shows_events_and_roots_from_snapshot(sensors) -> None:  # noqa: F811
    sensor = sensors.start()

    async def scenario():
        app = _live(sensors.path, animate=False)
        async with app.run_test(size=STORY) as pilot:
            await _show(pilot, app, sensor, [], 0.0, events=250)
            text = _view(app, "#evidence")
            assert re.search(r"events/s\s+\d+", text), text
            assert re.search(r"\bevents\s+250\b", text), text
            assert re.search(r"\broots\s+0\b", text), text

    _run_live(scenario)


def test_8_feed_has_a_blank_row_above_its_header(sensors) -> None:  # noqa: F811
    from locard.snapshot import ActivityItem
    from tests.test_tui_interact import _lroot, _shown

    sensor = sensors.start()
    item = ActivityItem(T0 + NS, "exec", ProcKey(1, T0), "git", "git status", None)

    async def scenario():
        app = _live(sensors.path, animate=False)
        async with app.run_test(size=STORY) as pilot:
            await _show(pilot, app, sensor, [_lroot("claude", 1, 5.0, activity=[item])], 0.0)
            await _wait_until(pilot, lambda: _shown(app, "#feed"), "feed", WAIT_S)
            evidence, feed = app.query_one("#evidence"), app.query_one("#feed")
            assert feed.region.y >= evidence.region.y + evidence.size.height + 1

    _run_live(scenario)


def test_8_port_zero_connect_is_skipped_in_activity_feed() -> None:
    from locard.pipeline import Pipeline
    from tests.factories import connect, dns_answer, exec_

    pipe = Pipeline(agent_id="test", policy_version="1")
    proc = (500, T0)
    pipe.feed(exec_(T0, proc, "/usr/bin/claude", ["claude"]))
    pipe.feed(dns_answer(T0 + 1, proc, "api.anthropic.com", "1.2.3.4"))
    pipe.feed(connect(T0 + 2, proc, "1.2.3.4", 443))
    pipe.feed(connect(T0 + 3, proc, "5.6.7.8", 0))
    pipe.feed(connect(T0 + 4, proc, "5.6.7.8", 80))
    snap = pipe.snapshot(T0 + 5)
    assert len(snap.roots) == 1
    connects = [item.text for item in snap.roots[0].activity if item.kind == "connect"]
    assert "5.6.7.8:0" not in connects
    assert "5.6.7.8:80" in connects


def test_8_feed_row_aligns_kind_column() -> None:
    from locard.snapshot import ActivityItem

    views = _views()
    key = ProcKey(1, T0)
    rows = [
        views.feed_row(ActivityItem(T0 + NS, kind, key, "p", "MARKER", None), T0, 80).plain
        for kind in ("exec", "open", "connect")
    ]
    starts = [row.index("MARKER") for row in rows]
    assert len(set(starts)) == 1, rows
