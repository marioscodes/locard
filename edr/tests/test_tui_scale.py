"""Tests for the TUI on large terminals (card L6b, items 1-10).

These tests are the spec. The implementer must not edit them.

Interface the tests assume (pinned by the test writer; the card leaves the names open)
--------------------------------------------------------------------------------------
Module ``locard.tui.views`` gets these named constants (the breakpoints of the card):

- ``METER_WIDTH == 44`` (exists: the minimum meter width), ``METER_MAX_WIDTH == 120``,
  ``TRACE_MAX_POINTS == 120`` (history kept per chart; ``locard.tui.app.TRACE_POINTS == 32`` stays
  the minimum point count).
- ``CHART_TWO_ROW_PANE == 16`` and ``CHART_FOUR_ROW_PANE == 24`` (pane heights at which charts
  grow to 2 and to 4 rows).
- ``TREE_WIDTH_MIN == 26``, ``TREE_WIDTH_MAX == 40``, ``SENSOR_WIDTH_MIN == 35``,
  ``SENSOR_WIDTH_MAX == 60``; ``WIDE_FROM_COLUMNS == 120`` (at or below it the narrow widths
  hold) and ``WIDE_FULL_COLUMNS == 180`` (at or above it the maximum widths hold); in between
  the widths grow monotonically.
- ``SENT_TABLE_MIN_WIDTH == 100`` (Sent widget width from which the table is used).

Pure helpers (no Textual objects, except the two that take a mounted ``Palette`` for colours):

- ``chart_height(pane_rows: int) -> int``: 1 below ``CHART_TWO_ROW_PANE``, 2 from it, 4 from
  ``CHART_FOUR_ROW_PANE``.
- ``chart_rows(values, width, rows, scale, mark=None) -> list[str]``: a bar chart of the LAST
  ``width`` values, ``rows`` strings, TOP row first, each ``min(len(values), width)`` cells long,
  left aligned (like today's sparkline). Total levels ``N = rows * 8``. A value maps to
  ``k = round(min(1, max(0, v / scale)) * (N - 1))`` (``k = 0`` when ``scale`` is 0). Counting rows
  from the bottom, row ``r`` shows ``"█"`` if ``k >= 8 (r + 1)``, ``SPARK[k - 8 r]`` if
  ``8 r <= k < 8 (r + 1)``, else ``" "``. So zero shows the baseline ``▁`` in the bottom row only,
  a value at the scale fills the column, and ``rows == 1`` is exactly today's sparkline.
  ``mark`` (same unit as ``values``; ignored when ``rows == 1``) is the dashed threshold: with
  ``km`` its level (same formula), the row ``km // 8`` (from the bottom) shows ``"┄"`` in every
  cell whose own ``k < km``; cells that reach the mark keep their bar glyph.
- ``meter_width(column_width: int) -> int``: the meter's cell count for an evidence column
  ``column_width`` wide: ``METER_WIDTH`` (44) for today's columns (72 at 100x30, 52 at 80x24),
  growing monotonically, at most ``METER_MAX_WIDTH``, leaving room for the 10-cell chart label and
  the chart suffix (so at 172 it is between 45 and 120).
- ``trace_points(column_width: int) -> int``: how many points the Evidence and Loop charts keep and
  show: ``TRACE_POINTS`` (32) where the meter is at its minimum, ``meter_width(column_width)``
  where it is wider; never above ``TRACE_MAX_POINTS``.
- ``tree_width(columns: int) -> int`` and ``sensor_width(columns: int) -> int``: the CSS widths of
  ``#agent-column`` / ``#sensor`` for a terminal ``columns`` wide.
- ``sent_is_table(width: int) -> bool``: ``width >= SENT_TABLE_MIN_WIDTH``.
- ``sent_table_header(widget, width: int) -> Text`` and
  ``sent_table_row(widget, elapsed: float, payload: dict, width: int) -> Text``: the six columns
  ``time  type  process  tool  action  detail`` (see item 7). Every field of a row starts at the
  start column of its header name, no field runs into the next column, no line is wider than
  ``width`` cells. ``time`` is ``f"{elapsed:+.1f} s"``; ``type`` is the ``event_type`` (it may be
  preceded by its mark glyph); ``process`` is ``payload["process"]``; ``tool`` is
  ``payload["ai_tool"]``; ``action`` is ``payload["action_taken"]``; ``detail`` is what the
  one-line format shows after the type: taint_flow and canary_touch the evidence detail (for
  taint_flow with ``→ <domain>`` unless it already ends with it), anything else
  ``"<bits:.1f> bits"`` (the sum of the evidence bits).
- ``sensor_text(...)`` gets three optional keywords, all defaulting to ``None`` (= today's panel,
  byte for byte): ``payload_count: int`` -> a row ``payloads  <N> sent``;
  ``finding_counts: Mapping[str, int]`` -> a row starting ``findings`` and each event type with its
  count as ``<event_type>  <n>`` after it; ``uptime_s: float`` -> a row ``uptime  <s:.1f> s``
  below 60 s, ``uptime  <M> m <S> s`` from 60 s (as the origin rows).

Layout the app tests rely on, with ``#evidence`` rows (``LABEL`` is ``"Evidence  "`` or
``"Loop      "``, 10 cells):

- The chart of each series is ``chart_height`` rows high, and the two charts follow each other
  with no blank line between. The label and the suffix (``  ┄ <threshold>`` / ``  S <s> / h <h>``,
  as today) sit on the chart's TOP row; the other rows start with 10 spaces. The bottom row is
  never blank (zero shows ``▁``), so its run of ``▁..█`` and ``┄`` cells from column 10 is the
  chart's width.
- In table mode the header line is in ``#sent-title`` or at the top of ``#events``; the rows are in
  ``#events``. Below ``SENT_TABLE_MIN_WIDTH`` there is no header and the rows are the old line
  format.

Not pinned: which measure of "evidence pane height" feeds ``chart_height`` (see the report).
"""

from __future__ import annotations

import asyncio
import re
from collections import Counter

import pytest
from rich.cells import cell_len
from rich.text import Text

from tests.test_tui import GIF_SAMPLE, _app_class, _p9_render, _screen_text, _view, _wait_until
from tests.test_tui import _run as _run_plain
from tests.test_tui_anim import GOLDEN, _normalised
from tests.test_tui_fill import SPARK_ROW, _frame as _fill_frame, _live_app, _root, _spark_len
from tests.test_tui_live import NS, SCENARIO_TIMEOUT_S, T0, WAIT_S, Sensors, sensors  # noqa: F401
from tests.test_tui_live import _run

SPARK = "▁▂▃▄▅▆▇█"
LABEL = 10
FRAMES = 200  # more than TRACE_MAX_POINTS


# ---------------------------------------------------------------- helpers


def _views():
    pytest.importorskip("textual")
    from locard.tui import views

    return views


def _app_constants():
    pytest.importorskip("textual")
    from locard.tui import app

    return app


def _levels(rows: list[str], column: int) -> int:
    """Height of one column of a chart, in 1/8 cells (blank column = 0)."""
    total = 0
    for row in reversed(rows):  # bottom first
        char = row[column]
        if char == "█":
            total += 8
        elif char in SPARK:
            return total + SPARK.index(char) + 1
        else:
            return total
    return total


def _chart_blocks(text: str) -> tuple[list[str], list[str]]:
    """The Evidence and the Loop chart rows (top first) of the #evidence text."""
    lines = text.splitlines()
    top = next(i for i, ln in enumerate(lines) if ln.startswith("Evidence  ") and "┄" in ln)
    loop = next(i for i, ln in enumerate(lines) if ln.startswith("Loop      "))
    launched = next(i for i, ln in enumerate(lines) if ln.startswith("Launched"))
    return lines[top:loop], lines[loop : launched - 1]


def _chart_width(block: list[str]) -> int:
    run = re.match(rf"[{SPARK}┄]*", block[-1][LABEL:])
    return len(run.group())


def _meter_len(text: str) -> int:
    line = next(ln for ln in text.splitlines() if "│" in ln)
    return cell_len(line)


async def _feed(sensor, pilot, count: int = FRAMES) -> None:
    for k in range(count):
        sensor.send(_fill_frame(_root(2.0 + (k % 5), loop_s=1.0 + (k % 3)), k * 0.1))
    await pilot.pause(0.1)


def _rendered_lines_fit(app) -> None:
    for selector in ("#agents", "#evidence", "#events", "#sensor", "#status"):
        widget = app.query_one(selector)
        for line in _view(app, selector).splitlines():
            assert cell_len(line) <= widget.size.width, (selector, line)


def _no_overlap(app, size: tuple[int, int]) -> None:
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


def _check_wide(app, size: tuple[int, int]) -> None:
    """The width rules of items 2, 5 and 9 on a settled 200x55 live screen."""
    views = _views()
    evidence = app.query_one("#evidence")
    text = _view(app, "#evidence")
    meter = _meter_len(text)
    assert meter > views.METER_WIDTH + 1, f"meter not wider than 44: {meter}"
    assert views.meter_width(evidence.size.width) <= meter <= views.meter_width(evidence.size.width) + 1
    assert meter <= evidence.size.width
    ev_block, loop_block = _chart_blocks(text)
    assert len(ev_block) == len(loop_block) >= 2
    assert "┄ 10.0" in ev_block[0]
    assert re.search(r"S \d+\.\d / h 4\.0", loop_block[0]), loop_block[0]
    assert all(row.startswith(" " * LABEL) for row in ev_block[1:] + loop_block[1:] if row)
    for block in (ev_block, loop_block):
        assert abs(_chart_width(block) - meter) <= 1
    assert "…" not in text
    _rendered_lines_fit(app)
    _no_overlap(app, size)
    assert app.query_one("#agent-column").region.width == views.tree_width(size[0])


# ---------------------------------------------------------------- 1: nothing changes at 100x30


def test_1_golden_screen_at_100x30_still_matches() -> None:
    App = _app_class()

    async def scenario():
        app = App(GIF_SAMPLE, speed=None, animate=False)
        async with app.run_test(size=(100, 30)) as pilot:
            await _wait_until(pilot, lambda: app.finished, "replay to finish")
            await pilot.pause(1.0)
            parts = {n: _view(app, n) for n in ("#agents", "#evidence", "#events", "#status")}
        assert _normalised(parts) == GOLDEN.read_text(encoding="utf-8")

    _run_plain(scenario)


# ---------------------------------------------------------------- 2: 200x55 widths


def test_2_meter_and_charts_follow_the_column_at_200x55(sensors) -> None:  # noqa: F811
    sensor = sensors.start()

    async def scenario():
        app = _live_app(sensors.path)
        async with app.run_test(size=(200, 55)) as pilot:
            await _feed(sensor, pilot)
            views = _views()
            await _wait_until(
                pilot,
                lambda: "Launched" in _view(app, "#evidence")
                and _chart_width(_chart_blocks(_view(app, "#evidence"))[0])
                == views.trace_points(app.query_one("#evidence").size.width),
                "wide charts full",
                WAIT_S,
            )
            await pilot.pause(0.3)
            _check_wide(app, (200, 55))

    _run(scenario)


# ---------------------------------------------------------------- 3: chart rows by height


@pytest.mark.parametrize(
    ("pane_rows", "expected"),
    [(0, 1), (10, 1), (15, 1), (16, 2), (20, 2), (23, 2), (24, 4), (32, 4), (60, 4)],
)
def test_3_chart_height_follows_the_pane_height(pane_rows: int, expected: int) -> None:
    views = _views()
    assert (views.CHART_TWO_ROW_PANE, views.CHART_FOUR_ROW_PANE) == (16, 24)
    assert views.chart_height(pane_rows) == expected


def test_3_one_row_chart_is_todays_sparkline_and_ignores_the_mark() -> None:
    views = _views()
    values = [0.0, 1.0, 2.5, 5.0, 10.0, 3.0]
    expected = "".join(SPARK[round(min(1.0, v / 10.0) * 7)] for v in values)
    assert views.chart_rows(values, 6, 1, 10.0) == [expected]
    assert views.chart_rows(values, 6, 1, 10.0, mark=5.0) == [expected]


def test_3_two_rows_threshold_in_the_top_row() -> None:
    # scale 15 makes the level of a value equal to the value (N = 16 levels, k = v)
    views = _views()
    assert views.chart_rows([0.0] * 5, 5, 2, 15.0, mark=9.0) == ["┄┄┄┄┄", "▁▁▁▁▁"]


def test_3_two_rows_threshold_in_the_bottom_row() -> None:
    views = _views()
    assert views.chart_rows([0.0] * 5, 5, 2, 15.0, mark=3.0) == ["     ", "┄┄┄┄┄"]


def test_3_four_rows_threshold_sits_at_the_matching_row() -> None:
    views = _views()  # scale 31 -> level == value; mark 10 is in the second row from the bottom
    assert views.chart_rows([0.0] * 5, 5, 4, 31.0, mark=10.0) == [
        "     ", "     ", "┄┄┄┄┄", "▁▁▁▁▁",
    ]


def test_3_cells_that_reach_the_mark_keep_their_bar() -> None:
    views = _views()
    assert views.chart_rows([0.0, 10.0, 31.0], 3, 4, 31.0, mark=10.0) == [
        "  █", "  █", "┄▃█", "▁██",
    ]


def test_3_mark_at_the_scale_lands_in_the_top_row() -> None:
    views = _views()
    top = views.chart_rows([0.0, 0.0], 2, 4, 31.0, mark=31.0)[0]
    assert top == "┄┄"


# ---------------------------------------------------------------- 4: chart renderer is pure


def test_4_rows_have_the_right_count_and_width() -> None:
    views = _views()
    for rows in (1, 2, 4):
        out = views.chart_rows([1.0, 2.0, 3.0], 10, rows, 4.0)
        assert len(out) == rows and all(len(row) == 3 for row in out)


def test_4_only_the_last_width_values_are_drawn() -> None:
    views = _views()
    values = [10.0, 10.0, 0.0, 5.0, 10.0]
    assert views.chart_rows(values, 3, 2, 10.0) == views.chart_rows(values[-3:], 3, 2, 10.0)
    assert all(len(row) == 3 for row in views.chart_rows(values, 3, 2, 10.0))


def test_4_value_at_the_scale_fills_the_column() -> None:
    views = _views()
    for rows in (1, 2, 4):
        assert [row[0] for row in views.chart_rows([7.0], 1, rows, 7.0)] == ["█"] * rows


def test_4_value_above_the_scale_is_clamped_and_negative_is_baseline() -> None:
    views = _views()
    assert [row[0] for row in views.chart_rows([99.0], 1, 4, 7.0)] == ["█"] * 4
    assert [row[0] for row in views.chart_rows([-3.0], 1, 4, 7.0)] == [" ", " ", " ", "▁"]


def test_4_zero_renders_the_baseline_glyph_in_the_bottom_row_only() -> None:
    views = _views()
    assert views.chart_rows([0.0], 1, 4, 7.0) == [" ", " ", " ", "▁"]
    assert views.chart_rows([3.0], 1, 4, 0.0) == [" ", " ", " ", "▁"]  # scale 0: nothing to scale


def test_4_two_row_levels_follow_the_formula() -> None:
    views = _views()  # N = 16, scale 15: level == value
    assert views.chart_rows([8.0], 1, 2, 15.0) == ["▁", "█"]
    assert views.chart_rows([5.0], 1, 2, 15.0) == [" ", "▆"]
    assert views.chart_rows([15.0], 1, 2, 15.0) == ["█", "█"]


@pytest.mark.parametrize("rows", [1, 2, 4])
def test_4_height_is_monotone_in_the_value(rows: int) -> None:
    views = _views()
    values = [i * 0.37 for i in range(0, 60)]
    out = views.chart_rows(values, len(values), rows, max(values))
    heights = [_levels(out, c) for c in range(len(values))]
    assert heights == sorted(heights)
    assert heights[0] == 1 and heights[-1] == rows * 8
    assert len(set(heights)) > rows  # it really uses the extra levels


def test_4_is_pure() -> None:
    views = _views()
    values = [1.0, 4.0, 2.0]
    first = views.chart_rows(values, 3, 4, 5.0, mark=2.0)
    assert views.chart_rows(values, 3, 4, 5.0, mark=2.0) == first
    assert values == [1.0, 4.0, 2.0]


# ---------------------------------------------------------------- 5: history length


def test_5_pure_point_counts_and_meter_width() -> None:
    views, app = _views(), _app_constants()
    assert views.METER_WIDTH == 44 and views.METER_MAX_WIDTH == 120
    assert views.TRACE_MAX_POINTS == 120 and app.TRACE_POINTS == 32
    assert views.meter_width(72) == views.meter_width(52) == 44  # 100x30 and 80x24 today
    assert 45 <= views.meter_width(172) <= 120
    assert views.meter_width(10_000) == 120
    assert views.trace_points(72) == app.TRACE_POINTS
    assert views.trace_points(172) == views.meter_width(172) > app.TRACE_POINTS
    assert views.trace_points(10_000) == views.TRACE_MAX_POINTS
    widths = list(range(40, 400))
    meters = [views.meter_width(w) for w in widths]
    points = [views.trace_points(w) for w in widths]
    assert meters == sorted(meters) and points == sorted(points)
    assert all(44 <= m <= 120 for m in meters)
    assert all(app.TRACE_POINTS <= p <= 120 for p in points)


def test_5_narrow_charts_keep_32_points_after_many_snapshots(sensors) -> None:  # noqa: F811
    from locard.tui.app import TRACE_POINTS

    sensor = sensors.start()

    async def scenario():
        app = _live_app(sensors.path)
        async with app.run_test(size=(100, 30)) as pilot:
            await _feed(sensor, pilot)
            await _wait_until(
                pilot,
                lambda: _spark_len(_view(app, "#evidence"), SPARK_ROW) == TRACE_POINTS,
                "narrow chart full",
                WAIT_S,
            )
            await pilot.pause(0.5)
            assert _spark_len(_view(app, "#evidence"), SPARK_ROW) == TRACE_POINTS

    _run(scenario)


def test_5_wide_charts_show_more_than_32_points_up_to_their_width(sensors) -> None:  # noqa: F811
    from locard.tui.app import TRACE_POINTS

    sensor = sensors.start()

    async def scenario():
        app = _live_app(sensors.path)
        async with app.run_test(size=(200, 55)) as pilot:
            views = _views()
            await _feed(sensor, pilot)
            await _wait_until(pilot, lambda: "Launched" in _view(app, "#evidence"), "frames", WAIT_S)
            await pilot.pause(1.0)
            expected = views.trace_points(app.query_one("#evidence").size.width)
            assert TRACE_POINTS < expected <= views.TRACE_MAX_POINTS
            ev_block, loop_block = _chart_blocks(_view(app, "#evidence"))
            assert _chart_width(ev_block) == expected
            assert _chart_width(loop_block) == expected

    _run(scenario)


# ---------------------------------------------------------------- 6: tree column width


def test_6_tree_width_is_26_up_to_120_columns_and_40_from_180() -> None:
    views = _views()
    assert (views.WIDE_FROM_COLUMNS, views.WIDE_FULL_COLUMNS) == (120, 180)
    assert (views.TREE_WIDTH_MIN, views.TREE_WIDTH_MAX) == (26, 40)
    for columns in (60, 80, 100, 120):
        assert views.tree_width(columns) == 26
    for columns in (180, 200, 400):
        assert views.tree_width(columns) == 40


def test_6_tree_width_grows_monotonically_in_between() -> None:
    views = _views()
    widths = [views.tree_width(c) for c in range(100, 220)]
    assert widths == sorted(widths)
    assert 26 < views.tree_width(150) < 40
    assert all(26 <= w <= 40 for w in widths)


def test_6_agent_column_has_that_width_in_the_app(sensors) -> None:  # noqa: F811
    views = _views()
    sensor = sensors.start()

    async def scenario():
        for size in ((100, 30), (200, 55)):
            app = _live_app(sensors.path)
            async with app.run_test(size=size) as pilot:
                sensor.send(_fill_frame(_root(2.0), 0.0))
                await _wait_until(pilot, lambda: "claude" in _view(app, "#agents"), "root", WAIT_S)
                assert app.query_one("#agent-column").region.width == views.tree_width(size[0])

    _run(scenario)


# ---------------------------------------------------------------- 7: Sent as a table


def _payloads() -> list[dict]:
    return [
        {
            "event_type": "taint_flow", "process": "claude", "process_chain": ["sudo", "claude"],
            "domain": "api.example.com", "action_taken": "logged", "ai_tool": "Claude Code",
            "evidence": [{"detector": "taint", "bits": 4.5, "detail": "customer export"}],
        },
        {
            "event_type": "agent_detected", "process": "claude", "process_chain": ["sudo", "claude"],
            "action_taken": "blocked", "ai_tool": "Claude Code",
            "evidence": [{"detector": "loop", "bits": 17.3, "detail": "x"},
                         {"detector": "taint", "bits": 7.9, "detail": "y"}],
        },
        {
            "event_type": "canary_touch", "process": "bash", "process_chain": ["claude", "bash"],
            "action_taken": "logged", "ai_tool": "Claude Code",
            "evidence": [{"detector": "canary", "bits": 9.0, "detail": ".env decoy"}],
        },
    ]


def _expected_detail(payload: dict) -> str:
    kind = payload["event_type"]
    if kind == "taint_flow":
        detail, domain = payload["evidence"][0]["detail"], payload["domain"]
        return detail if detail.endswith(domain) else f"{detail} → {domain}"
    if kind == "canary_touch":
        return payload["evidence"][0]["detail"]
    return f"{sum(e['bits'] for e in payload['evidence']):.1f} bits"


def _split_columns(header: str, line: str) -> list[str]:
    names = ("time", "type", "process", "tool", "action", "detail")
    starts, at = [], 0
    for name in names:
        at = header.index(name, at)
        starts.append(at)
        at += len(name)
    ends = starts[1:] + [None]
    return [line[a:b].strip() for a, b in zip(starts, ends)]


def _check_row(header: str, line: str, payload: dict, elapsed_pattern: str) -> None:
    cells = _split_columns(header, line)
    assert re.fullmatch(elapsed_pattern, cells[0]), cells
    assert cells[1].endswith(payload["event_type"]), cells
    assert cells[2] == payload["process"], cells
    assert cells[3] == payload["ai_tool"], cells
    assert cells[4] == payload["action_taken"], cells
    assert cells[5] == _expected_detail(payload), cells


def test_7_sent_is_a_table_from_100_cells() -> None:
    views = _views()
    assert views.SENT_TABLE_MIN_WIDTH == 100
    assert not views.sent_is_table(99) and views.sent_is_table(100) and views.sent_is_table(400)


@pytest.mark.parametrize("width", [100, 160])
def test_7_table_header_and_rows_align(width: int) -> None:
    views = _views()
    payloads = _payloads()

    def render(widget):
        lines = [views.sent_table_header(widget, width).plain]
        for n, payload in enumerate(payloads):
            lines.append(views.sent_table_row(widget, 1.5 * n + 0.25, payload, width).plain)
        return Text("\n".join(lines))

    header, *rows = _p9_render(render).splitlines()
    for name in ("time", "type", "process", "tool", "action", "detail"):
        assert name in header
    assert len(_split_columns(header, header)) == 6
    for payload, line in zip(payloads, rows):
        assert cell_len(line) <= width and cell_len(header) <= width
        _check_row(header, line, payload, r"\+\d+\.\d s")
    starts = {line.index(p["event_type"]) for p, line in zip(payloads, rows)}
    assert len(starts) == 1  # the type column starts in the same cell on every row


def test_7_time_cell_is_the_signed_elapsed_seconds() -> None:
    views = _views()
    plain = _p9_render(lambda w: views.sent_table_row(w, 12.34, _payloads()[0], 160))
    assert plain.lstrip().startswith("+12.3 s")


def test_7_replay_at_200x55_uses_the_table_and_at_100x30_the_old_lines() -> None:
    App = _app_class()

    async def table():
        app = App(GIF_SAMPLE, speed=None, animate=False)
        async with app.run_test(size=(200, 55)) as pilot:
            await _wait_until(pilot, lambda: app.finished, "replay to finish")
            await pilot.pause(0.5)
            assert app.query_one("#sent").size.width >= 100
            lines = _view(app, "#sent-title").splitlines() + _view(app, "#events").splitlines()
            header = next(
                ln for ln in lines
                if all(n in ln for n in ("time", "type", "process", "tool", "action", "detail"))
            )
            assert app.payloads
            seen = [ln for ln in _view(app, "#events").splitlines() if ln.strip() and ln != header]
            assert len(seen) == len(app.payloads)
            for payload, line in zip(app.payloads, seen):
                _check_row(header, line, payload, r"[+-]\d+\.\d s")

    async def old_format():
        app = App(GIF_SAMPLE, speed=None, animate=False)
        async with app.run_test(size=(100, 30)) as pilot:
            await _wait_until(pilot, lambda: app.finished, "replay to finish")
            await pilot.pause(0.5)
            assert app.query_one("#sent").size.width < 100
            text = _view(app, "#sent-title") + "\n" + _view(app, "#events")
            assert not all(n in text for n in ("time", "process", "tool", "action", "detail"))
            assert re.search(r"^\+\d+\.\d s\s+→ taint_flow customer export", text, re.MULTILINE)
            assert re.search(r"^\+\d+\.\d s\s+◆ agent_detected claude\s+25\.2 bits", text, re.MULTILINE)

    _run_plain(table)
    _run_plain(old_format)


# ---------------------------------------------------------------- 8: sensor panel


def _sensor_render(**kwargs) -> str:
    views = _views()
    from locard.snapshot import Snapshot

    snap = Snapshot(roots=(), events=10, enrolled_roots=3, live_roots=2)
    return _p9_render(
        lambda w: views.sensor_text(w, snap, 120.0, [1.0, 2.0, 3.0], speed=2.0, **kwargs)
    )


def test_8_sensor_text_without_the_new_keywords_is_todays_panel() -> None:
    text = _sensor_render()
    assert re.search(r"events/s\s+120", text) and re.search(r"roots\s+3 enrolled\s+2 live", text)
    assert re.search(r"replay\s+×2", text)
    for word in ("payloads", "findings", "uptime"):
        assert word not in text


def test_8_sensor_text_shows_payload_count_findings_and_uptime() -> None:
    text = _sensor_render(
        payload_count=3, finding_counts={"taint_flow": 2, "agent_detected": 1}, uptime_s=12.34
    )
    assert re.search(r"payloads\s+3 sent", text), text
    assert re.search(r"findings", text) and text.index("findings") < text.index("taint_flow")
    assert re.search(r"taint_flow\s+2\b", text) and re.search(r"agent_detected\s+1\b", text)
    assert re.search(r"uptime\s+12\.3 s", text), text
    assert re.search(r"events/s\s+120", text)  # today's rows stay


def test_8_uptime_switches_to_minutes_from_60_s() -> None:
    assert re.search(r"uptime\s+2 m 5 s", _sensor_render(uptime_s=125.0))
    assert re.search(r"uptime\s+59\.9 s", _sensor_render(uptime_s=59.9))


def test_8_sensor_width_grows_with_the_terminal() -> None:
    views = _views()
    assert (views.SENSOR_WIDTH_MIN, views.SENSOR_WIDTH_MAX) == (35, 60)
    assert views.sensor_width(100) == views.sensor_width(120) == 35
    assert views.sensor_width(200) == views.sensor_width(400) == 60
    widths = [views.sensor_width(c) for c in range(80, 300)]
    assert widths == sorted(widths) and all(35 <= w <= 60 for w in widths)


def test_8_replay_at_200x55_shows_counts_and_uptime_and_fills_the_row() -> None:
    from locard.reader import replay

    App = _app_class()
    first_ns = replay(GIF_SAMPLE)[0].ts_ns

    async def scenario():
        app = App(GIF_SAMPLE, speed=None, animate=False)
        async with app.run_test(size=(200, 55)) as pilot:
            await _wait_until(pilot, lambda: app.finished, "replay to finish")
            await pilot.pause(0.5)
            text = _view(app, "#sensor")
            assert re.search(rf"payloads\s+{len(app.payloads)} sent", text), text
            counts = Counter(p["event_type"] for p in app.payloads)
            assert counts and "findings" in text
            for kind, n in counts.items():
                assert re.search(rf"{kind}\s+{n}\b", text), text
            uptime = re.search(r"uptime\s+(\d+\.\d) s", text)
            assert uptime, text
            clock = (app.replay_clock_ns - first_ns) / NS
            assert abs(float(uptime.group(1)) - clock) < 0.11, (uptime.group(1), clock)
            assert re.search(r"replay\s+max speed", text)
            sensor, activity = app.query_one("#sensor"), app.query_one("#activity")
            assert 35 < sensor.region.width <= 60
            assert sensor.region.height == activity.region.height
            _rendered_lines_fit(app)
            _no_overlap(app, (200, 55))

    _run_plain(scenario)


def test_8_at_100x30_the_sensor_panel_is_todays_panel() -> None:
    App = _app_class()

    async def scenario():
        app = App(GIF_SAMPLE, speed=None, animate=False)
        async with app.run_test(size=(100, 30)) as pilot:
            await _wait_until(pilot, lambda: app.finished, "replay to finish")
            await pilot.pause(0.5)
            text = _view(app, "#sensor")
            for word in ("payloads", "findings", "uptime"):
                assert word not in text
            region = app.query_one("#sensor").region
            assert (region.width, region.height) == (35, 4)

    _run_plain(scenario)


# ---------------------------------------------------------------- 9: live, and resizing


def test_9_live_at_200x55_follows_the_width_rules(sensors) -> None:  # noqa: F811
    views = _views()
    sensor = sensors.start()

    async def scenario():
        app = _live_app(sensors.path)
        async with app.run_test(size=(200, 55)) as pilot:
            await _feed(sensor, pilot)
            await _wait_until(
                pilot,
                lambda: "Launched" in _view(app, "#evidence")
                and _chart_width(_chart_blocks(_view(app, "#evidence"))[1])
                == views.trace_points(app.query_one("#evidence").size.width),
                "wide charts full",
                WAIT_S,
            )
            await pilot.pause(0.3)
            _check_wide(app, (200, 55))
            sensor_box = app.query_one("#sensor")
            assert 35 < sensor_box.region.width <= 60
            assert "frames" in _view(app, "#sensor") and "replay" not in _view(app, "#sensor")

    _run(scenario)


def test_9_resize_from_200x55_to_80x24_and_back_does_not_crash(sensors) -> None:  # noqa: F811
    views = _views()
    sensor = sensors.start()

    async def scenario():
        app = _live_app(sensors.path)
        async with app.run_test(size=(200, 55)) as pilot:
            await _feed(sensor, pilot)
            await _wait_until(pilot, lambda: "Launched" in _view(app, "#evidence"), "frames", WAIT_S)
            await pilot.pause(0.5)
            _check_wide(app, (200, 55))

            await pilot.resize_terminal(80, 24)
            await pilot.pause(0.5)
            assert app.is_running
            text = _screen_text(app)
            for needle in ("Evidence", "Sent", "Sensor", "live", "q quit"):
                assert needle in text, f"{needle!r} missing at 80x24"
            assert app.query_one("#agent-column").region.width == views.tree_width(80) == 26
            assert app.query_one("#sensor").region.width == views.sensor_width(80) == 35
            _rendered_lines_fit(app)
            _no_overlap(app, (80, 24))
            screen_lines = _view(app, "#status").splitlines()
            assert all(cell_len(line) <= 80 for line in screen_lines)

            await pilot.resize_terminal(200, 55)
            await pilot.pause(0.5)
            assert app.is_running
            _check_wide(app, (200, 55))

    _run(scenario)
