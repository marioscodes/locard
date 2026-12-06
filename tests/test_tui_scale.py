"""Tests for the TUI on large terminals (card L6b, items 1-10, redone for the round-3 design).

These tests are the spec. The implementer must not edit them.

Round 3 (card L6b, "Round 3 design"): every terminal wider than 100 columns uses ONE design, the
"story" layout. The wide layout (>= 160 columns) differs from the story layout (101-159) only in
sizes (tree and sensor widths, the chart's height and point count). At <= 100 columns nothing
changes (golden screens at 100x30 and 80x24).

Above 100 columns, ``#evidence`` reads (top to bottom):

- the title ``Evidence so far   <total> of <threshold> bits``;
- the meter: ONE row, left aligned, at most 100 cells wide (``STORY_METER_MAX_WIDTH``), with the
  threshold ``│`` in it;
- the scale row under it: starts with ``0``, has the threshold and the total with ``bits``;
- the detector label row (each label once, with its bits, under its own segment) and under it each
  detector's detail on one line (no label repeated);
- one text line ``Agent loop  ...`` (``alarm at <t> s (<s> of <h>)``, ``no turns yet`` or the
  running ``<s> of <h>``); there is no second chart for the loop and no ``Loop      `` label;
- ONE multi-row chart labelled ``Over time `` (the 10-cell label, then the chart from column 10; the
  threshold suffix ``  ┄ <threshold>`` on its TOP row; the other rows start with 10 spaces).
  Rows: 3 at 120x32 (design review item 8), ``chart_height(pane_rows)`` (4 at 200x55) when the
  terminal is taller. The chart may be wider than the meter; its point count is
  ``trace_points(column width)``;
- the ``Launched`` line.

``#sent`` above 100 columns is the story strip, not a table (``sent_story_row(widget, elapsed,
payload, width)``): ``#sent-title`` holds just ``Sent``; a row is ``<+t s>  <mark> <type with
spaces>  ...``: ``sensitive exposure`` / ``agent detected`` / ``canary touch`` (spaces, not the wire name),
no tool column, the ``action_taken`` only when it is not ``logged``. A freeze reads
``froze  <identity>  on <trigger>, before detection (simulated: replay sends no signals)``
(option (b) of the card; ``(SIGSTOP sent by the sensor)`` live).

The sensor at >= 160 columns is the compact panel (events/s with its sparkline, roots, replay or
frames); no payloads / findings / uptime rows. At 101-159 columns the sensor is folded into the
footer (``#status`` shows ``<n> events/s`` and ``<n> root(s)``) and ``#sensor`` is hidden.

Unchanged from the first L6b test list: constants ``METER_WIDTH == 44``, ``TRACE_MAX_POINTS ==
120``, ``CHART_TWO_ROW_PANE == 16``, ``CHART_FOUR_ROW_PANE == 24``, ``TREE_WIDTH_MIN == 26``,
``TREE_WIDTH_MAX == 40``, ``SENSOR_WIDTH_MIN == 35``, ``SENSOR_WIDTH_MAX == 60``,
``WIDE_FROM_COLUMNS == 120``, ``WIDE_FULL_COLUMNS == 180``; pure helpers ``chart_height``,
``chart_rows``, ``meter_width`` (the narrow meter), ``trace_points``, ``tree_width``,
``sensor_width``; ``sensor_text`` without the optional keywords is today's panel.

``chart_rows(values, width, rows, scale, mark=None) -> list[str]``: a bar chart of the LAST
``width`` values, ``rows`` strings, TOP row first, each ``min(len(values), width)`` cells long,
left aligned. Total levels ``N = rows * 8``. A value maps to
``k = round(min(1, max(0, v / scale)) * (N - 1))`` (``k = 0`` when ``scale`` is 0). Counting rows
from the bottom, row ``r`` shows ``"█"`` if ``k >= 8 (r + 1)``, ``SPARK[k - 8 r]`` if
``8 r <= k < 8 (r + 1)``, else ``" "``. ``mark`` (ignored when ``rows == 1``) is the dashed
threshold: with ``km`` its level, the row ``km // 8`` (from the bottom) shows ``"┄"`` in every cell
whose own ``k < km``.

Polish round (above 100 columns only; advisor-approved, E76; supersedes the ``Over time`` and
``Agent loop`` placement above):

- the ``Over time`` label is on its own row above the plot; the plot starts in column 0 (the
  meter's first column) and is exactly as wide as the meter, one point per column; the threshold
  value (``┄ 10.0``) and ``crossed at`` sit to the right of the plot (or on the label row), never
  inside it;
- the threshold line is drawn on the row whose band contains the threshold, across the whole plot
  where no bar covers it, with its value label on that same row; when the maximum is above the
  threshold that row is not the top row, so a crossing reads as bars rising past the line;
- each detector's detail starts in the column of its own label (marker); a later detail that would
  collide moves to the next row, still at its own label's column;
- the loop status line starts with ``alarm at ...`` / ``no alarm yet`` (never ``Agent loop``)
  under the agent loop label, and "agent loop" appears once in the evidence column.
"""

from __future__ import annotations

import asyncio
import re

import pytest
from rich.cells import cell_len
from rich.text import Text

from tests._tui_support import (
    GIF_SAMPLE,
    GOLDEN,
    NS,
    OVER_TIME_ROWS,
    SCENARIO_TIMEOUT_S,
    SPARK,
    SPARK_ROW,
    STORY,
    T0,
    WAIT_S,
    WIDE,
    Sensors,
    _app_class,
    _fill_frame,
    _fill_root as _root,
    _levels,
    _live_app,
    _meter_line,
    _normalised,
    _over_time_block,
    _over_time_label,
    _p9_render,
    _p10_freeze_app,
    _plot_width,
    _rendered_lines_fit,
    _run as _run_plain,
    _run_live as _run,
    _screen_text,
    _spark_len,
    _threshold_row,
    _view,
    _views,
    _wait_for,
    _wait_until,
    sensors,  # noqa: F401
)

LABEL = 10
FRAMES = 200  # more than TRACE_MAX_POINTS
METER_CAP_COLUMNS = 100  # the meter is at most this wide above 100 columns


# ---------------------------------------------------------------- helpers


def _app_constants():
    pytest.importorskip("textual")
    from locard.tui import app

    return app


def _is_braille(ch: str) -> bool:
    return 0x2800 <= ord(ch) <= 0x28FF


def _has_braille_data(ch: str, clamp: str) -> bool:
    """True when ``ch`` carries trajectory data (both Braille halves or clamp peak mark)."""
    return ch == clamp or (_is_braille(ch) and ((ord(ch) - 0x2800) & 0xB8) != 0)


def _chart_width(block: list[str]) -> int:
    """Number of plotted columns across all rows of the Braille ``Over time`` chart."""
    clamp = _views().CLAMP_MARK
    rightmost = -1
    for row in block:
        for col, ch in enumerate(row):
            if _has_braille_data(ch, clamp):
                if col > rightmost:
                    rightmost = col
    return rightmost + 1


async def _feed(sensor, pilot, count: int = FRAMES) -> None:
    for k in range(count):
        sensor.send(_fill_frame(_root(2.0 + (k % 5), loop_s=1.0 + (k % 3)), k * 0.1))
    await pilot.pause(0.1)


def _no_overlap(app, size: tuple[int, int]) -> None:
    from textual.geometry import Region

    screen = Region(0, 0, *size)
    ids = ["#agent-column", "#evidence-column", "#sent-title", "#events", "#status"]
    if app.query_one("#sensor").display:  # folded into the footer at 101-159 columns
        ids.append("#sensor")
    regions = {i: app.query_one(i).region for i in ids}
    for name, region in regions.items():
        assert region.width > 0 and region.height > 0, name
        assert screen.contains_region(region), (name, region)
    names = list(regions)
    for n, first in enumerate(names):
        for second in names[n + 1 :]:
            assert not regions[first].overlaps(regions[second]), (first, second)


def _check_story_evidence(text: str, size: tuple[int, int]) -> None:
    """The round-3 evidence column (same design at 120x32 and 200x55; only sizes differ)."""
    lines = text.splitlines()
    assert lines[0].startswith("Evidence so far"), lines[0]
    # 1: the meter is one row, left aligned, at most 100 cells; the scale row sits right under it.
    meter_lines = [ln for ln in lines if "│" in ln or "┿" in ln]
    assert len(meter_lines) == 1, meter_lines
    meter = meter_lines[0]
    assert meter[0] not in " │┿", meter  # left aligned: the bar starts in column 0
    assert 40 < cell_len(meter) <= METER_CAP_COLUMNS, cell_len(meter)
    if size == WIDE:
        assert cell_len(meter) == METER_CAP_COLUMNS  # the column (158) is wider than the cap
    scale = lines[lines.index(meter) + 1]
    assert scale.startswith("0"), scale
    assert "10.0" in scale and "bits" in scale, scale  # the total, in bits (last when crossed)
    # 2: ONE chart "Over time", its label on its own row above the plot.
    assert not any(ln.startswith(("Evidence  ", "Loop      ", "Agent loop")) for ln in lines), text
    assert not re.search(r"S \d+\.\d / h", text), text
    label_index, label = _over_time_label(text)
    assert not any(ch in label for ch in SPARK + "┄"), label  # the label row has no plot
    block = _over_time_block(text)
    assert len(block) == OVER_TIME_ROWS[size], block
    width = _plot_width(text)
    assert width == cell_len(meter)
    clamp = _views().CLAMP_MARK
    # the plot starts in column 0 (Braille trajectory starts at column 0)
    assert any(_has_braille_data(row[0], clamp) for row in block if row), block
    for row in block:
        assert all(ch == " " or ch == clamp or _is_braille(ch) for ch in row[:width]), row
    # the threshold: its row has the reference line and, to the right of the plot, the value;
    # nothing else carries the value; "crossed at" is on the label row or right of the plot.
    thr = _threshold_row(block, width)
    assert "10.0" in block[thr][width:], block[thr]
    assert sum("10.0" in row for row in block) == 1, block
    assert "┄" not in label
    assert "crossed at" not in "".join(row[:width] for row in block)
    cross_rows = [row for row in block if "crossed at" in row]
    assert all(row.index("crossed at") >= width for row in cross_rows), block
    # the threshold row is continuous across the full plot width (data or reference dot)
    assert " " not in block[thr][:width], block[thr]
    # 3: the breakdown lists each detector once with its loop summary on the agent loop row.
    assert text.lower().count("agent loop") == 1, text
    label_row = next(i for i, ln in enumerate(lines) if "agent loop" in ln)
    assert re.search(
        r"(alarm at |no alarm yet|no turns yet|\d+\.\d of \d+\.\d)", lines[label_row]
    ), lines[label_row]
    assert "…" not in "\n".join(ln for ln in lines if "customer export" not in ln)


def _check_story_screen(app, size: tuple[int, int]) -> None:
    from locard.tui import views

    assert "Evidence so far" in _view(app, "#evidence")
    _check_story_evidence(_view(app, "#evidence"), size)
    _rendered_lines_fit(app)
    _no_overlap(app, size)
    assert app.query_one("#agent-column").region.width == views.tree_width(size[0])
    assert _view(app, "#sent-title").strip() == "Sent"  # no table header


def _check_wide_live(app) -> None:
    """The size rules on a settled 200x55 live screen (the chart may be wider than the meter)."""
    from locard.tui.app import TRACE_POINTS

    views = _views()
    evidence = app.query_one("#evidence")
    text = _view(app, "#evidence")
    _check_story_evidence(text, WIDE)
    block = _over_time_block(text)
    width = _plot_width(text)
    assert TRACE_POINTS < _chart_width(block) <= views.TRACE_MAX_POINTS
    assert _chart_width(block) == width == METER_CAP_COLUMNS  # one point per meter column
    assert width <= evidence.size.width
    sensor = app.query_one("#sensor")
    assert sensor.display and 35 < sensor.region.width <= 60
    _check_compact_sensor(_view(app, "#sensor"))


def _check_compact_sensor(text: str) -> None:
    assert re.search(r"events/s\s+\d+", text), text
    assert re.search(r"roots\s+\d+ enrolled", text), text
    assert any(ch in text for ch in SPARK), text  # the rate sparkline
    for word in ("payloads", "findings", "uptime"):
        assert word not in text, (word, text)


# ---------------------------------------------------------------- 1: nothing changes at 100x30


def test_1_golden_screen_at_100x30_still_matches() -> None:
    App = _app_class()

    async def scenario():
        app = App(GIF_SAMPLE, speed=None, animate=False)
        async with app.run_test(size=(100, 30)) as pilot:
            await _wait_until(pilot, lambda: app.finished, "replay to finish")
            await _wait_for(
                pilot,
                lambda: "replay finished" in _view(app, "#status").lower()
                and "agent_detected" in _view(app, "#events"),
                "golden screen settled",
            )
            parts = {n: _view(app, n) for n in ("#agents", "#evidence", "#events", "#status")}
        assert _normalised(parts) == GOLDEN.read_text(encoding="utf-8")

    _run_plain(scenario)


# ---------------------------------------------------------------- 2: the story design above 100 columns


@pytest.mark.parametrize("size", [STORY, WIDE], ids=["120x32", "200x55"])
def test_2_replay_evidence_follows_the_round_3_design(size: tuple[int, int]) -> None:
    App = _app_class()

    async def scenario():
        app = App(GIF_SAMPLE, speed=None, animate=False)
        async with app.run_test(size=size) as pilot:
            await _wait_until(pilot, lambda: app.finished, "replay to finish")
            await _wait_for(
                pilot,
                lambda: "25.2 of 10.0 bits" in _view(app, "#evidence")
                and "┄ 10.0" in _view(app, "#evidence")
                and len(_over_time_block(_view(app, "#evidence"))) == OVER_TIME_ROWS[size]
                and "replay finished" in _view(app, "#status").lower(),
                "story screen settled",
            )
            _check_story_screen(app, size)
            text = _view(app, "#evidence")
            assert "25.2 of 10.0 bits" in text.splitlines()[0]
            assert "alarm at 12.5 s (6.0 of 4.0)" in text, text
            assert not re.search(r"^Agent loop", text, re.M), text
            label = _over_time_label(text)[1]
            block = _over_time_block(text)
            assert "crossed at +12.9 s" in label or "crossed at +12.9 s" in "\n".join(block)
            # the threshold row is not the top row, and the trajectory rises into the top row
            width = _plot_width(text)
            thr = _threshold_row(block, width)
            assert thr >= 1, block
            assert any(_has_braille_data(ch, _views().CLAMP_MARK) for ch in block[0][:width]), block[0]
            assert "┄" in block[thr][width:] and "10.0" in block[thr][width:]

    _run_plain(scenario)


def test_2_meter_is_capped_and_the_chart_may_be_wider_at_200x55() -> None:
    App = _app_class()

    async def scenario():
        app = App(GIF_SAMPLE, speed=None, animate=False)
        async with app.run_test(size=WIDE) as pilot:
            await _wait_until(pilot, lambda: app.finished, "replay to finish")
            await _wait_for(
                pilot,
                lambda: "Over time" in _view(app, "#evidence")
                and "replay finished" in _view(app, "#status").lower(),
                "wide replay settled",
            )
            text = _view(app, "#evidence")
            assert app.query_one("#evidence").size.width > METER_CAP_COLUMNS + 20
            assert cell_len(_meter_line(text)) == METER_CAP_COLUMNS
            assert _chart_width(_over_time_block(text)) >= 1
            assert _chart_width(_over_time_block(text)) <= _plot_width(text) == METER_CAP_COLUMNS

    _run_plain(scenario)


def test_2_live_at_200x55_meter_and_chart_follow_the_round_3_rules(sensors) -> None:  # noqa: F811
    sensor = sensors.start()

    async def scenario():
        app = _live_app(sensors.path)
        async with app.run_test(size=WIDE) as pilot:
            await _feed(sensor, pilot)
            views = _views()
            await _wait_until(
                pilot,
                lambda: "Launched" in _view(app, "#evidence")
                and "Over time" in _view(app, "#evidence")
                and _chart_width(_over_time_block(_view(app, "#evidence")))
                == _plot_width(_view(app, "#evidence")),
                "wide chart full",
                WAIT_S,
            )
            await _wait_for(pilot, lambda: "live" in _view(app, "#status"), "live status")
            _check_wide_live(app)

    _run(scenario)


def test_2_live_at_120x32_is_the_same_design_with_the_sensor_in_the_footer(sensors) -> None:  # noqa: F811
    sensor = sensors.start()

    async def scenario():
        app = _live_app(sensors.path)
        async with app.run_test(size=STORY) as pilot:
            await _feed(sensor, pilot, 40)
            await _wait_until(
                pilot, lambda: "Over time" in _view(app, "#evidence"), "evidence", WAIT_S
            )
            await _wait_for(
                pilot,
                lambda: re.search(r"\d+ events/s", _view(app, "#status")) is not None
                and re.search(r"\b1 root\b", _view(app, "#status")) is not None,
                "footer sensor status",
            )
            _check_story_screen(app, STORY)
            assert not app.query_one("#sensor").display
            status = _view(app, "#status")
            assert re.search(r"\d+ events/s", status) and re.search(r"\b1 root\b", status), status

    _run(scenario)


@pytest.mark.parametrize("size", [STORY, WIDE], ids=["120x32", "200x55"])
def test_2_each_detector_label_appears_once_with_its_detail_on_one_line_under_it(
    size: tuple[int, int],
) -> None:
    App = _app_class()

    async def scenario():
        app = App(GIF_SAMPLE, speed=None, animate=False)
        async with app.run_test(size=size) as pilot:
            await _wait_until(pilot, lambda: app.finished, "replay to finish")
            await _wait_for(
                pilot,
                lambda: "agent loop" in _view(app, "#evidence")
                and "sensitive files" in _view(app, "#evidence")
                and "Over time" in _view(app, "#evidence"),
                "detector breakdown settled",
            )
            text = _view(app, "#evidence")
            lines = text.splitlines()
            # Each detector gets its own left-aligned breakdown row with marker, bits, %, and detail.
            assert text.count("agent loop") == 1, text
            assert text.count("sensitive files") == 1, text
            loop_row = next(i for i, ln in enumerate(lines) if "agent loop" in ln)
            taint_row = next(i for i, ln in enumerate(lines) if "sensitive files" in ln)
            assert loop_row != taint_row
            assert lines[loop_row].startswith("● agent loop")
            assert re.search(r"agent loop\s+17\.3 bits\s+\d+%\s+39 commands in 10 s", lines[loop_row])
            assert lines[taint_row].startswith("● sensitive files")
            assert re.search(r"sensitive files\s+7\.9 bits\s+\d+%\s+customer export", lines[taint_row])
            label_index = _over_time_label(text)[0]
            assert max(loop_row, taint_row) < label_index

    _run_plain(scenario)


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


def test_5_pure_point_counts_and_narrow_meter_width() -> None:
    views, app = _views(), _app_constants()
    assert views.METER_WIDTH == 44
    assert views.TRACE_MAX_POINTS == 120 and app.TRACE_POINTS == 32
    assert views.meter_width(72) == views.meter_width(52) == 44  # 100x30 and 80x24 today
    assert views.trace_points(72) == app.TRACE_POINTS
    assert views.trace_points(10_000) == views.TRACE_MAX_POINTS
    widths = list(range(40, 400))
    meters = [views.meter_width(w) for w in widths]
    points = [views.trace_points(w) for w in widths]
    assert meters == sorted(meters) and points == sorted(points)
    assert all(m >= 44 for m in meters)
    assert all(app.TRACE_POINTS <= p <= 120 for p in points)
    assert views.trace_points(158) > app.TRACE_POINTS  # the 200x55 evidence column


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

    _run(scenario)


def test_5_wide_chart_shows_more_than_32_points_up_to_its_width(sensors) -> None:  # noqa: F811
    from locard.tui.app import TRACE_POINTS

    sensor = sensors.start()

    async def scenario():
        app = _live_app(sensors.path)
        async with app.run_test(size=WIDE) as pilot:
            views = _views()
            await _feed(sensor, pilot)
            await _wait_until(pilot, lambda: "Launched" in _view(app, "#evidence"), "frames", WAIT_S)
            await _wait_until(
                pilot,
                lambda: "Over time" in _view(app, "#evidence")
                and _chart_width(_over_time_block(_view(app, "#evidence")))
                == _plot_width(_view(app, "#evidence")),
                "wide chart full",
                WAIT_S,
            )
            text = _view(app, "#evidence")
            expected = _plot_width(text)  # one point per meter column (polish round)
            assert TRACE_POINTS < expected <= views.TRACE_MAX_POINTS
            block = _over_time_block(text)
            assert _chart_width(block) == expected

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


# ---------------------------------------------------------------- 7: Sent above 100 columns is the story strip


def _payloads() -> list[dict]:
    return [
        {
            "event_type": "sensitive_exposure", "process": "claude", "process_chain": ["sudo", "claude"],
            "domain": "api.example.com", "action_taken": "logged", "ai_tool": "Claude Code",
            "evidence": [{"detector": "sensitive_files", "bits": 4.5, "detail": "customer export"}],
        },
        {
            "event_type": "agent_detected", "process": "claude", "process_chain": ["sudo", "claude"],
            "action_taken": "blocked", "ai_tool": "Claude Code",
            "evidence": [{"detector": "loop", "bits": 17.3, "detail": "x"},
                         {"detector": "sensitive_files", "bits": 7.9, "detail": "y"}],
        },
        {
            "event_type": "canary_touch", "process": "bash", "process_chain": ["claude", "bash"],
            "action_taken": "logged", "ai_tool": "Claude Code",
            "evidence": [{"detector": "canary", "bits": 9.0, "detail": ".env decoy"}],
        },
    ]


def _story_rows(width: int = 118) -> list[str]:
    views = _views()
    payloads = _payloads()

    def render(widget):
        lines = [
            views.sent_story_row(widget, 1.5 * n + 0.25, payload, width).plain
            for n, payload in enumerate(payloads)
        ]
        return Text("\n".join(lines))

    return _p9_render(render).splitlines()


@pytest.mark.parametrize("width", [101, 118, 137])
def test_7_story_row_has_spaced_type_no_tool_and_action_only_when_not_logged(width: int) -> None:
    taint, detected, canary = _story_rows(width)
    for line in (taint, detected, canary):
        assert cell_len(line) <= width
        assert "Claude Code" not in line  # no tool column
        assert "sensitive_exposure" not in line and "agent_detected" not in line and "canary_touch" not in line
    assert taint.startswith("+0.2 s") and re.search(r"sensitive exposure\s+claude\s+customer export", taint), taint
    assert "logged" not in taint and "logged" not in canary
    assert re.search(r"canary touch\s+bash\s+\.env decoy", canary), canary
    assert re.search(r"agent detected\s+claude\s+blocked\s+25\.2 bits", detected), detected
    assert "→ api.example.com" in taint  # the detail is the one-line format's detail


def test_7_story_row_time_cell_is_the_signed_elapsed_seconds() -> None:
    views = _views()
    plain = _p9_render(lambda w: views.sent_story_row(w, 12.34, _payloads()[0], 118))
    assert plain.lstrip().startswith("+12.3 s")


@pytest.mark.parametrize("size", [STORY, WIDE], ids=["120x32", "200x55"])
def test_7_replay_above_100_columns_uses_the_story_strip(size: tuple[int, int]) -> None:
    App = _app_class()

    async def scenario():
        app = App(GIF_SAMPLE, speed=None, animate=False)
        async with app.run_test(size=size) as pilot:
            await _wait_until(pilot, lambda: app.finished, "replay to finish")
            await _wait_until(pilot, lambda: "agent detected" in _view(app, "#events"), "last Sent row")
            assert app.query_one("#sent").size.width > 100
            assert _view(app, "#sent-title").strip() == "Sent"  # no header line
            text = _view(app, "#events")
            assert not all(n in text for n in ("time", "type", "process", "tool", "action", "detail"))
            assert "sensitive_exposure" not in text and "agent_detected" not in text
            assert "Anthropic" not in text.replace("api.anthropic.com", "")  # no tool column
            assert "logged" not in text
            assert re.search(r"^\+\d+\.\d s\s+→ sensitive exposure\s+cat\s+customer export", text, re.MULTILINE)
            assert re.search(
                r"^\+\d+\.\d s\s+◆ agent detected\s+claude\s+25\.2 bits", text, re.MULTILINE
            )
            _rendered_lines_fit(app)

    _run_plain(scenario)


@pytest.mark.parametrize("size", [STORY, WIDE], ids=["120x32", "200x55"])
def test_7_freeze_row_says_it_came_before_detection(size: tuple[int, int]) -> None:
    App = _app_class()

    async def scenario():
        app = _p10_freeze_app(App)
        async with app.run_test(size=size) as pilot:
            await _wait_until(pilot, lambda: app.finished, "replay to finish")
            await _wait_for(
                pilot,
                lambda: "sensitive exposure" in _view(app, "#events")
                and "agent detected" in _view(app, "#events"),
                "freeze story settled",
            )
            lines = _view(app, "#events").splitlines()
            taint = next(i for i, ln in enumerate(lines) if "sensitive exposure" in ln)
            assert "blocked" in lines[taint]  # not logged: the action is shown
            freeze = lines[taint + 1]
            assert re.search(
                r"\+\d+\.\d s\s+⏸ froze\s+claude\s+on sensitive exposure, before detection "
                r"\(simulated: replay sends no signals\)",
                freeze,
            ), freeze
            detected = next(i for i, ln in enumerate(lines) if "agent detected" in ln)
            assert detected > taint + 1
            assert "logged" not in "\n".join(lines)

    _run_plain(scenario)


def test_7_at_100x30_sent_keeps_the_old_lines() -> None:
    App = _app_class()

    async def scenario():
        app = App(GIF_SAMPLE, speed=None, animate=False)
        async with app.run_test(size=(100, 30)) as pilot:
            await _wait_until(pilot, lambda: app.finished, "replay to finish")
            await _wait_for(
                pilot,
                lambda: "sensitive_exposure" in _view(app, "#events")
                and "agent_detected" in _view(app, "#events"),
                "narrow sent settled",
            )
            assert app.query_one("#sent").size.width < 100
            text = _view(app, "#sent-title") + "\n" + _view(app, "#events")
            assert not all(n in text for n in ("time", "process", "tool", "action", "detail"))
            assert re.search(r"^\+\d+\.\d s\s+→ sensitive_exposure customer export", text, re.MULTILINE)
            assert re.search(r"^\+\d+\.\d s\s+◆ agent_detected claude\s+25\.2 bits", text, re.MULTILINE)

    _run_plain(scenario)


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


def test_8_sensor_width_grows_with_the_terminal() -> None:
    views = _views()
    assert (views.SENSOR_WIDTH_MIN, views.SENSOR_WIDTH_MAX) == (35, 60)
    assert views.sensor_width(100) == views.sensor_width(120) == 35
    assert views.sensor_width(200) == views.sensor_width(400) == 60
    widths = [views.sensor_width(c) for c in range(80, 300)]
    assert widths == sorted(widths) and all(35 <= w <= 60 for w in widths)


def test_8_replay_at_200x55_is_the_compact_panel_in_a_wider_box() -> None:
    App = _app_class()

    async def scenario():
        app = App(GIF_SAMPLE, speed=None, animate=False)
        async with app.run_test(size=WIDE) as pilot:
            await _wait_until(pilot, lambda: app.finished, "replay to finish")
            await _wait_for(
                pilot,
                lambda: "max speed" in _view(app, "#sensor")
                and "replay finished" in _view(app, "#status").lower(),
                "compact sensor settled",
            )
            text = _view(app, "#sensor")
            _check_compact_sensor(text)
            assert re.search(r"replay\s+max speed", text), text
            sensor, activity = app.query_one("#sensor"), app.query_one("#activity")
            assert 35 < sensor.region.width <= 60
            assert sensor.region.height == activity.region.height
            _rendered_lines_fit(app)
            _no_overlap(app, WIDE)

    _run_plain(scenario)


def test_8_at_120x32_the_sensor_is_folded_into_the_footer() -> None:
    App = _app_class()

    async def scenario():
        app = App(GIF_SAMPLE, speed=None, animate=False)
        async with app.run_test(size=STORY) as pilot:
            await _wait_until(pilot, lambda: app.finished, "replay to finish")
            await _wait_for(
                pilot,
                lambda: not app.query_one("#sensor").display
                and re.search(r"\d+ events/s", _view(app, "#status")) is not None
                and re.search(r"\b1 root\b", _view(app, "#status")) is not None,
                "folded sensor settled",
            )
            assert not app.query_one("#sensor").display
            status = _view(app, "#status")
            assert re.search(r"\d+ events/s", status), status
            assert re.search(r"\b1 root\b", status), status
            assert "q quit" in status
            assert all(cell_len(line) <= STORY[0] for line in status.splitlines())

    _run_plain(scenario)


def test_8_at_100x30_the_sensor_panel_is_todays_panel() -> None:
    App = _app_class()

    async def scenario():
        app = App(GIF_SAMPLE, speed=None, animate=False)
        async with app.run_test(size=(100, 30)) as pilot:
            await _wait_until(pilot, lambda: app.finished, "replay to finish")
            await _wait_for(
                pilot,
                lambda: "replay finished" in _view(app, "#status").lower()
                and app.query_one("#sensor").region.height == 4,
                "narrow sensor settled",
            )
            text = _view(app, "#sensor")
            for word in ("payloads", "findings", "uptime"):
                assert word not in text
            region = app.query_one("#sensor").region
            assert (region.width, region.height) == (35, 4)
            assert "roots" not in _view(app, "#status")  # the footer is today's footer

    _run_plain(scenario)


# ---------------------------------------------------------------- 9: live, and resizing


def test_9_live_at_200x55_follows_the_size_rules(sensors) -> None:  # noqa: F811
    views = _views()
    sensor = sensors.start()

    async def scenario():
        app = _live_app(sensors.path)
        async with app.run_test(size=WIDE) as pilot:
            await _feed(sensor, pilot)
            await _wait_until(
                pilot,
                lambda: "Launched" in _view(app, "#evidence")
                and "Over time" in _view(app, "#evidence")
                and _chart_width(_over_time_block(_view(app, "#evidence")))
                == _plot_width(_view(app, "#evidence")),
                "wide chart full",
                WAIT_S,
            )
            await _wait_for(pilot, lambda: "frames" in _view(app, "#sensor"), "live sensor settled")
            _check_story_screen(app, WIDE)
            _check_wide_live(app)
            assert "frames" in _view(app, "#sensor") and "replay" not in _view(app, "#sensor")

    _run(scenario)


def test_9_resize_from_200x55_to_80x24_and_back_does_not_crash(sensors) -> None:  # noqa: F811
    views = _views()
    sensor = sensors.start()

    async def scenario():
        app = _live_app(sensors.path)
        async with app.run_test(size=WIDE) as pilot:
            await _feed(sensor, pilot)
            await _wait_until(pilot, lambda: "Launched" in _view(app, "#evidence"), "frames", WAIT_S)
            await _wait_until(
                pilot,
                lambda: "Over time" in _view(app, "#evidence")
                and _chart_width(_over_time_block(_view(app, "#evidence")))
                == _plot_width(_view(app, "#evidence")),
                "wide chart full",
                WAIT_S,
            )
            _check_story_screen(app, WIDE)
            _check_wide_live(app)

            await pilot.resize_terminal(80, 24)
            await _wait_for(
                pilot,
                lambda: "Over time" not in _view(app, "#evidence")
                and app.query_one("#agent-column").region.width == 26,
                "80x24 layout",
            )
            assert app.is_running
            text = _screen_text(app)
            for needle in ("Evidence", "Sent", "Sensor", "live", "q quit"):
                assert needle in text, f"{needle!r} missing at 80x24"
            assert "Over time" not in _view(app, "#evidence")  # the narrow layout is back
            assert app.query_one("#agent-column").region.width == views.tree_width(80) == 26
            assert app.query_one("#sensor").region.width == views.sensor_width(80) == 35
            _rendered_lines_fit(app)
            _no_overlap(app, (80, 24))
            screen_lines = _view(app, "#status").splitlines()
            assert all(cell_len(line) <= 80 for line in screen_lines)

            await pilot.resize_terminal(*STORY)
            await _wait_for(
                pilot,
                lambda: "Over time" in _view(app, "#evidence")
                and not app.query_one("#sensor").display,
                "story layout",
            )
            assert app.is_running
            _check_story_screen(app, STORY)
            assert not app.query_one("#sensor").display

            await pilot.resize_terminal(*WIDE)
            await _wait_for(
                pilot,
                lambda: app.query_one("#sensor").display
                and "Over time" in _view(app, "#evidence"),
                "wide layout",
            )
            assert app.is_running
            _check_story_screen(app, WIDE)
            _check_wide_live(app)

    _run(scenario)
