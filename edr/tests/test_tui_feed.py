"""Tests for the activity feed and the safety of everything the TUI shows (card L7, items 12-14).

These tests are the spec. The implementer must not edit them. They pin, together with the module
docstring of ``test_tui_interact.py`` (keys, ``#details``, ``#why``, ``#search``, ``display_safe``):

- ``#feed``: a Static-like widget in ``#evidence-column`` stacked under ``#evidence`` (same x, same
  width, below it), for the selected root. Above 100 columns it is shown and its first line is exactly
  ``Activity (<display_safe(identity)>)``; it holds one row per activity item, oldest first, newest at
  the bottom, each ``+<s:.1f> s  <kind>  <text>`` (seconds since the first frame, signed), with the
  item's ``label`` on the same row when there is one. Every rendered line fits the widget by cell width;
  a longer row ends with ``…``. At 100 columns or fewer the widget is not shown (``display`` False or no
  region) and the activity text is on screen only inside the details pane. ``id="activity"`` and
  ``#evidence`` keep their meaning and width.
- ``locard.tui.views.feed_row(item, first_ns, width) -> rich.text.Text``: formats ONE activity row. The
  feed builds its rows by calling it as an attribute of the ``locard.tui.views`` module, so the tests
  can count the calls. The app rebuilds the feed only when the selected root, its activity or the
  width changes (not on every frame or animation tick), and only for the selected root.
- Text is always shown literally: Rich or Textual markup, links and ``@click`` actions in activity text,
  labels, identities, chains, the AI tool, evidence detail and payload fields, and the search query
  neither style nor link nor run anything and never raise; raw control characters and lone surrogates
  in frame fields that the codec does not escape (identity, chain, node identity, evidence detail,
  payload strings) are shown through ``display_safe`` on one row each.
"""

from __future__ import annotations

import re

import pytest
from rich.cells import cell_len
from textual.widgets import Input

from locard.events import ProcKey
from locard.report import Evidence
from locard.snapshot import MAX_ACTIVITY_CHARS, MAX_ACTIVITY_ITEMS, ActivityItem, NodeSnapshot
from tests.test_tui import SIZE, _screen_text, _view, _wait_until
from tests.test_tui_interact import (
    RAW_CONTROL, STORY, _agents_row, _live_app, _lroot, _payload, _show, _shown, _views,
)
from tests.test_tui_live import NS, T0, sensors  # noqa: F401
from tests.test_tui_live import _run as _run_live

WIDE = (200, 55)
ROW = re.compile(r"^\+(\d+\.\d) s\s+(exec|connect|open)\s+(.*?)\s*$")
MARKUP = ["[bold red]x[/]", "[bold", "[/]", "[link=x]y[/link]", "[@click=app.quit]x[/]"]


def _key(pid: int) -> ProcKey:
    return ProcKey(pid, T0 - 5 * NS + pid)


def _item(pid: int, i: int, text: str, kind: str = "exec", label: str | None = None) -> ActivityItem:
    return ActivityItem(T0 + int(i * NS), kind, _key(pid), "git", text, label)


def _feed_lines(app) -> list[str]:
    return [ln for ln in _view(app, "#feed").splitlines() if ln.strip()]


# ================================================================ 12: the activity feed


def test_12_feed_rows_read_time_kind_text_label_oldest_first_under_the_evidence(sensors) -> None:  # noqa: F811
    sensor = sensors.start()
    items = [
        _item(1, 1, "git status --short"),
        _item(1, 2.5, "api.example.com:443", "connect"),
        _item(1, 4, "/srv/data/report.csv", "open", "customer export"),
    ]

    async def scenario():
        app = _live_app(sensors.path)
        async with app.run_test(size=STORY) as pilot:
            await _show(pilot, app, sensor, [_lroot("claude", 1, 5.0, activity=items)], 0.0)
            await _wait_until(pilot, lambda: _shown(app, "#feed"), "the feed")
            lines = _feed_lines(app)
            assert lines[0] == "Activity (claude)"
            rows = [ROW.match(ln) for ln in lines[1:]]
            assert all(rows), lines
            assert [(m[1], m[2]) for m in rows] == [("1.0", "exec"), ("2.5", "connect"), ("4.0", "open")]
            assert rows[0][3] == "git status --short" and rows[1][3] == "api.example.com:443"
            assert "/srv/data/report.csv" in rows[2][3] and "customer export" in rows[2][3]
            evidence, feed = app.query_one("#evidence"), app.query_one("#feed")
            assert feed.region.x == evidence.region.x and feed.size.width == evidence.size.width
            assert feed.region.y >= evidence.region.y + evidence.size.height
            assert "Activity (claude)" not in _view(app, "#evidence")

    _run_live(scenario)


def test_12_the_feed_follows_the_selected_root(sensors) -> None:  # noqa: F811
    sensor = sensors.start()
    a = _lroot("claude", 1, 9.0, activity=[_item(1, 1, "ls-in-a")])
    b = _lroot("codex", 2, 1.0, activity=[_item(2, 2, "ls-in-b")])

    async def scenario():
        app = _live_app(sensors.path)
        async with app.run_test(size=STORY) as pilot:
            await _show(pilot, app, sensor, [a, b], 0.0)
            await _wait_until(pilot, lambda: "ls-in-a" in _view(app, "#feed"), "root a")
            app.selected_key = b.key
            await _wait_until(pilot, lambda: "ls-in-b" in _view(app, "#feed"), "root b")
            assert "ls-in-a" not in _view(app, "#feed") and _feed_lines(app)[0] == "Activity (codex)"

    _run_live(scenario)


@pytest.mark.parametrize("size", [STORY, WIDE])
def test_12_wide_and_emoji_text_is_cut_by_cell_width_and_the_layout_is_unchanged(sensors, size) -> None:  # noqa: F811
    sensor = sensors.start()
    items = [_item(1, 1, "漢" * MAX_ACTIVITY_CHARS), _item(1, 2, "😀" * 60, "open", "漢" * 40),
             _item(1, 3, "short")]

    async def scenario():
        app = _live_app(sensors.path)
        async with app.run_test(size=size) as pilot:
            await _show(pilot, app, sensor, [_lroot("claude", 1, 5.0, activity=items)], 0.0)
            await _wait_until(pilot, lambda: _shown(app, "#feed"), "the feed")
            width = app.query_one("#feed").size.width
            lines = _feed_lines(app)
            assert all(cell_len(ln) <= width for ln in lines), (width, lines)
            assert any(ln.endswith("…") for ln in lines)  # the cut is visible
            assert any("short" in ln for ln in lines)
            # the evidence column keeps its design: #evidence is as wide as the column, no overlap
            evidence = app.query_one("#evidence")
            assert evidence.size.width == app.query_one("#feed").size.width
            if size == WIDE:
                assert evidence.size.width > 120  # test_tui_scale: the meter may be capped, the pane not
            for selector in ("#agents", "#evidence", "#events", "#feed", "#status"):
                widget = app.query_one(selector)
                assert all(cell_len(ln) <= widget.size.width for ln in _view(app, selector).splitlines()), selector
            first, second = app.query_one("#feed").region, app.query_one("#events").region
            assert not first.overlaps(second)
            await pilot.resize_terminal(80, 24)
            await pilot.pause(0.2)
            assert not _shown(app, "#feed")
            await pilot.resize_terminal(*size)
            await _wait_until(pilot, lambda: _shown(app, "#feed"), "the feed again")
            width = app.query_one("#feed").size.width
            assert all(cell_len(ln) <= width for ln in _feed_lines(app))

    _run_live(scenario)


def test_12_at_100_columns_the_feed_is_hidden_and_the_activity_only_shows_in_details(sensors) -> None:  # noqa: F811
    sensor = sensors.start()
    items = [_item(1, 1, "cat /home/agent/secret-notes.txt", "open", "customer export")]
    marker = "secret-notes.txt"

    async def scenario():
        app = _live_app(sensors.path)
        async with app.run_test(size=SIZE) as pilot:
            await _show(pilot, app, sensor, [_lroot("claude", 1, 5.0, activity=items)], 0.0)
            await pilot.pause(0.2)
            assert not _shown(app, "#feed") and marker not in _screen_text(app)
            await pilot.press("enter")
            await _wait_until(pilot, lambda: _shown(app, "#details"), "details")
            assert marker in _view(app, "#details")
            await pilot.press("escape")
            await _wait_until(pilot, lambda: not _shown(app, "#details"), "details closed")
            assert marker not in _screen_text(app)
            await pilot.resize_terminal(80, 24)
            await pilot.pause(0.2)
            assert marker not in _screen_text(app)

    _run_live(scenario)


def test_12_a_root_without_activity_has_an_empty_feed_and_the_details_say_so(sensors) -> None:  # noqa: F811
    sensor = sensors.start()

    async def scenario():
        app = _live_app(sensors.path)
        async with app.run_test(size=STORY) as pilot:
            await _show(pilot, app, sensor, [_lroot("claude", 1, 5.0)], 0.0)
            await _wait_until(pilot, lambda: _shown(app, "#feed"), "the feed")
            assert _feed_lines(app) == ["Activity (claude)"]
            await pilot.press("enter")
            await _wait_until(pilot, lambda: _shown(app, "#details"), "details")
            assert app.is_running

    _run_live(scenario)


# ================================================================ 13: markup and control safety


def test_13_markup_is_shown_literally_in_every_sink_and_triggers_nothing(sensors) -> None:  # noqa: F811
    sensor = sensors.start()
    roots = []
    for i, text in enumerate(MARKUP):
        pid = 10 + i
        roots.append(_lroot(
            text, pid, 9.0 - i, chain=("sudo", text), ai_tool=text,
            evidence=(Evidence("taint", 9.0 - i, text),),
            nodes=(NodeSnapshot(_key(pid), None, text), NodeSnapshot(ProcKey(900 + pid, 5), _key(pid), text)),
            activity=[_item(pid, 1, text, "exec", text)],
        ))
    payloads = [_payload("taint_flow", text, text) for text in MARKUP]

    async def scenario():
        app = _live_app(sensors.path)
        async with app.run_test(size=STORY) as pilot:
            await _show(pilot, app, sensor, roots, 0.0, payloads)
            await _wait_until(pilot, lambda: len(app.payloads) == len(MARKUP), "payloads")
            for text in MARKUP:
                assert text in _view(app, "#agents") and text in _view(app, "#events"), text
            for root, text in zip(roots, MARKUP):
                app.selected_key = root.key
                await _wait_until(pilot, lambda: f"Activity ({text})" in _view(app, "#feed"), "feed header")
                assert text in _view(app, "#feed")
                await pilot.press("enter")
                await _wait_until(pilot, lambda: _shown(app, "#details"), "details")
                assert _view(app, "#details").count(text) >= 3  # identity, ai tool / chain, evidence
                await pilot.press("escape")
                await pilot.press("w")
                await _wait_until(pilot, lambda: _shown(app, "#why"), "why")
                assert text in _view(app, "#why")
                await pilot.press("escape")
                await _wait_until(pilot, lambda: not _shown(app, "#why"), "why closed")
            # the search box shows and echoes the query as typed text
            await pilot.press("slash")
            await _wait_until(pilot, lambda: _shown(app, "#search"), "search")
            for text in MARKUP + ["zzz" + MARKUP[0]]:
                app.query_one("#search", Input).value = text
                await pilot.pause(0.1)
                assert app.is_running
            assert "no match" in (app.last_message or "")
            await pilot.press("escape")
            # click on every tree row: nothing runs a markup action
            for i, text in enumerate(MARKUP):
                await pilot.click("#agents", offset=(3, _agents_row(app, text)))
            await pilot.pause(0.2)
            assert app.is_running  # app.quit was never run

    _run_live(scenario)


RAW = {
    "esc": "e1\x1b[2Jx", "c1": "e2\x9bx", "cr": "e3\rx", "nl": "e4\nx", "sur": "e5\udcffx",
}


def test_13_raw_control_characters_and_surrogates_are_escaped_on_one_row(sensors) -> None:  # noqa: F811
    views = _views()
    sensor = sensors.start()
    roots = []
    for i, raw in enumerate(RAW.values()):
        pid = 20 + i
        roots.append(_lroot(
            raw, pid, 9.0 - i, chain=("sudo", raw), ai_tool=raw, evidence=(Evidence("taint", 9.0 - i, raw),),
            nodes=(NodeSnapshot(_key(pid), None, raw), NodeSnapshot(ProcKey(900 + pid, 5), _key(pid), raw)),
        ))
    payloads = [_payload("taint_flow", raw, raw) for raw in RAW.values()]

    async def scenario():
        app = _live_app(sensors.path)
        async with app.run_test(size=SIZE) as pilot:
            await _show(pilot, app, sensor, roots, 0.0, payloads)
            await _wait_until(pilot, lambda: len(app.payloads) == len(RAW), "payloads")
            await pilot.pause(0.2)

            def check(selector: str, safe: str) -> None:
                assert any(safe in ln for ln in _view(app, selector).splitlines()), (selector, safe)

            for raw in RAW.values():
                safe = views.display_safe(raw)
                assert any(safe in ln for ln in _view(app, "#agents").splitlines()), safe
                assert any(safe in ln for ln in _view(app, "#events").splitlines()), safe
            assert not RAW_CONTROL.search(_screen_text(app))
            for root, raw in zip(roots, RAW.values()):
                safe = views.display_safe(raw)
                app.selected_key = root.key
                await pilot.pause(0.1)
                await pilot.press("enter")
                await _wait_until(pilot, lambda: _shown(app, "#details"), "details")
                check("#details", safe)
                assert not RAW_CONTROL.search(_screen_text(app))
                await pilot.press("escape")
                await pilot.press("w")
                await _wait_until(pilot, lambda: _shown(app, "#why"), "why")
                check("#why", safe)
                assert not RAW_CONTROL.search(_screen_text(app))
                await pilot.press("escape")
                await _wait_until(pilot, lambda: not _shown(app, "#why"), "why closed")
            # a hostile query is typed text: no raw control character appears anywhere
            await pilot.press("slash")
            await _wait_until(pilot, lambda: _shown(app, "#search"), "search")
            app.query_one("#search", Input).value = RAW["esc"]
            await pilot.pause(0.1)
            assert not RAW_CONTROL.search(_screen_text(app)) and app.is_running
            # a click still lands on the row it points at: no row was split in two
            await pilot.press("escape")
            for root, raw in zip(roots, RAW.values()):
                await pilot.click("#agents", offset=(3, _agents_row(app, views.display_safe(raw))))
                await _wait_until(pilot, lambda: app.selected_key == root.key, "click on its own row")

    _run_live(scenario)


def test_13_the_feed_of_a_root_with_hostile_activity_text_shows_it_literally(sensors) -> None:  # noqa: F811
    sensor = sensors.start()
    # the frame already carries the escaped form: a backslash, x, 1, b
    items = [_item(1, i + 1, text) for i, text in enumerate(MARKUP + ["a\\x1bb \\x9b c"])]

    async def scenario():
        app = _live_app(sensors.path)
        async with app.run_test(size=STORY) as pilot:
            await _show(pilot, app, sensor, [_lroot("claude", 1, 5.0, activity=items)], 0.0)
            await _wait_until(pilot, lambda: _shown(app, "#feed"), "the feed")
            lines = _feed_lines(app)
            for text in MARKUP + ["a\\x1bb \\x9b c"]:
                assert any(ROW.match(ln) and ROW.match(ln)[3] == text for ln in lines), (text, lines)
            assert not RAW_CONTROL.search(_screen_text(app))

    _run_live(scenario)


# ================================================================ 14: bounded work


def _heavy_roots(count: int = 64, per_root: int = MAX_ACTIVITY_ITEMS, total: float = 3.0):
    roots = []
    for i in range(count):
        pid = 100 + i
        items = [_item(pid, 1 + j * 0.01, "x" * MAX_ACTIVITY_CHARS) for j in range(per_root)]
        roots.append(_lroot(f"agent{i:02d}", pid, total + (count - i) * 0.1, activity=items))
    return roots


def test_14_a_frame_formats_only_the_selected_roots_rows_and_unchanged_frames_format_none(
    sensors, monkeypatch,  # noqa: F811
) -> None:
    views = _views()
    calls: list[tuple] = []
    real = views.feed_row

    def counting(item, first_ns, width):
        calls.append((item.key, width))
        return real(item, first_ns, width)

    monkeypatch.setattr(views, "feed_row", counting)
    sensor = sensors.start()

    async def scenario():
        app = _live_app(sensors.path)  # animations stay on: they redraw the views at about 30 Hz
        async with app.run_test(size=STORY) as pilot:
            await _show(pilot, app, sensor, _heavy_roots(), 0.0)
            await _wait_until(pilot, lambda: _shown(app, "#feed"), "the feed")
            await pilot.pause(0.3)
            built = len(calls)
            assert 0 < built <= 2 * MAX_ACTIVITY_ITEMS, built  # one root (twice at most for a width change)
            assert {key.pid for key, _ in calls} == {app.selected_key.pid}  # only the selected root's rows
            for k in range(1, 7):  # the totals move (the meter animates), the activity does not
                await _show(pilot, app, sensor, _heavy_roots(total=3.0 + k), float(k))
            await pilot.pause(0.5)
            assert len(calls) == built  # nothing was rebuilt
            before = len(calls)
            app.selected_key = ProcKey(101, T0 - 5 * NS + 101)
            await _wait_until(pilot, lambda: len(calls) > before, "the new root's rows")
            await pilot.pause(0.3)
            assert len(calls) - before <= 2 * MAX_ACTIVITY_ITEMS
            assert {key.pid for key, _ in calls[before:]} == {101}

    _run_live(scenario)


def test_14_an_activity_change_rebuilds_that_roots_rows_once(sensors, monkeypatch) -> None:  # noqa: F811
    views = _views()
    calls: list[int] = []
    real = views.feed_row

    def counting(item, first_ns, width):
        calls.append(item.key.pid)
        return real(item, first_ns, width)

    monkeypatch.setattr(views, "feed_row", counting)
    sensor = sensors.start()
    first = [_lroot("claude", 1, 5.0, activity=[_item(1, 1, "one")])]
    second = [_lroot("claude", 1, 5.0, activity=[_item(1, 1, "one"), _item(1, 2, "two")])]

    async def scenario():
        app = _live_app(sensors.path)
        async with app.run_test(size=STORY) as pilot:
            await _show(pilot, app, sensor, first, 0.0)
            await _wait_until(pilot, lambda: "one" in _view(app, "#feed"), "first rows")
            await pilot.pause(0.3)
            before = len(calls)
            await _show(pilot, app, sensor, second, 1.0)
            await _wait_until(pilot, lambda: "two" in _view(app, "#feed"), "new row")
            await pilot.pause(0.3)
            assert 0 < len(calls) - before <= 2 * 2  # the two rows of that root, once

    _run_live(scenario)


def test_14_a_live_frame_with_64_roots_of_20_items_renders_and_keys_still_work(sensors) -> None:  # noqa: F811
    sensor = sensors.start()

    async def scenario():
        app = _live_app(sensors.path)
        async with app.run_test(size=STORY) as pilot:
            await _show(pilot, app, sensor, _heavy_roots(), 0.0)
            await _wait_until(pilot, lambda: _shown(app, "#feed"), "the feed")
            assert len(_feed_lines(app)) == 1 + MAX_ACTIVITY_ITEMS
            await pilot.press("enter")
            await _wait_until(pilot, lambda: _shown(app, "#details"), "details")
            assert app.is_running

    _run_live(scenario)
