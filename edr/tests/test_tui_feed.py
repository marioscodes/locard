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
- ``locard.tui.views.feed_row(item, first_ns, width, *args, **kwargs) -> rich.text.Text``: formats ONE
  activity row (never contains a newline; at most ``width`` cells; a longer row ends with ``…``). The
  three positional arguments alone must work (the tests call it so); the implementer may add OPTIONAL
  arguments (a palette, a widget, style objects) so the label can carry the widget's ``signal`` style.
  The label's segment is drawn in a colour different from the row text's. The feed builds its rows by
  calling it as an attribute of the ``locard.tui.views`` module; the tests wrap it with a counter that
  forwards every argument. The app rebuilds the feed only when the selected root, its activity or the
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

from locard.events import ProcKey
from locard.report import Evidence
from locard.snapshot import MAX_ACTIVITY_CHARS, MAX_ACTIVITY_ITEMS, ActivityItem, NodeSnapshot
from tests.test_tui import SIZE, _screen_text, _view, _wait_until
from tests.test_tui_interact import (
    RAW_CONTROL, STORY, _agents_row, _cell_len, _live_app, _lroot, _payload, _show, _shown, _views,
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


def _segments(app, selector: str):
    """``(text, style)`` of every rendered segment of a widget."""
    from textual.geometry import Region

    widget = app.query_one(selector)
    strips = widget.render_lines(Region(0, 0, widget.size.width, widget.size.height))
    return [(seg.text, seg.style) for strip in strips for seg in strip]


def _no_actions(app, selectors=("#agents", "#evidence", "#events", "#feed", "#details", "#why", "#status")) -> None:
    """No rendered segment carries a link or an ``@click`` action."""
    for selector in selectors:
        if not _shown(app, selector):
            continue
        for text, style in _segments(app, selector):
            if style is None:
                continue
            assert style.link is None, (selector, text)
            assert not any("@click" in str(value) for value in style.meta.values()), (selector, text)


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
            # the label is in the signal colour: not the colour of the row text
            segments = _segments(app, "#feed")
            label = next(st for text, st in segments if "customer export" in text)
            plain = next(st for text, st in segments if "/srv/data/report.csv" in text)
            assert label is not None and label.color is not None
            assert label.color != (plain.color if plain is not None else None)

    _run_live(scenario)


@pytest.mark.parametrize("text, label", [
    ("git status --short", None), ("漢" * 120, None), ("😀" * 60, "漢" * 40), ("x" * 120, "y" * 120),
])
def test_12_feed_row_is_one_line_cut_by_cell_width(text: str, label) -> None:
    feed_row = _views().feed_row
    item = _item(1, 1, text, "open", label)
    for width in (20, 40, 90):
        row = feed_row(item, T0, width)
        assert "\n" not in row.plain and row.cell_len <= width, (width, row.plain)
        if _cell_len(f"+1.0 s  open  {text}") + (len(label) + 2 if label else 0) > width:
            assert row.plain.endswith("…"), row.plain
    wide = feed_row(_item(1, 1, "git status", "exec"), T0, 200)
    assert re.match(r"^\+1\.0 s\s+exec\s+git status\s*$", wide.plain)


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
            assert all(_cell_len(ln) <= width for ln in lines), (width, lines)
            assert len(lines) == 1 + len(items), lines  # one row per item: nothing wrapped
            assert lines[1].endswith("…") and lines[2].endswith("…")  # both wide rows are cut visibly
            assert "short" in lines[3]
            # the evidence column keeps its design: #evidence is as wide as the column, no overlap
            evidence = app.query_one("#evidence")
            assert evidence.size.width == app.query_one("#feed").size.width
            if size == WIDE:
                assert evidence.size.width > 120  # test_tui_scale: the meter may be capped, the pane not
            for selector in ("#agents", "#evidence", "#events", "#feed", "#status"):
                widget = app.query_one(selector)
                assert all(_cell_len(ln) <= widget.size.width for ln in _view(app, selector).splitlines()), selector
            first, second = app.query_one("#feed").region, app.query_one("#events").region
            assert not first.overlaps(second)
            await pilot.resize_terminal(80, 24)
            await _wait_until(pilot, lambda: not _shown(app, "#feed"), "feed hidden")
            await pilot.resize_terminal(*size)
            await _wait_until(pilot, lambda: _shown(app, "#feed"), "the feed again")
            width = app.query_one("#feed").size.width
            assert all(_cell_len(ln) <= width for ln in _feed_lines(app))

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
            await _wait_until(pilot, lambda: app.size.width == 80, "resize")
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
    payloads = [_payload("taint_flow", text, text, domain=text + ".example") for text in MARKUP]
    payloads += [_payload("agent_detected", "d", text) for text in MARKUP]

    async def scenario():
        app = _live_app(sensors.path)
        async with app.run_test(size=STORY) as pilot:
            await _show(pilot, app, sensor, roots, 0.0, payloads)
            await _wait_until(pilot, lambda: len(app.payloads) == len(payloads), "payloads")
            for text in MARKUP:  # the Sent rows: detail, domain and process
                events = _view(app, "#events")
                assert text + ".example" in events, text
                assert any("agent detected" in ln and text in ln for ln in events.splitlines()), text
                assert text in _view(app, "#agents"), text
            for root, text in zip(roots, MARKUP):
                app.selected_key = root.key
                await _wait_until(pilot, lambda: f"Activity ({text})" in _view(app, "#feed"), "feed header")
                assert _view(app, "#feed").count(text) >= 3  # header, row text, row label
                assert text in _view(app, "#evidence")  # chain, tool or detail of the selected root
                _no_actions(app)
                await pilot.press("enter")
                await _wait_until(pilot, lambda: _shown(app, "#details"), "details")
                # identity, chain, AI tool, evidence detail, activity text and label
                assert _view(app, "#details").count(text) >= 6
                _no_actions(app)
                await pilot.press("escape")
                await pilot.press("w")
                await _wait_until(pilot, lambda: _shown(app, "#why"), "why")
                assert text in _view(app, "#why")
                _no_actions(app)
                await pilot.press("escape")
                await _wait_until(pilot, lambda: not _shown(app, "#why"), "why closed")
            # the search box: every query, balanced or not, as typed text; the no-match note is plain too
            await pilot.press("slash")
            await _wait_until(pilot, lambda: _shown(app, "#search"), "search")
            for text in MARKUP:
                app.query_one("#search").value = "zzz" + text
                await _wait_until(pilot, lambda: "no match" in _view(app, "#status"), "no-match note")
                assert app.is_running
                _no_actions(app)
            await pilot.press("escape")
            # click the tree rows at column 2 (a one-character action label starts there) and 3
            for text in MARKUP:
                for x in (2, 3):
                    await pilot.click("#agents", offset=(x, _agents_row(app, text)))
            await pilot.pause()
            assert app.is_running  # app.quit was never run

    _run_live(scenario)


RAW = {
    "esc": "e1\x1b[2Jx", "c1": "e2\x9bx", "cr": "e3\rx", "nl": "e4\nx", "sur": "e5\udcffx",
}


@pytest.mark.parametrize("size", [SIZE, STORY])
def test_13_raw_control_characters_and_surrogates_are_escaped_on_one_row(sensors, size) -> None:  # noqa: F811
    views = _views()
    sensor = sensors.start()
    story = size == STORY
    roots, payloads = [], []
    for i, raw in enumerate(RAW.values()):
        pid = 20 + i
        roots.append(_lroot(
            raw, pid, 9.0 - i, chain=("sudo", "c" + raw), ai_tool="t" + raw,
            evidence=(Evidence("taint", 9.0 - i, "d" + raw),),
            nodes=(NodeSnapshot(_key(pid), None, raw), NodeSnapshot(ProcKey(900 + pid, 5), _key(pid), "n" + raw)),
        ))
        payloads.append(_payload("taint_flow", "d" + raw, "claude", domain="m" + raw))
        payloads.append(_payload("agent_detected", "d", "p" + raw))

    app = None

    def on_one_row(selector: str, field: str) -> None:
        safe = views.display_safe(field)
        if selector == "#events":  # the log scrolls: check every logged row, not only the visible ones
            lines = [strip.text for strip in app.query_one("#events").lines]
        else:
            lines = _view(app, selector).splitlines()
        assert any(safe in ln for ln in lines), (selector, safe)

    async def scenario():
        nonlocal app
        app = _live_app(sensors.path)
        async with app.run_test(size=size) as pilot:
            await _show(pilot, app, sensor, roots, 0.0, payloads)
            await _wait_until(pilot, lambda: len(app.payloads) == len(payloads), "payloads")
            await pilot.pause(0.2)
            for raw in RAW.values():  # tree identities and every payload field, one row each
                on_one_row("#agents", raw)
                for field in ("d" + raw, "m" + raw, "p" + raw):
                    on_one_row("#events", field)
            assert not RAW_CONTROL.search(_screen_text(app))
            for root, raw in zip(roots, RAW.values()):
                app.selected_key = root.key
                await _wait_until(
                    pilot, lambda: views.display_safe("n" + raw) in _view(app, "#agents"), "node row",
                )
                on_one_row("#agents", "n" + raw)
                screen_lines = _screen_text(app).splitlines()
                for field in ("c" + raw, "t" + raw, "d" + raw):  # chain, AI tool, evidence detail
                    assert any(views.display_safe(field) in ln for ln in screen_lines), field
                if story:
                    await _wait_until(
                        pilot, lambda: _feed_lines(app) and _feed_lines(app)[0] == f"Activity ({views.display_safe(raw)})",
                        "feed header",
                    )
                    assert len(_feed_lines(app)) == 1  # the header did not split
                assert not RAW_CONTROL.search(_screen_text(app))
                await pilot.press("enter")
                await _wait_until(pilot, lambda: _shown(app, "#details"), "details")
                for field in (raw, "c" + raw, "t" + raw, "d" + raw):
                    on_one_row("#details", field)
                assert not RAW_CONTROL.search(_screen_text(app))
                await pilot.press("escape")
                await pilot.press("w")
                await _wait_until(pilot, lambda: _shown(app, "#why"), "why")
                on_one_row("#why", raw)
                on_one_row("#why", "d" + raw)
                assert not RAW_CONTROL.search(_screen_text(app))
                await pilot.press("escape")
                await _wait_until(pilot, lambda: not _shown(app, "#why"), "why closed")
            # a hostile query is typed text: no raw control character appears anywhere
            await pilot.press("slash")
            await _wait_until(pilot, lambda: _shown(app, "#search"), "search")
            app.query_one("#search").value = RAW["esc"]
            await _wait_until(pilot, lambda: "no match" in (app.last_message or "") or app.is_running, "search ran")
            assert not RAW_CONTROL.search(_screen_text(app)) and app.is_running
            # a click still lands on the row it points at: no row was split in two
            await pilot.press("escape")
            for root, raw in zip(roots, RAW.values()):
                await pilot.click("#agents", offset=(3, _agents_row(app, views.display_safe(raw))))
                await _wait_until(pilot, lambda: app.selected_key == root.key, "click on its own row")

    _run_live(scenario)


def test_13_the_feed_of_a_root_with_hostile_activity_text_and_labels_shows_it_literally(sensors) -> None:  # noqa: F811
    sensor = sensors.start()
    # the frame already carries the escaped form: a backslash, x, 1, b
    plain = "a\\x1bb \\x9b c"
    items = [_item(1, i + 1, text, "exec", text) for i, text in enumerate(MARKUP)]
    items.append(_item(1, 9, plain))

    async def scenario():
        app = _live_app(sensors.path)
        async with app.run_test(size=STORY) as pilot:
            await _show(pilot, app, sensor, [_lroot("claude", 1, 5.0, activity=items)], 0.0)
            await _wait_until(pilot, lambda: _shown(app, "#feed"), "the feed")
            lines = _feed_lines(app)
            for text in MARKUP:  # the text and the label, each shown as written, on one row
                assert any(ROW.match(ln) and ln.count(text) >= 2 for ln in lines), (text, lines)
            assert any(ROW.match(ln) and ROW.match(ln)[3] == plain for ln in lines), lines
            assert not RAW_CONTROL.search(_screen_text(app))
            _no_actions(app)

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

    def counting(item, first_ns, width, *args, **kwargs):
        calls.append((item.key, width))
        return real(item, first_ns, width, *args, **kwargs)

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

    def counting(item, first_ns, width, *args, **kwargs):
        calls.append(item.key.pid)
        return real(item, first_ns, width, *args, **kwargs)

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
