"""Tests for the interactive TUI (card L7, revised test list items 1-11, 15, 16 and the helpers).

These tests are the spec. The implementer must not edit them.
Items 12-14 (activity feed, markup and control safety, bounded work) are in ``test_tui_feed.py``;
item 17 (the codec cap on ``activity.identity``) is at the end of this file.

Interface the tests pin (the card leaves the names open; the test writer chose them)
-------------------------------------------------------------------------------------
Keys (Textual key names, in replay and live unless said): ``enter`` details, ``escape`` closes the
details pane, the why panel or the search input (whichever is open), ``w`` why, ``left`` / ``right``
seek 10 s back / forward (replay), ``n`` / ``p`` next / previous finding (replay), ``left_square_bracket``
/ ``right_square_bracket`` lower / raise the what-if threshold by 0.5 bit (replay), ``0`` reset it,
``slash`` search, ``ctrl+n`` next match, ``e`` cycle the event filter, ``c`` collapse / expand the
selected node, ``y`` copy, ``f`` toggle the simulated freeze (replay; live: nothing).

Widgets (all inside the one default screen; panes are shown and hidden, never ``push_screen``, so
``app.query_one`` and ``_screen_text`` keep working). A pane is "shown" when a widget with that id
exists, has ``display`` True and a non-empty region; its text is read with ``_view``:

- ``#details``   details of the selected root (or selected node); its text holds: the root identity
                 (and the node identity when a node is selected), the chain as ``a → b → c``
                 (elements in order), the AI tool, one line per evidence item with the detector, its
                 decayed bits ``{bits:.1f}`` and its detail, a line ``frozen  yes`` or ``frozen  no``,
                 and the activity rows of the root (display-safe text).
- ``#why``       first line starts with ``Why`` and holds the root identity. One row per evidence item
                 ``<detector>  <bits:.1f>  <share:.0f>%``, an ``other  <bits>  <share>%`` row only
                 when ``total_bits`` exceeds the shown items by at least 0.05, a line
                 ``total  <total_bits:.1f>`` and a line ``threshold  <threshold_bits:.1f>``. When
                 ``total_bits`` is 0 there is no ``%`` anywhere in the panel.
- ``#search``    a ``textual.widgets.Input``. Opened by ``slash`` (and focused: it owns the keyboard
                 while open, so ``q``, ``space``, ``up``, ``down``, ``[``, ``]``, ``0`` etc. are typed
                 into it). The selection follows the query as it changes (the first match). ``enter``
                 or ``escape`` closes it. The query matches the identity of a root or of any node of
                 its tree, by case sensitive substring, never as a regex.
- ``#feed``      see test_tui_feed.py.

App attributes (read only unless said): ``last_message: str | None`` (the one line note for the user:
``"no match"`` after a search without a match, ``"copied"`` after ``y``, ``"copy not supported"`` when the
clipboard call raises, ``"nothing to copy"`` when Sent shows no payload; it is also shown in ``#status``
and stays until the next key press), ``what_if_bits: float | None`` (None unless the display threshold
differs from the configured one), ``event_filter: str`` (``"all"``, then ``agent_detected``,
``taint_flow``, ``canary_touch``, ``local_model``), ``selected_node: ProcKey | None`` (None when the root
row is the selection; set by a mouse click on a node row), ``collapsed: frozenset[ProcKey]``,
``freeze_simulated: bool`` (starts as the ``freeze`` constructor argument).

Pure helpers in ``locard.tui.views``:

- ``display_safe(text: str) -> str``: ``\\n``, ``\\r``, ``\\t`` become the two characters backslash plus
  ``n``, ``r``, ``t``; every other C0 control, DEL and C1 control becomes ``\\xNN`` (lower case hex);
  a lone surrogate U+DC80..U+DCFF becomes ``\\xNN`` of its byte (surrogateescape), any other lone
  surrogate ``\\uNNNN``. Everything else is unchanged; no truncation.
- ``would_detect_at(history, threshold_bits, now_ns) -> int | None``: ``history`` is ascending
  ``(ts_ns, total_bits)`` pairs; the first ``ts_ns <= now_ns`` whose total is ``>= threshold_bits``,
  else None. Not limited to the last 120 points.
- ``search_matches(roots, query) -> list[ProcKey]``: keys of the roots (snapshot order) whose identity
  or any node identity contains ``query`` literally; the empty query matches nothing. Called by the
  app as an attribute of the ``locard.tui.views`` module (so tests can count the calls).

Texts: what-if shows the badge ``what-if`` in ``#evidence`` and, when the root would have been
detected under the display threshold, a line ``would detect at +<t:.1f> s`` (seconds since the first
event of the replay, like ``crossed at``). The event filter shows in ``#sent-title`` (it holds the filter
name, with or without underscores) and is exactly ``Sent`` when the filter is ``all``. The keys panel
(``#keys``) holds the hints ``enter details``, ``w why``, ``/ search``, ``e filter``, ``c collapse``,
``y copy`` in both modes and ``←→ seek``, ``n/p finding``, ``[/] what-if``, ``0 reset``, ``f freeze``
in replay only.

What-if semantics: the display threshold PERSISTS across seeks (only ``r`` restart and ``0`` reset
it); "would detect at" is recomputed against the current replay time and never shows a later time.
The meter uses the display threshold too: with the total at or above it the meter bar is drawn with
solid glyphs (``█``), otherwise with ``░``.

Event filter: while the filter is anything but ``all``, freeze rows are hidden; ``all`` shows them
again in their original order among the payload rows.

Details: the evidence lines include an ``other  <bits>`` line when ``total_bits`` exceeds the shown
items by at least 0.05; activity rows show the label too.

Search rescans (calls ``views.search_matches``) only when the query changes or the set of root keys
and node identities in the snapshot changes: not on redraws, resizes, animation ticks, or live
frames that only change totals.

Seeking may take several event-loop turns: tests wait for the clock to land (``_moved``) between
consecutive seek keys.

Replay seeking: ``replay_clock_ns`` after a seek is the ``ts_ns`` of the last replay item with
``ts_ns <= target`` (the state equals a fresh replay through ``locard.replaying`` up to that item), the
target being clamped to the recording. ``n`` / ``p`` target the first finding (an item that emitted a
payload) strictly after / before the current clock. Tests use ``speed=FROZEN`` (1e-6) so playback does
not move the clock between a key and its check.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import threading
from pathlib import Path

import pytest

from locard.events import ProcKey
from locard.reader import replay
from locard.replaying import iter_replay, replay_pipeline
from locard.report import Evidence
from locard.snapshot import ActivityItem, NodeSnapshot, RootSnapshot, Snapshot
from locard.tui_frame import FRAME_VERSION, MAX_ACTIVITY_CHARS, FrameError, decode_frame, encode_frame
from tests.test_activity_frame import _edited, _item, _line, _set_item
from tests.test_activity_frame import _root as _codec_root
from tests.test_activity_frame import _snap as _codec_snap
from tests.test_tui import GIF_SAMPLE, SIZE, _app_class, _reference_at, _screen_text, _view, _wait_until
from tests.test_tui_fill import _tree
from tests.test_tui_live import NS, SCENARIO_TIMEOUT_S, T0, WAIT_S, Sensors, sensors  # noqa: F401
from tests.test_tui_live import _run as _run_live

FROZEN = 1e-6  # replay speed that leaves the clock where the last key put it
LOWER, RAISE = "left_square_bracket", "right_square_bracket"
STORY = (120, 32)
RAW_CONTROL = re.compile(r"[\x00-\x09\x0b-\x1f\x7f-\x9f\ud800-\udfff]")  # "\n" separates rows


def _cell_len(text: str) -> int:
    pytest.importorskip("textual")
    from rich.cells import cell_len

    return cell_len(text)


def _views():
    pytest.importorskip("textual")
    from locard.tui import views

    return views


def _run(coro_fn) -> None:
    asyncio.run(asyncio.wait_for(coro_fn(), SCENARIO_TIMEOUT_S))


# ---------------------------------------------------------------- replay helpers

_FIRST_NS = replay(GIF_SAMPLE)[0].ts_ns


def _recording_facts() -> tuple[list[int], int]:
    """Timestamps of the replay items that emitted a payload, and the last item's timestamp."""
    findings: list[int] = []
    last = 0
    for ts, _event, payloads in iter_replay(replay(GIF_SAMPLE), replay_pipeline()):
        last = ts
        if payloads:
            findings.append(ts)
    return findings, last


FINDINGS, END_NS = _recording_facts()


def _elapsed(app) -> float:
    return (app.replay_clock_ns - _FIRST_NS) / NS


def _payloads_until(ts_ns: int) -> list[dict]:
    out: list[dict] = []
    for ts, _event, payloads in iter_replay(replay(GIF_SAMPLE), replay_pipeline()):
        if ts > ts_ns:
            break
        out.extend(payloads)
    return out


def _without_ids(payloads: list[dict]) -> list[dict]:
    return [{k: v for k, v in p.items() if k != "event_id"} for p in payloads]


def _replay(**kwargs):
    return _app_class()(GIF_SAMPLE, speed=kwargs.pop("speed", FROZEN), **kwargs)


async def _started(pilot, app) -> None:
    await _wait_until(
        pilot, lambda: app.replay_clock_ns is not None and app.snapshot_ns == app.replay_clock_ns,
        "replay started",
    )


async def _moved(pilot, app, before: int, *, forward: bool) -> None:
    """Wait until a seek has landed: the clock moved and the snapshot caught up with it."""
    def landed() -> bool:
        clock = app.replay_clock_ns
        return (
            clock is not None and (clock > before if forward else clock < before)
            and app.snapshot_ns == clock
        )

    await _wait_until(pilot, landed, "seek to land")


async def _to_the_end(pilot, app) -> None:
    """Two ``right`` presses, waiting for the first to land, then the clamp at the end."""
    start = app.replay_clock_ns
    await pilot.press("right")
    await _moved(pilot, app, start, forward=True)
    await pilot.press("right")
    await _wait_until(pilot, lambda: app.finished and app.snapshot_ns == app.replay_clock_ns, "the end")


async def _finish(pilot, app) -> None:
    await _wait_until(pilot, lambda: app.finished, "replay to finish")
    await pilot.pause(0.2)


def _shown(app, selector: str) -> bool:
    return any(w.display and w.region.width > 0 and w.region.height > 0 for w in app.query(selector))


def _meter_line(text: str) -> str:
    return next(ln for ln in text.splitlines() if "│" in ln or "┿" in ln)


def _agents_row(app, needle: str) -> int:
    return next(i for i, line in enumerate(_view(app, "#agents").splitlines()) if needle in line)


# ---------------------------------------------------------------- live helpers


def _lroot(
    identity: str = "claude", pid: int = 12616, total: float = 5.0, threshold: float = 10.0, *,
    evidence=None, chain=None, ai_tool: str | None = "Claude Code", nodes=None, activity=(),
) -> RootSnapshot:
    key = ProcKey(pid, T0 - 5 * NS + pid)
    if evidence is None:
        evidence = (Evidence("taint", total, "customer export"),) if total else ()
    return RootSnapshot(
        key=key, identity=identity, chain=(identity,) if chain is None else tuple(chain),
        ai_tool=ai_tool, total_bits=total, threshold_bits=threshold, evidence=tuple(evidence),
        loop=None, nodes=(NodeSnapshot(key, None, identity),) if nodes is None else tuple(nodes),
        activity=tuple(activity),
    )


def _lframe(roots, at_s: float = 0.0, payloads=()) -> bytes:
    snap = Snapshot(roots=tuple(roots), events=100, enrolled_roots=len(roots), live_roots=len(roots))
    return encode_frame(T0 + int(at_s * NS), snap, list(payloads))


def _payload(
    kind: str, detail: str, process: str = "claude", *, action: str = "logged", domain: str = "api.example.com",
) -> dict:
    return {
        "event_type": kind, "process": process, "domain": domain, "action_taken": action,
        "evidence": [{"detector": "taint", "bits": 4.5, "detail": detail}],
    }


def _live_app(path: Path, **kwargs):
    return _app_class()(attach=path, **kwargs)


async def _show(pilot, app, sensor, roots, at_s: float, payloads=()) -> None:
    """Send one frame and wait until the app has taken it."""
    sensor.send(_lframe(roots, at_s, payloads))
    await _wait_until(pilot, lambda: app.snapshot_ns == T0 + int(at_s * NS), "frame", WAIT_S)
    await pilot.pause(0.1)


def _bits_rows(text: str) -> dict[str, tuple[float, int]]:
    """``{name: (bits, share %)}`` for the why rows ``<name>  <bits>  <share>%``."""
    rows = {}
    for line in text.splitlines():
        match = re.match(r"^\W*([A-Za-z_]+)\s+(\d+\.\d)\s+(\d+)%\s*$", line)
        if match:
            rows[match[1]] = (float(match[2]), int(match[3]))
    return rows


# ================================================================ pure helpers


@pytest.mark.parametrize("raw, expected", [
    ("plain text é 漢", "plain text é 漢"),
    ("a\nb\rc\td", "a\\nb\\rc\\td"),
    ("x\x1b[2Jy", "x\\x1b[2Jy"),
    ("\x00\x07\x7f", "\\x00\\x07\\x7f"),
    ("\x80\x9b\x9f", "\\x80\\x9b\\x9f"),
    ("a\udcffb", "a\\xffb"),
    ("a\ud800b", "a\\ud800b"),
    ("[bold red]x[/]", "[bold red]x[/]"),
])
def test_helper_display_safe_escapes_exactly_the_unsafe_characters(raw: str, expected: str) -> None:
    assert _views().display_safe(raw) == expected


def test_helper_display_safe_never_truncates() -> None:
    assert _views().display_safe("é" * 5000) == "é" * 5000


def test_helper_would_detect_at_finds_the_first_crossing_not_after_now() -> None:
    would_detect_at = _views().would_detect_at
    history = [(1, 0.0), (2, 3.0), (3, 7.5), (4, 9.0), (5, 7.0)]
    assert would_detect_at(history, 7.5, 5) == 3  # >=, and the first one
    assert would_detect_at(history, 7.5, 3) == 3
    assert would_detect_at(history, 7.5, 2) is None  # the crossing is in the future: never shown
    assert would_detect_at(history, 9.5, 5) is None
    assert would_detect_at([], 1.0, 5) is None
    assert would_detect_at(history, 0.5, 5) == 2


def test_helper_would_detect_at_is_not_limited_to_the_last_120_points() -> None:
    history = [(i, 0.0) for i in range(500)]
    history[3] = (3, 9.0)
    assert _views().would_detect_at(history, 5.0, 499) == 3


def test_helper_search_matches_is_literal_and_in_snapshot_order() -> None:
    views = _views()
    nodes = (NodeSnapshot(ProcKey(9, 9), None, "child.x"),)
    roots = [
        _lroot("claude-a", 1), _lroot("a[b", 2), _lroot("x(y", 3), _lroot("p*q", 4),
        _lroot("d\\e", 5), _lroot("plain", 6, nodes=nodes),
    ]
    keys = {r.identity: r.key for r in roots}
    assert views.search_matches(roots, "claude") == [keys["claude-a"]]
    for query, identity in (("[", "a[b"), ("(", "x(y"), ("*", "p*q"), ("\\", "d\\e")):
        assert views.search_matches(roots, query) == [keys[identity]], query
    assert views.search_matches(roots, ".*") == []  # not a regex
    assert views.search_matches(roots, "child.x") == [keys["plain"]]  # a node of the tree
    assert views.search_matches(roots, "child_x") == []
    assert views.search_matches(roots, "") == []
    assert views.search_matches(roots, "CLAUDE") == []  # case sensitive
    assert views.search_matches(roots, "a") == [keys[i] for i in ("claude-a", "a[b", "plain")]


# ================================================================ 1: details


def test_1_replay_details_show_what_the_snapshot_carries_and_esc_closes() -> None:
    async def scenario():
        app = _replay(speed=None)
        async with app.run_test(size=SIZE) as pilot:
            await _finish(pilot, app)
            assert not _shown(app, "#details")
            root = app.snapshot.roots[0]
            await pilot.press("enter")
            await _wait_until(pilot, lambda: _shown(app, "#details"), "details pane")
            text = _view(app, "#details")
            flat = " ".join(text.split())
            assert root.identity in text and root.ai_tool in text
            position = 0
            for name in root.chain:  # the chain, in order
                position = flat.index(name, position) + len(name)
            for item in root.evidence:
                assert any(item.detector in ln and f"{item.bits:.1f}" in ln for ln in text.splitlines()), text
                assert item.detail in flat
            assert re.search(r"^frozen\s+no\b", text, re.MULTILINE)
            await pilot.press("escape")
            await _wait_until(pilot, lambda: not _shown(app, "#details"), "details to close")
            assert app.is_running

    _run(scenario)


def test_1_replay_details_say_frozen_yes_for_a_frozen_root() -> None:
    async def scenario():
        app = _replay(speed=None, freeze=True)
        async with app.run_test(size=SIZE) as pilot:
            await _finish(pilot, app)
            await pilot.press("enter")
            await _wait_until(pilot, lambda: _shown(app, "#details"), "details pane")
            assert re.search(r"^frozen\s+yes\b", _view(app, "#details"), re.MULTILINE)

    _run(scenario)


def test_1_details_list_the_activity_rows_and_a_node_selection_shows_the_node(sensors) -> None:  # noqa: F811
    sensor = sensors.start()
    key = ProcKey(12616, T0 - 5 * NS + 12616)
    items = [
        ActivityItem(T0 + 1 * NS, "exec", key, "git", "git status --short", None),
        ActivityItem(T0 + 2 * NS, "open", key, "cat", "/srv/data/report.csv", "ACTIVITY-LABEL-X"),
    ]
    nodes = _tree(key, 4)
    root = _lroot("claude", 12616, 8.0, evidence=(  # 4.0 + 2.0 shown: 2.0 is "other"
        Evidence("taint", 4.0, "customer export"), Evidence("agent_loop", 2.0, "9 commands in 10 s"),
    ), chain=("sudo", "bash", "claude"), nodes=nodes, activity=items)

    async def scenario():
        app = _live_app(sensors.path)
        async with app.run_test(size=SIZE) as pilot:
            await _show(pilot, app, sensor, [root], 0.0)
            await pilot.press("enter")
            await _wait_until(pilot, lambda: _shown(app, "#details"), "details pane")
            text = _view(app, "#details")
            assert "git status --short" in text and "/srv/data/report.csv" in text
            assert "customer export" in text and "9 commands in 10 s" in text
            assert "ACTIVITY-LABEL-X" in text  # the activity label, not only the evidence detail
            assert any(re.match(r"^\W*other\s+2\.0\b", ln) for ln in text.splitlines()), text
            assert re.search(r"^frozen\s+no\b", text, re.MULTILINE)
            assert text.index("git status --short") < text.index("/srv/data/report.csv")  # oldest first
            assert "sudo" in text and "Claude Code" in text
            await pilot.press("escape")
            await _wait_until(pilot, lambda: not _shown(app, "#details"), "details to close")
            # select a node by mouse, then details name it
            await pilot.click("#agents", offset=(5, _agents_row(app, "child1")))
            await _wait_until(pilot, lambda: app.selected_node == nodes[1].key, "node selected")
            await pilot.press("enter")
            await _wait_until(pilot, lambda: _shown(app, "#details"), "details pane")
            assert "child1" in _view(app, "#details") and "claude" in _view(app, "#details")

    _run_live(scenario)


# ================================================================ 2: why


def test_2_replay_why_rows_sum_to_the_total_and_show_the_threshold() -> None:
    async def scenario():
        app = _replay(speed=None)
        async with app.run_test(size=SIZE) as pilot:
            await _finish(pilot, app)
            root = app.snapshot.roots[0]
            await pilot.press("w")
            await _wait_until(pilot, lambda: _shown(app, "#why"), "why panel")
            text = _view(app, "#why")
            assert text.splitlines()[0].startswith("Why") and root.identity in text.splitlines()[0]
            rows = _bits_rows(text)
            for item in root.evidence:
                assert item.detector in rows, text
                assert rows[item.detector][0] == pytest.approx(item.bits, abs=0.05)
            assert sum(bits for bits, _share in rows.values()) == pytest.approx(
                root.total_bits, abs=0.05 * len(rows)
            )
            assert re.search(rf"^total\s+{root.total_bits:.1f}\b", text, re.MULTILINE)
            assert re.search(rf"^threshold\s+{root.threshold_bits:.1f}\b", text, re.MULTILINE)
            assert "other" not in text  # nothing left over: the items are the whole total
            await pilot.press("escape")
            await _wait_until(pilot, lambda: not _shown(app, "#why"), "why to close")

    _run(scenario)


def test_2_live_why_has_an_other_row_shares_and_the_threshold(sensors) -> None:  # noqa: F811
    sensor = sensors.start()
    root = _lroot("claude", 12616, 20.0, 12.5, evidence=(
        Evidence("taint", 5.0, "customer export"), Evidence("agent_loop", 3.0, "loop"),
        Evidence("lineage", 2.0, "odd parent"),
    ))

    async def scenario():
        app = _live_app(sensors.path)
        async with app.run_test(size=SIZE) as pilot:
            await _show(pilot, app, sensor, [root], 0.0)
            await pilot.press("w")
            await _wait_until(pilot, lambda: _shown(app, "#why"), "why panel")
            text = _view(app, "#why")
            rows = _bits_rows(text)
            assert rows == {
                "taint": (5.0, 25), "agent_loop": (3.0, 15), "lineage": (2.0, 10), "other": (10.0, 50),
            }
            assert sum(bits for bits, _ in rows.values()) == pytest.approx(20.0)
            assert re.search(r"^total\s+20\.0\b", text, re.MULTILINE)
            assert re.search(r"^threshold\s+12\.5\b", text, re.MULTILINE)

    _run_live(scenario)


def test_2_a_root_with_total_zero_shows_no_shares_and_does_not_crash(sensors) -> None:  # noqa: F811
    sensor = sensors.start()

    async def scenario():
        app = _live_app(sensors.path)
        async with app.run_test(size=SIZE) as pilot:
            await _show(pilot, app, sensor, [_lroot("claude", 1, 0.0)], 0.0)
            await pilot.press("w")
            await _wait_until(pilot, lambda: _shown(app, "#why"), "why panel")
            text = _view(app, "#why")
            assert "%" not in text and re.search(r"^total\s+0\.0\b", text, re.MULTILINE)
            assert app.is_running
            await pilot.press("escape")
            await pilot.press("enter")
            await _wait_until(pilot, lambda: _shown(app, "#details"), "details pane")
            assert app.is_running

    _run_live(scenario)


# ================================================================ 3: seek


def test_3_right_then_left_returns_to_the_same_state_and_matches_a_fresh_replay() -> None:
    async def scenario():
        app = _replay()
        async with app.run_test(size=SIZE) as pilot:
            await _started(pilot, app)
            start_clock, start_snapshot = app.replay_clock_ns, app.snapshot
            await pilot.press("right")
            await _moved(pilot, app, start_clock, forward=True)
            assert abs(_elapsed(app) - 10.0) <= 1.0  # ticks come every second, so the gap is small
            assert app.snapshot == _reference_at(GIF_SAMPLE, app.snapshot_ns)
            # event_id is a fresh UUID per pipeline run; every other field must match
            assert _without_ids(app.payloads) == _without_ids(_payloads_until(app.replay_clock_ns))
            clock = app.replay_clock_ns
            await pilot.press("left")
            await _moved(pilot, app, clock, forward=False)
            assert app.replay_clock_ns == start_clock  # 10 s back from <= 10 s is the start
            assert app.snapshot == start_snapshot
            assert app.payloads == []

    _run(scenario)


def test_3_next_and_previous_finding_land_on_findings_and_stay_put_without_one() -> None:
    assert len(FINDINGS) == 2
    first, second = FINDINGS

    async def scenario():
        app = _replay()
        async with app.run_test(size=SIZE) as pilot:
            await _started(pilot, app)
            await pilot.press("p")  # nothing before the start
            await pilot.pause(0.3)
            assert app.replay_clock_ns < first
            clock = app.replay_clock_ns
            await pilot.press("n")
            await _moved(pilot, app, clock, forward=True)
            assert app.replay_clock_ns == first and len(app.payloads) == 1
            await pilot.press("n")
            await _moved(pilot, app, first, forward=True)
            assert app.replay_clock_ns == second and len(app.payloads) == 2
            await pilot.press("n")  # no next finding: stay
            await pilot.pause(0.3)
            assert app.replay_clock_ns == second
            await pilot.press("p")
            await _moved(pilot, app, second, forward=False)
            assert app.replay_clock_ns == first and len(app.payloads) == 1
            await pilot.press("p")  # no finding before the first: stay
            await pilot.pause(0.3)
            assert app.replay_clock_ns == first

    _run(scenario)


def test_3_seeking_clamps_at_the_end_and_back_to_the_start() -> None:
    async def scenario():
        app = _replay()
        async with app.run_test(size=SIZE) as pilot:
            await _started(pilot, app)
            start = app.replay_clock_ns
            await pilot.press("left")  # before the start: stay
            await pilot.pause(0.3)
            assert app.replay_clock_ns == start and not app.finished
            await pilot.press("right")
            await _moved(pilot, app, start, forward=True)
            clock = app.replay_clock_ns
            await pilot.press("right")  # 20 s > the 12.9 s recording: the end
            await _wait_until(pilot, lambda: app.finished and app.snapshot_ns == app.replay_clock_ns, "the end")
            assert app.replay_clock_ns == END_NS > clock
            await pilot.press("right")  # past the end: stay at the end
            await pilot.pause(0.3)
            assert app.finished and app.replay_clock_ns == END_NS
            assert "replay finished" in _view(app, "#status")

    _run(scenario)


def test_3_seeking_while_paused_stays_paused() -> None:
    async def scenario():
        app = _replay(speed=4.0)  # a running timer would move the clock by seconds in 0.5 s
        async with app.run_test(size=SIZE) as pilot:
            await _started(pilot, app)
            await pilot.press("space")
            await _wait_until(pilot, lambda: "paused" in _view(app, "#status"), "paused")
            start = app.replay_clock_ns
            await pilot.press("right")
            await _moved(pilot, app, start, forward=True)
            assert "paused" in _view(app, "#status")
            clock = app.replay_clock_ns
            await pilot.pause(0.5)  # a negative check: nothing may move
            assert app.replay_clock_ns == clock and not app.finished
            await pilot.press("left")  # the seek that must not restart the timer unpaused
            await _moved(pilot, app, clock, forward=False)
            assert "paused" in _view(app, "#status")
            back = app.replay_clock_ns
            await pilot.pause(0.5)
            assert app.replay_clock_ns == back and "paused" in _view(app, "#status")

    _run(scenario)


def test_3_seeking_back_after_the_end_resumes_playback() -> None:
    async def scenario():
        app = _replay()
        async with app.run_test(size=SIZE) as pilot:
            await _started(pilot, app)
            await _to_the_end(pilot, app)
            end = app.replay_clock_ns
            await pilot.press("left")
            await _moved(pilot, app, end, forward=False)
            assert not app.finished
            assert abs(_elapsed(app) - ((END_NS - _FIRST_NS) / NS - 10.0)) <= 1.0  # 10 s back, not the start
            assert "replay finished" not in _view(app, "#status")
            await pilot.press(*["plus"] * 26)  # 1e-6 * 2**26 is about 67x
            await _finish(pilot, app)
            assert app.replay_clock_ns == END_NS and len(app.payloads) == 2

    _run(scenario)


def test_3_seeking_back_removes_the_freeze_the_crossing_and_the_later_payloads() -> None:
    async def scenario():
        app = _replay(freeze=True)
        async with app.run_test(size=SIZE) as pilot:
            await _started(pilot, app)
            await _to_the_end(pilot, app)
            await _wait_until(pilot, lambda: "⏸" in _view(app, "#events"), "the freeze row")
            assert "⏸" in _view(app, "#events") and "⏸" in _view(app, "#agents")
            assert "crossed at" in _view(app, "#evidence")
            assert [p["event_type"] for p in app.payloads] == ["taint_flow", "agent_detected"]
            end = app.replay_clock_ns
            await pilot.press("left")  # about 2.9 s: before the first finding
            await _moved(pilot, app, end, forward=False)
            assert abs(_elapsed(app) - ((END_NS - _FIRST_NS) / NS - 10.0)) <= 1.0  # 10 s back, not the start
            assert app.replay_clock_ns < FINDINGS[0] and app.payloads == []
            await _wait_until(pilot, lambda: "⏸" not in _screen_text(app), "freeze gone")
            assert "⏸" not in _screen_text(app)
            assert "crossed at" not in _view(app, "#evidence")
            assert "taint_flow" not in _view(app, "#events")
            assert app.snapshot == _reference_at(GIF_SAMPLE, app.snapshot_ns)

    _run(scenario)


def test_3_seek_keys_do_nothing_in_live_mode(sensors) -> None:  # noqa: F811
    sensor = sensors.start()

    async def scenario():
        app = _live_app(sensors.path)
        async with app.run_test(size=SIZE) as pilot:
            await _show(pilot, app, sensor, [_lroot()], 0.0, [_payload("taint_flow", "label-one")])
            before = (app.snapshot_ns, _view(app, "#status"), _view(app, "#events"), len(app.payloads))
            await pilot.press("left", "right", "n", "p")
            await pilot.pause(0.3)
            assert (app.snapshot_ns, _view(app, "#status"), _view(app, "#events"), len(app.payloads)) == before
            assert app.is_running

    _run_live(scenario)


def test_3_seek_keys_do_nothing_before_the_recording_is_loaded(monkeypatch) -> None:
    import locard.tui.app as app_module

    release = threading.Event()
    real_replay = app_module.replay

    def slow_replay(path):
        assert release.wait(30), "test never released the load"
        return real_replay(path)

    monkeypatch.setattr(app_module, "replay", slow_replay)

    async def scenario():
        app = _replay()
        try:
            async with app.run_test(size=SIZE) as pilot:
                await pilot.pause(0.3)
                assert "loading" in _view(app, "#status")
                await pilot.press("left", "right", "n", "p", LOWER, RAISE, "0", "f")
                await pilot.pause(0.3)
                assert app.is_running and app.replay_clock_ns is None and "loading" in _view(app, "#status")
                release.set()
                await _started(pilot, app)
                assert _elapsed(app) < 1.0  # the early keys did not move the replay
        finally:
            release.set()

    _run(scenario)


# ================================================================ 4: what-if


def test_4_lowering_the_threshold_marks_detected_names_the_time_and_leaves_findings_alone() -> None:
    first = FINDINGS[0]

    async def scenario():
        app = _replay()
        async with app.run_test(size=SIZE) as pilot:
            await _started(pilot, app)
            await pilot.press("n")  # the taint flow: 8.0 bits against the configured 10.0
            await _wait_until(pilot, lambda: app.replay_clock_ns == first, "first finding")
            await pilot.pause(0.2)
            payloads = [dict(p) for p in app.payloads]
            assert "what-if" not in _screen_text(app) and app.what_if_bits is None
            assert "8.0 of 10.0 bits" in _view(app, "#evidence") and "would detect" not in _view(app, "#evidence")
            meter = _meter_line(_view(app, "#evidence"))
            assert "│" in meter and "┿" not in meter  # not detected: threshold tick uncrossed
            await pilot.press(*[LOWER] * 5)  # 5 x 0.5 bit: 10.0 -> 7.5, below the 8.0 total
            await _wait_until(pilot, lambda: app.what_if_bits == 7.5, "what-if threshold")
            await _wait_until(pilot, lambda: "8.0 of 7.5 bits" in _view(app, "#evidence"), "meter text")
            evidence = _view(app, "#evidence")
            await _wait_until(pilot, lambda: "┿" in _meter_line(_view(app, "#evidence")), "crossed meter")
            assert "│" not in _meter_line(_view(app, "#evidence"))  # detected under the display threshold
            assert "what-if" in evidence
            shown = (first - _FIRST_NS) / NS
            assert f"would detect at +{shown:.1f} s" in evidence
            assert app.payloads == payloads and len(app.payloads) == 1  # findings are not recomputed
            assert app.snapshot.roots[0].threshold_bits == 10.0  # nor the configured threshold
            await pilot.press(RAISE)
            await _wait_until(pilot, lambda: app.what_if_bits == 8.0, "8.0")
            await pilot.press("0")
            await _wait_until(pilot, lambda: app.what_if_bits is None, "reset")
            await _wait_until(pilot, lambda: "8.0 of 10.0 bits" in _view(app, "#evidence"), "meter text")
            assert "what-if" not in _screen_text(app) and "would detect" not in _view(app, "#evidence")
            await _wait_until(pilot, lambda: "│" in _meter_line(_view(app, "#evidence")), "uncrossed meter")
            assert app.payloads == payloads

    _run(scenario)


def test_4_the_badge_goes_away_when_the_display_threshold_is_back_at_the_configured_one() -> None:
    async def scenario():
        app = _replay()
        async with app.run_test(size=SIZE) as pilot:
            await _started(pilot, app)
            await pilot.press("n")
            await _wait_until(pilot, lambda: app.replay_clock_ns == FINDINGS[0], "first finding")
            await pilot.press(LOWER)
            await _wait_until(pilot, lambda: app.what_if_bits == 9.5, "9.5")
            await _wait_until(pilot, lambda: "what-if" in _view(app, "#evidence"), "badge")
            await pilot.press(RAISE)
            await _wait_until(pilot, lambda: app.what_if_bits is None, "back to configured")
            await _wait_until(pilot, lambda: "what-if" not in _screen_text(app), "badge to go")

    _run(scenario)


def test_4_the_threshold_floors_at_half_a_bit_and_nothing_crashes() -> None:
    async def scenario():
        app = _replay()
        async with app.run_test(size=SIZE) as pilot:
            await _started(pilot, app)
            await pilot.press("n")
            await _wait_until(pilot, lambda: app.replay_clock_ns == FINDINGS[0], "first finding")
            await pilot.press(*[LOWER] * 30)
            await _wait_until(pilot, lambda: app.what_if_bits == 0.5, "the floor")
            await _wait_until(pilot, lambda: "of 0.5 bits" in _view(app, "#evidence"), "meter text")
            assert app.is_running

    _run(scenario)


def test_4_would_detect_at_never_shows_a_time_after_the_current_replay_time() -> None:
    async def scenario():
        app = _replay()
        async with app.run_test(size=SIZE) as pilot:
            await _started(pilot, app)
            await _to_the_end(pilot, app)
            await pilot.press(*[LOWER] * 10)  # 10 x 0.5 bit: 10.0 -> 5.0
            await _wait_until(pilot, lambda: app.what_if_bits == 5.0, "5.0")
            shown = (FINDINGS[0] - _FIRST_NS) / NS
            await _wait_until(
                pilot, lambda: f"would detect at +{shown:.1f} s" in _view(app, "#evidence"), "the line"
            )
            end = app.replay_clock_ns
            await pilot.press("left")  # about 2.9 s: before the first finding
            await _moved(pilot, app, end, forward=False)
            assert abs(_elapsed(app) - ((END_NS - _FIRST_NS) / NS - 10.0)) <= 1.0
            assert app.what_if_bits == 5.0  # the what-if value persists across a seek
            await _wait_until(pilot, lambda: "of 5.0 bits" in _view(app, "#evidence"), "meter text")
            await _wait_until(pilot, lambda: "would detect" not in _view(app, "#evidence"), "line gone")
            assert f"+{shown:.1f} s" not in _view(app, "#evidence")

    _run(scenario)


def test_4_pressing_what_if_keys_never_reruns_the_replay(monkeypatch) -> None:
    import locard.replaying as replaying

    calls = []
    real_iter, real_pipeline = replaying.iter_replay, replaying.replay_pipeline

    def counting_iter(*args, **kwargs):
        calls.append("iter_replay")
        return real_iter(*args, **kwargs)

    def counting_pipeline(*args, **kwargs):
        calls.append("replay_pipeline")
        return real_pipeline(*args, **kwargs)

    monkeypatch.setattr(replaying, "iter_replay", counting_iter)
    monkeypatch.setattr(replaying, "replay_pipeline", counting_pipeline)

    async def scenario():
        app = _replay()
        async with app.run_test(size=SIZE) as pilot:
            await _started(pilot, app)
            await pilot.press("n")
            await _wait_until(pilot, lambda: app.replay_clock_ns == FINDINGS[0], "first finding")
            before = list(calls)
            await pilot.press(*([LOWER] * 8 + [RAISE] * 8 + ["0"]))
            await pilot.pause(0.3)
            assert calls == before

    _run(scenario)


def test_4_what_if_keys_do_nothing_in_live_mode(sensors) -> None:  # noqa: F811
    sensor = sensors.start()

    async def scenario():
        app = _live_app(sensors.path)
        async with app.run_test(size=SIZE) as pilot:
            await _show(pilot, app, sensor, [_lroot("claude", 1, 5.0)], 0.0)
            await pilot.press(*[LOWER] * 3, RAISE, "0")
            await pilot.pause(0.3)
            assert app.what_if_bits is None and "what-if" not in _screen_text(app)
            assert "5.0 of 10.0 bits" in _view(app, "#evidence")

    _run_live(scenario)


def test_4_restart_resets_the_what_if_threshold() -> None:
    async def scenario():
        app = _replay()
        async with app.run_test(size=SIZE) as pilot:
            await _started(pilot, app)
            await pilot.press("n")
            await _wait_until(pilot, lambda: app.replay_clock_ns == FINDINGS[0], "first finding")
            await pilot.press(LOWER)
            await _wait_until(pilot, lambda: app.what_if_bits == 9.5, "9.5")
            await pilot.press("r")
            await _wait_until(pilot, lambda: app.what_if_bits is None, "reset by restart")

    _run(scenario)


# ================================================================ 5: search


def _three_roots() -> list[RootSnapshot]:
    return [_lroot("claude-a", 1, 9.0), _lroot("claude-b", 2, 5.0), _lroot("codex", 3, 1.0)]


def test_5_search_selects_the_match_and_no_match_keeps_the_selection(sensors) -> None:  # noqa: F811
    sensor = sensors.start()
    roots = _three_roots()
    keys = {r.identity: r.key for r in roots}

    async def scenario():
        app = _live_app(sensors.path)
        async with app.run_test(size=SIZE) as pilot:
            await _show(pilot, app, sensor, roots, 0.0)
            assert app.selected_key == keys["claude-a"]  # the strongest
            await pilot.press("slash")
            await _wait_until(pilot, lambda: _shown(app, "#search"), "search input")
            app.query_one("#search").value = "codex"
            await _wait_until(pilot, lambda: app.selected_key == keys["codex"], "selection follows")
            app.query_one("#search").value = "zzz-nothing"
            await _wait_until(pilot, lambda: "no match" in (app.last_message or ""), "no match")
            assert "no match" in _view(app, "#status")
            assert app.selected_key == keys["codex"]  # unchanged
            await pilot.press("escape")
            await _wait_until(pilot, lambda: not _shown(app, "#search"), "search to close")
            assert app.selected_key == keys["codex"] and app.is_running

    _run_live(scenario)


def test_5_search_also_finds_a_node_and_selects_its_root(sensors) -> None:  # noqa: F811
    sensor = sensors.start()
    root = _lroot("claude", 12616, 5.0, nodes=_tree(ProcKey(12616, T0 - 5 * NS + 12616), 5))
    other = _lroot("codex", 3, 1.0)

    async def scenario():
        app = _live_app(sensors.path)
        async with app.run_test(size=SIZE) as pilot:
            await _show(pilot, app, sensor, [root, other], 0.0)
            app.selected_key = other.key
            await pilot.press("slash")
            await _wait_until(pilot, lambda: _shown(app, "#search"), "search input")
            app.query_one("#search").value = "child3"
            await _wait_until(pilot, lambda: app.selected_key == root.key, "root of the node")

    _run_live(scenario)


@pytest.mark.parametrize("query, identity", [("[", "a[b"), ("(", "x(y"), ("*", "p*q"), ("\\", "d\\e")])
def test_5_search_matches_special_characters_literally(sensors, query: str, identity: str) -> None:  # noqa: F811
    sensor = sensors.start()
    roots = [_lroot("plain", 1, 9.0), _lroot("a[b", 2, 1.0), _lroot("x(y", 3, 1.0),
             _lroot("p*q", 4, 1.0), _lroot("d\\e", 5, 1.0)]
    target = next(r.key for r in roots if r.identity == identity)

    async def scenario():
        app = _live_app(sensors.path)
        async with app.run_test(size=SIZE) as pilot:
            await _show(pilot, app, sensor, roots, 0.0)
            await pilot.press("slash")
            await _wait_until(pilot, lambda: _shown(app, "#search"), "search input")
            app.query_one("#search").value = query
            await _wait_until(pilot, lambda: app.selected_key == target, "the literal match")
            assert app.is_running

    _run_live(scenario)


def test_5_typing_into_search_never_fires_an_app_binding(sensors) -> None:  # noqa: F811
    sensor = sensors.start()
    roots = [_lroot("qemu [0", 1, 3.0), _lroot("other", 2, 9.0)]

    async def scenario():
        app = _live_app(sensors.path)
        async with app.run_test(size=SIZE) as pilot:
            await _show(pilot, app, sensor, roots, 0.0)
            await pilot.press("slash")
            await _wait_until(pilot, lambda: _shown(app, "#search"), "search input")
            # q quits, space pauses, [ and 0 are what-if keys, up and down select a root
            await pilot.press("q", "e", "m", "u", "space", "left_square_bracket", "0")
            await pilot.pause(0.3)
            assert app.is_running
            assert app.query_one("#search").value == "qemu [0"
            assert "paused" not in _view(app, "#status")
            assert app.what_if_bits is None and app.event_filter == "all"
            assert app.selected_key == roots[0].key  # the query found it
            await pilot.press("down")  # with two roots a hijacked arrow would move the selection
            await pilot.pause(0.2)
            assert app.selected_key == roots[0].key
            await pilot.press("up")
            await pilot.pause(0.2)
            assert app.selected_key == roots[0].key
            await pilot.press("escape")
            await _wait_until(pilot, lambda: not _shown(app, "#search"), "search to close")
            await pilot.press("space")  # normal keys work again
            await _wait_until(pilot, lambda: "paused" in _view(app, "#status"), "paused")

    _run_live(scenario)


def test_5_ctrl_n_cycles_the_matches_and_stays_in_bounds_when_matches_vanish(sensors) -> None:  # noqa: F811
    sensor = sensors.start()
    roots = [_lroot("claude-a", 1, 9.0), _lroot("claude-b", 2, 5.0), _lroot("claude-c", 3, 1.0),
             _lroot("codex", 4, 0.5)]
    keys = [r.key for r in roots]

    async def scenario():
        app = _live_app(sensors.path)
        async with app.run_test(size=SIZE) as pilot:
            await _show(pilot, app, sensor, roots, 0.0)
            await pilot.press("slash")
            await _wait_until(pilot, lambda: _shown(app, "#search"), "search input")
            app.query_one("#search").value = "claude"
            await _wait_until(pilot, lambda: app.selected_key == keys[0], "first match")
            await pilot.press("ctrl+n")
            await _wait_until(pilot, lambda: app.selected_key == keys[1], "second match")
            await pilot.press("ctrl+n")
            await _wait_until(pilot, lambda: app.selected_key == keys[2], "third match")
            await pilot.press("ctrl+n")  # wraps round
            await _wait_until(pilot, lambda: app.selected_key == keys[0], "wrapped")
            await pilot.press("ctrl+n", "ctrl+n")  # index 2 again
            await _wait_until(pilot, lambda: app.selected_key == keys[2], "third again")
            await _show(pilot, app, sensor, [roots[0], roots[3]], 1.0)  # only one match is left
            await pilot.press("ctrl+n", "ctrl+n")
            await pilot.pause(0.3)
            assert app.is_running and app.selected_key == keys[0]
            await _show(pilot, app, sensor, [roots[3]], 2.0)  # none left
            await pilot.press("ctrl+n")
            await pilot.pause(0.3)
            assert app.is_running

    _run_live(scenario)


def test_5_typing_into_search_never_fires_a_replay_binding() -> None:
    async def scenario():
        app = _replay()
        copied = _capture(app)
        async with app.run_test(size=SIZE) as pilot:
            await _started(pilot, app)
            clock = app.replay_clock_ns
            await pilot.press("slash")
            await _wait_until(pilot, lambda: _shown(app, "#search"), "search input")
            # n p seek, f freeze, c collapse, y copy, e filter, w why, [ 0 what-if, r restart
            await pilot.press("n", "p", "f", "c", "y", "e", "w", "left_square_bracket", "0", "r")
            await _wait_until(pilot, lambda: app.query_one("#search").value == "npfcyew[0r", "typed text")
            assert app.replay_clock_ns == clock and app.what_if_bits is None
            assert app.freeze_simulated is False and app.event_filter == "all" and copied == []
            assert not _shown(app, "#why") and app.is_running

    _run(scenario)


def _counting_search(monkeypatch) -> list[str]:
    views = _views()
    calls: list[str] = []
    real = views.search_matches

    def counting(roots, query):
        calls.append(query)
        return real(roots, query)

    monkeypatch.setattr(views, "search_matches", counting)
    return calls


def test_5_search_does_not_rescan_on_redraws_when_query_and_snapshot_are_unchanged(monkeypatch) -> None:
    calls = _counting_search(monkeypatch)

    async def scenario():
        app = _replay()
        async with app.run_test(size=(100, 30)) as pilot:
            await _started(pilot, app)
            await pilot.press("n")  # a snapshot with a root
            await _wait_until(pilot, lambda: app.snapshot is not None and app.snapshot.roots, "a root")
            await pilot.press("slash")
            await _wait_until(pilot, lambda: _shown(app, "#search"), "search input")
            app.query_one("#search").value = "claude"
            await _wait_until(pilot, lambda: bool(calls), "the search to run")
            await _wait_until(pilot, lambda: app.selected_key == app.snapshot.roots[0].key, "selected")
            before = len(calls)
            for width in (99, 98, 97, 96, 95):  # each resize redraws every view
                await pilot.resize_terminal(width, 30)
                await _wait_until(pilot, lambda: app.size.width == width, "resize")
            assert len(calls) == before

    _run(scenario)


def test_5_search_does_not_rescan_on_live_frames_that_only_change_totals(sensors, monkeypatch) -> None:  # noqa: F811
    calls = _counting_search(monkeypatch)
    sensor = sensors.start()

    async def scenario():
        app = _live_app(sensors.path)
        async with app.run_test(size=SIZE) as pilot:
            await _show(pilot, app, sensor, _three_roots(), 0.0)
            await pilot.press("slash")
            await _wait_until(pilot, lambda: _shown(app, "#search"), "search input")
            app.query_one("#search").value = "claude"
            await _wait_until(pilot, lambda: bool(calls), "the search to run")
            before = len(calls)
            for k in range(1, 6):  # same roots, same nodes, new totals
                roots = [_lroot("claude-a", 1, 9.0 - k * 0.1), _lroot("claude-b", 2, 5.0 + k * 0.1),
                         _lroot("codex", 3, 1.0)]
                await _show(pilot, app, sensor, roots, float(k))
            assert len(calls) == before

    _run_live(scenario)


# ================================================================ 6: event filter


def _filter_lines(app) -> list[str]:
    return [ln for ln in _view(app, "#events").splitlines() if ln.strip()]


def test_6_filter_cycles_shows_only_matching_lines_and_all_restores_the_order() -> None:
    async def scenario():
        app = _replay(speed=None, freeze=True)
        async with app.run_test(size=SIZE) as pilot:
            await _finish(pilot, app)
            everything = _filter_lines(app)
            assert any("⏸" in ln for ln in everything)
            assert app.event_filter == "all" and _view(app, "#sent-title").strip() == "Sent"

            async def step(name: str) -> str:
                await pilot.press("e")
                await _wait_until(pilot, lambda: app.event_filter == name, name)
                await _wait_until(pilot, lambda: "⏸" not in _view(app, "#events"), "freeze rows hidden")
                title = _view(app, "#sent-title")
                assert name in title or name.replace("_", " ") in title
                return _view(app, "#events")

            text = await step("agent_detected")
            assert "agent_detected" in text and "taint_flow" not in text
            text = await step("taint_flow")
            assert "taint_flow" in text and "agent_detected" not in text
            text = await step("canary_touch")
            assert "taint_flow" not in text and "agent_detected" not in text
            text = await step("local_model")
            assert "taint_flow" not in text and "agent_detected" not in text
            await pilot.press("e")
            await _wait_until(pilot, lambda: app.event_filter == "all", "all again")
            await _wait_until(pilot, lambda: _filter_lines(app) == everything, "every line back, in order")
            assert _view(app, "#sent-title").strip() == "Sent"

    _run(scenario)


def test_6_new_payloads_that_do_not_match_stay_hidden_and_a_resize_keeps_the_filter(sensors) -> None:  # noqa: F811
    sensor = sensors.start()

    async def scenario():
        app = _live_app(sensors.path)
        async with app.run_test(size=SIZE) as pilot:
            await _show(pilot, app, sensor, [_lroot()], 0.0, [_payload("taint_flow", "TAINT-ONE")])
            await pilot.press("e", "e")  # all -> agent_detected -> taint_flow
            await _wait_until(pilot, lambda: app.event_filter == "taint_flow", "taint_flow")
            await _show(pilot, app, sensor, [_lroot()], 1.0, [_payload("agent_detected", "d", "claude")])
            await _wait_until(pilot, lambda: len(app.payloads) == 2, "the second payload")
            await _wait_until(pilot, lambda: "TAINT-ONE" in _view(app, "#events"), "the shown payload")
            assert "agent_detected" not in _view(app, "#events")
            await pilot.resize_terminal(*STORY)  # re-formats every kept row
            await _wait_until(pilot, lambda: "taint flow" in _view(app, "#events"), "story format")
            assert "TAINT-ONE" in _view(app, "#events")
            assert "agent detected" not in _view(app, "#events") and "agent_detected" not in _view(app, "#events")
            # a blocked payload while filtered: its payload line shows, its freeze row stays hidden
            blocked = _payload("taint_flow", "TAINT-BLOCKED", action="blocked")
            await _show(pilot, app, sensor, [_lroot()], 2.0, [blocked])
            await _wait_until(pilot, lambda: len(app.payloads) == 3, "the blocked payload")
            await _wait_until(pilot, lambda: "TAINT-BLOCKED" in _view(app, "#events"), "its line")
            assert "⏸" not in _view(app, "#events")
            await pilot.press("e", "e", "e")  # canary_touch, local_model, all
            await _wait_until(pilot, lambda: app.event_filter == "all", "all")
            await _wait_until(pilot, lambda: "agent detected" in _view(app, "#events"), "restored")
            await _wait_until(pilot, lambda: "⏸" in _view(app, "#events"), "the freeze row is back")
            text = _view(app, "#events")
            assert text.index("TAINT-ONE") < text.index("agent detected") < text.index("TAINT-BLOCKED") < text.index("⏸")

    _run_live(scenario)


# ================================================================ 7: collapse


def _collapse_scene():
    key = ProcKey(12616, T0 - 5 * NS + 12616)
    # child1 -> child4, child5; child4 -> child6 (a grandchild); child2 -> child7; child3 has none.
    parents = {1: 0, 2: 0, 3: 0, 4: 1, 5: 1, 6: 4, 7: 2}
    keys = [key] + [ProcKey(20_000 + i, key.start_ns + i * 1_000_000) for i in range(1, 8)]
    nodes = tuple(
        NodeSnapshot(keys[i], None if i == 0 else keys[parents[i]], "claude" if i == 0 else f"child{i}")
        for i in range(8)
    )
    return _lroot("claude", 12616, 5.0, nodes=nodes), nodes


def test_7_collapse_hides_descendants_with_a_count_and_expand_restores(sensors) -> None:  # noqa: F811
    sensor = sensors.start()
    root, nodes = _collapse_scene()

    async def scenario():
        app = _live_app(sensors.path)
        async with app.run_test(size=SIZE) as pilot:
            await _show(pilot, app, sensor, [root], 0.0)
            default_rows = _view(app, "#agents")
            for name in ("child1", "child4", "child5", "child6", "child7"):
                assert name in default_rows
            assert "+" not in default_rows  # default rows carry no new glyph
            await pilot.click("#agents", offset=(5, _agents_row(app, "child1")))
            await _wait_until(pilot, lambda: app.selected_node == nodes[1].key, "node selected")
            await pilot.pause(0.2)
            before = _view(app, "#agents")  # the tree with the node selected, expanded
            await pilot.press("c")
            await _wait_until(pilot, lambda: nodes[1].key in app.collapsed, "collapsed")
            await _wait_until(pilot, lambda: "child4" not in _view(app, "#agents"), "children hidden")
            after = _view(app, "#agents")
            assert "child5" not in after and "child6" not in after and "child7" in after
            assert "+3" in next(ln for ln in after.splitlines() if "child1" in ln)  # all descendants, not children
            assert "more" not in after  # the hidden rows are not counted again as an overflow
            await pilot.press("c")
            await _wait_until(pilot, lambda: not app.collapsed, "expanded")
            await _wait_until(pilot, lambda: _view(app, "#agents") == before, "rows restored")

    _run_live(scenario)


def test_7_a_collapsed_node_that_is_pruned_leaves_no_state(sensors) -> None:  # noqa: F811
    sensor = sensors.start()
    root, nodes = _collapse_scene()
    smaller = _lroot("claude", 12616, 5.0, nodes=nodes[:1] + nodes[2:4])  # child1 and its subtree gone

    async def scenario():
        app = _live_app(sensors.path)
        async with app.run_test(size=SIZE) as pilot:
            await _show(pilot, app, sensor, [root], 0.0)
            await pilot.click("#agents", offset=(5, _agents_row(app, "child1")))
            await _wait_until(pilot, lambda: app.selected_node == nodes[1].key, "node selected")
            await pilot.press("c")
            await _wait_until(pilot, lambda: nodes[1].key in app.collapsed, "collapsed")
            await _show(pilot, app, sensor, [smaller], 1.0)
            assert not app.collapsed and app.is_running

    _run_live(scenario)


# ================================================================ 8: mouse


def test_8_a_click_on_a_root_row_selects_it(sensors) -> None:  # noqa: F811
    sensor = sensors.start()
    roots = _three_roots()

    async def scenario():
        app = _live_app(sensors.path)
        async with app.run_test(size=SIZE) as pilot:
            await _show(pilot, app, sensor, roots, 0.0)
            assert app.selected_key == roots[0].key
            await pilot.click("#agents", offset=(3, _agents_row(app, "codex")))
            await _wait_until(pilot, lambda: app.selected_key == roots[2].key, "codex selected")
            assert app.selected_node is None
            await pilot.click("#agents", offset=(3, _agents_row(app, "claude-b")))
            await _wait_until(pilot, lambda: app.selected_key == roots[1].key, "claude-b selected")

    _run_live(scenario)


# ================================================================ 9: copy


def _capture(app) -> list[str]:
    copied: list[str] = []
    app.copy_to_clipboard = copied.append  # the Textual App method; OSC 52 in a real terminal
    return copied


def test_9_y_copies_the_newest_shown_payload_as_one_ascii_json_line(sensors) -> None:  # noqa: F811
    sensor = sensors.start()
    # The wire payloads name the process by a pseudonym; the local names must never be copied.
    first = _payload("taint_flow", "TAINT-ONE", "h_deadbeef")
    second = _payload("agent_detected", "d", "h_deadbeef")
    activity = [ActivityItem(T0 + NS, "open", ProcKey(12616, T0 - 5 * NS + 12616), "cat",
                             "SECRET-MARKER /srv/customers.csv", "customer export")]
    root = _lroot("LOCAL-PRIVATE-AGENT", 12616, 5.0, chain=("LOCAL-SHELL", "LOCAL-PRIVATE-AGENT"),
                  activity=activity)

    async def scenario():
        app = _live_app(sensors.path)
        copied = _capture(app)
        async with app.run_test(size=SIZE) as pilot:
            await _show(pilot, app, sensor, [root], 0.0, [first])
            await _show(pilot, app, sensor, [root], 1.0, [second])
            await pilot.press("y")
            await _wait_until(pilot, lambda: len(copied) == 1, "a copy")
            assert copied[0] == json.dumps(second, ensure_ascii=True) and "\n" not in copied[0]
            assert "copied" in (app.last_message or "") and "copied" in _view(app, "#status")
            await pilot.press("e", "e")  # filter taint_flow: the newest *shown* is the first payload
            await _wait_until(pilot, lambda: app.event_filter == "taint_flow", "filter")
            await pilot.press("y")
            await _wait_until(pilot, lambda: len(copied) == 2, "second copy")
            assert copied[1] == json.dumps(first, ensure_ascii=True)
            await pilot.press("e")  # canary_touch: payloads exist but none is shown
            await _wait_until(pilot, lambda: app.event_filter == "canary_touch", "filter")
            await pilot.press("y")
            await _wait_until(pilot, lambda: "nothing to copy" in (app.last_message or ""), "message")
            assert len(copied) == 2  # a hidden payload is never copied
            await pilot.press("e", "e")  # local_model, all
            await _wait_until(pilot, lambda: app.event_filter == "all", "all")
            await pilot.press("enter")  # with the details open (they list the activity), still nothing leaks
            await _wait_until(pilot, lambda: _shown(app, "#details"), "details")
            await pilot.press("y")
            await _wait_until(pilot, lambda: len(copied) == 3, "third copy")
            assert copied[2] == json.dumps(second, ensure_ascii=True)
            for text in copied:
                for private in ("SECRET-MARKER", "customers.csv", "LOCAL-PRIVATE-AGENT", "LOCAL-SHELL"):
                    assert private not in text, private

    _run_live(scenario)


def test_9_y_with_a_freeze_row_as_the_newest_sent_line_copies_the_blocked_payload(sensors) -> None:  # noqa: F811
    sensor = sensors.start()
    blocked = _payload("taint_flow", "TAINT-BLOCKED", "h_deadbeef", action="blocked")

    async def scenario():
        app = _live_app(sensors.path)
        copied = _capture(app)
        async with app.run_test(size=SIZE) as pilot:
            await _show(pilot, app, sensor, [_lroot("LOCAL-PRIVATE-AGENT")], 0.0, [blocked])
            await _wait_until(pilot, lambda: "⏸" in _view(app, "#events"), "the freeze row")
            await pilot.press("y")
            await _wait_until(pilot, lambda: len(copied) == 1, "a copy")
            assert copied[0] == json.dumps(blocked, ensure_ascii=True)
            assert "LOCAL-PRIVATE-AGENT" not in copied[0]

    _run_live(scenario)


def test_9_a_payload_with_control_characters_and_a_lone_surrogate_copies_as_escaped_ascii(sensors) -> None:  # noqa: F811
    sensor = sensors.start()
    nasty = _payload("taint_flow", "a\nb\x1bc\x9bd\udcffe")

    async def scenario():
        app = _live_app(sensors.path)
        copied = _capture(app)
        async with app.run_test(size=SIZE) as pilot:
            await _show(pilot, app, sensor, [_lroot()], 0.0, [nasty])
            await pilot.press("y")
            await _wait_until(pilot, lambda: len(copied) == 1, "a copy")
            text = copied[0]
            assert text.isascii() and "\n" not in text and "\x1b" not in text
            assert text == json.dumps(nasty, ensure_ascii=True)
            assert json.loads(text) == nasty
            text.encode("utf-8")  # a lone surrogate would raise here

    _run_live(scenario)


def test_9_with_no_payload_nothing_is_copied_and_a_message_shows(sensors) -> None:  # noqa: F811
    sensor = sensors.start()

    async def scenario():
        app = _live_app(sensors.path)
        copied = _capture(app)
        async with app.run_test(size=SIZE) as pilot:
            await _show(pilot, app, sensor, [_lroot()], 0.0)
            await pilot.press("y")
            await _wait_until(pilot, lambda: "nothing to copy" in (app.last_message or ""), "message")
            assert "nothing to copy" in _view(app, "#status") and copied == []

    _run_live(scenario)


def test_9_a_clipboard_failure_says_copy_not_supported_and_the_app_keeps_running(sensors) -> None:  # noqa: F811
    sensor = sensors.start()

    async def scenario():
        app = _live_app(sensors.path)

        def broken(text: str) -> None:
            raise RuntimeError("no clipboard")

        app.copy_to_clipboard = broken
        async with app.run_test(size=SIZE) as pilot:
            await _show(pilot, app, sensor, [_lroot()], 0.0, [_payload("taint_flow", "x")])
            await pilot.press("y")
            await _wait_until(pilot, lambda: "copy not supported" in (app.last_message or ""), "message")
            assert "copy not supported" in _view(app, "#status")
            assert app.is_running
            await _show(pilot, app, sensor, [_lroot()], 1.0)  # still takes frames

    _run_live(scenario)


# ================================================================ 10: replay f


def test_10_f_turns_the_simulated_freeze_on_and_off_without_signals_or_state(tmp_path, monkeypatch) -> None:
    def fail(*args, **kwargs):
        pytest.fail(f"os.kill called: {args}")

    monkeypatch.setattr(os, "kill", fail)
    monkeypatch.setattr(os, "killpg", fail, raising=False)
    import locard.response as response

    monkeypatch.setattr(response.os, "kill", fail)
    monkeypatch.chdir(tmp_path)
    first, second = FINDINGS
    simulated_state = Path("/tmp/locard-tui/frozen.json")  # the path the app hands to its Freezer
    state_before = simulated_state.stat().st_mtime_ns if simulated_state.exists() else None

    async def scenario():
        app = _replay()  # started without freeze
        async with app.run_test(size=SIZE) as pilot:
            await _started(pilot, app)
            assert app.freeze_simulated is False and "freeze" not in _view(app, "#status")
            await pilot.press("f")
            await _wait_until(pilot, lambda: app.freeze_simulated is True, "freeze on")
            await _wait_until(pilot, lambda: "freeze on (simulated)" in _view(app, "#status"), "status")
            await pilot.press("n")  # the next trigger: the taint flow
            await _wait_until(pilot, lambda: app.replay_clock_ns == first, "first finding")
            await _wait_until(pilot, lambda: "⏸" in _view(app, "#events"), "a freeze line")
            assert app.payloads[0]["action_taken"] == "blocked"
            await pilot.press("f")  # off: no further freeze, the earlier one stays
            await _wait_until(pilot, lambda: app.freeze_simulated is False, "freeze off")
            await _wait_until(pilot, lambda: "freeze on" not in _view(app, "#status"), "status")
            assert "⏸" in _view(app, "#events") and app.payloads[0]["action_taken"] == "blocked"
            await pilot.press("n")  # agent_detected never freezes; it is logged either way
            await _wait_until(pilot, lambda: app.replay_clock_ns == second, "second finding")
            assert len([ln for ln in _view(app, "#events").splitlines() if "⏸" in ln]) == 1

    _run(scenario)
    assert not list(tmp_path.rglob("frozen.json"))
    assert (simulated_state.stat().st_mtime_ns if simulated_state.exists() else None) == state_before


def test_10_f_off_stops_further_freezes_when_started_with_freeze() -> None:
    async def scenario():
        app = _replay(freeze=True)
        async with app.run_test(size=SIZE) as pilot:
            await _started(pilot, app)
            assert app.freeze_simulated is True
            await pilot.press("f")
            await _wait_until(pilot, lambda: app.freeze_simulated is False, "freeze off")
            await pilot.press("n")
            await _wait_until(pilot, lambda: app.replay_clock_ns == FINDINGS[0], "first finding")
            await pilot.pause(0.2)
            assert "⏸" not in _screen_text(app) and app.payloads[0]["action_taken"] == "logged"

    _run(scenario)


def test_10_in_live_mode_f_does_not_toggle_the_simulation(sensors) -> None:  # noqa: F811
    sensor = sensors.start()

    async def scenario():
        app = _live_app(sensors.path)
        async with app.run_test(size=SIZE) as pilot:
            await _show(pilot, app, sensor, [_lroot()], 0.0)
            before = _view(app, "#status")
            await pilot.press("f")
            await pilot.pause(0.3)
            assert app.freeze_simulated is False and "freeze" not in _view(app, "#status")
            assert _view(app, "#status") == before

    _run_live(scenario)


# ================================================================ 11: keys panel

COMMON_KEYS = ("enter details", "w why", "/ search", "e filter", "c collapse", "y copy")
REPLAY_ONLY_KEYS = ("←→ seek", "n/p finding", "[/] what-if", "0 reset", "f freeze")


def _keys_fit(app, expected: tuple[str, ...]) -> None:
    from textual.geometry import Region

    keys = app.query_one("#keys")
    assert Region(0, 0, *SIZE).contains_region(keys.region)  # inside the screen
    lines = _view(app, "#keys").splitlines()
    assert "…" not in "\n".join(lines)
    text = " ".join(" ".join(lines).split())
    for hint in expected:
        assert hint in text, (hint, lines)
    assert all(_cell_len(line) <= keys.size.width for line in lines)
    assert len(lines) <= keys.size.height  # nothing is clipped below the pane


def test_11_the_keys_panel_lists_every_new_key_and_fits_at_100x30() -> None:
    async def scenario():
        app = _replay(speed=None)
        async with app.run_test(size=SIZE) as pilot:
            await _finish(pilot, app)
            assert "enter details" not in _screen_text(app)
            await pilot.press("question_mark")
            await _wait_until(pilot, lambda: "enter details" in _view(app, "#keys"), "keys panel")
            _keys_fit(app, COMMON_KEYS + REPLAY_ONLY_KEYS + ("space pause/resume", "r restart", "q quit"))

    _run(scenario)


def test_11_live_keys_panel_hides_the_replay_only_keys(sensors) -> None:  # noqa: F811
    sensor = sensors.start()

    async def scenario():
        app = _live_app(sensors.path)
        async with app.run_test(size=SIZE) as pilot:
            await _show(pilot, app, sensor, [_lroot()], 0.0)
            await pilot.press("question_mark")
            await _wait_until(pilot, lambda: "enter details" in _view(app, "#keys"), "keys panel")
            _keys_fit(app, COMMON_KEYS + ("r reconnect", "q quit"))
            text = _view(app, "#keys")
            for hint in REPLAY_ONLY_KEYS + ("faster", "slower"):
                assert hint not in text

    _run_live(scenario)


# ================================================================ 15: lifecycle


def test_15_the_selected_root_vanishing_does_not_crash_details_why_or_search(sensors) -> None:  # noqa: F811
    sensor = sensors.start()
    a, b = _lroot("claude-a", 1, 9.0), _lroot("codex-b", 2, 1.0)

    async def scenario():
        app = _live_app(sensors.path)
        async with app.run_test(size=SIZE) as pilot:
            at = 0.0
            for key, pane in (("enter", "#details"), ("w", "#why"), ("slash", "#search")):
                at += 1.0
                await _show(pilot, app, sensor, [a, b], at)
                app.selected_key = a.key
                await pilot.press(key)
                await _wait_until(pilot, lambda: _shown(app, pane), f"{pane} open")
                at += 1.0
                await _show(pilot, app, sensor, [b], at)  # a is gone (pruned or merged)
                assert app.is_running
                if pane != "#search":
                    text = _view(app, pane)
                    assert "gone" in text or "codex-b" in text  # says so, or follows the new selection
                at += 1.0
                await _show(pilot, app, sensor, [], at)  # no root at all
                assert app.is_running
                await pilot.press("escape")
                await _wait_until(pilot, lambda: not _shown(app, pane), f"{pane} closed")
                assert app.is_running

    _run_live(scenario)


# ================================================================ 16: frame v1 sensor


def test_16_frame_version_stays_2_and_a_v1_sensor_gets_the_version_message(sensors) -> None:  # noqa: F811
    assert FRAME_VERSION == 2
    sensor = sensors.start()
    obj = json.loads(_lframe([_lroot()], 0.0))
    obj["v"] = 1
    for root in obj["snapshot"]["roots"]:
        del root["activity"]

    async def scenario():
        app = _live_app(sensors.path)
        async with app.run_test(size=SIZE) as pilot:
            sensor.send(json.dumps(obj).encode() + b"\n")
            await _wait_until(pilot, lambda: "disconnected" in _view(app, "#status"), "disconnect", WAIT_S)
            assert "sensor speaks frame version 1" in _view(app, "#status")
            assert "missing or extra" not in _view(app, "#status")
            assert app.is_running
            await pilot.press("enter", "w", "escape")  # the keys still work with nothing to show
            assert app.is_running

    _run_live(scenario)


# ================================================================ 17: codec cap on activity.identity


def test_17_the_codec_caps_activity_identity_at_120_characters_in_both_directions() -> None:
    assert MAX_ACTIVITY_CHARS == 120
    ok = _item(0, identity="é" * MAX_ACTIVITY_CHARS)
    too_long = _item(0, identity="x" * (MAX_ACTIVITY_CHARS + 1))
    frame = decode_frame(encode_frame(1, _codec_snap(_codec_root(activity=[ok])), []))
    assert frame.snapshot.roots[0].activity[0].identity == "é" * MAX_ACTIVITY_CHARS
    with pytest.raises(FrameError) as caught:
        encode_frame(1, _codec_snap(_codec_root(activity=[too_long])), [])
    assert "xxxx" not in str(caught.value)  # errors never carry item text
    line = _edited(_set_item(0, "identity", "x" * (MAX_ACTIVITY_CHARS + 1)), _line(_codec_root(activity=[ok])))
    with pytest.raises(FrameError) as caught:
        decode_frame(line)
    assert "xxxx" not in str(caught.value)
    boundary = _edited(_set_item(0, "identity", "x" * MAX_ACTIVITY_CHARS), _line(_codec_root(activity=[ok])))
    assert decode_frame(boundary).snapshot.roots[0].activity[0].identity == "x" * MAX_ACTIVITY_CHARS
