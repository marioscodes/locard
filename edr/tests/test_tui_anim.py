"""Tests for the TUI animations (card L6, items 1-8).

These tests are the spec. The implementer must not edit them.

Interface the tests assume (pinned by the test writer; the card leaves the names open)
--------------------------------------------------------------------------------------
Everything animated is a pure function of (state, elapsed seconds). No test reads wall time.

Module ``locard.tui.views`` (no Textual objects needed for the pure parts):

- Constants ``CROSS_FLASH_S == 0.6``, ``FADE_IN_S == 0.3``, ``FREEZE_SHIMMER_S == 0.5``,
  ``SPARK_SCROLL_S == 0.25`` (the time a sparkline takes to scroll one cell).
- ``flash_phase(elapsed_s: float) -> str``: ``"on"`` / ``"off"`` / ``"steady"``. Two pulses in
  ``CROSS_FLASH_S``, so the period is ``CROSS_FLASH_S / 2``: on for the first half of each
  period (``[0, 0.15)`` and ``[0.30, 0.45)``), off for the second (``[0.15, 0.30)`` and
  ``[0.45, 0.60)``), ``"steady"`` from ``CROSS_FLASH_S`` on.
- ``fade_progress(elapsed_s: float) -> float``: 0.0 at 0, rises monotonically, 1.0 from
  ``FADE_IN_S`` on (0 = quiet style, 1 = normal style).
- ``shimmer_column(elapsed_s: float, width: int) -> int | None``: the highlight column of a row
  ``width`` cells wide: 0 at elapsed 0, never decreasing, always ``< width``, ``None`` from
  ``FREEZE_SHIMMER_S`` on (the row is then plain icy).
- ``spark_scroll(elapsed_s: float) -> float``: sub-cell offset of a scrolling sparkline since
  its newest point appeared: 0.0 at 0, nondecreasing, within [0, 1], exactly 1.0 from
  ``SPARK_SCROLL_S`` on. The caller resets it by passing elapsed 0 when the next point arrives.
- ``ease_segments(shown: Mapping[str, float], target: Mapping[str, float], dt_s: float)
  -> dict[str, float]``: per-detector ``ease()``. A detector missing from ``shown`` starts at 0.0;
  a detector missing from ``target`` is dropped. Keys are exactly ``target``'s.
- ``class RowAnimations(animate: bool = True)`` with
    ``observe(roots, now_s, frozen=())``  roots: iterable of ``RootSnapshot``; frozen: set of
        ``ProcKey`` of frozen process rows; ``now_s`` any monotonic float.
        The roots of the *first* ``observe`` call after construction or ``reset()`` are the
        baseline: they never fade, and one already at or over its threshold is ``"steady"`` at
        once (no flash). Roots first seen in a later call fade in from that call's ``now_s``.
        A root first reaching ``total_bits >= threshold_bits`` in a later call starts its flash
        at that call's ``now_s``. Crossing is sticky: falling back and crossing again does not
        flash again. A key newly in ``frozen`` starts its shimmer; a key no longer in it thaws.
    ``flash(key, now_s) -> str``  ``"none"`` before crossing, then ``flash_phase(now_s - start)``.
    ``fade(key, now_s) -> float``  ``fade_progress(now_s - first seen)``; 1.0 for a baseline
        root and for an unknown key.
    ``icy(key) -> bool``  the key is currently frozen.
    ``shimmer(key, now_s, width) -> int | None``  ``shimmer_column`` of that key's freeze, or None.
    ``active(now_s) -> bool``  True while any flash, fade or shimmer is still running.
    ``reset()``  forget everything (replay restart).
  ``RowAnimations(animate=False)`` shows end states at once: flash ``"steady"`` as soon as the
  root is over its threshold, fade 1.0, shimmer ``None``, ``icy`` still follows ``frozen``,
  ``active`` always False.
- ``agents_text(widget, roots, selected_key, frozen=frozenset(), *, height=None,
  anim: RowAnimations | None = None, now_s: float = 0.0)``. ``anim=None`` renders exactly as
  today (no new styles). Animations change styles only, never the plain text.
- ``evidence_text(..., flash: str = "none", shown_segments: Mapping[str, float] | None = None)``.
  ``flash="on"`` styles the meter differently from ``"off"``; ``"off"``, ``"steady"`` and
  ``"none"`` render the meter identically. With ``shown_segments`` the bar is drawn from those
  per-detector bits (each detector's cells from its shown bits, the filled width from their
  sum over the threshold), taking precedence over ``shown_bits``; the printed totals still use
  the real ones. ``None`` (default) renders as today.

Module ``locard.tui.app``:

- ``LocardApp(..., animate: bool = True)`` keyword, readable as ``app.animate``. With
  ``animate=False`` the animation timer (``app._animation_timer``) is never started and every
  animation shows its end state at once.

CLI: ``locard tui ... --no-anim`` (also with ``--attach``) and the environment variable
``LOCARD_TUI_NO_ANIM=1`` build the app with ``animate=False``. Otherwise the app is built with
``animate`` absent or True; ``LOCARD_TUI_NO_ANIM=0`` or unset does not disable animation.

Golden file (item 8): ``tests/golden/tui_claude_sample_100x30.txt`` is the screen of today's
code (before L6) for the claude sample at 100x30 once the replay has finished and settled:
``#agents``, ``#evidence``, ``#events`` and ``#status`` (``#sensor`` is left out, its numbers
depend on wall-time sampling), with the ``Evidence`` sparkline cells replaced by ``<spark>``
(the totals trace is sampled on wall time, so its length varies between runs).
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from locard.events import ProcKey
from locard.report import Evidence
from locard.snapshot import NodeSnapshot, RootSnapshot
from tests._tui_support import (
    EDR_ROOT,
    GIF_SAMPLE,
    GOLDEN,
    SIZE,
    SPARK as SPARK_CELLS,
    _FakeApp,
    _app_class,
    _main_code,
    _meter_line as _meter,
    _freeze_customer_export_config,
    _normalised,
    _p9_loop,
    _p9_root,
    _run,
    _view,
    _wait_for,
    _wait_until,
)


# ---------------------------------------------------------------- helpers


def _rows_of(root_total: float, *, pid: int = 100, nodes: bool = False) -> RootSnapshot:
    root = _p9_root(root_total, threshold=10.0, loop=_p9_loop())
    key = ProcKey(pid, 1)
    kids = ()
    if nodes:
        child = NodeSnapshot(ProcKey(pid + 1, 2), key, "git")
        kids = (NodeSnapshot(key, None, "claude"), child)
    return RootSnapshot(
        key=key, identity=root.identity, chain=root.chain, ai_tool=root.ai_tool,
        total_bits=root.total_bits, threshold_bits=root.threshold_bits,
        evidence=root.evidence, loop=root.loop, nodes=kids,
    )


def _styled(text) -> tuple:
    """A comparable form of a rich Text: its plain text and every span with its style."""
    return text.plain, tuple((s.start, s.end, str(s.style)) for s in text.spans)


def _render(*fns):
    """Run each ``fn(widget) -> Text`` on a mounted Palette (TCSS colours resolve) at SIZE."""
    pytest.importorskip("textual")
    from textual.app import App

    from locard.tui.views import Palette

    out: list = []

    class Harness(App[None]):
        CSS_PATH = str(EDR_ROOT / "locard" / "tui" / "tui.tcss")

        def compose(self):
            yield Palette(id="evidence")

    async def scenario():
        app = Harness()
        async with app.run_test(size=SIZE) as pilot:
            await pilot.pause(0.1)
            widget = app.query_one("#evidence")
            out.extend(_styled(fn(widget)) for fn in fns)

    _run(scenario)
    return out


def _two_detector_root(loop_bits: float, taint_bits: float, threshold: float = 10.0) -> RootSnapshot:
    root = _p9_root(loop_bits + taint_bits, threshold=threshold, loop=_p9_loop())
    return RootSnapshot(
        key=root.key, identity=root.identity, chain=root.chain, ai_tool=root.ai_tool,
        total_bits=loop_bits + taint_bits, threshold_bits=threshold,
        evidence=(
            Evidence("agent_loop", loop_bits, "turns per window"),
            Evidence("sensitive_files", taint_bits, "customer export"),
        ),
        loop=root.loop, nodes=(),
    )


def _meter_cell_styles(rendered: tuple[str, tuple[tuple[int, int, str], ...]]) -> list[tuple[str, str]]:
    """Return (char, style) for every cell of the meter line."""
    plain, spans = rendered
    offset = 0
    for line in plain.splitlines(keepends=True):
        stripped = line.rstrip("\n")
        if "│" in stripped or "┿" in stripped:
            styles = [""] * len(stripped)
            for start, end, style in spans:
                lo = max(start, offset) - offset
                hi = min(end, offset + len(stripped)) - offset
                for i in range(lo, hi):
                    styles[i] = style
            return list(zip(stripped, styles))
        offset += len(line)
    raise AssertionError("meter line not found")


# ---------------------------------------------------------------- 1: threshold crossing flash


def test_l6_item_1_constants_are_the_card_durations() -> None:
    from locard.tui.views import CROSS_FLASH_S, FADE_IN_S, FREEZE_SHIMMER_S

    assert CROSS_FLASH_S == pytest.approx(0.75)
    assert FADE_IN_S == pytest.approx(0.35)
    assert FREEZE_SHIMMER_S == pytest.approx(0.6)


def test_l6_item_1_flash_phase_is_on_off_on_off_then_steady() -> None:
    from locard.tui.views import CROSS_FLASH_S, crossing_pulse, flash_phase

    assert flash_phase(0.0) == "active"
    assert flash_phase(0.15) == "active"
    assert flash_phase(CROSS_FLASH_S / 2) == "active"
    assert flash_phase(CROSS_FLASH_S - 0.01) == "active"
    assert flash_phase(CROSS_FLASH_S) == "steady"
    assert flash_phase(100.0) == "steady"
    assert crossing_pulse(0.0) == pytest.approx(1.0)
    assert 0.0 < crossing_pulse(CROSS_FLASH_S / 2) < 1.0
    assert crossing_pulse(CROSS_FLASH_S) == 0.0


def test_l6_item_1_crossing_starts_the_flash_for_that_root_at_the_observed_time() -> None:
    from locard.tui.views import CROSS_FLASH_S, RowAnimations

    anim = RowAnimations()
    low, high = _rows_of(2.0), _rows_of(12.0)
    key = low.key
    anim.observe([low], 0.0)
    assert anim.flash(key, 0.0) == "none"
    anim.observe([high], 5.0)
    assert [anim.flash(key, 5.0 + dt) for dt in (0.0, 0.15, 0.3, CROSS_FLASH_S, 50.0)] == [
        "active", "active", "active", "steady", "steady",
    ]
    assert anim.flash(ProcKey(999, 1), 5.0) == "none"  # an unknown root never flashes


def test_l6_item_1_crossing_is_detected_once_per_root_and_a_restart_flashes_again() -> None:
    from locard.tui.views import RowAnimations

    anim = RowAnimations()
    low, high = _rows_of(2.0), _rows_of(12.0)
    key = low.key
    anim.observe([low], 0.0)
    anim.observe([high], 5.0)
    anim.observe([low], 7.0)  # falls back below the threshold
    assert anim.flash(key, 7.0) == "steady"  # detected stays detected
    anim.observe([high], 8.0)  # crosses again in the same run
    assert anim.flash(key, 8.0) == "steady"  # no second flash

    anim.reset()  # replay restart
    anim.observe([low], 20.0)
    assert anim.flash(key, 20.0) == "none"
    anim.observe([high], 21.0)
    assert anim.flash(key, 21.0) == "active"


def test_l6_item_1_a_root_already_over_the_threshold_at_the_first_frame_does_not_flash() -> None:
    from locard.tui.views import RowAnimations

    anim = RowAnimations()
    high = _rows_of(12.0)
    anim.observe([high], 3.0)
    assert anim.flash(high.key, 3.0) == "steady"


def test_l6_item_1_meter_flashes_on_and_off_and_is_normal_when_steady() -> None:
    from locard.tui.views import evidence_text

    root = _p9_root(12.0, threshold=10.0, loop=_p9_loop())
    on, off, steady, none = _render(
        *(lambda w, f=f: evidence_text(w, root, [], 0, flash=f) for f in ("on", "off", "steady", "none"))
    )
    assert on != off
    assert off == steady == none
    assert on[0] == off[0]  # styles only: the text is the same


def test_l6_item_1_agents_row_keeps_a_steady_detected_style_after_the_flash() -> None:
    from locard.tui.views import CROSS_FLASH_S, RowAnimations, agents_text

    low, high = _rows_of(2.0), _rows_of(12.0)
    anim = RowAnimations()
    anim.observe([low], 0.0)
    anim.observe([high], 5.0)
    plain, just_after, much_later, undetected = _render(
        lambda w: agents_text(w, (high,), high.key),
        lambda w: agents_text(w, (high,), high.key, anim=anim, now_s=5.0 + CROSS_FLASH_S),
        lambda w: agents_text(w, (high,), high.key, anim=anim, now_s=500.0),
        lambda w: agents_text(w, (low,), low.key, anim=RowAnimations(), now_s=500.0),
    )
    assert just_after[0] == much_later[0] == plain[0]
    assert just_after == much_later  # steady: does not change any more
    assert much_later != plain  # and it is a style the old row did not have
    assert undetected == _render(lambda w: agents_text(w, (low,), low.key))[0]  # below: as today


# ---------------------------------------------------------------- 2: fade in


def test_l6_item_2_fade_progress_goes_from_quiet_to_normal_monotonically() -> None:
    from locard.tui.views import FADE_IN_S, fade_progress

    assert fade_progress(0.0) == 0.0
    assert fade_progress(FADE_IN_S) == 1.0
    assert fade_progress(10.0) == 1.0
    steps = [fade_progress(i * FADE_IN_S / 20) for i in range(21)]
    assert steps == sorted(steps)
    assert 0.0 < steps[10] < 1.0


def test_l6_item_2_new_root_fades_in_and_a_root_at_the_first_frame_does_not() -> None:
    from locard.tui.views import FADE_IN_S, RowAnimations, agents_text

    first, later = _rows_of(3.0, pid=100), _rows_of(3.0, pid=200)
    anim = RowAnimations()
    anim.observe([first], 10.0)
    assert anim.fade(first.key, 10.0) == 1.0  # present at the first frame: no fade
    anim.observe([first, later], 12.0)
    assert anim.fade(later.key, 12.0) == 0.0
    assert 0.0 < anim.fade(later.key, 12.0 + FADE_IN_S / 2) < 1.0
    assert anim.fade(later.key, 12.0 + FADE_IN_S) == 1.0
    assert anim.fade(first.key, 12.0) == 1.0

    roots = (first, later)
    today, quiet, half, done, baseline = _render(
        lambda w: agents_text(w, roots, first.key),
        lambda w: agents_text(w, roots, first.key, anim=anim, now_s=12.0),
        lambda w: agents_text(w, roots, first.key, anim=anim, now_s=12.0 + FADE_IN_S / 2),
        lambda w: agents_text(w, roots, first.key, anim=anim, now_s=12.0 + FADE_IN_S),
        lambda w: agents_text(w, (first,), first.key, anim=anim, now_s=10.0),
    )
    assert quiet != today and quiet[0] == today[0]  # new root: quiet style at t = 0
    assert half != quiet and half != today  # on its way
    assert done == today  # at FADE_IN_S: normal
    assert baseline == _render(lambda w: agents_text(w, (first,), first.key))[0]


# ---------------------------------------------------------------- 3: evidence segments grow


def test_l6_item_3_new_detector_segment_grows_monotonically_without_overshoot() -> None:
    from locard.tui.views import ease_segments

    target = {"agent_loop": 8.0, "sensitive_files": 6.0}
    shown = {"agent_loop": 8.0}  # the loop detector was already there; taint is new
    history = []
    for _ in range(30):  # 30 frames of 1/30 s = 1 s
        shown = ease_segments(shown, target, 1 / 30)
        history.append(shown["sensitive_files"])
        assert shown["agent_loop"] == 8.0  # an old segment does not move
        assert set(shown) == set(target)
    assert history[0] > 0.0  # it starts growing at once, from 0
    assert history == sorted(history)
    assert max(history) <= 6.0
    assert history[-1] == 6.0  # at its target within 1 s


def test_l6_item_3_new_segment_starts_from_zero_and_removed_ones_are_dropped() -> None:
    from locard.tui.views import ease_segments

    assert ease_segments({}, {"sensitive_files": 6.0}, 0.0) == {"sensitive_files": 0.0}
    assert ease_segments({"old": 3.0}, {"sensitive_files": 6.0}, 0.0) == {"sensitive_files": 0.0}
    # A segment that shrinks eases down and never undershoots.
    shown = {"sensitive_files": 6.0}
    for _ in range(40):
        new = ease_segments(shown, {"sensitive_files": 2.0}, 1 / 30)
        assert 2.0 <= new["sensitive_files"] <= shown["sensitive_files"]
        shown = new
    assert shown["sensitive_files"] == 2.0


def test_l6_item_3_bar_draws_each_segment_from_its_shown_bits() -> None:
    from locard.tui.views import METER_FULL, METER_HALF, evidence_text

    root = _two_detector_root(8.0, 6.0)  # total 14 over a threshold of 10: crossed
    full, default, zero, half = _render(
        lambda w: evidence_text(w, root, [], 0, shown_segments={"agent_loop": 8.0, "sensitive_files": 6.0}),
        lambda w: evidence_text(w, root, [], 0),
        lambda w: evidence_text(w, root, [], 0, shown_segments={"agent_loop": 8.0, "sensitive_files": 0.0}),
        lambda w: evidence_text(w, root, [], 0, shown_segments={"agent_loop": 8.0, "sensitive_files": 3.0}),
    )
    assert full == default  # at the target the bar is today's bar
    bar_chars = (METER_FULL, METER_HALF)
    full_filled = [style for ch, style in _meter_cell_styles(full) if ch in bar_chars]
    loop_style = full_filled[0]
    taint_styles = [s for s in full_filled if s != loop_style]
    assert taint_styles, "taint segment should have a distinct style from agent_loop"
    taint_style = taint_styles[0]
    counts = [
        (
            sum(1 for ch, s in _meter_cell_styles(t) if ch in bar_chars and s == loop_style),
            sum(1 for ch, s in _meter_cell_styles(t) if ch in bar_chars and s == taint_style),
        )
        for t in (zero, half, full)
    ]
    assert counts[0][1] == 0 and counts[0][0] > 0  # new segment: nothing drawn yet
    assert 0 < counts[1][1] < counts[2][1]  # grows
    assert counts[0][0] == counts[1][0] == counts[2][0]  # the old segment keeps its cells
    for text in (zero, half, full):
        assert "14.0 of 10.0 bits" in text[0]  # the printed total is always the real one


# ---------------------------------------------------------------- 4: freeze shimmer


def test_l6_item_4_shimmer_column_sweeps_left_to_right_then_ends() -> None:
    from locard.tui.views import FREEZE_SHIMMER_S, shimmer_column

    width = 24
    assert shimmer_column(0.0, width) == 0
    columns = [shimmer_column(i * FREEZE_SHIMMER_S / 50, width) for i in range(50)]
    assert all(c is not None and 0 <= c < width for c in columns)
    assert columns == sorted(columns)
    assert columns[-1] >= width - 3  # almost at the right edge when it ends
    half = shimmer_column(FREEZE_SHIMMER_S / 2, width)
    assert 0.3 * width <= half <= 0.7 * width
    assert shimmer_column(FREEZE_SHIMMER_S, width) is None
    assert shimmer_column(30.0, width) is None


def test_l6_item_4_newly_frozen_row_shimmers_then_stays_icy_and_thaws() -> None:
    from locard.tui.views import FREEZE_SHIMMER_S, RowAnimations

    root = _rows_of(2.0, nodes=True)
    child = root.nodes[1].key
    anim = RowAnimations()
    anim.observe([root], 0.0)
    assert not anim.icy(child)
    anim.observe([root], 5.0, frozen={child})
    assert anim.icy(child) and not anim.icy(root.key)
    assert anim.shimmer(child, 5.0, 20) == 0
    mid = anim.shimmer(child, 5.0 + FREEZE_SHIMMER_S / 2, 20)
    assert mid is not None and 0 < mid < 20
    assert anim.shimmer(child, 5.0 + FREEZE_SHIMMER_S, 20) is None
    assert anim.icy(child)  # still icy after the sweep
    anim.observe([root], 9.0, frozen=set())
    assert not anim.icy(child)
    assert anim.shimmer(child, 9.0, 20) is None


def test_l6_item_4_icy_style_in_the_agents_list_and_gone_after_thaw() -> None:
    from locard.tui.views import FREEZE_SHIMMER_S, RowAnimations, agents_text

    root = _rows_of(2.0, nodes=True)
    child = root.nodes[1].key
    frozen = frozenset({child})
    anim = RowAnimations()
    anim.observe([root], 0.0)
    anim.observe([root], 5.0, frozen=frozen)
    today_frozen, thawed_today, sweep0, sweep_mid, icy = _render(
        lambda w: agents_text(w, (root,), root.key, frozen),
        lambda w: agents_text(w, (root,), root.key, frozenset()),
        lambda w: agents_text(w, (root,), root.key, frozen, anim=anim, now_s=5.0),
        lambda w: agents_text(w, (root,), root.key, frozen, anim=anim, now_s=5.0 + FREEZE_SHIMMER_S / 2),
        lambda w: agents_text(w, (root,), root.key, frozen, anim=anim, now_s=50.0),
    )
    assert sweep0[0] == sweep_mid[0] == icy[0] == today_frozen[0]  # styles only
    assert icy != today_frozen  # the frozen row is icy
    assert sweep_mid != icy and sweep0 != sweep_mid  # the highlight moves
    anim.observe([root], 60.0, frozen=frozenset())
    (thawed,) = _render(lambda w: agents_text(w, (root,), root.key, frozenset(), anim=anim, now_s=60.0))
    assert thawed == thawed_today  # back to normal


# ---------------------------------------------------------------- 5: sparkline


def test_l6_item_5_scroll_offset_goes_from_0_to_1_and_resets_on_the_next_point() -> None:
    from locard.tui.views import SPARK_SCROLL_S, spark_scroll

    assert SPARK_SCROLL_S == pytest.approx(0.25)
    assert spark_scroll(0.0) == 0.0
    values = [spark_scroll(i * SPARK_SCROLL_S / 40) for i in range(41)]
    assert values == sorted(values)
    assert all(0.0 <= v <= 1.0 for v in values)
    assert 0.0 < values[20] < 1.0
    assert spark_scroll(SPARK_SCROLL_S) == 1.0
    assert spark_scroll(60.0) == 1.0
    # The next point restarts the clock at 0, so the offset is 0 again.
    assert spark_scroll(0.0) == 0.0


def test_l6_item_5_baseline_glyph_is_the_lowest_bar_never_an_underscore() -> None:
    from locard.tui.views import evidence_text

    root = _p9_root(5.0, threshold=10.0, loop=_p9_loop(s=0.0, h=4.0))
    (text,) = _render(
        lambda w: evidence_text(w, root, [(0.0, False)] * 4, 0, totals=[0.0, 0.0, 0.0, 0.0])
    )
    rows = [line for line in text[0].splitlines() if re.match(r"(Evidence|Loop)\s+[▁-█]", line)]
    assert len(rows) == 2, text[0]
    for row in rows:
        cells = re.match(r"\w+\s+([▁-█]+)", row).group(1)
        assert cells == "▁" * 4, row
        assert "_" not in row


# ---------------------------------------------------------------- 6: reduced motion


def test_l6_item_6_no_anim_row_animations_show_end_states_at_once() -> None:
    from locard.tui.views import RowAnimations

    anim = RowAnimations(animate=False)
    low, high = _rows_of(2.0, nodes=True), _rows_of(12.0, nodes=True)
    anim.observe([low], 0.0)
    anim.observe([high], 1.0, frozen={high.nodes[1].key})
    assert anim.flash(high.key, 1.0) == "steady"
    assert anim.fade(high.key, 1.0) == 1.0
    assert anim.icy(high.nodes[1].key)
    assert anim.shimmer(high.nodes[1].key, 1.0, 20) is None
    assert not anim.active(1.0)
    late = _rows_of(1.0, pid=300)
    anim.observe([high, late], 2.0)
    assert anim.fade(late.key, 2.0) == 1.0


def test_l6_item_6_cli_no_anim_flag_builds_the_app_with_animate_false(monkeypatch) -> None:
    monkeypatch.delenv("LOCARD_TUI_NO_ANIM", raising=False)
    assert _main_code(["tui", "rec.ndjson", "--no-anim"], monkeypatch) == 0
    (_args, kwargs), = _FakeApp.created
    assert kwargs.get("animate") is False


def test_l6_item_6_cli_no_anim_flag_works_with_attach(monkeypatch) -> None:
    monkeypatch.delenv("LOCARD_TUI_NO_ANIM", raising=False)
    assert _main_code(["tui", "--attach", "/tmp/x.sock", "--no-anim"], monkeypatch) == 0
    (_args, kwargs), = _FakeApp.created
    assert kwargs.get("animate") is False
    assert kwargs.get("attach") == Path("/tmp/x.sock")


def test_l6_item_6_cli_env_variable_disables_animation(monkeypatch) -> None:
    monkeypatch.setenv("LOCARD_TUI_NO_ANIM", "1")
    assert _main_code(["tui", "rec.ndjson"], monkeypatch) == 0
    (_args, kwargs), = _FakeApp.created
    assert kwargs.get("animate") is False


@pytest.mark.parametrize("value", [None, "0"], ids=["unset", "zero"])
def test_l6_item_6_cli_animates_by_default(monkeypatch, value) -> None:
    if value is None:
        monkeypatch.delenv("LOCARD_TUI_NO_ANIM", raising=False)
    else:
        monkeypatch.setenv("LOCARD_TUI_NO_ANIM", value)
    assert _main_code(["tui", "rec.ndjson"], monkeypatch) == 0
    (_args, kwargs), = _FakeApp.created
    assert kwargs.get("animate", True) is True


def test_l6_item_6_app_animate_keyword_defaults_to_true() -> None:
    App = _app_class()
    assert App(GIF_SAMPLE).animate is True
    assert App(GIF_SAMPLE, animate=False).animate is False
    assert App(attach=Path("/tmp/x.sock"), animate=False).animate is False


def _meter_lines(text: str) -> str:
    return "\n".join(line.rstrip() for line in text.splitlines() if "│" in line)


def test_l6_item_6_no_anim_app_never_starts_the_timer_and_shows_the_end_state() -> None:
    App = _app_class()
    from locard.tui.views import evidence_text

    async def scenario():
        app = App(GIF_SAMPLE, speed=None, animate=False)
        seen_timer: list[object] = []
        async with app.run_test(size=SIZE) as pilot:
            def watch() -> bool:
                if app._animation_timer is not None:
                    seen_timer.append(app._animation_timer)
                return app.finished

            await _wait_until(pilot, watch, "replay to finish")
            await pilot.pause(0.3)
            assert app._animation_timer is None
            snapshot = app.snapshot
            root = next(r for r in snapshot.roots if r.key == app.selected_key)
            assert root.total_bits > 0
            exact = evidence_text(
                app.query_one("#evidence"), root, app._traces.get(app.selected_key, ()), app._first_ns
            ).plain
            # Bars at their target at once: no easing left to wait for.
            assert _meter_lines(_view(app, "#evidence")) == _meter_lines(exact)
        assert seen_timer == []

    _run(scenario)


def test_l6_item_6_control_animated_app_does_start_the_timer() -> None:
    """Without this the no-anim test above would pass for any app that never animates."""
    App = _app_class()

    async def scenario():
        app = App(GIF_SAMPLE, speed=None)
        async with app.run_test(size=SIZE) as pilot:
            seen: list[bool] = []
            await _wait_until(
                pilot, lambda: seen.append(app._animation_timer is not None) or any(seen),
                "the animation timer to start",
            )

    _run(scenario)


# ---------------------------------------------------------------- 7: the timer stops


def test_l6_item_7_active_is_true_only_while_something_moves() -> None:
    from locard.tui.views import CROSS_FLASH_S, FADE_IN_S, FREEZE_SHIMMER_S, RowAnimations

    root = _rows_of(2.0, nodes=True)
    child = root.nodes[1].key
    anim = RowAnimations()
    anim.observe([root], 0.0)
    assert not anim.active(0.0)  # a baseline root does not animate
    anim.observe([root, _rows_of(2.0, pid=500)], 10.0)  # new root: fade
    assert anim.active(10.0) and anim.active(10.0 + FADE_IN_S / 2)
    assert not anim.active(10.0 + FADE_IN_S)
    anim.observe([_rows_of(12.0)], 20.0)  # root pid 100 crosses: flash
    assert anim.active(20.0) and anim.active(20.0 + CROSS_FLASH_S - 0.01)
    assert not anim.active(20.0 + CROSS_FLASH_S)
    anim.observe([root], 30.0, frozen={child})  # freeze: shimmer
    assert anim.active(30.0) and anim.active(30.0 + FREEZE_SHIMMER_S - 0.01)
    assert not anim.active(30.0 + FREEZE_SHIMMER_S)  # icy, but nothing moves


def test_l6_item_7_app_timer_stops_once_every_animation_has_finished() -> None:
    App = _app_class()

    async def scenario():
        app = App(GIF_SAMPLE, speed=None, freeze=True, config_dir=_freeze_customer_export_config())
        async with app.run_test(size=SIZE) as pilot:
            started: list[bool] = []
            await _wait_until(pilot, lambda: app.finished, "replay to finish")
            await _wait_until(
                pilot,
                lambda: started.append(app._animation_timer is not None) or app._animation_timer is None,
                "the animation timer to stop",
                3.0,  # flash 0.6 s, fade 0.3 s, shimmer 0.5 s and the meter easing, with margin
            )
            assert any(started), "the new animations never ran, so 'stops' proves nothing"
            await pilot.pause(0.4)  # and it stays stopped with no new data
            assert app._animation_timer is None
            assert "replay finished" in _view(app, "#status")

    _run(scenario)


# ---------------------------------------------------------------- 8: nothing else changes


def test_l6_item_8_no_anim_replay_screen_matches_todays_golden_screen() -> None:
    App = _app_class()
    assert GOLDEN.is_file(), "the golden file of today's rendering is part of the test"

    async def scenario():
        app = App(GIF_SAMPLE, speed=None, animate=False)
        async with app.run_test(size=SIZE) as pilot:
            await _wait_until(pilot, lambda: app.finished, "replay to finish")
            await _wait_for(
                pilot,
                lambda: "replay finished" in _view(app, "#status").lower()
                and "agent_detected" in _view(app, "#events"),
                "golden screen settled",
            )
            parts = {name: _view(app, name) for name in ("#agents", "#evidence", "#events", "#status")}
        assert _normalised(parts) == GOLDEN.read_text(encoding="utf-8")

    _run(scenario)
