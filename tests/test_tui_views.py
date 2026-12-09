"""Pure unit tests for locard.tui.views rendering, markup safety, and animations."""

from __future__ import annotations

import re
from types import SimpleNamespace

import pytest

from rich.style import Style

from locard.detectors.agent_loop import LoopState
from locard.events import ProcKey
from locard.report import Evidence
from locard.snapshot import ActivityItem, NodeSnapshot, RootSnapshot, Snapshot
from tests._tui_support import NS, RAW_CONTROL, T0, _views


def _palette(width: int = 80, height: int = 30) -> SimpleNamespace:
    return SimpleNamespace(
        size=SimpleNamespace(width=width, height=height),
        content_size=SimpleNamespace(width=width, height=height),
        styles=SimpleNamespace(color=None),
        rich_style=Style(),
        get_component_styles=lambda _name: SimpleNamespace(color=None),
        get_component_rich_style=lambda _name: Style(),
    )


def _root(
    identity: str = "claude",
    pid: int = 100,
    bits: float = 6.0,
    *,
    threshold: float = 10.0,
    evidence: tuple[Evidence, ...] | None = None,
    nodes: tuple[NodeSnapshot, ...] | None = None,
    activity: tuple[ActivityItem, ...] = (),
) -> RootSnapshot:
    key = ProcKey(pid, T0)
    ev = evidence if evidence is not None else (Evidence("sensitive_files", bits, "customer export"),)
    ns = nodes if nodes is not None else (
        NodeSnapshot(key, None, identity),
        NodeSnapshot(ProcKey(pid + 1, T0 + NS), key, "bash"),
    )
    return RootSnapshot(
        key=key,
        identity=identity,
        chain=(identity,),
        ai_tool="Claude Code",
        total_bits=bits,
        threshold_bits=threshold,
        evidence=ev,
        loop=LoopState(s=1.2, h=4.0, window_count=4, last_alarm_s=None, last_alarm_ns=None),
        nodes=ns,
        activity=activity,
    )


# ---------------------------------------------------------------- markup & control safety


def test_display_safe_escapes_controls_and_preserves_visible_text() -> None:
    views = _views()
    dirty = "\x1b[31m[bold]evil[/bold]\x00\x07\r\n\tpath"
    clean = views.display_safe(dirty)
    assert not RAW_CONTROL.search(clean), repr(clean)
    assert "\n" not in clean
    assert "evil" in clean


def test_feed_row_aligns_kind_handles_ai_tag_and_stays_markup_safe() -> None:
    views = _views()
    key = ProcKey(100, T0)
    item_exec = ActivityItem(T0 + 2 * NS, "exec", key, "python3", "python3 [red]evil[/red] \x1b[31m", None)
    item_conn = ActivityItem(T0 + 5 * NS, "connect", key, "claude", "api.anthropic.com:443", "AI")

    row_exec = views.feed_row(item_exec, T0, width=90)
    row_conn = views.feed_row(item_conn, T0, width=90)

    assert not RAW_CONTROL.search(row_exec.plain)
    assert "exec" in row_exec.plain
    assert "connect" in row_conn.plain
    assert "AI" in row_conn.plain
    assert row_exec.plain.index("exec") == row_conn.plain.index("connect")


# ---------------------------------------------------------------- tree, evidence, chart, sent


def test_agents_text_renders_multi_root_scores_collapse_and_frozen_badge() -> None:
    views = _views()
    rk = ProcKey(10, T0)
    bash = ProcKey(11, T0 + NS)
    git = ProcKey(12, T0 + 2 * NS)
    a = _root(
        "claude",
        10,
        7.5,
        nodes=(
            NodeSnapshot(rk, None, "claude"),
            NodeSnapshot(bash, rk, "bash"),
            NodeSnapshot(git, bash, "git"),
        ),
    )
    b = _root("codex", 20, 3.2)
    text = views.agents_text(
        _palette(40), (a, b), a.key, frozen={b.key}, collapsed={bash}, demote_unselected=True
    ).plain
    assert re.search(r"claude\s+7\.5", text), text
    assert re.search(r"codex\s+.*3\.2", text), text
    assert "bash" in text and "git" not in text  # collapsed subtree hidden
    assert views.EVENT_MARKS["freeze"] in text


def test_evidence_text_renders_meter_threshold_and_idle_state() -> None:
    views = _views()
    w = _palette(80)

    idle = views.evidence_text(w, None, (), T0, story=True, events=120, events_s=40.0, event_rates=[10, 40]).plain
    assert "Watching — no AI agent yet" in idle

    root = _root("claude", 10, 12.0)
    active = views.evidence_text(
        w,
        root,
        [(4.0, False), (12.0, True)],
        T0,
        totals=[0.0, 4.0, 12.0, 18.0],
        story=True,
        pane_rows=20,
    ).plain
    assert "12.0 of 10.0 bits" in active
    assert "Over time" in active
    assert "15.0" in active and "10.0" in active


def test_braille_chart_respects_fixed_scale_and_clamp() -> None:
    views = _views()
    plot = views.braille_chart([0.0, 5.0, 10.0, 20.0], width=16, rows=4, scale=15.0, threshold=10.0)
    assert len(plot.rows) == 4
    assert plot.threshold_row is not None and 0 <= plot.threshold_row < 4


def test_sent_text_and_story_row_include_process_and_detail() -> None:
    views = _views()
    w = _palette(90)
    payload = {
        "event_type": "sensitive_exposure",
        "process": "claude",
        "domain": "api.anthropic.com",
        "action_taken": "logged",
        "evidence": [{"detector": "sensitive_files", "bits": 4.5, "detail": "customer export"}],
    }
    plain = views.sent_text(w, 4.5, payload).plain
    story = views.sent_story_row(w, 4.5, payload, width=90).plain
    assert "customer export" in plain
    assert "claude" in story and "customer export" in story


def test_would_detect_at_and_search_matches() -> None:
    views = _views()
    hist = [(T0, 2.0), (T0 + NS, 6.0), (T0 + 2 * NS, 11.0)]
    assert views.would_detect_at(hist, 10.0, T0 + 3 * NS) == T0 + 2 * NS
    assert views.would_detect_at(hist, 15.0, T0 + 3 * NS) is None

    a = _root("claude", 10, 5.0)
    b = _root("codex", 20, 5.0)
    assert views.search_matches((a, b), "codex") == [b.key]
    assert views.search_matches((a, b), "") == []


def test_sensor_text_shows_rates_and_drops() -> None:
    views = _views()
    snap = Snapshot(roots=(), events=500, enrolled_roots=1, live_roots=1)
    text = views.sensor_text(_palette(50), snap, 25.0, [10.0, 25.0], speed=1.0, dropped=3).plain
    assert "25" in text
    assert "1 enrolled" in text


# ---------------------------------------------------------------- animations


def test_row_animations_baseline_bloom_crossing_shimmer_and_reveal() -> None:
    views = _views()
    r1 = _root("claude", 10, 4.0)
    r2 = _root("codex", 20, 12.0)

    # First-frame baseline roots never flash; newly appearing roots fade in.
    anim = views.RowAnimations(animate=True)
    anim.observe((r1,), now_s=1.0)
    assert anim.fade(r1.key, 1.0) == 1.0

    anim.observe((r1, r2), now_s=2.0)
    assert anim.fade(r2.key, 2.0) < 1.0
    assert anim.fade(r2.key, 4.0) == 1.0

    # Crossing pulse decays smoothly to 0; reveal duration is bounded by 0.5 s.
    assert views.crossing_pulse(0.0) > 0.0
    assert views.crossing_pulse(1.0) == 0.0
    assert 0.0 < views.reveal_duration(5) <= 0.5
    assert views.reveal_duration(100) == pytest.approx(0.5)
    assert views.reveal_rows(10, 0.0) >= 1
    assert views.reveal_rows(10, 1.0) == 10
    assert views.shimmer_column(0.1, 20) is not None
