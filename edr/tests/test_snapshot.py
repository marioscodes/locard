"""Tests for the read-only snapshot API (T1b; tests 7-14 of planning/T1-tui.md).

Interface these tests assume (the implementer follows it; field names copy the existing ones in
``PipelineStats``, ``_RootState``, ``Ledger`` and ``report.Evidence``):

- ``sentinel_edr/snapshot.py`` holds frozen dataclasses and one constant:
  - ``MAX_SNAPSHOT_NODES`` (int, e.g. 50): the most nodes listed per root, root included.
  - ``Snapshot``: ``roots`` (tuple of ``RootSnapshot``, one per currently enrolled root, in no
    promised order), ``events`` (``stats.events``), ``enrolled_roots`` (``stats.enrolled_roots``,
    cumulative) and ``live_roots`` (``stats.live_roots``).
  - ``RootSnapshot``: ``key`` (ProcKey), ``identity`` (the root node's identity, e.g. ``claude``),
    ``chain`` (tuple of str: ``tree.chain(root)``), ``ai_tool`` (str or None), ``total_bits``
    (``Ledger.total(root, now_ns)``), ``threshold_bits`` (``FusionConfig.threshold_bits``),
    ``evidence`` (tuple of items with ``detector``, ``bits``, ``detail``, in the order of
    ``Ledger.evidence(root, now_ns)``), ``loop`` (``LoopState`` or None) and ``nodes`` (tuple of
    node records with at least ``key``; the root first, then its descendants, at most
    ``MAX_SNAPSHOT_NODES`` in all).
- ``Pipeline.snapshot(now_ns: int) -> Snapshot``: changes nothing.
- ``sentinel_edr/detectors/agent_loop.py`` gains ``LoopState`` (frozen dataclass: ``s`` the
  CUSUM statistic, ``h`` the alarm level from the config, ``window_count`` the spawns counted in
  the window that is still open, ``last_alarm_s`` float or None: S at the most recent alarm,
  before the reset to 0, ``last_alarm_ns`` int or None: that alarm's time; both None before any
  alarm) and ``AgentLoopDetector.state(root) -> LoopState | None``
  (None for a root the detector has never seen; otherwise a copy).
- ``RootSnapshot.loop`` is ``state()`` of the pipeline's ``AgentLoopDetector``, or None when the
  pipeline has none.

Where a test reads a private attribute (``pipeline._ledger``), it is because the card says the
snapshot must equal that object's answer.
"""

from __future__ import annotations

import dataclasses
import json
import math
from pathlib import Path

import pytest

from sentinel_edr.detectors.agent_loop import (
    AgentLoopConfig,
    AgentLoopDetector,
    load_agent_loop_config,
)
from sentinel_edr.events import ProcKey
from sentinel_edr.fusion import load_fusion_config
from sentinel_edr.pipeline import Pipeline
from sentinel_edr.reader import replay
from sentinel_edr.replaying import iter_replay, replay_pipeline
from sentinel_edr.snapshot import MAX_SNAPSHOT_NODES
from sentinel_edr.stats import cusum_step, robust_z
from tests.factories import connect, dns_answer, exec_, exit_, fork

EDR_ROOT = Path(__file__).resolve().parents[1]
SAMPLES = EDR_ROOT.parent / "eval" / "edr" / "samples"
GIF_SAMPLE = SAMPLES / "claude-gif-sample.ndjson"
TAINT_SAMPLE = SAMPLES / "claude-taint-sample.ndjson"

SEC = 10**9
AGENT_ID = "c4e8b1d2-7a3f-4e9b-8d1c-5f6a7b8c9d0e"


def _replay_all(path: Path, *, snapshots: bool = False):
    """Replay ``path``; return (pipeline, payloads, last_ts_ns, snapshots per driver item)."""
    events = replay(path)
    pipeline = replay_pipeline()
    payloads: list[dict] = []
    snaps = []  # (item index, ts_ns, payloads of that item, snapshot taken right after it)
    for i, (ts, _ev, out) in enumerate(iter_replay(events, pipeline)):
        payloads.extend(out)
        if snapshots:
            snaps.append((i, ts, out, pipeline.snapshot(ts)))
    return pipeline, payloads, events[-1].ts_ns, snaps


def _stable(payloads: list[dict]) -> str:
    """Payload JSON without the random per-payload ``event_id``."""
    return json.dumps(
        [{k: v for k, v in p.items() if k != "event_id"} for p in payloads], sort_keys=True
    )


def _enroll_root(pipeline: Pipeline, root: ProcKey, t: int) -> None:
    pipeline.feed(exec_(t=t, proc=root, path="/usr/bin/node", argv=["node", "/usr/local/bin/claude"]))
    pipeline.feed(dns_answer(t + 1, root, "api.anthropic.com", "1.2.3.4"))
    pipeline.feed(connect(t=t + 2, proc=root, addr="1.2.3.4", port=443))


# 7
def test_empty_pipeline_snapshot_has_no_roots_and_zero_counts() -> None:
    pipeline = Pipeline(agent_id=AGENT_ID, policy_version=lambda: 1)
    snap = pipeline.snapshot(5 * SEC)
    assert tuple(snap.roots) == ()
    assert snap.events == 0
    assert snap.enrolled_roots == 0
    assert snap.live_roots == 0


# 8
def test_taint_sample_gives_one_root_matching_the_payload_identity() -> None:
    pipeline, payloads, last_ts, _ = _replay_all(TAINT_SAMPLE)
    snap = pipeline.snapshot(last_ts)
    assert len(snap.roots) == 1
    root = snap.roots[0]
    assert snap.live_roots == 1
    assert snap.enrolled_roots == 1

    assert [p["event_type"] for p in payloads] == ["taint_flow"]
    payload_chain = payloads[0]["process_chain"]  # root ... connector (the taint reader)
    assert root.identity == "claude"
    assert tuple(root.chain) == tuple(payload_chain[: len(root.chain)])
    assert payload_chain[len(root.chain) - 1] == root.identity


# 9
def test_total_and_threshold_match_the_ledger_and_the_fusion_config() -> None:
    pipeline, _payloads, last_ts, _ = _replay_all(GIF_SAMPLE)
    now = last_ts + 30 * SEC  # later than the evidence, so decay is visible in the total
    snap = pipeline.snapshot(now)
    threshold = load_fusion_config().threshold_bits

    assert len(snap.roots) >= 1
    totals = []
    for root in snap.roots:
        assert root.total_bits == pipeline._ledger.total(root.key, now)
        assert root.threshold_bits == threshold
        totals.append(root.total_bits)
    assert max(totals) > 0.0  # the check above is not vacuous


# 10
def test_evidence_items_equal_the_ledger_evidence_in_order() -> None:
    pipeline, _payloads, last_ts, _ = _replay_all(GIF_SAMPLE)
    now = last_ts + 30 * SEC
    snap = pipeline.snapshot(now)

    seen_evidence = False
    for root in snap.roots:
        expected = [(e.detector, e.bits, e.detail) for e in pipeline._ledger.evidence(root.key, now)]
        got = [(e.detector, e.bits, e.detail) for e in root.evidence]
        assert got == expected
        seen_evidence = seen_evidence or bool(expected)
    assert seen_evidence
    # The GIF's story: the agent loop and the taint flow are both in the evidence.
    detectors = {e.detector for root in snap.roots for e in root.evidence}
    assert {"agent_loop", "taint"} <= detectors


# 11
def test_snapshot_after_every_event_does_not_change_the_payloads() -> None:
    plain_pipeline, plain, _, _ = _replay_all(GIF_SAMPLE)
    watched_pipeline, watched, _, snaps = _replay_all(GIF_SAMPLE, snapshots=True)

    assert len(snaps) > 1000  # a snapshot really was taken after every driver item
    assert [p["event_type"] for p in plain] == ["taint_flow", "agent_detected"]
    assert _stable(watched) == _stable(plain)
    assert dataclasses.asdict(watched_pipeline.stats) == dataclasses.asdict(plain_pipeline.stats)


# 12
def test_loop_state_matches_hand_computed_cusum_and_is_a_copy() -> None:
    cfg = AgentLoopConfig(
        window_s=5.0, median=0.0, mad=0.0, sigma_min=1.0, c=4.0, delta=2.0, h=100.0
    )  # h so high that no alarm resets S
    k = cfg.delta / 2.0
    root = ProcKey(100, 1)
    other = ProcKey(999, 9)
    det = AgentLoopDetector(cfg)

    assert det.state(root) is None  # never seen

    from sentinel_edr.tree import ProcessTree

    tree = ProcessTree()
    tree.apply(exec_(t=1 * SEC, proc=root, path="/usr/bin/node", argv=["node", "/usr/local/bin/claude"]))

    def spawn(pid: int, t: int) -> None:
        ev = fork(t=t, parent=root, child=ProcKey(pid, t))
        node = tree.apply(ev)
        assert node is not None
        det.observe(ev, node, root)

    # Window 1 [1 s, 6 s): 6 spawns. Window 2 [6 s, 11 s): 2 spawns. Window 3 stays open: 3 spawns.
    counts = [6, 2]
    pid = 1000
    for w, n in enumerate(counts):
        for j in range(n):
            spawn(pid, (1 + 5 * w) * SEC + j * 10_000_000)
            pid += 1
    for j in range(3):
        spawn(pid, 11 * SEC + j * 10_000_000)
        pid += 1

    expected_s = 0.0
    for x in counts:
        z = robust_z(float(x), cfg.median, cfg.mad, sigma_min=cfg.sigma_min, c=cfg.c)
        expected_s = cusum_step(expected_s, z, k)
    assert expected_s == pytest.approx(4.0)  # (0 + 4 - 1) = 3, then (3 + 2 - 1) = 4

    state = det.state(root)
    assert state is not None
    assert state.s == pytest.approx(expected_s)
    assert state.h == cfg.h
    assert state.window_count == 3
    assert state.last_alarm_s is None and state.last_alarm_ns is None  # no alarm yet (h = 100)
    assert det.state(other) is None

    # A copy: changing what came back must not change the detector.
    try:
        state.s = 12345.0
        state.window_count = 99
    except (AttributeError, dataclasses.FrozenInstanceError):
        pass  # a frozen dataclass refuses the change, which also keeps the detector safe
    again = det.state(root)
    assert again is not None
    assert again is not state
    assert again.s == pytest.approx(expected_s)
    assert again.window_count == 3


# 13
def test_gif_sample_loop_score_rises_then_alarm_s_bits_and_decay_line_up() -> None:
    """CUSUM -> bits -> decay on the GIF sample (card "Test 13, option B").

    The detector resets ``S`` to 0 in the step that crosses ``h``, so a stored S never exceeds
    h; ``LoopState.last_alarm_s`` keeps the S of the alarm. Checked: (a) before the alarm S
    reaches h / 2 and never exceeds h; (b) right after ``agent_detected`` the agent root has
    ``S == 0`` and ``last_alarm_s > h``; (c) its agent_loop evidence bits equal
    ``delta * last_alarm_s / ln 2`` decayed from ``last_alarm_ns`` to the snapshot time, at the
    alarm snapshot and at the last one. ``delta`` and ``half_life_s`` come from the configs.
    """
    _pipeline, payloads, _last, snaps = _replay_all(GIF_SAMPLE, snapshots=True)
    assert [p["event_type"] for p in payloads] == ["taint_flow", "agent_detected"]

    detect_idx = next(
        i for i, _ts, out, _snap in snaps if any(p["event_type"] == "agent_detected" for p in out)
    )
    before = [snap for i, _ts, _out, snap in snaps if i < detect_idx]
    loops = [r.loop for snap in before for r in snap.roots if r.loop is not None]
    assert loops, "no snapshot before agent_detected carried a loop state"
    h = loops[0].h
    assert h == pytest.approx(4.0)
    assert max(state.s for state in loops) >= h / 2
    assert all(state.s <= h for state in loops)
    assert max(state.window_count for state in loops) > 0

    delta = load_agent_loop_config().delta
    half_life_ns = load_fusion_config().half_life_s * 1e9

    _i, alarm_now, _out, at_alarm = snaps[detect_idx]
    _i, last_now, _out, at_end = snaps[-1]
    for snap, now in ((at_alarm, alarm_now), (at_end, last_now)):
        fired = [r for r in snap.roots if r.total_bits >= r.threshold_bits]
        assert len(fired) == 1
        loop = fired[0].loop
        assert loop is not None
        assert loop.last_alarm_s is not None and loop.last_alarm_ns is not None
        assert loop.last_alarm_s > h
        items = [e for e in fired[0].evidence if e.detector == "agent_loop"]
        assert len(items) == 1
        expected = (
            delta * loop.last_alarm_s / math.log(2.0)
            * 2.0 ** (-(now - loop.last_alarm_ns) / half_life_ns)
        )
        assert items[0].bits == pytest.approx(expected, rel=1e-9)
    assert at_alarm.roots and next(
        r for r in at_alarm.roots if r.total_bits >= r.threshold_bits
    ).loop.s == 0.0


# 14
def test_node_list_is_capped_with_root_first_and_a_pruned_root_disappears() -> None:
    # Part 1: more descendants than the cap. The list is cut, the root is still there, first.
    pipeline = Pipeline(agent_id=AGENT_ID, policy_version=lambda: 1)
    root = ProcKey(100, 1)
    _enroll_root(pipeline, root, t=1 * SEC)
    n_children = MAX_SNAPSHOT_NODES + 20
    for j in range(n_children):
        pipeline.feed(fork(t=2 * SEC + j, parent=root, child=ProcKey(1000 + j, 2 * SEC + j)))

    snap = pipeline.snapshot(3 * SEC)
    assert len(snap.roots) == 1
    nodes = snap.roots[0].nodes
    assert len(nodes) == MAX_SNAPSHOT_NODES
    assert nodes[0].key == root
    assert len({n.key for n in nodes}) == len(nodes)  # no node listed twice

    # Part 2: a root pruned by tick() is gone from the next snapshot (same setup as
    # test_pipeline.test_tick_prunes_and_forgets: exit at 10 s, prune after 60 s grace).
    pipeline = Pipeline(
        agent_id=AGENT_ID,
        policy_version=lambda: 1,
        prune_every_ns=10 * SEC,
        prune_grace_ns=60 * SEC,
    )
    _enroll_root(pipeline, root, t=1 * SEC)
    pipeline.feed(exit_(t=10 * SEC, proc=root, process_exit=True))

    pipeline.tick(20 * SEC)
    assert [r.key for r in pipeline.snapshot(20 * SEC).roots] == [root]  # exited, not yet pruned

    pipeline.tick(80 * SEC)
    after = pipeline.snapshot(80 * SEC)
    assert tuple(after.roots) == ()
    assert after.live_roots == 0
