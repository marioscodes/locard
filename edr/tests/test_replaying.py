"""Tests for locard.replaying (T1a): the replay driver shared by `replay` and the TUI.

Interface these tests assume:

- ``replay_pipeline(config_dir=None) -> Pipeline``: a pipeline like ``_replay_file`` builds it
  (same ``REPLAY_AGENT_ID`` and policy version, ``detectors=None`` so the config's default
  detectors, including the agent loop, are on).
- ``iter_replay(events, pipeline, tick_ns=1_000_000_000)``: yields ``(ts_ns, event_or_None,
  payloads)`` in exactly the order of ``_replay_file``: before an event, one item per tick the
  event's time crosses (event ``None``, ``ts_ns`` the tick time, payloads of ``pipeline.tick``);
  then one item for the event (its ``ts_ns``, the event, payloads of ``pipeline.feed``); after
  the last event one final tick item at the last event's time. No events: yields nothing.
- The committed sample ``eval/edr/samples/claude-gif-sample.ndjson`` (+ ``.meta.json``).
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from locard.__main__ import (
    REPLAY_AGENT_ID,
    REPLAY_POLICY_VERSION,
    TICK_INTERVAL_NS,
    _replay_file,
)
from locard.detectors.agent_loop import AgentLoopDetector
from locard.pipeline import Pipeline
from locard.reader import replay
from locard.replaying import iter_replay, replay_pipeline

EDR_ROOT = Path(__file__).resolve().parents[1]
SAMPLES = EDR_ROOT.parent / "eval" / "edr" / "samples"
GIF_SAMPLE = SAMPLES / "claude-gif-sample.ndjson"
TAINT_SAMPLE = SAMPLES / "claude-taint-sample.ndjson"


def _payloads(path: Path) -> list[dict]:
    events = replay(path)
    out: list[dict] = []
    for _ts, _ev, payloads in iter_replay(events, replay_pipeline()):
        out.extend(payloads)
    return out


def _reference_payloads(path: Path) -> list[dict]:
    """`_replay_file`'s loop, copied here so the shared driver is checked against it."""
    events = replay(path)
    pipeline = Pipeline(agent_id=REPLAY_AGENT_ID, policy_version=lambda: REPLAY_POLICY_VERSION,
                        detectors=None)
    out: list[dict] = []
    next_tick_ns = None
    for ev in events:
        if next_tick_ns is None:
            next_tick_ns = ev.ts_ns + TICK_INTERVAL_NS
        while ev.ts_ns >= next_tick_ns:
            out.extend(pipeline.tick(next_tick_ns))
            next_tick_ns += TICK_INTERVAL_NS
        out.extend(pipeline.feed(ev))
    if events:
        out.extend(pipeline.tick(events[-1].ts_ns))
    return out


def _stable(payloads: list[dict]) -> str:
    """JSON of the payloads without the random event_id."""
    return json.dumps([{k: v for k, v in p.items() if k != "event_id"} for p in payloads],
                      sort_keys=True)


def test_gif_sample_gives_taint_flow_then_agent_detected_once_each():
    assert GIF_SAMPLE.is_file(), f"missing committed sample {GIF_SAMPLE}"
    assert GIF_SAMPLE.with_suffix(".meta.json").is_file()
    types = [p["event_type"] for p in _payloads(GIF_SAMPLE)]
    assert types == ["sensitive_exposure", "agent_detected"]


@pytest.mark.parametrize("sample", [TAINT_SAMPLE, GIF_SAMPLE], ids=lambda p: p.name)
def test_iter_replay_matches_the_replay_command(sample):
    assert sample.is_file(), f"missing sample {sample}"
    events = replay(sample)
    items = list(iter_replay(events, replay_pipeline()))
    got = [p for _ts, _ev, payloads in items for p in payloads]
    assert _stable(got) == _stable(_reference_payloads(sample))
    assert len(got) == _replay_file(sample)["payloads"]
    # shape: events appear in order; the last item is the final tick at the last event's time
    fed = [ev for _ts, ev, _p in items if ev is not None]
    assert fed == events
    assert items[-1][1] is None and items[-1][0] == events[-1].ts_ns
    assert all(ts == ev.ts_ns for ts, ev, _p in items if ev is not None)


def test_iter_replay_with_no_events_yields_nothing():
    assert list(iter_replay([], replay_pipeline())) == []


def test_replay_pipeline_has_the_agent_loop_detector_enabled():
    # Regression: Pipeline() defaults to detectors=() = no detectors, so no agent_detected.
    pipeline = replay_pipeline()
    assert any(isinstance(d, AgentLoopDetector) for d in pipeline._detectors)


# ---------------------------------------------------------------- P10 (responder glue)


def _p10_payloads(pipeline) -> list[dict]:
    out: list[dict] = []
    for _ts, _ev, payloads in iter_replay(replay(GIF_SAMPLE), pipeline):
        out.extend(payloads)
    return out


def test_p10_item_1_defaults_keep_every_payload_logged():
    """P10 item 1"""
    payloads = _p10_payloads(replay_pipeline())
    assert [p["event_type"] for p in payloads] == ["sensitive_exposure", "agent_detected"]
    assert [p["action_taken"] for p in payloads] == ["logged", "logged"]
    assert _stable(payloads) == _stable(_reference_payloads(GIF_SAMPLE))


def test_p10_item_2_responder_is_called_only_for_the_taint_flow_trigger(tmp_path):
    """P10 item 2"""
    import shutil

    cfg = tmp_path / "config"
    shutil.copytree(EDR_ROOT / "config", cfg)
    sens = cfg / "sensitive.toml"
    stext = sens.read_text(encoding="utf-8")
    starget = '[sensitive."customer export"]\npaths = ["**/customers*.csv"]\ntier = 2\nfreeze = false'
    assert starget in stext
    sens.write_text(
        stext.replace(starget, starget.replace("freeze = false", "freeze = true"), 1),
        encoding="utf-8",
    )

    calls: list = []

    def responder(key) -> str:
        calls.append(key)
        return "blocked"

    pipeline = replay_pipeline(config_dir=cfg, responder=responder, freeze_enabled=lambda: True)
    payloads = _p10_payloads(pipeline)
    assert [p["event_type"] for p in payloads] == ["sensitive_exposure", "agent_detected"]
    assert len(calls) == 1  # once, for freeze-enabled sensitive_exposure; agent_detected is not a freeze trigger
    by_type = {p["event_type"]: p for p in payloads}
    assert by_type["sensitive_exposure"]["action_taken"] == "blocked"
    assert by_type["agent_detected"]["action_taken"] == "logged"
