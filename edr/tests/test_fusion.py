"""Tests for locard.fusion (T24 card in docs/TASKS.md, E73, E93)."""

from __future__ import annotations

import tomllib
from pathlib import Path

import pytest

from locard import report
from locard.detectors.base import Finding
from locard.events import ProcKey
from locard.fusion import FusionConfig, Ledger, load_fusion_config

EDR_ROOT = Path(__file__).resolve().parents[1]
CONFIG_PATH = EDR_ROOT / "config" / "fusion.toml"

SEC = 10**9
HALF_LIFE_S = 600.0
THRESHOLD_BITS = 10.0


def _default_cfg() -> FusionConfig:
    return FusionConfig(
        threshold_bits=THRESHOLD_BITS,
        half_life_s=HALF_LIFE_S,
        counts=frozenset({"agent_loop", "sensitive_files", "canary"}),
    )


def test_decay_half_life() -> None:
    root = ProcKey(100, 1)
    t0 = 100 * SEC
    ledger = Ledger(_default_cfg())

    ledger.add(
        Finding(
            detector="agent_loop",
            root=root,
            subject=root,
            ts_ns=t0,
            bits=16.0,
            detail="10 commands in 10 s",
            event_type=None,
        )
    )

    assert ledger.total(root, t0) == pytest.approx(16.0, abs=1e-9)
    assert ledger.total(root, t0 + 600 * SEC) == pytest.approx(8.0, abs=1e-9)
    assert ledger.total(root, t0 + 1200 * SEC) == pytest.approx(4.0, abs=1e-9)


def test_one_agent_loop_alarm_detects() -> None:
    root = ProcKey(100, 1)
    t0 = 10 * SEC
    ledger = Ledger(_default_cfg())

    res = ledger.add(
        Finding(
            detector="agent_loop",
            root=root,
            subject=root,
            ts_ns=t0,
            bits=11.6,
            detail="8 commands in 10 s",
            event_type=None,
        )
    )

    assert res is not None
    assert res.event_type == "agent_detected"
    assert res.root == root
    assert res.subject == root
    assert res.detector == "agent_loop"
    assert res.ts_ns == t0

    ev = ledger.evidence(root, t0)
    assert len(ev) == 1
    assert ev[0].detector == "agent_loop"
    assert ev[0].bits == pytest.approx(11.6)
    assert ev[0].detail == "8 commands in 10 s"


def test_taint_alone_does_not_detect() -> None:
    root = ProcKey(100, 1)
    t0 = 10 * SEC
    ledger = Ledger(_default_cfg())

    res = ledger.add(
        Finding(
            detector="sensitive_files",
            root=root,
            subject=root,
            ts_ns=t0,
            bits=8.0,
            detail="customer export -> python3 -> api.openai.com",
            event_type="sensitive_exposure",
            domain="api.openai.com",
            ai_tool="OpenAI",
        )
    )

    assert res is None
    assert ledger.total(root, t0) == pytest.approx(8.0)


def test_canary_alone_does_not_detect() -> None:
    root = ProcKey(100, 1)
    child = ProcKey(200, 20)
    t0 = 10 * SEC
    cfg = FusionConfig(
        threshold_bits=THRESHOLD_BITS,
        half_life_s=HALF_LIFE_S,
        counts=frozenset({"agent_loop", "sensitive_files", "canary"}),
        weights={"canary": 4.0},
    )
    ledger = Ledger(cfg)

    res = ledger.add(
        Finding(
            detector="canary",
            root=root,
            subject=child,
            ts_ns=t0,
            bits=20.0,
            detail="canary aws_credentials_backup opened by cat",
            event_type="canary_touch",
        )
    )

    assert res is None
    assert ledger.total(root, t0) == pytest.approx(4.0)


def test_taint_plus_canary_detects() -> None:
    root = ProcKey(100, 1)
    child = ProcKey(200, 20)
    t0 = 10 * SEC
    t1 = t0 + 60 * SEC
    cfg = FusionConfig(
        threshold_bits=THRESHOLD_BITS,
        half_life_s=HALF_LIFE_S,
        counts=frozenset({"agent_loop", "sensitive_files", "canary"}),
        weights={"canary": 4.0},
    )
    ledger = Ledger(cfg)

    assert (
        ledger.add(
            Finding(
                detector="sensitive_files",
                root=root,
                subject=root,
                ts_ns=t0,
                bits=8.0,
                detail="customer export -> cat -> api.openai.com",
                event_type="sensitive_exposure",
                domain="api.openai.com",
                ai_tool="OpenAI",
            )
        )
        is None
    )

    res = ledger.add(
        Finding(
            detector="canary",
            root=root,
            subject=child,
            ts_ns=t1,
            bits=20.0,
            detail="canary aws_credentials_backup opened by cat",
            event_type="canary_touch",
        )
    )

    expected_taint_bits = 8.0 * (2.0 ** (-60.0 / HALF_LIFE_S))
    expected_total = expected_taint_bits + 4.0

    assert res is not None
    assert res.event_type == "agent_detected"
    assert res.root == root
    assert res.subject == root
    assert res.detector == "sensitive_files"
    assert res.ts_ns == t1
    assert res.bits == pytest.approx(expected_total)
    assert ledger.total(root, t1) == pytest.approx(expected_total)

    ev = ledger.evidence(root, t1)
    assert len(ev) == 2
    assert ev[0].detector == "sensitive_files"
    assert ev[0].bits == pytest.approx(expected_taint_bits)
    assert ev[1].detector == "canary"
    assert ev[1].bits == pytest.approx(4.0)


def test_decayed_evidence_does_not_add_up() -> None:
    root = ProcKey(100, 1)
    t0 = 10 * SEC
    t1 = t0 + 4 * int(HALF_LIFE_S) * SEC
    ledger = Ledger(_default_cfg())

    assert (
        ledger.add(
            Finding(
                detector="sensitive_files",
                root=root,
                subject=root,
                ts_ns=t0,
                bits=8.0,
                detail="env file -> python3 -> api.openai.com",
                event_type="sensitive_exposure",
                domain="api.openai.com",
                ai_tool="OpenAI",
            )
        )
        is None
    )
    assert (
        ledger.add(
            Finding(
                detector="sensitive_files",
                root=root,
                subject=root,
                ts_ns=t1,
                bits=8.0,
                detail="ssh key -> python3 -> api.openai.com",
                event_type="sensitive_exposure",
                domain="api.openai.com",
                ai_tool="OpenAI",
            )
        )
        is None
    )


def test_once_per_root() -> None:
    root = ProcKey(100, 1)
    t0 = 10 * SEC
    ledger = Ledger(_default_cfg())

    first = ledger.add(
        Finding(
            detector="agent_loop",
            root=root,
            subject=root,
            ts_ns=t0,
            bits=11.6,
            detail="8 commands in 10 s",
            event_type=None,
        )
    )
    second = ledger.add(
        Finding(
            detector="agent_loop",
            root=root,
            subject=root,
            ts_ns=t0 + 10 * SEC,
            bits=14.4,
            detail="12 commands in 15 s",
            event_type=None,
        )
    )
    third = ledger.add(
        Finding(
            detector="agent_loop",
            root=root,
            subject=root,
            ts_ns=t0 + 20 * SEC,
            bits=17.3,
            detail="16 commands in 10 s",
            event_type=None,
        )
    )

    assert first is not None and first.event_type == "agent_detected"
    assert second is None
    assert third is None


def test_roots_independent() -> None:
    root_a = ProcKey(100, 1)
    root_b = ProcKey(200, 2)
    t0 = 10 * SEC
    ledger = Ledger(_default_cfg())

    res_a = ledger.add(
        Finding(
            detector="agent_loop",
            root=root_a,
            subject=root_a,
            ts_ns=t0,
            bits=11.6,
            detail="8 commands in 10 s",
            event_type=None,
        )
    )
    res_b = ledger.add(
        Finding(
            detector="sensitive_files",
            root=root_b,
            subject=root_b,
            ts_ns=t0,
            bits=8.0,
            detail="env file -> curl -> api.openai.com",
            event_type="sensitive_exposure",
            domain="api.openai.com",
            ai_tool="OpenAI",
        )
    )

    assert res_a is not None
    assert res_a.event_type == "agent_detected"
    assert res_a.root == root_a
    assert res_b is None
    assert ledger.total(root_b, t0) == pytest.approx(8.0)


def test_unenrolled_finding_ignored() -> None:
    proc = ProcKey(100, 1)
    t0 = 10 * SEC
    ledger = Ledger(_default_cfg())

    res = ledger.add(
        Finding(
            detector="canary",
            root=None,
            subject=proc,
            ts_ns=t0,
            bits=20.0,
            detail="canary aws_credentials_backup opened by cat",
            event_type="canary_touch",
        )
    )

    assert res is None
    assert ledger.total(proc, t0) == 0.0
    assert ledger.evidence(proc, t0) == []


def test_detector_not_counted() -> None:
    root = ProcKey(100, 1)
    t0 = 10 * SEC
    ledger = Ledger(_default_cfg())

    res = ledger.add(
        Finding(
            detector="model_load",
            root=root,
            subject=root,
            ts_ns=t0,
            bits=20.0,
            detail="gguf",
            event_type="local_model",
        )
    )

    assert res is None
    assert ledger.total(root, t0) == 0.0
    assert ledger.evidence(root, t0) == []


def test_evidence_capped_at_8_strongest_first() -> None:
    root = ProcKey(100, 1)
    t0 = 10 * SEC
    t1 = t0 + int(HALF_LIFE_S) * SEC
    ledger = Ledger(_default_cfg())

    # 5.0 bits at t0 decays to 2.5 bits at t1.
    assert (
        ledger.add(
            Finding(
                detector="agent_loop",
                root=root,
                subject=root,
                ts_ns=t0,
                bits=5.0,
                detail="early burst",
                event_type=None,
            )
        )
        is None
    )

    # Sum of first 8 at t1 (7.2) + decayed early burst (2.5) = 9.7 < 10.0;
    # 10th item (3.0) crosses the threshold with total 12.7.
    later_bits = [0.2, 0.4, 0.6, 0.8, 1.0, 1.2, 1.4, 1.6, 3.0]
    for i, bits in enumerate(later_bits[:-1]):
        assert (
            ledger.add(
                Finding(
                    detector="agent_loop",
                    root=root,
                    subject=root,
                    ts_ns=t1,
                    bits=bits,
                    detail=f"signal {i}",
                    event_type=None,
                )
            )
            is None
        )

    res = ledger.add(
        Finding(
            detector="agent_loop",
            root=root,
            subject=root,
            ts_ns=t1,
            bits=later_bits[-1],
            detail="crossing signal",
            event_type=None,
        )
    )
    assert res is not None and res.event_type == "agent_detected"

    ev = ledger.evidence(root, t1)
    assert len(ev) == 8
    assert [item.bits for item in ev] == pytest.approx([3.0, 2.5, 1.6, 1.4, 1.2, 1.0, 0.8, 0.6])
    assert all(isinstance(item, report.Evidence) for item in ev)


def test_forget_clears_root() -> None:
    root_a = ProcKey(100, 1)
    t0 = 10 * SEC
    ledger = Ledger(_default_cfg())

    assert (
        ledger.add(
            Finding(
                detector="sensitive_files",
                root=root_a,
                subject=root_a,
                ts_ns=t0,
                bits=8.0,
                detail="env file -> python3 -> api.openai.com",
                event_type="sensitive_exposure",
                domain="api.openai.com",
                ai_tool="OpenAI",
            )
        )
        is None
    )

    ledger.forget(root_a)
    assert ledger.total(root_a, t0) == 0.0
    assert ledger.evidence(root_a, t0) == []

    assert (
        ledger.add(
            Finding(
                detector="sensitive_files",
                root=root_a,
                subject=root_a,
                ts_ns=t0 + 10 * SEC,
                bits=8.0,
                detail="ssh key -> python3 -> api.openai.com",
                event_type="sensitive_exposure",
                domain="api.openai.com",
                ai_tool="OpenAI",
            )
        )
        is None
    )


def test_merge_moves_ledger_evidence() -> None:
    lower = ProcKey(200, 20)
    higher = ProcKey(100, 1)
    t0 = 10 * SEC
    t1 = t0 + 10 * SEC
    ledger = Ledger(_default_cfg())

    assert (
        ledger.add(
            Finding(
                detector="sensitive_files",
                root=lower,
                subject=lower,
                ts_ns=t0,
                bits=8.0,
                detail="env file -> python3 -> api.openai.com",
                event_type="sensitive_exposure",
                domain="api.openai.com",
                ai_tool="OpenAI",
            )
        )
        is None
    )

    ledger.merge(lower, higher)
    assert ledger.total(lower, t0) == 0.0

    res = ledger.add(
        Finding(
            detector="sensitive_files",
            root=higher,
            subject=higher,
            ts_ns=t1,
            bits=8.0,
            detail="ssh key -> python3 -> api.openai.com",
            event_type="sensitive_exposure",
            domain="api.openai.com",
            ai_tool="OpenAI",
        )
    )

    expected_total = 8.0 * (2.0 ** (-10.0 / HALF_LIFE_S)) + 8.0
    assert res is not None
    assert res.event_type == "agent_detected"
    assert res.root == higher
    assert res.subject == higher
    assert res.bits == pytest.approx(expected_total)
    assert ledger.total(higher, t1) == pytest.approx(expected_total)


def test_merge_does_not_redetect() -> None:
    lower = ProcKey(200, 20)
    higher = ProcKey(100, 1)
    t0 = 10 * SEC
    t1 = t0 + 10 * SEC
    ledger = Ledger(_default_cfg())

    first = ledger.add(
        Finding(
            detector="agent_loop",
            root=lower,
            subject=lower,
            ts_ns=t0,
            bits=11.6,
            detail="8 commands in 10 s",
            event_type=None,
        )
    )
    assert first is not None and first.event_type == "agent_detected"

    ledger.merge(lower, higher)

    second = ledger.add(
        Finding(
            detector="agent_loop",
            root=higher,
            subject=higher,
            ts_ns=t1,
            bits=11.6,
            detail="9 commands in 10 s",
            event_type=None,
        )
    )
    assert second is None


def test_old_items_dropped() -> None:
    root = ProcKey(100, 1)
    t0 = 10 * SEC
    t_old = t0 + (4 * int(HALF_LIFE_S) + 1) * SEC
    ledger = Ledger(_default_cfg())

    assert (
        ledger.add(
            Finding(
                detector="sensitive_files",
                root=root,
                subject=root,
                ts_ns=t0,
                bits=8.0,
                detail="env file -> python3 -> api.openai.com",
                event_type="sensitive_exposure",
                domain="api.openai.com",
                ai_tool="OpenAI",
            )
        )
        is None
    )

    assert ledger.evidence(root, t_old) == []
    assert ledger.total(root, t_old) == 0.0

    assert (
        ledger.add(
            Finding(
                detector="sensitive_files",
                root=root,
                subject=root,
                ts_ns=t_old,
                bits=5.0,
                detail="ssh key -> python3 -> api.openai.com",
                event_type="sensitive_exposure",
                domain="api.openai.com",
                ai_tool="OpenAI",
            )
        )
        is None
    )
    ev = ledger.evidence(root, t_old)
    assert len(ev) == 1
    assert ev[0].detail == "ssh key -> python3 -> api.openai.com"


def test_config_values_have_sources() -> None:
    assert CONFIG_PATH.exists(), f"missing {CONFIG_PATH}"
    cfg = load_fusion_config(CONFIG_PATH)
    assert isinstance(cfg, FusionConfig)
    assert load_fusion_config() == cfg
    assert cfg.threshold_bits == pytest.approx(THRESHOLD_BITS)
    assert cfg.half_life_s == pytest.approx(HALF_LIFE_S)
    assert cfg.counts == frozenset({"agent_loop", "sensitive_files", "canary"})

    raw = tomllib.loads(CONFIG_PATH.read_text(encoding="utf-8"))
    assert {"threshold_bits", "half_life_s", "counts"} <= set(raw)
    for field, entry in raw.items():
        assert isinstance(entry, dict), f"{field}: expected [param] table"
        assert "value" in entry, f"{field}: missing value"
        source = entry.get("source")
        assert isinstance(source, str) and source.strip(), f"{field}: missing or empty source"
        lowered = source.lower()
        assert "fitted" in lowered or "judgement" in lowered, (
            f"{field}: source must state 'fitted' or 'judgement', got {source!r}"
        )
