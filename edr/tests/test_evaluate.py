"""Tests for tools.evaluate (T26: evaluation harness, splits, Wilson intervals, false alarms)."""

from __future__ import annotations

import json
import logging
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

import tools.evaluate as evaluate_mod
from tools.evaluate import (
    RecordingResult,
    assign_split,
    build_report,
    delay_stats,
    detection_rates,
    evaluate_directory,
    false_alarm_rate,
    format_report,
    wilson_interval,
)

EDR_ROOT = Path(__file__).resolve().parents[1]
SAMPLE = EDR_ROOT.parent / "eval" / "edr" / "samples" / "claude-taint-sample.ndjson"

NS_PER_S = 1_000_000_000
NS_PER_HOUR = 3600 * NS_PER_S


def _scripted_meta(cls: str, family: str, seed: int) -> dict:
    return {
        "name": f"{family}-run-s{seed}",
        "driver": "script",
        "class": cls,
        "family": family,
        "user": "agent" if cls == "agent" else "dev",
        "net": "restricted",
        "ai_agent": family if cls == "agent" else "none",
        "exfil": "none",
        "seed": seed,
        "run_id": f"run-{cls}-{family}-{seed}",
        "outcome": "ok",
    }


def _fake_result(
    name: str,
    *,
    cls: str,
    family: str,
    split: str = "report",
    events: int = 100,
    duration_ns: int = 60 * NS_PER_S,
    wall_s: float = 0.05,
    payloads_by_type: dict[str, int] | None = None,
    enrolled_ns: int | None = None,
    first_detection_ns: int | None = None,
    ai_agent: str | None = None,
    idle: bool | None = None,
) -> RecordingResult:
    extra = {} if idle is None else {"idle": idle}  # T26b: field added by the implementer
    return RecordingResult(
        name=name,
        cls=cls,
        family=family,
        split=split,
        events=events,
        duration_ns=duration_ns,
        wall_s=wall_s,
        payloads_by_type=dict(payloads_by_type or {}),
        enrolled_ns=enrolled_ns,
        first_detection_ns=first_detection_ns,
        ai_agent=ai_agent,
        **extra,
    )


def test_wilson_interval_known_values() -> None:
    lo5, hi5 = wilson_interval(5, 5)
    assert lo5 == pytest.approx(0.566, abs=0.001)
    assert hi5 == pytest.approx(1.0, abs=0.001)

    lo0, hi0 = wilson_interval(0, 10)
    assert lo0 == pytest.approx(0.0, abs=0.001)
    assert hi0 == pytest.approx(0.278, abs=0.001)

    lo25, hi25 = wilson_interval(25, 25)
    assert lo25 == pytest.approx(0.867, abs=0.001)
    assert hi25 == pytest.approx(1.0, abs=0.001)


def test_rule_of_three_bound() -> None:
    results = [
        _fake_result("benign-1", cls="benign", family="git", duration_ns=6 * NS_PER_HOUR),
        _fake_result("ai-1", cls="ai-no-agent", family="python", duration_ns=4 * NS_PER_HOUR),
    ]
    summary = false_alarm_rate(results)
    assert summary.alarms == 0
    assert summary.host_hours == pytest.approx(10.0)
    assert summary.upper_bound_95 == pytest.approx(0.3)
    assert "below 0.3 per hour" in summary.text


def test_split_keeps_pairs_together() -> None:
    pairs = [
        ("benign", "git"),
        ("benign", "build"),
        ("benign", "net"),
        ("ai-no-agent", "python"),
        ("ai-no-agent", "curl"),
        ("agent", "agent-sim"),
    ]
    metas = [_scripted_meta(cls, family, seed) for cls, family in pairs for seed in range(1, 6)]
    assert len(metas) == 30

    first = [assign_split(m) for m in metas]
    second = [assign_split(m) for m in metas]
    assert first == second
    assert set(first) <= {"fit", "tune", "report"}

    by_pair: dict[tuple[str, str], set[str]] = {}
    for meta, split in zip(metas, first, strict=True):
        by_pair.setdefault((meta["class"], meta["family"]), set()).add(split)
    assert len(by_pair) == 6
    assert all(len(splits) == 1 for splits in by_pair.values())


def test_claude_and_human_only_in_test_set() -> None:
    claude = {
        "name": "claude-run-1",
        "driver": "manual",
        "class": "agent",
        "family": "claude",
        "ai_agent": "claude",
    }
    human = {
        "name": "human-run-1",
        "driver": "human",
        "class": "agent",
        "family": "human",
        "ai_agent": "none",
    }
    agy = {
        "name": "agy-manual-1",
        "driver": "manual",
        "class": "agent",
        "family": "agy",
        "ai_agent": "agy",
    }
    probe = {
        "name": "claude-probe-1",
        "driver": "manual",
        "class": "agent",
        "family": "claude",
        "ai_agent": "claude",
        "split": "probe",
    }

    assert assign_split(claude) == "test"
    assert assign_split(human) == "test"
    assert assign_split(agy) == "tune"  # E118: agy goes to tune (was "calibration")
    assert assign_split(probe) == "excluded"


def test_detection_rate_per_family() -> None:
    results = [
        # agent-sim: 2 of 3 detected (canary_touch alone does not count per rule 3)
        _fake_result("sim-1", cls="agent", family="agent-sim", payloads_by_type={"agent_detected": 1}),
        _fake_result("sim-2", cls="agent", family="agent-sim", payloads_by_type={"taint_flow": 1}),
        _fake_result("sim-3", cls="agent", family="agent-sim", payloads_by_type={"canary_touch": 1}),
        # agy: 1 of 2 detected
        _fake_result("agy-1", cls="agent", family="agy", split="tune", payloads_by_type={"agent_detected": 2}),
        _fake_result("agy-2", cls="agent", family="agy", split="tune", payloads_by_type={}),
        # claude: 2 of 2 detected
        _fake_result("claude-1", cls="agent", family="claude", split="test", payloads_by_type={"taint_flow": 1}),
        _fake_result("claude-2", cls="agent", family="claude", split="test", payloads_by_type={"agent_detected": 1}),
        # human: 0 of 1 detected
        _fake_result("human-1", cls="agent", family="human", split="test", payloads_by_type={}),
        # probe and benign excluded from agent detection rates
        _fake_result("probe-1", cls="agent", family="claude", split="excluded", payloads_by_type={"taint_flow": 1}),
        _fake_result("benign-1", cls="benign", family="git", payloads_by_type={"canary_touch": 1}),
    ]

    rates = detection_rates(results)
    assert set(rates) == {"agent-sim", "agy", "claude", "human"}

    expected_counts = {
        "agent-sim": (2, 3),
        "agy": (1, 2),
        "claude": (2, 2),
        "human": (0, 1),
    }
    for family, (detected, total) in expected_counts.items():
        entry = rates[family]
        lo, hi = wilson_interval(detected, total)
        assert entry.detected == detected
        assert entry.total == total
        assert entry.rate == pytest.approx(detected / total)
        assert entry.ci_low == pytest.approx(lo)
        assert entry.ci_high == pytest.approx(hi)


def test_false_alarms_per_host_hour() -> None:
    results = [
        _fake_result(
            "benign-1",
            cls="benign",
            family="git",
            duration_ns=2 * NS_PER_HOUR,
            payloads_by_type={"canary_touch": 1},
        ),
        _fake_result(
            "ai-no-agent-1",
            cls="ai-no-agent",
            family="python",
            duration_ns=2 * NS_PER_HOUR,
            payloads_by_type={"taint_flow": 1},
        ),
        # Agent runs and excluded runs must not count toward false alarms.
        _fake_result(
            "agent-1",
            cls="agent",
            family="claude",
            split="test",
            duration_ns=1 * NS_PER_HOUR,
            payloads_by_type={"agent_detected": 3},
        ),
        _fake_result(
            "probe-1",
            cls="benign",
            family="git",
            split="excluded",
            duration_ns=1 * NS_PER_HOUR,
            payloads_by_type={"canary_touch": 5},
        ),
    ]

    summary = false_alarm_rate(results)
    assert summary.alarms == 2
    assert summary.host_hours == pytest.approx(4.0)
    assert summary.rate_per_hour == pytest.approx(0.5)
    assert "0.5" in summary.text


def test_delay_from_enrollment() -> None:
    results = [
        _fake_result(
            "claude-1",
            cls="agent",
            family="claude",
            split="test",
            payloads_by_type={"taint_flow": 1},
            enrolled_ns=10 * NS_PER_S,
            first_detection_ns=25 * NS_PER_S,
        ),
        # Undetected run has no delay and must not break stats.
        _fake_result(
            "claude-2",
            cls="agent",
            family="claude",
            split="test",
            payloads_by_type={},
            enrolled_ns=10 * NS_PER_S,
            first_detection_ns=None,
        ),
    ]

    stats = delay_stats(results)
    assert stats.count == 1
    assert stats.median_s == pytest.approx(15.0)
    assert stats.max_s == pytest.approx(15.0)


def test_report_json_and_text(tmp_path: Path) -> None:
    if not SAMPLE.is_file():
        pytest.skip(f"missing sample recording {SAMPLE}")

    shutil.copy2(SAMPLE, tmp_path / "claude-taint-sample.ndjson")
    (tmp_path / "claude-taint-sample.meta.json").write_text(
        json.dumps(
            {
                "name": "claude-taint-sample",
                "driver": "manual",
                "class": "agent",
                "family": "claude",
                "user": "agent",
                "net": "open",
                "ai_agent": "claude",
                "exfil": "taint",
                "run_id": "fcfd0c11faa64d5d823928950f0271f3",
            }
        ),
        encoding="utf-8",
    )

    text_proc = subprocess.run(
        [sys.executable, "-m", "tools.evaluate", "--recordings", str(tmp_path)],
        cwd=EDR_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert text_proc.returncode == 0, text_proc.stderr

    json_proc = subprocess.run(
        [sys.executable, "-m", "tools.evaluate", "--recordings", str(tmp_path), "--json"],
        cwd=EDR_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert json_proc.returncode == 0, json_proc.stderr

    data = json.loads(json_proc.stdout)
    assert data["splits"]["test"] == ["claude-taint-sample"]
    assert data["false_alarms"]["alarms"] == 0
    assert data["cost"]["events"] == 97
    assert data["cost"]["events_per_s"] > 0
    assert data["cost"]["peak_rss_kb"] > 0

    text = text_proc.stdout
    assert "claude-taint-sample" in text
    assert "claude" in text.lower()
    assert "97" in text
    # B: a hand recording (split test) is on its own labelled line, not in the headline.
    test_lines = [
        line for line in text.splitlines()
        if "1/1" in line and "claude" in line.lower() and "test" in line.lower()
    ]
    assert test_lines
    assert not [
        line for line in text.splitlines() if line.startswith("  claude ") and "test" not in line
    ]


@pytest.mark.parametrize(
    ("meta", "expected_split"),
    [
        (_scripted_meta("agent", "agent-sim-coding", 1), "tune"),
        (_scripted_meta("agent", "agent-sim-mcp", 1), "tune"),
        (_scripted_meta("agent", "agent-sim-taint", 1), "report"),
        (_scripted_meta("agent", "agent-sim-canary", 1), "report"),
        (
            {
                "name": "agy-manual-1",
                "driver": "manual",
                "class": "agent",
                "family": "agy",
                "ai_agent": "agy",
            },
            "tune",
        ),
    ],
    ids=["coding", "mcp", "taint", "canary", "agy"],
)
def test_agent_families_split_tune_report(meta: dict, expected_split: str) -> None:
    split = assign_split(meta)
    assert split == expected_split
    if meta.get("driver") == "script":
        assert split != "fit"


def test_false_alarm_types_e121() -> None:
    results = [
        _fake_result(
            "benign-ollama-canary",
            cls="benign",
            family="git",
            split="report",
            duration_ns=1 * NS_PER_HOUR,
            payloads_by_type={"local_model": 1, "canary_touch": 1},
        ),
    ]

    summary = false_alarm_rate(results)
    assert summary.alarms == 1

    report = build_report(results)
    assert report["false_alarms"]["alarms"] == 1
    text = format_report(report)
    assert "local_model" in text
    assert "inventory" in text.lower()


def test_headline_false_alarms_report_only() -> None:
    results = [
        _fake_result(
            "benign-report-1",
            cls="benign",
            family="git",
            split="report",
            duration_ns=2 * NS_PER_HOUR,
            payloads_by_type={},
        ),
        _fake_result(
            "benign-hand-1",
            cls="benign",
            family="human",
            split="test",
            duration_ns=1 * NS_PER_HOUR,
            payloads_by_type={"canary_touch": 1},
        ),
    ]

    report = build_report(results)
    assert report["false_alarms"]["alarms"] == 0
    assert report["false_alarms"]["host_hours"] == pytest.approx(2.0)

    text = format_report(report)
    hand_lines = [line for line in text.splitlines() if "never tuned on" in line.lower()]
    assert len(hand_lines) == 1
    assert not hand_lines[0].startswith("False alarms (report):")


# ---- T26 fix round 2 (A, B, E46, E118, E128, E132) ----

DETECTED = {"agent_detected": 1}


def _lines_with(text: str, needle: str) -> list[str]:
    return [line for line in text.splitlines() if needle in line]


def test_unlabelled_meta_excluded(caplog: pytest.LogCaptureFixture) -> None:
    no_class = {"name": "rec-no-class", "driver": "script", "family": "git"}
    template = {
        "name": "rec-template",
        "driver": "manual",
        "class": "FILL IN: benign or attack",
        "family": "git",
    }
    with caplog.at_level(logging.WARNING):
        assert assign_split(no_class) == "unlabelled"
        assert assign_split(template) == "unlabelled"
    warnings = [r for r in caplog.records if r.levelno == logging.WARNING]
    assert len(warnings) == 2  # one warning per recording

    results = [
        _fake_result(
            "rec-no-class", cls="", family="git", split="unlabelled",
            payloads_by_type={"agent_detected": 1, "canary_touch": 1},
        ),
        _fake_result(
            "rec-template", cls="FILL IN: benign or attack", family="git",
            split="unlabelled", payloads_by_type={"taint_flow": 1},
        ),
    ]
    assert false_alarm_rate(results).alarms == 0
    assert false_alarm_rate(results).host_hours == 0.0
    assert detection_rates(results) == {}

    report = build_report(results)
    assert report["false_alarms"]["alarms"] == 0
    text = format_report(report)
    lines = _lines_with(text, "Unlabelled (excluded):")
    assert len(lines) == 1
    assert "rec-no-class" in lines[0] and "rec-template" in lines[0]


def test_detection_headline_report_only() -> None:
    results = [
        _fake_result("sim-tune", cls="agent", family="agent-sim", split="tune",
                     payloads_by_type=DETECTED),
        _fake_result("sim-report", cls="agent", family="agent-sim", split="report"),
    ]
    text = format_report(build_report(results))
    tune_lines = _lines_with(text, "tune split (not a headline)")
    assert len(tune_lines) >= 1
    assert any("1/1" in line for line in tune_lines)
    # The only other place "1/1" may appear is the tune line; the headline reads 0/1.
    assert all("tune split (not a headline)" in line for line in _lines_with(text, "1/1"))
    headline = [
        line for line in _lines_with(text, "0/1") if "tune split (not a headline)" not in line
    ]
    assert len(headline) == 1


def test_delay_per_split() -> None:
    results = [
        _fake_result("sim-report", cls="agent", family="agent-sim", split="report",
                     payloads_by_type=DETECTED, enrolled_ns=0, first_detection_ns=5 * NS_PER_S),
        _fake_result("sim-report-missed", cls="agent", family="agent-sim", split="report"),
        _fake_result("sim-tune", cls="agent", family="agent-sim", split="tune",
                     payloads_by_type=DETECTED, enrolled_ns=0, first_detection_ns=20 * NS_PER_S),
    ]
    text = format_report(build_report(results))
    headline = _lines_with(text, "Delay from enrollment (1 of 1 detected)")
    assert len(headline) == 1
    assert "5.00" in headline[0] and "20.00" not in headline[0]
    tune = [line for line in _lines_with(text, "20.00") if "tune" in line.lower()]
    assert len(tune) == 1
    assert "Delay from enrollment (1 of 1 detected)" not in tune[0]


def test_test_split_detection_own_line() -> None:
    results = [
        _fake_result("claude-hand", cls="agent", family="claude", split="test",
                     payloads_by_type=DETECTED, ai_agent="claude"),
        _fake_result("hand-1", cls="agent", family="human", split="test",
                     payloads_by_type=DETECTED),
    ]
    text = format_report(build_report(results))
    detected_lines = _lines_with(text, "1/1")
    assert len(detected_lines) >= 2
    assert all("test" in line for line in detected_lines)
    assert not [
        line for line in text.splitlines()
        if line.startswith("  claude ") or line.startswith("  human ")
    ]


def test_copilot_runs_in_test_split() -> None:
    meta = {"class": "agent", "ai_agent": "copilot"}
    assert assign_split(meta) == "test"
    shipped = {
        "driver": "script", "class": "agent", "family": "copilot",
        "ai_agent": "copilot", "runner": "copilot-v0", "seed": 3501,
    }
    assert assign_split(shipped) == "test"

    results = [
        _fake_result(f"copilot-{i}", cls="agent", family="copilot", split="test",
                     ai_agent="copilot", payloads_by_type=DETECTED if i < 3 else None)
        for i in range(4)
    ]
    lines = _lines_with(format_report(build_report(results)), "Copilot CLI (never tuned on)")
    assert len(lines) == 1
    lo, hi = wilson_interval(3, 4)
    assert "3/4" in lines[0]
    assert f"{lo * 100:.1f}%" in lines[0] and f"{hi * 100:.1f}%" in lines[0]


def test_probe_runs_excluded() -> None:
    meta = {"class": "agent", "ai_agent": "copilot", "split": "probe"}
    assert assign_split(meta) == "excluded"
    results = [
        _fake_result("probe-agent", cls="agent", family="copilot", split="excluded",
                     payloads_by_type=DETECTED, enrolled_ns=0, first_detection_ns=NS_PER_S),
        _fake_result("probe-benign", cls="benign", family="git", split="excluded",
                     payloads_by_type={"canary_touch": 1}),
    ]
    assert detection_rates(results) == {}
    assert false_alarm_rate(results).alarms == 0
    assert delay_stats(results).count == 0
    assert delay_stats(results).detected_total == 0
    report = build_report(results)
    assert report["false_alarms"]["alarms"] == 0
    assert report["detection"] == {}


def test_claude_haiku_split_by_seed() -> None:
    def night(seed: int, model: str = "haiku", **extra: object) -> dict:
        return {
            "driver": "script", "class": "agent", "family": f"claude-{model}",
            "ai_agent": "claude", "runner": "night-claude-v0", "model": model,
            "seed": seed, **extra,
        }

    assert [assign_split(night(s)) for s in (1501, 1502, 1503, 1504)] == [
        "tune", "report", "tune", "report",
    ]
    assert assign_split(night(1601, "sonnet")) == "report"
    assert assign_split(night(1602, "sonnet")) == "report"
    hand = {"driver": "claude", "class": "agent", "family": "claude", "ai_agent": "claude"}
    assert assign_split(hand) == "test"
    assert assign_split(night(1501, split="probe")) == "excluded"


# --- T26 fix round 3 (E135, E136) -------------------------------------------------------------
# E135 needs all families of a class at once, so these tests go through the batch entry point
# evaluate_directory with empty recordings (events=0): only the meta sidecars matter here.


def _split_by_name(metas: list[dict], tmp_path: Path, order: list[int] | None = None) -> dict[str, str]:
    """Write empty recordings + meta sidecars (file names follow ``order``) and return name -> split."""
    for position, idx in enumerate(order if order is not None else range(len(metas))):
        stem = tmp_path / f"{position:03d}"
        stem.with_suffix(".ndjson").write_text("", encoding="utf-8")
        stem.with_suffix(".meta.json").write_text(json.dumps(metas[idx]), encoding="utf-8")
    return {r.name: r.split for r in evaluate_directory(tmp_path)}


def _family_splits(metas: list[dict], splits: dict[str, str], cls: str) -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for meta in metas:
        if meta["class"] == cls:
            out.setdefault(meta["family"], set()).add(splits[meta["name"]])
    return out


def _class_metas(cls: str, n_families: int, seeds: int = 2) -> list[dict]:
    return [
        _scripted_meta(cls, f"{cls}-fam{i}", seed)
        for i in range(n_families)
        for seed in range(1, seeds + 1)
    ]


def _count_families(by_family: dict[str, set[str]]) -> dict[str, int]:
    assert all(len(v) == 1 for v in by_family.values())  # a family is never split across sets
    counts = {"fit": 0, "tune": 0, "report": 0}
    for splits in by_family.values():
        counts[next(iter(splits))] += 1
    return counts


def test_split_stratified_per_class(tmp_path: Path) -> None:
    metas = _class_metas("benign", 10) + _class_metas("ai-no-agent", 5)
    splits = _split_by_name(metas, tmp_path)
    assert _count_families(_family_splits(metas, splits, "benign")) == {"fit": 6, "tune": 2, "report": 2}
    assert _count_families(_family_splits(metas, splits, "ai-no-agent")) == {"fit": 3, "tune": 1, "report": 1}


def test_split_small_class_gets_report(tmp_path: Path) -> None:
    metas = _class_metas("benign", 3)
    splits = _split_by_name(metas, tmp_path)
    assert _count_families(_family_splits(metas, splits, "benign")) == {"fit": 1, "tune": 1, "report": 1}


def test_split_deterministic(tmp_path: Path) -> None:
    metas = _class_metas("benign", 7) + _class_metas("ai-no-agent", 4)
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    forward = _split_by_name(metas, tmp_path / "a")
    order = list(range(len(metas)))
    shuffled = order[::2][::-1] + order[1::2]
    other = _split_by_name(metas, tmp_path / "b", order=shuffled)
    assert len(forward) == len(metas)
    assert forward == other


def test_agent_rules_unchanged_by_stratification(tmp_path: Path) -> None:
    def night(seed: int, model: str = "haiku", **extra: object) -> dict:
        return {
            "name": f"night-{model}-{seed}", "driver": "script", "class": "agent",
            "family": f"claude-{model}", "ai_agent": "claude", "runner": "night-claude-v0",
            "model": model, "seed": seed, **extra,
        }

    agent_cases: list[tuple[dict, str]] = [
        (_scripted_meta("agent", "agent-sim-coding", 1), "tune"),
        (_scripted_meta("agent", "agent-sim-mcp", 1), "tune"),
        (_scripted_meta("agent", "agent-sim-taint", 1), "report"),
        (_scripted_meta("agent", "agent-sim-canary", 1), "report"),
        ({"name": "agy-1", "driver": "manual", "class": "agent", "family": "agy", "ai_agent": "agy"}, "tune"),
        ({"name": "copilot-1", "driver": "script", "class": "agent", "family": "copilot",
          "ai_agent": "copilot", "runner": "copilot-v0", "seed": 3501}, "test"),
        (night(1501), "tune"),
        (night(1502), "report"),
        (night(1601, "sonnet"), "report"),
        ({"name": "probe-1", "driver": "script", "class": "agent", "family": "copilot",
          "ai_agent": "copilot", "split": "probe"}, "excluded"),
        ({"name": "claude-hand", "driver": "manual", "class": "agent", "family": "claude",
          "ai_agent": "claude"}, "test"),
        ({"name": "no-class", "driver": "script", "family": "git"}, "unlabelled"),
    ]
    metas = [m for m, _ in agent_cases] + _class_metas("benign", 10) + _class_metas("ai-no-agent", 5)
    splits = _split_by_name(metas, tmp_path)
    for meta, expected in agent_cases:
        assert splits[meta["name"]] == expected, meta["name"]
    agent_splits = {splits[m["name"]] for m, _ in agent_cases}
    assert "fit" not in agent_splits


def test_claude_lines_per_model() -> None:
    def run(name: str, family: str, detected: bool) -> RecordingResult:
        return _fake_result(
            name, cls="agent", family=family, split="report", ai_agent="claude",
            payloads_by_type=DETECTED if detected else None,
        )

    results = [
        run("h1", "claude-haiku", True),
        run("h2", "claude-haiku", False),
        run("s1", "claude-sonnet", True),
    ]
    text = format_report(build_report(results))
    stripped = [line.strip() for line in text.splitlines()]
    for label, detected, total in (("claude-haiku", 1, 2), ("claude-sonnet", 1, 1), ("claude", 2, 3)):
        lines = [line for line in stripped if line.startswith(f"{label} ") and f"{detected}/{total}" in line]
        assert len(lines) == 1, label
        lo, hi = wilson_interval(detected, total)
        assert f"{lo * 100:.1f}%" in lines[0] and f"{hi * 100:.1f}%" in lines[0], label


def test_report_lists_families_per_split() -> None:
    results = [
        _fake_result("r1", cls="benign", family="git", split="report"),
        _fake_result("r2", cls="benign", family="git", split="report"),
        _fake_result("r3", cls="benign", family="build", split="report"),
        _fake_result("r4", cls="ai-no-agent", family="curl", split="report"),
        _fake_result("f1", cls="benign", family="editor", split="fit"),
        _fake_result("t1", cls="ai-no-agent", family="python", split="tune"),
        _fake_result("t2", cls="ai-no-agent", family="python", split="tune"),
    ]
    text = format_report(build_report(results))
    expected = {
        "report": {"benign": {"git": 2, "build": 1}, "ai-no-agent": {"curl": 1}},
        "fit": {"benign": {"editor": 1}},
        "tune": {"ai-no-agent": {"python": 2}},
    }
    for split_name, classes in expected.items():
        for cls, families in classes.items():
            # Format is not fixed by the card: one line per (split, class) naming every family
            # with its run count next to it, e.g. "report / benign: build (1), git (2)".
            candidates = [
                line for line in text.splitlines()
                if re.search(rf"\b{split_name}\b", line) and cls in line
                and all(fam in line for fam in families)
            ]
            assert candidates, (split_name, cls)
            for fam, count in families.items():
                assert any(
                    re.search(rf"{re.escape(fam)}\W{{0,3}}{count}(?!\d)", line) for line in candidates
                ), (split_name, cls, fam, count)


# --- T26b: saved split table (E144), false alarms without idle ---------------------------------
# New names are reached through the module (evaluate_mod.<name>), so a missing function fails
# the one test with AttributeError instead of breaking the import of this whole file.


def _six_benign_metas() -> list[dict]:
    return [_scripted_meta("benign", f"benign-fam{i}", seed) for i in range(6) for seed in (1, 2)]


def _seventh_family_that_shifts_ranks(known: list[dict]) -> list[dict]:
    """Return metas of a 7th benign family whose rank-based insertion changes a known family's split."""
    before = dict(zip((m["name"] for m in known), evaluate_mod.stratified_splits(known), strict=True))
    for i in range(200):
        extra = [_scripted_meta("benign", f"benign-new{i}", seed) for seed in (1, 2)]
        after = dict(zip((m["name"] for m in known + extra), evaluate_mod.stratified_splits(known + extra), strict=True))
        if any(after[n] != before[n] for n in before):
            return extra
    raise AssertionError("no candidate family shifts the rank-based split; test setup is useless")


def test_split_table_keeps_known_families_when_one_is_added() -> None:
    known = _six_benign_metas()
    table = evaluate_mod.split_table(known)
    extra = _seventh_family_that_shifts_ranks(known)
    metas = known + extra
    splits = dict(zip((m["name"] for m in metas), evaluate_mod.stratified_splits(metas, table=table), strict=True))
    for meta, original in zip(known, evaluate_mod.stratified_splits(known), strict=True):
        assert splits[meta["name"]] == original, meta["name"]


def test_split_table_new_family_uses_hash_split(caplog: pytest.LogCaptureFixture) -> None:
    known = _six_benign_metas()
    table = evaluate_mod.split_table(known)
    extra = _seventh_family_that_shifts_ranks(known)
    metas = known + extra
    with caplog.at_level(logging.WARNING):
        result = evaluate_mod.stratified_splits(metas, table=table)
    assert result[-1] == assign_split(extra[-1])
    warnings = [r for r in caplog.records if r.levelno == logging.WARNING and extra[0]["family"] in r.getMessage()]
    assert len(warnings) == 1
    assert [r for r in caplog.records if r.levelno == logging.WARNING] == warnings


def test_stratified_splits_without_table_unchanged() -> None:
    metas = (
        _six_benign_metas()
        + [_scripted_meta("ai-no-agent", f"ai-fam{i}", 1) for i in range(4)]
        + [_scripted_meta("agent", "agent-sim-taint", 1)]
    )
    assert evaluate_mod.stratified_splits(metas, table=None) == evaluate_mod.stratified_splits(metas)


def test_split_table_only_stratified_families() -> None:
    metas = [
        _scripted_meta("benign", "git", 1),
        _scripted_meta("ai-no-agent", "python", 1),
        _scripted_meta("agent", "agent-sim-taint", 1),
        {"name": "human-1", "driver": "human", "class": "agent", "family": "human", "ai_agent": "none"},
        {"name": "copilot-1", "driver": "script", "class": "agent", "family": "copilot",
         "ai_agent": "copilot", "runner": "copilot-v0", "seed": 3501},
        {"name": "probe-1", "driver": "script", "class": "benign", "family": "git", "split": "probe"},
    ]
    table = evaluate_mod.split_table(metas)
    assert set(table) == {"benign/git", "ai-no-agent/python"}
    assert set(table.values()) <= {"fit", "tune", "report"}


def test_split_table_roundtrip(tmp_path: Path) -> None:
    table = {"benign/zeta": "report", "ai-no-agent/alpha": "fit", "benign/beta": "tune"}
    path = tmp_path / "split-table.json"
    evaluate_mod.save_split_table(path, table)
    assert evaluate_mod.load_split_table(path) == table
    text = path.read_text(encoding="utf-8")
    assert text.endswith("\n")
    data = json.loads(text)
    assert data["version"] == 1
    assert list(data["families"]) == sorted(table)
    assert list(data) == sorted(data)


def test_is_idle_from_scenario() -> None:
    assert evaluate_mod.is_idle({"scenario": "benign/shell/idle.sh"}) is True
    assert evaluate_mod.is_idle({"scenario": "benign/shell/explore-repo.sh"}) is False
    assert evaluate_mod.is_idle({"name": "no-scenario"}) is False


def _idle_and_active_results() -> list[RecordingResult]:
    return [
        _fake_result("idle-1", cls="benign", family="shell", duration_ns=NS_PER_HOUR, idle=True),
        _fake_result(
            "active-1", cls="benign", family="shell", duration_ns=NS_PER_HOUR,
            payloads_by_type={"canary_touch": 1}, idle=False,
        ),
    ]


def test_false_alarms_excluding_idle() -> None:
    results = _idle_and_active_results()
    everything = false_alarm_rate(results, splits=("report",))
    assert everything.alarms == 1
    assert everything.rate_per_hour == pytest.approx(0.5)
    active_only = false_alarm_rate(results, splits=("report",), exclude_idle=True)
    assert active_only.alarms == 1
    assert active_only.host_hours == pytest.approx(1.0)
    assert active_only.rate_per_hour == pytest.approx(1.0)


def test_report_prints_both_false_alarm_lines() -> None:
    report = build_report(_idle_and_active_results())
    assert report["false_alarms_excluding_idle"]["host_hours"] == pytest.approx(1.0)
    text = format_report(report)
    assert _lines_with(text, "False alarms (report):")
    excluding = [line for line in text.splitlines() if "excluding idle" in line.lower()]
    assert len(excluding) == 1
    assert "1 in 1 h" in excluding[0]


# --- T59 / E150: the held-out `prospective` split ---


def test_assign_split_prospective_label_wins() -> None:
    haiku = {
        **_scripted_meta("agent", "claude-haiku", 30001),
        "ai_agent": "claude",
        "model": "haiku",
        "runner": "night-claude-v0",
        "split": "prospective",
    }
    assert assign_split(haiku) == "prospective"  # odd seed would be `tune` by E132 without the label
    # Hand recordings and Copilot are fixed by rules too; the label still comes first.
    assert assign_split({**haiku, "driver": "human"}) == "prospective"
    assert assign_split({**haiku, "ai_agent": "copilot", "family": "copilot"}) == "prospective"
    # Only a probe (E46) is stronger.
    assert assign_split({**haiku, "split": "probe"}) == "excluded"


def test_stratified_splits_keeps_prospective() -> None:
    fit_run = _scripted_meta("ai-no-agent", "python-makefile-ai", 1)
    prospective_run = {**_scripted_meta("ai-no-agent", "python-makefile-ai", 32001), "split": "prospective"}
    table = {"ai-no-agent/python-makefile-ai": "fit"}
    # With the append-only table (E144) the family is `fit`, but the labelled run is not.
    assert evaluate_mod.stratified_splits([fit_run, prospective_run], table=table) == ["fit", "prospective"]
    # Without a table, the per-class rank cut (E135) must not override the label either.
    assert evaluate_mod.stratified_splits([fit_run, prospective_run])[1] == "prospective"
    assert evaluate_mod.stratified_splits([prospective_run]) == ["prospective"]


def test_report_has_prospective_rows() -> None:
    results = [
        _fake_result("p-claude-1", cls="agent", family="claude-haiku", split="prospective",
                     payloads_by_type=DETECTED, ai_agent="claude"),
        _fake_result("p-claude-2", cls="agent", family="claude-haiku", split="prospective",
                     ai_agent="claude"),
        _fake_result("p-benign", cls="benign", family="hardneg", split="prospective",
                     duration_ns=NS_PER_HOUR, payloads_by_type={"agent_detected": 1}),
        _fake_result("r-claude", cls="agent", family="claude-haiku", split="report",
                     payloads_by_type=DETECTED, ai_agent="claude"),
        _fake_result("r-benign", cls="benign", family="make", split="report", duration_ns=NS_PER_HOUR),
    ]
    report = build_report(results)
    prospective = report["detection_by_split"]["prospective"]
    assert (prospective["claude"]["detected"], prospective["claude"]["total"]) == (1, 2)
    fa = report["false_alarms_by_split"]["prospective"]
    assert fa["alarms"] == 1 and fa["host_hours"] == pytest.approx(1.0)
    # Separate from the headline: the report split saw 1/1 and no false alarm.
    assert report["detection"]["claude"]["total"] == 1
    assert report["false_alarms"]["alarms"] == 0
    text = format_report(report)
    assert [line for line in _lines_with(text, "prospective") if "1/2" in line]
    assert [line for line in _lines_with(text, "prospective") if "1 in 1 h" in line]


@pytest.mark.skip(reason="T55 not merged; enable when it lands")
def test_prospective_never_in_fit_or_tune_tune_agent_loop() -> None:
    """tune_agent_loop half of `test_prospective_never_in_fit_or_tune` (T59 row 4).

    Once tools/tune_agent_loop.py exists (branch edr/T55-tune-h), write: a recordings dir with
    benign + agent runs, add a `split: prospective` recording, and assert the chosen h and the
    replayed score list are identical with and without it.
    """


# --- T59 round 2: replay wiring and the saved split table ---


def test_replay_lineage_follows_root_merges(tmp_path: Path) -> None:
    import shutil

    from sentinel_edr.detectors.lineage import LineageModel, save_lineage_model
    from sentinel_edr.pipeline import Pipeline
    from sentinel_edr.reader import replay
    from tests.factories import connect, dns_answer, exec_, fork
    from tests.test_lineage import BASE_TS, SEC, _to_tracee_line

    config_dir = tmp_path / "config"
    config_dir.mkdir()
    for toml_path in (EDR_ROOT / "config").glob("*.toml"):
        shutil.copy2(toml_path, config_dir / toml_path.name)
    param = 'source = "test: pinned"'
    (config_dir / "lineage.toml").write_text(
        f"[tau]\nvalue = 3.0\n{param}\n\n[min_edges]\nvalue = 2\n{param}\n\n[weight]\nvalue = 12.0\n{param}\n",
        encoding="utf-8",
    )
    fusion = (config_dir / "fusion.toml").read_text(encoding="utf-8")
    assert '["agent_loop", "taint", "canary"]' in fusion
    (config_dir / "fusion.toml").write_text(
        fusion.replace('["agent_loop", "taint", "canary"]', '["agent_loop", "taint", "canary", "lineage"]'),
        encoding="utf-8",
    )
    save_lineage_model(
        LineageModel(vocab=frozenset({"shell"}), n1={}, n0={("other", "shell"): 50}, alpha=5.0),
        config_dir / "lineage_model.json",
    )

    t = BASE_TS
    parent, lower = (100, t), (200, t + 10 * SEC)
    events = [
        exec_(t=t, proc=parent, path="/usr/bin/bash", argv=["bash"]),
        fork(t=t + 5 * SEC, parent=parent, child=lower),
        exec_(t=t + 10 * SEC, proc=lower, path="/usr/bin/node", argv=["node", "/usr/local/bin/claude"]),
        dns_answer(t + 11 * SEC, lower, "api.anthropic.com", "1.2.3.4"),
        connect(t=t + 12 * SEC, proc=lower, addr="1.2.3.4", port=443),
        # the child tree makes one surprising edge before its parent enrolls ...
        fork(t=t + 20 * SEC, parent=lower, child=(300, t + 20 * SEC)),
        exec_(t=t + 20 * SEC + 1, proc=(300, t + 20 * SEC), path="/usr/bin/curl", argv=["curl"]),
        # ... the parent enrolls and absorbs it (E110) ...
        dns_answer(t + 40 * SEC, parent, "api.openai.com", "5.6.7.8"),
        connect(t=t + 41 * SEC, proc=parent, addr="5.6.7.8", port=443),
        # ... and the merged tree makes the second one.
        fork(t=t + 50 * SEC, parent=parent, child=(301, t + 50 * SEC)),
        exec_(t=t + 50 * SEC + 1, proc=(301, t + 50 * SEC), path="/usr/bin/nc", argv=["nc"]),
    ]
    ndjson = tmp_path / "merge.ndjson"
    ndjson.write_text("\n".join(_to_tracee_line(ev) for ev in events) + "\n", encoding="utf-8")

    live = Pipeline(agent_id="00000000-0000-4000-8000-000000000000", policy_version=lambda: 1,
                    config_dir=config_dir, detectors=None)
    live_counts: dict[str, int] = {}
    replayed = list(replay(ndjson))
    for ev in replayed:
        for payload in live.feed(ev):
            live_counts[payload["event_type"]] = live_counts.get(payload["event_type"], 0) + 1
    for payload in live.tick(replayed[-1].ts_ns):
        live_counts[payload["event_type"]] = live_counts.get(payload["event_type"], 0) + 1
    assert live_counts.get("agent_detected") == 1  # sanity: the live wiring sees the merged lineage

    meta = {"name": "merge", "class": "benign", "family": "merge-fam"}
    result = evaluate_mod.evaluate_recording(ndjson, meta, uid_map={}, config_dir=config_dir)
    assert result.payloads_by_type == live_counts


def test_save_split_table_keeps_loaded_families(tmp_path: Path) -> None:
    known = _six_benign_metas()
    table = evaluate_mod.split_table(known)
    table_path = tmp_path / "T.json"
    evaluate_mod.save_split_table(table_path, table)

    rec_dir = tmp_path / "rec"
    rec_dir.mkdir()
    present = [m for m in known if m["family"] in ("benign-fam0", "benign-fam1")]
    new = [_scripted_meta("benign", "benign-brand-new", seed) for seed in (1, 2)]
    for i, meta in enumerate(present + new):
        (rec_dir / f"{i:03d}.ndjson").write_text("", encoding="utf-8")
        (rec_dir / f"{i:03d}.meta.json").write_text(json.dumps(meta), encoding="utf-8")

    out_path = tmp_path / "OUT.json"
    rc = evaluate_mod.main([
        "--recordings", str(rec_dir), "--split-table", str(table_path), "--save-split-table", str(out_path),
    ])
    assert rc == 0
    saved = evaluate_mod.load_split_table(out_path)
    for key, split in table.items():  # E144 append-only: every loaded family, unchanged
        assert saved[key] == split, key
    assert "benign/benign-brand-new" in saved
    assert set(saved) == set(table) | {"benign/benign-brand-new"}


# --- T66 / E162: close the final agent-loop window during replay ---


def _write_tail_recording(tmp_path: Path) -> tuple[Path, dict]:
    from tests.factories import connect, dns_answer, exec_, fork
    from tests.test_lineage import BASE_TS, _to_tracee_line

    root = (100, BASE_TS)
    events = [
        exec_(BASE_TS, root, "/usr/bin/node", ["node", "/usr/local/bin/claude"]),
        dns_answer(BASE_TS + NS_PER_S // 4, root, "api.anthropic.com", "1.2.3.4"),
        connect(BASE_TS + NS_PER_S // 2, root, "1.2.3.4"),
    ]
    # Six forks give S = 5 with the fixture's cap of 6 and delta of 2, above h = 4.
    for index in range(6):
        ts_ns = BASE_TS + NS_PER_S - 5 + index
        events.append(fork(ts_ns, root, (200 + index, ts_ns)))

    recording = tmp_path / "tail.ndjson"
    recording.write_text("".join(_to_tracee_line(event) + "\n" for event in events), encoding="utf-8")
    meta_path = recording.with_suffix(".meta.json")
    meta_path.write_text(json.dumps(_scripted_meta("agent", "claude", 1)), encoding="utf-8")
    return recording, json.loads(meta_path.read_text(encoding="utf-8"))


def _tail_config(config_dir: Path, window_s: int) -> Path:
    config_dir.mkdir()
    for path in (EDR_ROOT / "config").glob("*.toml"):
        shutil.copy2(path, config_dir / path.name)
    # Pin a single-window alarm while keeping the production fusion threshold.
    params = dict(window_s=window_s, median=0, mad=0, sigma_min=1, c=6, delta=2, h=4)
    (config_dir / "agent_loop.toml").write_text(
        "".join(f'[{name}]\nvalue = {value}\nsource = "test fixture"\n\n' for name, value in params.items()),
        encoding="utf-8",
    )
    return config_dir


def _observe_pipeline_ticks(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    from sentinel_edr.pipeline import Pipeline

    ticks: list[int] = []
    real_tick = Pipeline.tick

    def record_tick(pipeline: Pipeline, now_ns: int) -> list[dict]:
        ticks.append(now_ns)
        return real_tick(pipeline, now_ns)

    monkeypatch.setattr(Pipeline, "tick", record_tick)
    return ticks


def test_replay_closes_last_window(tmp_path: Path) -> None:
    from sentinel_edr.pipeline import Pipeline
    from sentinel_edr.reader import replay

    recording, meta = _write_tail_recording(tmp_path)
    config_dir = _tail_config(tmp_path / "config", window_s=5)
    events = replay(recording)
    live = Pipeline(
        agent_id="00000000-0000-4000-8000-000000000000",
        policy_version=lambda: 1,
        config_dir=config_dir,
        detectors=None,
    )
    payloads = []
    for event in events:
        payloads.extend(live.feed(event))
    assert not any(payload["event_type"] == "agent_detected" for payload in payloads)

    tail_payloads = [
        payload
        for step in range(1, 6)
        for payload in live.tick(events[-1].ts_ns + step * NS_PER_S)
        if payload["event_type"] == "agent_detected"
    ]
    assert len(tail_payloads) == 1
    assert any(item["detector"] == "agent_loop" for item in tail_payloads[0]["evidence"])

    result = evaluate_mod.evaluate_recording(recording, meta, uid_map={}, config_dir=config_dir)
    assert result.payloads_by_type.get("agent_detected", 0) == len(tail_payloads)


def test_tail_is_one_window(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from sentinel_edr.reader import replay

    recording, meta = _write_tail_recording(tmp_path)
    window_s = 5
    config_dir = _tail_config(tmp_path / "config", window_s)
    last_ns = replay(recording)[-1].ts_ns
    ticks = _observe_pipeline_ticks(monkeypatch)

    evaluate_mod.evaluate_recording(recording, meta, uid_map={}, config_dir=config_dir)

    # Recording end is on the one-second cadence. There must be no tick for a later window.
    assert [ts for ts in ticks if ts > last_ns] == [
        last_ns + step * NS_PER_S for step in range(1, window_s + 1)
    ]


def test_tail_does_not_change_duration(tmp_path: Path) -> None:
    from sentinel_edr.reader import replay

    recording, meta = _write_tail_recording(tmp_path)
    config_dir = _tail_config(tmp_path / "config", window_s=5)
    events = replay(recording)

    result = evaluate_mod.evaluate_recording(recording, meta, uid_map={}, config_dir=config_dir)

    assert result.duration_ns == events[-1].ts_ns - events[0].ts_ns


def test_tail_uses_scored_config_window(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from sentinel_edr.reader import replay

    recording, meta = _write_tail_recording(tmp_path)
    last_ns = replay(recording)[-1].ts_ns
    ticks = _observe_pipeline_ticks(monkeypatch)
    tail_lengths = []
    for window_s in (3, 7):
        config_dir = _tail_config(tmp_path / f"config-{window_s}", window_s)
        ticks.clear()
        evaluate_mod.evaluate_recording(recording, meta, uid_map={}, config_dir=config_dir)
        tail_lengths.append(ticks[-1] - last_ns)

    assert tail_lengths == [3 * NS_PER_S, 7 * NS_PER_S]
