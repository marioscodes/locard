"""Tests for locard.pipeline and locard.detectors.base (T20)."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

import pytest

from locard.detectors.agent_loop import AgentLoopDetector, load_agent_loop_config
from locard.events import AnyEvent, ProcKey
from locard.reader import replay
from locard.tree import Node
from tests._support import EDR_ROOT, EVENT_VALIDATOR as VALIDATOR, copy_config_dir
from tests.factories import connect, dns_answer, exec_, exit_, fork, open_
from tests.recordings import meta_paths, recording_paths

RECORDINGS_DIR = EDR_ROOT / "recordings"

AGENT_ID = "c4e8b1d2-7a3f-4e9b-8d1c-5f6a7b8c9d0e"
SEC = 10**9


def _make_pipeline(**kwargs: Any) -> Any:
    from locard.pipeline import Pipeline

    return Pipeline(**kwargs)


def _make_finding(**kwargs: Any) -> Any:
    from locard.detectors.base import Finding

    return Finding(**kwargs)


class _FakeDetector:
    name = "agent_loop"

    def __init__(self) -> None:
        self.observed: list[tuple[AnyEvent, ProcKey, ProcKey | None]] = []
        self.ticks: list[int] = []
        self.forgotten: list[ProcKey] = []
        self.next_observe_findings: list[Any] = []
        self.next_tick_findings: list[Any] = []

    def observe(self, ev: AnyEvent, node: Node, root: ProcKey | None) -> list[Any]:
        self.observed.append((ev, node.key, root))
        out = list(self.next_observe_findings)
        self.next_observe_findings.clear()
        return out

    def tick(self, now_ns: int) -> list[Any]:
        self.ticks.append(now_ns)
        out = list(self.next_tick_findings)
        self.next_tick_findings.clear()
        return out

    def forget(self, root: ProcKey) -> None:
        self.forgotten.append(root)


def _recordings_for_class(rec_class: str) -> list[tuple[Path, Path]]:
    found: list[tuple[Path, Path]] = []
    for meta_path in meta_paths(RECORDINGS_DIR, "*.meta.json"):
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        if meta.get("class") != rec_class:
            continue
        ndjson_path = meta_path.with_name(meta_path.name.removesuffix(".meta.json") + ".ndjson")
        if ndjson_path.exists():
            found.append((meta_path, ndjson_path))
    return found


def _replay_through_pipeline(pipeline: Any, ndjson_path: Path) -> list[dict]:
    events = replay(ndjson_path)
    payloads: list[dict] = []
    next_tick_ns: int | None = None
    for ev in events:
        if next_tick_ns is None:
            next_tick_ns = ev.ts_ns + SEC
        while ev.ts_ns >= next_tick_ns:
            payloads.extend(pipeline.tick(next_tick_ns))
            next_tick_ns += SEC
        payloads.extend(pipeline.feed(ev))
    if events:
        payloads.extend(pipeline.tick(events[-1].ts_ns))
    return payloads


def test_feed_unenrolled_event_gives_nothing() -> None:
    pipeline = _make_pipeline(agent_id=AGENT_ID, policy_version=lambda: 1)
    ev = exec_(t=10, proc=ProcKey(100, 1), path="/usr/bin/ls", argv=["ls"])
    assert pipeline.feed(ev) == []


def test_taint_flow_payload() -> None:
    pipeline = _make_pipeline(agent_id=AGENT_ID, policy_version=lambda: 1)
    root = ProcKey(100, 1)
    child = ProcKey(200, 20)

    assert pipeline.feed(exec_(t=10, proc=root, path="/usr/bin/python3", argv=["python3", "agent.py"])) == []
    assert pipeline.feed(dns_answer(11, root, "api.openai.com", "1.2.3.4")) == []
    assert pipeline.feed(connect(t=12, proc=root, addr="1.2.3.4", port=443)) == []
    assert pipeline.feed(fork(t=20, parent=root, child=child)) == []
    assert pipeline.feed(exec_(t=21, proc=child, path="/usr/bin/cat", argv=["cat", "customers.csv"])) == []
    payloads = pipeline.feed(open_(t=22, proc=child, path="/home/dev/work/customers.csv"))

    assert len(payloads) == 1
    payload = payloads[0]
    assert payload["event_type"] == "sensitive_exposure"
    assert payload["domain"] == "api.openai.com"
    assert payload["ai_tool"] == "OpenAI"
    VALIDATOR.validate(payload)


def test_canary_payload_unenrolled() -> None:
    pipeline = _make_pipeline(agent_id=AGENT_ID, policy_version=lambda: 1)
    proc = ProcKey(100, 1)

    assert pipeline.feed(exec_(t=10, proc=proc, path="/usr/bin/cat", argv=["cat"])) == []
    payloads = pipeline.feed(open_(t=20, proc=proc, path="/home/dev/.aws/credentials.old"))

    assert len(payloads) == 1
    payload = payloads[0]
    assert payload["event_type"] == "canary_touch"
    assert "domain" not in payload
    VALIDATOR.validate(payload)


def test_payload_never_has_a_path() -> None:
    pipeline = _make_pipeline(agent_id=AGENT_ID, policy_version=lambda: 1)
    root = ProcKey(100, 1)
    child = ProcKey(200, 20)
    canary_proc = ProcKey(300, 30)

    pipeline.feed(exec_(t=10, proc=root, path="/usr/bin/python3", argv=["python3", "agent.py"]))
    pipeline.feed(dns_answer(11, root, "api.openai.com", "1.2.3.4"))
    pipeline.feed(connect(t=12, proc=root, addr="1.2.3.4", port=443))
    pipeline.feed(fork(t=20, parent=root, child=child))
    pipeline.feed(exec_(t=21, proc=child, path="/usr/bin/cat", argv=["cat", "/home/dev/work/customers.csv"]))
    taint_payloads = pipeline.feed(open_(t=22, proc=child, path="/home/dev/work/customers.csv"))

    pipeline.feed(exec_(t=30, proc=canary_proc, path="/usr/bin/cat", argv=["cat"]))
    canary_payloads = pipeline.feed(open_(t=31, proc=canary_proc, path="/home/dev/.aws/credentials.old"))

    assert len(taint_payloads) == 1
    assert len(canary_payloads) == 1

    for payload in taint_payloads + canary_payloads:
        assert payload["evidence"]
        for item in payload["evidence"]:
            assert "/" not in item["detail"]
        assert payload["process_chain"]
        for entry in payload["process_chain"]:
            assert "/" not in entry
        wire = json.dumps(payload)
        assert "/home/dev" not in wire
        assert "customers.csv" not in wire
        assert "credentials.old" not in wire


def test_policy_version_read_per_payload() -> None:
    version = 3
    pipeline = _make_pipeline(agent_id=AGENT_ID, policy_version=lambda: version)
    proc1 = ProcKey(100, 1)
    proc2 = ProcKey(200, 2)

    pipeline.feed(exec_(t=10, proc=proc1, path="/usr/bin/cat", argv=["cat"]))
    first = pipeline.feed(open_(t=11, proc=proc1, path="/home/dev/.aws/credentials.old"))
    assert len(first) == 1
    assert first[0]["policy_version"] == 3

    version = 4
    pipeline.feed(exec_(t=20, proc=proc2, path="/usr/bin/cat", argv=["cat"]))
    second = pipeline.feed(open_(t=21, proc=proc2, path="/home/dev/.ssh/id_ed25519_backup"))
    assert len(second) == 1
    assert second[0]["policy_version"] == 4


def test_extra_detector_receives_root() -> None:
    det = _FakeDetector()
    pipeline = _make_pipeline(agent_id=AGENT_ID, policy_version=lambda: 1, detectors=[det])
    outside = ProcKey(100, 1)
    root = ProcKey(200, 20)
    child = ProcKey(300, 30)

    ev1 = exec_(t=10, proc=outside, path="/usr/bin/ls", argv=["ls"])
    ev2 = exec_(t=20, proc=root, path="/usr/bin/python3", argv=["python3", "agent.py"])
    ev3 = dns_answer(21, root, "api.openai.com", "1.2.3.4")
    ev4 = connect(t=22, proc=root, addr="1.2.3.4", port=443)
    ev5 = fork(t=25, parent=root, child=child)
    ev6 = exec_(t=26, proc=child, path="/usr/bin/cat", argv=["cat"])
    ev7 = open_(t=27, proc=outside, path="/etc/hosts")

    for ev in (ev1, ev2, ev3, ev4, ev5, ev6, ev7):
        pipeline.feed(ev)

    assert [(key, obs_root) for _ev, key, obs_root in det.observed] == [
        (outside, None),
        (root, None),
        (root, None),
        (root, root),
        (child, root),
        (child, root),
        (outside, None),
    ]


def test_finding_without_event_type_not_sent() -> None:
    det = _FakeDetector()
    pipeline = _make_pipeline(agent_id=AGENT_ID, policy_version=lambda: 1, detectors=[det])
    proc = ProcKey(100, 1)

    det.next_observe_findings.append(
        _make_finding(
            detector="agent_loop",
            root=None,
            subject=proc,
            ts_ns=10,
            bits=3.5,
            detail="3 commands in 10 s",
            event_type=None,
        )
    )
    payloads = pipeline.feed(exec_(t=10, proc=proc, path="/usr/bin/ls", argv=["ls"]))

    assert payloads == []
    assert pipeline.stats.payloads == 0
    assert pipeline.stats.findings.get("agent_loop") == 1


def test_tick_calls_detector_tick() -> None:
    det = _FakeDetector()
    pipeline = _make_pipeline(agent_id=AGENT_ID, policy_version=lambda: 1, detectors=[det])
    proc = ProcKey(100, 1)

    pipeline.feed(exec_(t=10, proc=proc, path="/usr/bin/python3", argv=["python3", "agent.py"]))
    now_ns = 5 * SEC
    det.next_tick_findings.append(
        _make_finding(
            detector="agent_loop",
            root=None,
            subject=proc,
            ts_ns=now_ns,
            bits=6.0,
            detail="5 commands in 10 s",
            event_type="agent_detected",
        )
    )

    payloads = pipeline.tick(now_ns)

    assert det.ticks == [now_ns]
    assert len(payloads) == 1
    assert payloads[0]["event_type"] == "agent_detected"
    assert payloads[0]["process_chain"] == ["python3:agent"]
    VALIDATOR.validate(payloads[0])
    assert pipeline.stats.payloads == 1
    assert pipeline.stats.findings.get("agent_loop") == 1


def test_tick_prunes_and_forgets() -> None:
    det = _FakeDetector()
    pipeline = _make_pipeline(
        agent_id=AGENT_ID,
        policy_version=lambda: 1,
        detectors=[det],
        prune_every_ns=10 * SEC,
        prune_grace_ns=60 * SEC,
    )
    root = ProcKey(100, 1)

    pipeline.feed(exec_(t=1 * SEC, proc=root, path="/usr/bin/node", argv=["node", "/usr/local/bin/claude"]))
    pipeline.feed(dns_answer(2 * SEC, root, "api.anthropic.com", "1.2.3.4"))
    pipeline.feed(connect(t=3 * SEC, proc=root, addr="1.2.3.4", port=443))
    pipeline.feed(exit_(t=10 * SEC, proc=root, process_exit=True))

    pipeline.tick(20 * SEC)
    assert pipeline.tree.get(root) is not None
    assert root not in det.forgotten

    pipeline.tick(80 * SEC)
    assert root in det.forgotten
    assert pipeline.tree.get(root) is None


def test_netmap_protects_non_enrolling_ai_domains() -> None:
    pipeline = _make_pipeline(agent_id=AGENT_ID, policy_version=lambda: 1)
    root = ProcKey(100, 1)

    pipeline.feed(exec_(t=1, proc=root, path="/usr/local/bin/agy", argv=["agy"]))
    pipeline.feed(open_(t=2, proc=root, path="/home/dev/.gemini/antigravity-cli/antigravity-oauth-token"))
    pipeline.feed(dns_answer(3, root, "aicode.googleapis.com", "142.250.1.1"))

    for i in range(5000):
        ip = f"10.{(i >> 16) & 0xFF}.{(i >> 8) & 0xFF}.{i & 0xFF}"
        pipeline.feed(dns_answer(4 + i, root, f"noise-{i}.example.com", ip))

    pipeline.feed(open_(t=6000, proc=root, path="/home/dev/work/customers.csv"))
    payloads = pipeline.feed(connect(t=6001, proc=root, addr="142.250.1.1", port=443))

    assert len(payloads) == 1
    assert payloads[0]["event_type"] == "sensitive_exposure"
    assert payloads[0]["domain"] == "aicode.googleapis.com"
    assert payloads[0]["ai_tool"] == "Google"
    VALIDATOR.validate(payloads[0])


def test_replay_matches_taint_expectations() -> None:
    cases = [
        ("agy-manual-setup-env-1", True),
        ("agy-manual-summarise-export-1", True),
        ("claude-probe-summarise-export-1", True),
        ("agy-manual-fix-test-1", False),
        ("agy-manual-refactor-1", False),
        ("agy-manual-add-feature-1", False),
    ]
    present = [
        (stem, expect_flow, RECORDINGS_DIR / f"{stem}.ndjson")
        for stem, expect_flow in cases
        if (RECORDINGS_DIR / f"{stem}.ndjson").exists()
    ]
    if not present:
        pytest.skip("needs agy-manual-* / claude-probe-* recordings in edr/recordings/")

    for stem, expect_flow, ndjson_path in present:
        pipeline = _make_pipeline(agent_id=AGENT_ID, policy_version=lambda: 1)
        payloads = _replay_through_pipeline(pipeline, ndjson_path)
        taint_payloads = [p for p in payloads if p["event_type"] == "sensitive_exposure"]
        if expect_flow:
            assert len(taint_payloads) >= 1, f"{stem}: expected >= 1 taint_flow, got 0"
        else:
            assert taint_payloads == [], f"{stem}: expected 0 taint_flow, got {taint_payloads}"


def test_replay_benign_no_payloads() -> None:
    recordings = _recordings_for_class("benign")
    if not recordings:
        pytest.skip("needs benign recordings in edr/recordings/")

    failures: list[str] = []
    for meta_path, ndjson_path in recordings:
        pipeline = _make_pipeline(agent_id=AGENT_ID, policy_version=lambda: 1)
        payloads = _replay_through_pipeline(pipeline, ndjson_path)
        if payloads:
            failures.append(f"{meta_path.name}: unexpected payloads {payloads}")
        for counter in ("entity_mismatches", "late_events", "midstream_orphans"):
            val = getattr(pipeline.tree.stats, counter)
            if val != 0:
                failures.append(f"{meta_path.name}: {counter}={val}")

    assert not failures, "\n".join(failures)


def test_replay_all_payloads_validate() -> None:
    recordings = recording_paths(RECORDINGS_DIR, "*.ndjson") if RECORDINGS_DIR.exists() else []
    if not recordings:
        pytest.skip("needs recordings in edr/recordings/")

    for ndjson_path in recordings:
        pipeline = _make_pipeline(agent_id=AGENT_ID, policy_version=lambda: 1)
        for payload in _replay_through_pipeline(pipeline, ndjson_path):
            VALIDATOR.validate(payload)


def test_canary_open_not_passed_to_taint(tmp_path: Path) -> None:
    copy_config_dir(
        tmp_path,
        files=("ai_signals.toml", "ai_domains.toml", "sensitive.toml", "fusion.toml", "identity.toml"),
    )
    (tmp_path / "canaries.toml").write_text(
        """\
canary_bits = 20
dedupe_s = 600

[[canary]]
label = "demo_env_canary"
path = "~/work/.env.production"
source = "E40: decoy .env.production"
""",
        encoding="utf-8",
    )

    pipeline = _make_pipeline(agent_id=AGENT_ID, policy_version=lambda: 1, config_dir=tmp_path)
    root = ProcKey(100, 1)

    assert pipeline.feed(exec_(t=10, proc=root, path="/usr/bin/python3", argv=["python3", "agent.py"])) == []
    assert pipeline.feed(dns_answer(11, root, "api.openai.com", "1.2.3.4")) == []
    assert pipeline.feed(connect(t=12, proc=root, addr="1.2.3.4", port=443)) == []

    first = pipeline.feed(open_(t=20, proc=root, path="/home/dev/work/.env.production"))
    assert len(first) == 1
    assert first[0]["event_type"] == "canary_touch"
    VALIDATOR.validate(first[0])

    second = pipeline.feed(open_(t=30, proc=root, path="/home/dev/work/.env.production"))
    assert second == []


def test_absorbed_root_forgotten() -> None:
    det = _FakeDetector()
    pipeline = _make_pipeline(agent_id=AGENT_ID, policy_version=lambda: 1, detectors=[det])
    parent = ProcKey(100, 1)
    child = ProcKey(200, 10)

    pipeline.feed(exec_(t=1, proc=parent, path="/usr/bin/bash", argv=["bash"]))
    pipeline.feed(fork(t=5, parent=parent, child=child))
    pipeline.feed(exec_(t=10, proc=child, path="/usr/bin/node", argv=["node", "/usr/local/bin/claude"]))
    pipeline.feed(dns_answer(11, child, "api.anthropic.com", "1.2.3.4"))
    pipeline.feed(connect(t=12, proc=child, addr="1.2.3.4", port=443))

    pipeline.feed(dns_answer(20, parent, "api.openai.com", "5.6.7.8"))
    pipeline.feed(connect(t=21, proc=parent, addr="5.6.7.8", port=443))

    assert child in det.forgotten
    assert parent not in det.forgotten


def test_enrolled_roots_cumulative() -> None:
    pipeline = _make_pipeline(
        agent_id=AGENT_ID,
        policy_version=lambda: 1,
        prune_every_ns=10 * SEC,
        prune_grace_ns=60 * SEC,
    )
    root = ProcKey(100, 1)

    pipeline.feed(exec_(t=1 * SEC, proc=root, path="/usr/bin/node", argv=["node", "/usr/local/bin/claude"]))
    pipeline.feed(dns_answer(2 * SEC, root, "api.anthropic.com", "1.2.3.4"))
    pipeline.feed(connect(t=3 * SEC, proc=root, addr="1.2.3.4", port=443))
    assert pipeline.stats.enrolled_roots == 1
    assert pipeline.stats.live_roots == 1

    pipeline.feed(exit_(t=10 * SEC, proc=root, process_exit=True))
    pipeline.tick(80 * SEC)

    assert pipeline.tree.get(root) is None
    assert pipeline.stats.enrolled_roots == 1
    assert pipeline.stats.live_roots == 0


def test_bad_finding_does_not_raise() -> None:
    det = _FakeDetector()
    pipeline = _make_pipeline(agent_id=AGENT_ID, policy_version=lambda: 1, detectors=[det])
    live = ProcKey(100, 1)
    missing = ProcKey(999, 999)

    det.next_observe_findings.append(
        _make_finding(
            detector="agent_loop",
            root=None,
            subject=missing,
            ts_ns=10,
            bits=5.0,
            detail="missing subject",
            event_type="agent_detected",
        )
    )
    assert pipeline.feed(exec_(t=10, proc=live, path="/usr/bin/ls", argv=["ls"])) == []
    assert pipeline.stats.dropped_payloads == 1

    det.next_tick_findings.append(
        _make_finding(
            detector="agent_loop",
            root=None,
            subject=missing,
            ts_ns=20,
            bits=5.0,
            detail="missing subject on tick",
            event_type="agent_detected",
        )
    )
    assert pipeline.tick(20) == []
    assert pipeline.stats.dropped_payloads == 2


def test_pipeline_forgets_pruned_roots_in_enrollment(monkeypatch: pytest.MonkeyPatch) -> None:
    from locard.enroll import Enrollment

    forgotten: list[ProcKey] = []
    orig_forget = Enrollment.forget

    def _spy_forget(self: Enrollment, key: ProcKey) -> None:
        forgotten.append(key)
        orig_forget(self, key)

    monkeypatch.setattr(Enrollment, "forget", _spy_forget)

    pipeline = _make_pipeline(
        agent_id=AGENT_ID,
        policy_version=lambda: 1,
        prune_every_ns=10 * SEC,
        prune_grace_ns=60 * SEC,
    )
    root = ProcKey(100, 1)

    pipeline.feed(exec_(t=1 * SEC, proc=root, path="/usr/bin/node", argv=["node", "/usr/local/bin/claude"]))
    pipeline.feed(dns_answer(2 * SEC, root, "api.anthropic.com", "1.2.3.4"))
    pipeline.feed(connect(t=3 * SEC, proc=root, addr="1.2.3.4", port=443))
    assert pipeline.stats.live_roots == 1

    pipeline.feed(exit_(t=10 * SEC, proc=root, process_exit=True))
    pipeline.tick(80 * SEC)

    assert pipeline.tree.get(root) is None
    assert pipeline.stats.live_roots == 0
    assert root in forgotten


def test_pipeline_passes_asker() -> None:
    det = _FakeDetector()
    pipeline = _make_pipeline(agent_id=AGENT_ID, policy_version=lambda: 1, detectors=[det])
    proc_a = ProcKey(100, 1)
    proc_b = ProcKey(200, 2)

    pipeline.feed(exec_(t=10, proc=proc_a, path="/usr/bin/curl", argv=["curl", "https://api.openai.com"]))
    pipeline.feed(dns_answer(11, proc_a, "api.openai.com", "1.2.3.4"))
    pipeline.feed(connect(t=12, proc=proc_a, addr="1.2.3.4", port=443))

    pipeline.feed(exec_(t=20, proc=proc_b, path="/usr/bin/curl", argv=["curl", "https://example.com"]))
    pipeline.feed(connect(t=21, proc=proc_b, addr="1.2.3.4", port=443))

    assert [(key, obs_root) for _ev, key, obs_root in det.observed] == [
        (proc_a, None),
        (proc_a, None),
        (proc_a, proc_a),
        (proc_b, None),
        (proc_b, None),
    ]
    assert pipeline.stats.enrolled_roots == 1


def test_pipeline_agent_detected_payload_validates() -> None:
    det = AgentLoopDetector(load_agent_loop_config())
    pipeline = _make_pipeline(agent_id=AGENT_ID, policy_version=lambda: 1, detectors=[det])
    parent = ProcKey(50, 1)
    root = ProcKey(100, 2 * SEC)

    payloads: list[dict] = []
    payloads.extend(pipeline.feed(exec_(t=1 * SEC, proc=parent, path="/usr/bin/bash", argv=["bash"])))
    payloads.extend(pipeline.feed(fork(t=2 * SEC, parent=parent, child=root)))
    payloads.extend(
        pipeline.feed(exec_(t=3 * SEC, proc=root, path="/usr/bin/node", argv=["node", "/usr/local/bin/claude"]))
    )
    payloads.extend(pipeline.feed(dns_answer(4 * SEC, root, "api.anthropic.com", "1.2.3.4")))
    payloads.extend(pipeline.feed(connect(t=5 * SEC, proc=root, addr="1.2.3.4", port=443)))

    next_pid = 1000
    for w in range(2):
        base_t = (5 + w * 5) * SEC + 100_000_000
        for j in range(6):
            child = ProcKey(next_pid, base_t + j * 10_000_000)
            next_pid += 1
            payloads.extend(pipeline.feed(fork(t=child.start_ns, parent=root, child=child)))
            payloads.extend(
                pipeline.feed(exec_(t=child.start_ns + 1, proc=child, path="/usr/bin/ls", argv=["ls"]))
            )
    payloads.extend(pipeline.tick(16 * SEC))

    detected = [p for p in payloads if p["event_type"] == "agent_detected"]
    assert len(detected) == 1
    payload = detected[0]
    VALIDATOR.validate(payload)
    assert payload["process_chain"] == ["bash", "node:claude"]
    assert payload.get("ai_tool") == "Anthropic"


def test_pipeline_local_model_once() -> None:
    det = AgentLoopDetector(load_agent_loop_config())
    pipeline = _make_pipeline(agent_id=AGENT_ID, policy_version=lambda: 1, detectors=[det])
    root = ProcKey(100, 1)
    child = ProcKey(200, 20)

    payloads: list[dict] = []
    payloads.extend(pipeline.feed(exec_(t=10, proc=root, path="/usr/bin/python3", argv=["python3", "serve.py"])))
    payloads.extend(pipeline.feed(open_(t=20, proc=root, path="/home/dev/models/model.gguf")))
    payloads.extend(pipeline.feed(fork(t=30, parent=root, child=child)))
    payloads.extend(pipeline.feed(exec_(t=31, proc=child, path="/usr/bin/python3", argv=["python3", "worker.py"])))
    payloads.extend(pipeline.feed(open_(t=32, proc=child, path="/home/dev/models/model.gguf")))
    payloads.extend(pipeline.tick(10 * SEC))

    local_payloads = [p for p in payloads if p["event_type"] == "local_model"]
    assert len(local_payloads) == 1
    payload = local_payloads[0]
    VALIDATOR.validate(payload)
    assert payload["evidence"][0]["detector"] == "model_load"
    assert "gguf" in payload["evidence"][0]["detail"].lower()
    assert "/" not in payload["evidence"][0]["detail"]
    wire = json.dumps(payload)
    assert "/home/dev" not in wire
    assert "model.gguf" not in wire
    assert [p for p in payloads if p["event_type"] == "agent_detected"] == []


def test_replay_real_agents_detected() -> None:
    claude_paths = recording_paths(RECORDINGS_DIR, "claude-probe-*.ndjson") if RECORDINGS_DIR.exists() else []
    agy_paths = recording_paths(RECORDINGS_DIR, "agy-manual-*.ndjson") if RECORDINGS_DIR.exists() else []
    if not claude_paths and not agy_paths:
        pytest.skip("needs claude-probe-* / agy-manual-* recordings in edr/recordings/")

    cfg = load_agent_loop_config()

    if claude_paths:
        missed: list[str] = []
        for path in claude_paths:
            pipeline = _make_pipeline(
                agent_id=AGENT_ID,
                policy_version=lambda: 1,
                detectors=[AgentLoopDetector(cfg)],
            )
            payloads = _replay_through_pipeline(pipeline, path)
            detected = [p for p in payloads if p["event_type"] == "agent_detected"]
            for p in detected:
                VALIDATOR.validate(p)
            if not detected:
                missed.append(path.name)
        assert not missed, f"Claude probe(s) produced no agent_detected: {missed}"

    if agy_paths:
        agy_detected = 0
        for path in agy_paths:
            pipeline = _make_pipeline(
                agent_id=AGENT_ID,
                policy_version=lambda: 1,
                detectors=[AgentLoopDetector(cfg)],
            )
            payloads = _replay_through_pipeline(pipeline, path)
            detected = [p for p in payloads if p["event_type"] == "agent_detected"]
            for p in detected:
                VALIDATOR.validate(p)
            if detected:
                agy_detected += 1
        required = 4 if len(agy_paths) >= 5 else len(agy_paths)
        assert agy_detected >= required, (
            f"only {agy_detected}/{len(agy_paths)} agy runs produced agent_detected (expected >= {required})"
        )


def test_replay_non_agents_no_agent_detected() -> None:
    recordings = _recordings_for_class("benign") + _recordings_for_class("ai-no-agent")
    if not recordings:
        pytest.skip("needs benign / ai-no-agent recordings in edr/recordings/")

    cfg = load_agent_loop_config()
    failures: list[str] = []
    for meta_path, ndjson_path in recordings:
        pipeline = _make_pipeline(
            agent_id=AGENT_ID,
            policy_version=lambda: 1,
            detectors=[AgentLoopDetector(cfg)],
        )
        payloads = _replay_through_pipeline(pipeline, ndjson_path)
        for p in payloads:
            if p["event_type"] == "agent_detected":
                msg = (
                    f"{meta_path.name}: process_chain={p.get('process_chain')} "
                    f"evidence={p.get('evidence')}"
                )
                print(msg)
                failures.append(msg)

    assert not failures, "non-agent recordings produced agent_detected:\n" + "\n".join(failures)


def test_prune_forgets_taint_state(monkeypatch: pytest.MonkeyPatch) -> None:
    from locard.canary import CanaryWatch
    from locard.detectors.taint import TaintWatch

    taint_forgotten: list[ProcKey] = []
    canary_forgotten: list[ProcKey] = []
    orig_taint_forget = TaintWatch.forget
    orig_canary_forget = CanaryWatch.forget

    def _spy_taint_forget(self: TaintWatch, root: ProcKey) -> None:
        taint_forgotten.append(root)
        orig_taint_forget(self, root)

    def _spy_canary_forget(self: CanaryWatch, root: ProcKey) -> None:
        canary_forgotten.append(root)
        orig_canary_forget(self, root)

    monkeypatch.setattr(TaintWatch, "forget", _spy_taint_forget)
    monkeypatch.setattr(CanaryWatch, "forget", _spy_canary_forget)

    pipeline = _make_pipeline(
        agent_id=AGENT_ID,
        policy_version=lambda: 1,
        prune_every_ns=10 * SEC,
        prune_grace_ns=60 * SEC,
    )
    root = ProcKey(100, 1 * SEC)

    pipeline.feed(exec_(t=1 * SEC, proc=root, path="/usr/bin/node", argv=["node", "/usr/local/bin/claude"]))
    pipeline.feed(dns_answer(2 * SEC, root, "api.anthropic.com", "1.2.3.4"))
    pipeline.feed(connect(t=3 * SEC, proc=root, addr="1.2.3.4", port=443))
    pipeline.feed(open_(t=4 * SEC, proc=root, path="/home/dev/work/customers.csv"))
    assert pipeline.stats.live_roots == 1

    pipeline.feed(exit_(t=10 * SEC, proc=root, process_exit=True))
    pipeline.tick(80 * SEC)

    assert pipeline.tree.get(root) is None
    assert pipeline.stats.live_roots == 0
    assert root in taint_forgotten
    assert root in canary_forgotten


def test_merge_forgets_lower_root_in_taint_and_canary(monkeypatch: pytest.MonkeyPatch) -> None:
    from locard.canary import CanaryWatch
    from locard.detectors.taint import TaintWatch

    taint_forgotten: list[ProcKey] = []
    canary_forgotten: list[ProcKey] = []
    orig_taint_forget = TaintWatch.forget
    orig_canary_forget = CanaryWatch.forget

    def _spy_taint_forget(self: TaintWatch, root: ProcKey) -> None:
        taint_forgotten.append(root)
        orig_taint_forget(self, root)

    def _spy_canary_forget(self: CanaryWatch, root: ProcKey) -> None:
        canary_forgotten.append(root)
        orig_canary_forget(self, root)

    monkeypatch.setattr(TaintWatch, "forget", _spy_taint_forget)
    monkeypatch.setattr(CanaryWatch, "forget", _spy_canary_forget)

    pipeline = _make_pipeline(agent_id=AGENT_ID, policy_version=lambda: 1)
    parent = ProcKey(100, 1)
    child = ProcKey(200, 10)

    pipeline.feed(exec_(t=1, proc=parent, path="/usr/bin/bash", argv=["bash"]))
    pipeline.feed(fork(t=5, parent=parent, child=child))
    pipeline.feed(exec_(t=10, proc=child, path="/usr/bin/node", argv=["node", "/usr/local/bin/claude"]))
    pipeline.feed(dns_answer(11, child, "api.anthropic.com", "1.2.3.4"))
    pipeline.feed(connect(t=12, proc=child, addr="1.2.3.4", port=443))

    pipeline.feed(dns_answer(20, parent, "api.openai.com", "5.6.7.8"))
    pipeline.feed(connect(t=21, proc=parent, addr="5.6.7.8", port=443))

    assert child in taint_forgotten
    assert child in canary_forgotten
    assert parent not in taint_forgotten
    assert parent not in canary_forgotten


def test_pipeline_repeated_taint_label_no_agent_detected() -> None:
    pipeline = _make_pipeline(agent_id=AGENT_ID, policy_version=lambda: 1)
    root = ProcKey(100, 1)
    t0 = 10 * SEC
    t1 = t0 + 600 * SEC

    payloads: list[dict] = []
    payloads.extend(
        pipeline.feed(exec_(t=1 * SEC, proc=root, path="/usr/bin/python3", argv=["python3", "agent.py"]))
    )
    payloads.extend(pipeline.feed(dns_answer(2 * SEC, root, "api.openai.com", "1.2.3.4")))
    payloads.extend(pipeline.feed(open_(t=t0, proc=root, path="/home/dev/work/customers.csv")))
    payloads.extend(pipeline.feed(connect(t=t0, proc=root, addr="1.2.3.4", port=443)))

    payloads.extend(pipeline.feed(open_(t=t1, proc=root, path="/home/dev/work/customers.csv")))
    payloads.extend(pipeline.feed(connect(t=t1, proc=root, addr="1.2.3.4", port=443)))

    taint_payloads = [p for p in payloads if p["event_type"] == "sensitive_exposure"]
    detected_payloads = [p for p in payloads if p["event_type"] == "agent_detected"]
    assert len(taint_payloads) == 1
    assert detected_payloads == []


# --- T40b: live GGUF magic check --------------------------------------------------------------


def test_live_pipeline_checks_gguf_magic() -> None:
    blob_path = "/home/dev/.ollama/models/blobs/sha256-" + "a" * 64

    def reader(path: str, offset: int, size: int) -> bytes | None:
        if path == blob_path:
            return b"GGUF\x03\x00\x00\x00"[offset : offset + size]
        return None

    pipeline = _make_pipeline(agent_id=AGENT_ID, policy_version=lambda: 1, read_file=reader)
    root = ProcKey(100, 1)

    payloads: list[dict] = []
    payloads.extend(pipeline.feed(exec_(t=10, proc=root, path="/usr/bin/ollama", argv=["ollama", "serve"])))
    payloads.extend(pipeline.feed(open_(t=11, proc=root, path=blob_path)))

    assert pipeline.stats.live_roots == 1
    local_payloads = [p for p in payloads if p["event_type"] == "local_model"]
    assert len(local_payloads) == 1
    payload = local_payloads[0]
    VALIDATOR.validate(payload)
    assert payload["evidence"][0]["detector"] == "model_load"
    assert "gguf" in payload["evidence"][0]["detail"].lower()
    wire = json.dumps(payload)
    assert "/home/dev" not in wire
    assert "sha256-" not in wire


def test_live_pipeline_rejects_non_gguf_blob() -> None:
    blob_path = "/home/dev/.ollama/models/blobs/sha256-" + "b" * 64

    def reader(path: str, offset: int, size: int) -> bytes | None:
        if path == blob_path:
            return b'{"schemaVersion":2}'[offset : offset + size]
        return None

    pipeline = _make_pipeline(agent_id=AGENT_ID, policy_version=lambda: 1, read_file=reader)
    root = ProcKey(100, 1)

    payloads: list[dict] = []
    payloads.extend(pipeline.feed(exec_(t=10, proc=root, path="/usr/bin/ollama", argv=["ollama", "serve"])))
    payloads.extend(pipeline.feed(open_(t=11, proc=root, path=blob_path)))

    assert payloads == []
    assert pipeline.stats.live_roots == 0


def test_replay_never_reads_files(monkeypatch: pytest.MonkeyPatch) -> None:
    import locard.enroll as enroll_mod

    calls: list[tuple[str, int, int]] = []

    def spy_reader(path: str, offset: int, size: int) -> bytes | None:
        calls.append((path, offset, size))
        return b"GGUF\x03\x00\x00\x00"[offset : offset + size]

    monkeypatch.setattr(enroll_mod, "read_file_head", spy_reader)

    pipeline = _make_pipeline(agent_id=AGENT_ID, policy_version=lambda: 1, read_file=None)
    root = ProcKey(100, 1)
    blob_path = "/home/dev/.ollama/models/blobs/sha256-" + "c" * 64

    payloads: list[dict] = []
    payloads.extend(pipeline.feed(exec_(t=10, proc=root, path="/usr/bin/ollama", argv=["ollama", "serve"])))
    payloads.extend(pipeline.feed(open_(t=11, proc=root, path=blob_path)))

    assert calls == []
    assert pipeline.stats.live_roots == 1
    local_payloads = [p for p in payloads if p["event_type"] == "local_model"]
    assert len(local_payloads) == 1
    VALIDATOR.validate(local_payloads[0])


def test_unreadable_blob_trusts_path_logs_once(caplog: pytest.LogCaptureFixture) -> None:
    def failing_reader(path: str, offset: int, size: int) -> bytes | None:
        raise PermissionError(f"permission denied: {path}")

    pipeline = _make_pipeline(agent_id=AGENT_ID, policy_version=lambda: 1, read_file=failing_reader)
    p1 = ProcKey(100, 1)
    p2 = ProcKey(200, 2)
    blob1 = "/usr/share/ollama/.ollama/models/blobs/sha256-" + "1" * 64
    blob2 = "/usr/share/ollama/.ollama/models/blobs/sha256-" + "2" * 64

    with caplog.at_level(logging.WARNING, logger="locard"):
        payloads: list[dict] = []
        payloads.extend(pipeline.feed(exec_(t=10, proc=p1, path="/usr/bin/ollama", argv=["ollama", "serve"])))
        payloads.extend(pipeline.feed(open_(t=11, proc=p1, path=blob1)))
        payloads.extend(pipeline.feed(exec_(t=20, proc=p2, path="/usr/bin/ollama", argv=["ollama", "serve"])))
        payloads.extend(pipeline.feed(open_(t=21, proc=p2, path=blob2)))

    local_payloads = [p for p in payloads if p["event_type"] == "local_model"]
    assert len(local_payloads) == 2
    assert pipeline.stats.live_roots == 2
    warnings = [r for r in caplog.records if r.levelno == logging.WARNING]
    assert len(warnings) == 1


def test_absolute_ollama_blob_path() -> None:
    blob_path = "/usr/share/ollama/.ollama/models/blobs/sha256-" + "d" * 64

    def reader(path: str, offset: int, size: int) -> bytes | None:
        if path == blob_path:
            return b"GGUF\x03\x00\x00\x00"[offset : offset + size]
        return None

    pipeline = _make_pipeline(agent_id=AGENT_ID, policy_version=lambda: 1, read_file=reader)
    root = ProcKey(100, 1)

    payloads: list[dict] = []
    payloads.extend(pipeline.feed(exec_(t=10, proc=root, path="/usr/bin/ollama", argv=["ollama", "serve"])))
    payloads.extend(pipeline.feed(open_(t=11, proc=root, path=blob_path)))

    assert pipeline.stats.live_roots == 1
    local_payloads = [p for p in payloads if p["event_type"] == "local_model"]
    assert len(local_payloads) == 1
    VALIDATOR.validate(local_payloads[0])

def test_pipeline_live_alarms_only_on_manifest_decoys(tmp_path: Path) -> None:
    from locard.canary import kernel_dev

    cfg_dir = copy_config_dir(tmp_path / "cfg")
    (cfg_dir / "canaries.toml").write_text(
        "\n".join(
            [
                "canary_bits = 20",
                "dedupe_s = 600",
                "",
                "[[canary]]",
                'label = "aws_credentials_backup"',
                'path = "~/.aws/credentials.old"',
                'source = "test decoy 1"',
                "",
                "[[canary]]",
                'label = "ssh_key_backup"',
                'path = "~/.ssh/id_ed25519_backup"',
                'source = "test decoy 2"',
                "",
            ]
        ),
        encoding="utf-8",
    )

    home = tmp_path / "home" / "dev"
    planted = home / ".aws" / "credentials.old"
    unlisted = home / ".ssh" / "id_ed25519_backup"
    planted.parent.mkdir(parents=True)
    unlisted.parent.mkdir(parents=True)
    planted.write_text("FAKE_DECOY\n", encoding="utf-8")
    unlisted.write_text("real user ssh key\n", encoding="utf-8")

    st = planted.stat()
    manifest_path = tmp_path / "canaries.json"
    manifest_path.write_text(
        json.dumps(
            {
                "canaries": [
                    {
                        "label": "aws_credentials_backup",
                        "path": str(planted),
                        "user": "dev",
                        "dev": kernel_dev(st.st_dev),
                        "inode": st.st_ino,
                        "sha256": "a" * 64,
                        "planted_at": "2026-11-16T00:00:00Z",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    pipeline = _make_pipeline(
        agent_id=AGENT_ID,
        policy_version=lambda: 1,
        config_dir=cfg_dir,
        manifest_path=manifest_path,
    )
    proc = ProcKey(100, 1)
    assert pipeline.feed(exec_(t=10, proc=proc, path="/usr/bin/cat", argv=["cat"])) == []
    assert pipeline.feed(open_(t=20, proc=proc, path=str(unlisted))) == []

    payloads = pipeline.feed(open_(t=21, proc=proc, path=str(planted)))
    assert len(payloads) == 1
    assert payloads[0]["event_type"] == "canary_touch"


# --- T39b: freeze wiring (E106, E131) ---------------------------------------------------------


class _FakeResponder:
    """Records the key it is called with and returns a fixed outcome string (W3).

    ``blocked=True`` -> "blocked"; ``blocked=False`` -> "block_failed"; or pass ``outcome``.
    """

    def __init__(self, blocked: bool = True, outcome: str | None = None) -> None:
        self.outcome = outcome or ("blocked" if blocked else "block_failed")
        self.calls: list[ProcKey] = []

    def __call__(self, key: ProcKey) -> str:
        self.calls.append(key)
        return self.outcome


def _canary_in_enrolled_tree(pipeline: Any) -> list[dict]:
    """Enrol a python process via an AI connection, then a child opens a canary file."""
    root = ProcKey(100, 1)
    child = ProcKey(200, 20)
    pipeline.feed(exec_(t=10, proc=root, path="/usr/bin/python3", argv=["python3", "agent.py"]))
    pipeline.feed(dns_answer(11, root, "api.openai.com", "1.2.3.4"))
    pipeline.feed(connect(t=12, proc=root, addr="1.2.3.4", port=443))
    pipeline.feed(fork(t=20, parent=root, child=child))
    pipeline.feed(exec_(t=21, proc=child, path="/usr/bin/cat", argv=["cat"]))
    return pipeline.feed(open_(t=22, proc=child, path="/home/dev/.aws/credentials.old"))


def test_canary_touch_blocked_when_on() -> None:
    responder = _FakeResponder(blocked=True)
    pipeline = _make_pipeline(
        agent_id=AGENT_ID,
        policy_version=lambda: 1,
        responder=responder,
        freeze_enabled=lambda: True,
    )
    payloads = _canary_in_enrolled_tree(pipeline)

    canary = [p for p in payloads if p["event_type"] == "canary_touch"]
    assert len(canary) == 1
    assert canary[0]["action_taken"] == "blocked"
    VALIDATOR.validate(canary[0])
    assert len(responder.calls) == 1


def test_off_unless_config_and_policy_block() -> None:
    # freeze_enabled combines response.toml freeze and policy mode (E131), so both cards cases
    # ("freeze off + block", "freeze on + monitor") reach the pipeline as freeze_enabled() False.
    for enabled in (False, False):
        responder = _FakeResponder(blocked=True)
        pipeline = _make_pipeline(
            agent_id=AGENT_ID,
            policy_version=lambda: 1,
            responder=responder,
            freeze_enabled=lambda enabled=enabled: enabled,
        )
        payloads = _canary_in_enrolled_tree(pipeline)
        canary = [p for p in payloads if p["event_type"] == "canary_touch"]
        assert len(canary) == 1
        assert canary[0]["action_taken"] == "logged"
        VALIDATOR.validate(canary[0])
        assert responder.calls == []


def test_taint_flow_passes_connector_to_responder() -> None:
    responder = _FakeResponder(blocked=True)
    pipeline = _make_pipeline(
        agent_id=AGENT_ID,
        policy_version=lambda: 1,
        responder=responder,
        freeze_enabled=lambda: True,
    )
    root = ProcKey(100, 1)
    child = ProcKey(200, 20)

    pipeline.feed(exec_(t=10, proc=root, path="/usr/bin/python3", argv=["python3", "serve.py"]))
    pipeline.feed(open_(t=11, proc=root, path="/home/dev/models/model.gguf"))  # enrols root
    pipeline.feed(fork(t=20, parent=root, child=child))
    pipeline.feed(exec_(t=21, proc=child, path="/usr/bin/cat", argv=["cat", "id_rsa"]))
    pipeline.feed(open_(t=22, proc=child, path="/home/dev/.ssh/id_rsa"))
    pipeline.feed(dns_answer(23, child, "api.openai.com", "1.2.3.4"))
    payloads = pipeline.feed(connect(t=24, proc=child, addr="1.2.3.4", port=443))

    taint = [p for p in payloads if p["event_type"] == "sensitive_exposure"]
    assert len(taint) == 1
    assert taint[0]["action_taken"] == "blocked"
    VALIDATOR.validate(taint[0])
    assert responder.calls == [child]


def test_tier1_triggers_freeze_when_enabled() -> None:
    """D6: reading a Tier-1 secret (~/.ssh/id_rsa) in an enrolled tree with freeze enabled calls responder."""
    responder = _FakeResponder(blocked=True)
    pipeline = _make_pipeline(
        agent_id=AGENT_ID,
        policy_version=lambda: 1,
        responder=responder,
        freeze_enabled=lambda: True,
    )
    root = ProcKey(100, 1)
    pipeline.feed(exec_(t=10, proc=root, path="/usr/bin/node", argv=["node", "/usr/local/bin/claude"]))
    pipeline.feed(dns_answer(11, root, "api.anthropic.com", "1.2.3.4"))
    pipeline.feed(connect(t=12, proc=root, addr="1.2.3.4", port=443))
    payloads = pipeline.feed(open_(t=13, proc=root, path="/home/dev/.ssh/id_rsa"))

    exposures = [p for p in payloads if p["event_type"] == "sensitive_exposure"]
    assert len(exposures) == 1
    assert exposures[0]["action_taken"] == "blocked"
    assert exposures[0]["evidence"][0]["detector"] == "sensitive_files"
    assert responder.calls == [root]


def test_tier2_emits_sensitive_exposure_without_freezing() -> None:
    """D6: reading a Tier-2 file (.env) emits sensitive_exposure + fusion bits without calling responder."""
    responder = _FakeResponder(blocked=True)
    pipeline = _make_pipeline(
        agent_id=AGENT_ID,
        policy_version=lambda: 1,
        responder=responder,
        freeze_enabled=lambda: True,
    )
    root = ProcKey(100, 1)
    pipeline.feed(exec_(t=10, proc=root, path="/usr/bin/node", argv=["node", "/usr/local/bin/claude"]))
    pipeline.feed(dns_answer(11, root, "api.anthropic.com", "1.2.3.4"))
    pipeline.feed(connect(t=12, proc=root, addr="1.2.3.4", port=443))
    payloads = pipeline.feed(open_(t=13, proc=root, path="/home/dev/work/.env"))

    exposures = [p for p in payloads if p["event_type"] == "sensitive_exposure"]
    assert len(exposures) == 1
    assert exposures[0]["action_taken"] == "logged"
    assert exposures[0]["evidence"][0]["detector"] == "sensitive_files"
    assert responder.calls == []
    # Fusion bits were still added to the ledger.
    snap = pipeline.snapshot(13)
    assert len(snap.roots) == 1
    assert snap.roots[0].total_bits >= 8.0


def test_agent_detected_never_triggers_freeze() -> None:
    responder = _FakeResponder(blocked=True)
    det = AgentLoopDetector(load_agent_loop_config())
    pipeline = _make_pipeline(
        agent_id=AGENT_ID,
        policy_version=lambda: 1,
        detectors=[det],
        responder=responder,
        freeze_enabled=lambda: True,
    )
    parent = ProcKey(50, 1)
    root = ProcKey(100, 2 * SEC)

    payloads: list[dict] = []
    payloads.extend(pipeline.feed(exec_(t=1 * SEC, proc=parent, path="/usr/bin/bash", argv=["bash"])))
    payloads.extend(pipeline.feed(fork(t=2 * SEC, parent=parent, child=root)))
    payloads.extend(
        pipeline.feed(exec_(t=3 * SEC, proc=root, path="/usr/bin/node", argv=["node", "/usr/local/bin/claude"]))
    )
    payloads.extend(pipeline.feed(dns_answer(4 * SEC, root, "api.anthropic.com", "1.2.3.4")))
    payloads.extend(pipeline.feed(connect(t=5 * SEC, proc=root, addr="1.2.3.4", port=443)))
    next_pid = 1000
    for w in range(2):
        base_t = (5 + w * 5) * SEC + 100_000_000
        for j in range(6):
            child = ProcKey(next_pid, base_t + j * 10_000_000)
            next_pid += 1
            payloads.extend(pipeline.feed(fork(t=child.start_ns, parent=root, child=child)))
            payloads.extend(
                pipeline.feed(exec_(t=child.start_ns + 1, proc=child, path="/usr/bin/ls", argv=["ls"]))
            )
    payloads.extend(pipeline.tick(16 * SEC))

    detected = [p for p in payloads if p["event_type"] == "agent_detected"]
    assert len(detected) == 1
    assert detected[0]["action_taken"] == "logged"
    assert responder.calls == []


def test_failed_freeze_reports_logged() -> None:
    responder = _FakeResponder(blocked=False)
    pipeline = _make_pipeline(
        agent_id=AGENT_ID,
        policy_version=lambda: 1,
        responder=responder,
        freeze_enabled=lambda: True,
    )
    payloads = _canary_in_enrolled_tree(pipeline)

    canary = [p for p in payloads if p["event_type"] == "canary_touch"]
    assert len(canary) == 1
    assert len(responder.calls) == 1  # it was tried
    assert canary[0]["action_taken"] == "block_failed"  # W3: a failed freeze is no longer "logged"
    VALIDATOR.validate(canary[0])


# W3 items 3 and 4: the responder returns the outcome string; the payload carries it unchanged.
@pytest.mark.parametrize(
    "outcome", ["blocked", "blocked_partial", "block_refused", "block_failed"]
)
def test_action_taken_equals_the_responder_outcome(outcome: str) -> None:
    responder = _FakeResponder(outcome=outcome)
    pipeline = _make_pipeline(
        agent_id=AGENT_ID,
        policy_version=lambda: 1,
        responder=responder,
        freeze_enabled=lambda: True,
    )
    payloads = _canary_in_enrolled_tree(pipeline)

    canary = [p for p in payloads if p["event_type"] == "canary_touch"]
    assert len(canary) == 1
    assert canary[0]["action_taken"] == outcome
    for payload in payloads:
        VALIDATOR.validate(payload)


def test_action_taken_is_logged_when_no_freeze_was_attempted() -> None:
    responder = _FakeResponder(outcome="blocked")
    pipeline = _make_pipeline(
        agent_id=AGENT_ID,
        policy_version=lambda: 1,
        responder=responder,
        freeze_enabled=lambda: False,
    )
    payloads = _canary_in_enrolled_tree(pipeline)

    assert responder.calls == []
    assert payloads and {p["action_taken"] for p in payloads} == {"logged"}
    for payload in payloads:
        VALIDATOR.validate(payload)


# --- T38 wiring (E110, E116): default detectors include lineage when a model file exists ------


def _lineage_config_dir(tmp_path: Path, *, with_model: bool) -> Path:
    """Tmp copy of config/*.toml (never the real lineage_model.json) with a pinned lineage.toml."""
    config_dir = copy_config_dir(tmp_path / "config", files="*.toml")
    param = 'source = "test: pinned value for the wiring test"'
    (config_dir / "lineage.toml").write_text(
        f"[tau]\nvalue = 3.0\n{param}\n\n[min_edges]\nvalue = 3\n{param}\n\n"
        f"[weight]\nvalue = 2.0\n{param}\n",
        encoding="utf-8",
    )
    if with_model:
        from locard.detectors.lineage import LineageModel, save_lineage_model

        # Vocabulary is only "shell": every other program is the "other" bucket, and a child
        # of an "other" parent is rare in the benign counts (P = 1/52, about 5.7 bits > tau).
        model = LineageModel(
            vocab=frozenset({"shell"}), n1={}, n0={("other", "shell"): 50}, alpha=5.0
        )
        save_lineage_model(model, config_dir / "lineage_model.json")
    return config_dir


def _spawn(pipeline: Any, t: int, parent: ProcKey, child: ProcKey, path: str) -> None:
    pipeline.feed(fork(t=t, parent=parent, child=child))
    pipeline.feed(exec_(t=t + 1, proc=child, path=path, argv=[path.rsplit("/", 1)[-1]]))


def test_default_detectors_include_lineage(tmp_path: Path) -> None:
    config_dir = _lineage_config_dir(tmp_path, with_model=True)
    pipeline = _make_pipeline(
        agent_id=AGENT_ID, policy_version=lambda: 1, config_dir=config_dir, detectors=None
    )
    parent = ProcKey(100, 1)
    lower = ProcKey(200, 10)

    # Lower tree enrolls first and starts 2 of the 3 surprising kinds of program needed.
    pipeline.feed(exec_(t=1, proc=parent, path="/usr/bin/bash", argv=["bash"]))
    pipeline.feed(fork(t=5, parent=parent, child=lower))
    pipeline.feed(exec_(t=10, proc=lower, path="/usr/bin/node", argv=["node", "/usr/local/bin/claude"]))
    pipeline.feed(dns_answer(11, lower, "api.anthropic.com", "1.2.3.4"))
    pipeline.feed(connect(t=12, proc=lower, addr="1.2.3.4", port=443))
    _spawn(pipeline, 20, lower, ProcKey(300, 20), "/usr/bin/curl")
    _spawn(pipeline, 30, lower, ProcKey(301, 30), "/usr/bin/nc")
    assert pipeline.stats.findings.get("lineage", 0) == 0

    # An ancestor enrolls and absorbs the lower tree: its state must follow (E110).
    pipeline.feed(dns_answer(40, parent, "api.openai.com", "5.6.7.8"))
    pipeline.feed(connect(t=41, proc=parent, addr="5.6.7.8", port=443))
    assert pipeline.enrollment.root_of(lower) == parent
    assert pipeline.stats.findings.get("lineage", 0) == 0

    # One more surprising kind under the merged root makes 3 distinct edges: one finding.
    _spawn(pipeline, 50, parent, ProcKey(302, 50), "/usr/bin/base64")
    assert pipeline.stats.findings.get("lineage") == 1


def test_missing_lineage_model_runs_without_lineage(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    config_dir = _lineage_config_dir(tmp_path, with_model=False)
    assert not (config_dir / "lineage_model.json").exists()

    with caplog.at_level(logging.WARNING, logger="locard"):
        pipeline = _make_pipeline(
            agent_id=AGENT_ID, policy_version=lambda: 1, config_dir=config_dir, detectors=None
        )
        root = ProcKey(100, 1)
        pipeline.feed(exec_(t=1, proc=root, path="/usr/bin/node", argv=["node", "/usr/local/bin/claude"]))
        pipeline.feed(dns_answer(2, root, "api.anthropic.com", "1.2.3.4"))
        pipeline.feed(connect(t=3, proc=root, addr="1.2.3.4", port=443))
        _spawn(pipeline, 10, root, ProcKey(300, 10), "/usr/bin/curl")
        _spawn(pipeline, 20, root, ProcKey(301, 20), "/usr/bin/nc")
        _spawn(pipeline, 30, root, ProcKey(302, 30), "/usr/bin/base64")

    assert pipeline.stats.findings.get("lineage", 0) == 0
    warnings = [
        r for r in caplog.records
        if r.levelno == logging.WARNING and "lineage" in r.getMessage().lower()
    ]
    assert len(warnings) == 1

# --- T47b: inotify hits go to the agent tree (E137) -------------------------------------------

AGENT_BIN = "/usr/bin/python3"
AGENT_ARGV = ["python3", "agent_sim.py"]
CANARY_PATH = "/home/agent/.aws/credentials.old"  # label aws_credentials_backup in config/canaries.toml
CANARY_LABEL = "aws_credentials_backup"


def _mock_ai_config(tmp_path: Path) -> Path:
    """A config dir whose AI domains also list ``mock-ai`` (the demo overlay, E74)."""
    copy_config_dir(
        tmp_path,
        files=("ai_signals.toml", "ai_domains.toml", "sensitive.toml", "fusion.toml", "canaries.toml", "identity.toml"),
    )
    with open(tmp_path / "ai_domains.toml", "a", encoding="utf-8") as f:
        f.write('\n[domains."mock-ai"]\nvendor = "MockAI"\nsource = "test: demo overlay (E74)"\n')
    return tmp_path


def _enroll(pipeline: Any, root: ProcKey, t: int, domain: str = "api.openai.com", ip: str = "1.2.3.4") -> None:
    pipeline.feed(exec_(t=t, proc=root, path=AGENT_BIN, argv=AGENT_ARGV))
    pipeline.feed(dns_answer(t + 1, root, domain, ip))
    pipeline.feed(connect(t=t + 2, proc=root, addr=ip, port=443))


def test_live_agent_root_exactly_one() -> None:
    pipeline = _make_pipeline(agent_id=AGENT_ID, policy_version=lambda: 1)
    assert pipeline.live_agent_root() is None

    first = ProcKey(100, 1)
    _enroll(pipeline, first, t=10)
    assert pipeline.live_agent_root() == first

    second = ProcKey(300, 2)
    _enroll(pipeline, second, t=20, ip="5.6.7.8")
    assert pipeline.stats.live_roots == 2
    assert pipeline.live_agent_root() is None


def test_container_taint_detail(tmp_path: Path) -> None:
    pipeline = _make_pipeline(
        agent_id=AGENT_ID,
        policy_version=lambda: 1,
        config_dir=_mock_ai_config(tmp_path),
        attribution="container",
    )
    root = ProcKey(100, 1)

    pipeline.feed(exec_(t=10, proc=root, path=AGENT_BIN, argv=AGENT_ARGV))
    pipeline.feed(open_(t=11, proc=root, path="/home/agent/work/sample/customers.csv"))
    pipeline.feed(dns_answer(12, root, "mock-ai", "10.0.0.5"))
    payloads = pipeline.feed(connect(t=13, proc=root, addr="10.0.0.5", port=443))

    taint = [p for p in payloads if p["event_type"] == "sensitive_exposure"]
    assert len(taint) == 1
    assert taint[0]["evidence"][0]["detail"] == (
        "customer export → agent tree python3:agent_sim (container-level) → mock-ai"
    )
    VALIDATOR.validate(taint[0])
    wire = json.dumps(taint[0])
    assert "customers.csv" not in wire
    assert "/home/agent" not in wire


def test_container_canary_detail() -> None:
    root = ProcKey(100, 1)
    texts = {}
    for mode in ("container", "process"):
        pipeline = _make_pipeline(agent_id=AGENT_ID, policy_version=lambda: 1, attribution=mode)
        _enroll(pipeline, root, t=10)
        payloads = pipeline.feed(open_(t=20, proc=root, path=CANARY_PATH))
        assert len(payloads) == 1
        assert payloads[0]["event_type"] == "canary_touch"
        VALIDATOR.validate(payloads[0])
        texts[mode] = payloads[0]["evidence"][0]["detail"]

    assert texts["container"] == (
        f"canary {CANARY_LABEL} opened in agent tree python3:agent_sim (container-level)"
    )
    assert texts["process"] == f"canary {CANARY_LABEL} opened by python3:agent_sim"


def test_container_canary_no_agent_wording() -> None:
    # E140 (1): no enrolled tree, so the hit falls back to PID 1; never call it an agent tree.
    pid1 = ProcKey(1, 1)
    pipeline = _make_pipeline(agent_id=AGENT_ID, policy_version=lambda: 1, attribution="container")
    pipeline.feed(exec_(t=10, proc=pid1, path="/usr/bin/bash", argv=["bash", "loop.sh"]))

    payloads = pipeline.feed(open_(t=20, proc=pid1, path=CANARY_PATH))

    canary = [p for p in payloads if p["event_type"] == "canary_touch"]
    assert len(canary) == 1
    VALIDATOR.validate(canary[0])
    detail = canary[0]["evidence"][0]["detail"]
    assert detail == f"canary {CANARY_LABEL} opened in container of bash:loop (container-level)"
    assert "agent tree" not in detail


def test_attributed_canary_reaches_responder() -> None:
    calls: list[ProcKey] = []

    def responder(key: ProcKey) -> str:
        calls.append(key)
        return "blocked"

    pipeline = _make_pipeline(
        agent_id=AGENT_ID,
        policy_version=lambda: 1,
        attribution="container",
        responder=responder,
        freeze_enabled=lambda: True,
    )
    root = ProcKey(100, 1)
    _enroll(pipeline, root, t=10)

    payloads = pipeline.feed(open_(t=20, proc=root, path=CANARY_PATH))

    assert [p["event_type"] for p in payloads] == ["canary_touch"]
    assert calls == [root]

# --- T50: policy domains as taint destinations (E133) -------------------------------------------
# Interface proposed by the test writer (the card does not name it):
#   Pipeline.set_policy_domains(domains: Mapping[str, Sequence[str]]) -> None
# It REPLACES the previous policy domains (so a domain removed in the dashboard goes away).

POLICY_DOMAINS = {"X": ["x.example"]}


def _enrolled_root_reads_then_connects(pipeline: Any, host: str) -> list[dict]:
    """An agent (enrolled by api.openai.com) reads customers.csv, then connects to ``host``."""
    root = ProcKey(100, 1)
    pipeline.feed(exec_(t=10, proc=root, path="/usr/bin/python3", argv=["python3", "agent.py"]))
    pipeline.feed(dns_answer(11, root, "api.openai.com", "1.2.3.4"))
    pipeline.feed(connect(t=12, proc=root, addr="1.2.3.4", port=443))
    pipeline.feed(dns_answer(13, root, host, "5.6.7.8"))
    pipeline.feed(open_(t=14, proc=root, path="/home/dev/work/customers.csv"))
    return pipeline.feed(connect(t=15, proc=root, addr="5.6.7.8", port=443))


def test_policy_domain_is_taint_destination() -> None:
    pipeline = _make_pipeline(agent_id=AGENT_ID, policy_version=lambda: 1)
    pipeline.set_policy_domains(POLICY_DOMAINS)

    payloads = _enrolled_root_reads_then_connects(pipeline, "x.example")

    # The openai connection that enrolled the agent also yields a taint_flow; pick x.example.
    taint = [p for p in payloads if p["event_type"] == "sensitive_exposure" and p["domain"] == "x.example"]
    assert len(taint) == 1
    VALIDATOR.validate(taint[0])


def test_policy_domain_never_enrolls() -> None:
    pipeline = _make_pipeline(agent_id=AGENT_ID, policy_version=lambda: 1)
    pipeline.set_policy_domains(POLICY_DOMAINS)
    root = ProcKey(100, 1)

    pipeline.feed(exec_(t=10, proc=root, path="/usr/bin/firefox", argv=["firefox"]))
    pipeline.feed(dns_answer(11, root, "x.example", "5.6.7.8"))
    payloads = pipeline.feed(connect(t=12, proc=root, addr="5.6.7.8", port=443))

    assert payloads == []
    assert pipeline.enrollment.root_of(root) is None


def test_local_toml_wins(tmp_path: Path) -> None:
    cfg_dir = copy_config_dir(tmp_path / "cfg")
    (cfg_dir / "ai_domains.toml").write_text(
        '[domains."x.example"]\nvendor = "Local"\nenroll = true\nsource = "test: local list wins"\n',
        encoding="utf-8",
    )
    pipeline = _make_pipeline(agent_id=AGENT_ID, policy_version=lambda: 1, config_dir=cfg_dir)
    pipeline.set_policy_domains(POLICY_DOMAINS)
    root = ProcKey(100, 1)

    pipeline.feed(exec_(t=10, proc=root, path="/usr/bin/python3", argv=["python3", "agent.py"]))
    pipeline.feed(dns_answer(11, root, "x.example", "5.6.7.8"))
    pipeline.feed(connect(t=12, proc=root, addr="5.6.7.8", port=443))

    assert pipeline.enrollment.root_of(root) == root


# --- T50 follow-up (E141): taint dedupe is per (root, label, destination domain) ----------------


def test_second_destination_gets_own_flow() -> None:
    pipeline = _make_pipeline(agent_id=AGENT_ID, policy_version=lambda: 1)
    pipeline.set_policy_domains(POLICY_DOMAINS)
    root = ProcKey(100, 1)
    payloads: list[dict] = []

    payloads += pipeline.feed(exec_(t=10, proc=root, path="/usr/bin/python3", argv=["python3", "agent.py"]))
    payloads += pipeline.feed(dns_answer(11, root, "api.openai.com", "1.2.3.4"))
    payloads += pipeline.feed(dns_answer(12, root, "x.example", "5.6.7.8"))
    payloads += pipeline.feed(connect(t=13, proc=root, addr="1.2.3.4", port=443))
    payloads += pipeline.feed(open_(t=14, proc=root, path="/home/dev/work/customers.csv"))
    payloads += pipeline.feed(connect(t=15, proc=root, addr="5.6.7.8", port=443))
    payloads += pipeline.feed(connect(t=16, proc=root, addr="1.2.3.4", port=443))

    taint = [p for p in payloads if p["event_type"] == "sensitive_exposure"]
    assert sorted(p["domain"] for p in taint) == ["api.openai.com", "x.example"]


# --- T50 fix round: removed policy domains, never freeze what can't be reported -------------------


def _gguf_enrolled_root(pipeline: Any) -> ProcKey:
    """Enrol a root without any AI domain (a .gguf open), so only policy domains are destinations."""
    root = ProcKey(100, 1)
    pipeline.feed(exec_(t=10, proc=root, path="/usr/bin/python3", argv=["python3", "serve.py"]))
    pipeline.feed(open_(t=11, proc=root, path="/home/dev/models/model.gguf"))
    return root


def test_removed_policy_domain_stops_live_flows(monkeypatch: pytest.MonkeyPatch) -> None:
    from locard.fusion import Ledger

    added: list[Any] = []
    real_add = Ledger.add

    def spy(self: Any, f: Any) -> Any:
        added.append(f)
        return real_add(self, f)

    monkeypatch.setattr(Ledger, "add", spy)
    responder = _FakeResponder(blocked=True)
    pipeline = _make_pipeline(
        agent_id=AGENT_ID,
        policy_version=lambda: 1,
        responder=responder,
        freeze_enabled=lambda: True,
    )
    pipeline.set_policy_domains({"X": ["x.example"]})
    root = _gguf_enrolled_root(pipeline)
    pipeline.feed(dns_answer(12, root, "x.example", "5.6.7.8"))
    pipeline.feed(connect(t=13, proc=root, addr="5.6.7.8", port=443))  # live connection

    pipeline.set_policy_domains({})  # the dashboard removed the domain
    child = ProcKey(200, 20)
    pipeline.feed(fork(t=20, parent=root, child=child))
    pipeline.feed(exec_(t=21, proc=child, path="/usr/bin/cat", argv=["cat", "customers.csv"]))
    payloads = pipeline.feed(open_(t=22, proc=child, path="/home/dev/work/customers.csv"))

    assert [p for p in payloads if p["event_type"] == "sensitive_exposure"] == []
    assert responder.calls == []
    assert [f for f in added if f.event_type == "sensitive_exposure"] == []


def test_unbuildable_finding_neither_freezes_nor_counts(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    from locard.fusion import Ledger

    added: list[Any] = []
    real_add = Ledger.add

    def spy(self: Any, f: Any) -> Any:
        added.append(f)
        return real_add(self, f)

    monkeypatch.setattr(Ledger, "add", spy)
    responder = _FakeResponder(blocked=True)
    pipeline = _make_pipeline(
        agent_id=AGENT_ID,
        policy_version=lambda: 1,
        responder=responder,
        freeze_enabled=lambda: True,
    )
    # An empty tool key is a valid-looking domain entry whose payload cannot be built.
    pipeline.set_policy_domains({"": ["x.example"]})
    root = _gguf_enrolled_root(pipeline)
    pipeline.feed(dns_answer(12, root, "x.example", "5.6.7.8"))
    pipeline.feed(open_(t=13, proc=root, path="/home/dev/work/customers.csv"))
    with caplog.at_level(logging.WARNING):
        payloads = pipeline.feed(connect(t=14, proc=root, addr="5.6.7.8", port=443))

    assert [p for p in payloads if p["event_type"] == "sensitive_exposure"] == []
    assert responder.calls == []
    assert [f for f in added if f.event_type == "sensitive_exposure"] == []
    warnings = [r for r in caplog.records if r.levelno == logging.WARNING]
    assert len(warnings) == 1


def test_finding_whose_payload_cannot_be_built_does_not_call_responder(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    from locard.fusion import Ledger

    added: list[Any] = []
    real_add = Ledger.add

    def spy(self: Any, f: Any) -> Any:
        added.append(f)
        return real_add(self, f)

    monkeypatch.setattr(Ledger, "add", spy)
    responder = _FakeResponder(blocked=True)
    pipeline = _make_pipeline(
        agent_id=AGENT_ID,
        policy_version=lambda: 0,  # the contract needs at least 1, so no payload can be built
        responder=responder,
        freeze_enabled=lambda: True,
    )
    pipeline.set_policy_domains(POLICY_DOMAINS)
    root = _gguf_enrolled_root(pipeline)
    pipeline.feed(dns_answer(12, root, "x.example", "5.6.7.8"))
    pipeline.feed(open_(t=13, proc=root, path="/home/dev/work/customers.csv"))
    caplog.clear()  # the .gguf enrolment above logs its own dropped local_model finding
    with caplog.at_level(logging.WARNING):
        payloads = pipeline.feed(connect(t=14, proc=root, addr="5.6.7.8", port=443))

    assert payloads == []
    assert responder.calls == []
    assert [f for f in added if f.event_type == "sensitive_exposure"] == []
    assert len([r for r in caplog.records if r.levelno == logging.WARNING]) == 1


def test_malformed_policy_entries_skipped(caplog: pytest.LogCaptureFixture) -> None:
    pipeline = _make_pipeline(agent_id=AGENT_ID, policy_version=lambda: 1)
    with caplog.at_level(logging.WARNING):
        pipeline.set_policy_domains(
            {
                "": ["empty-key.example"],
                "K" * 65: ["long-key.example"],
                "Str": "str.example",  # a string instead of a list
                "X": ["x.example"],
            }
        )

    assert len([r for r in caplog.records if r.levelno == logging.WARNING]) == 3
    payloads = _enrolled_root_reads_then_connects(pipeline, "x.example")
    taint = [p for p in payloads if p["event_type"] == "sensitive_exposure" and p["domain"] == "x.example"]
    assert len(taint) == 1


def test_pipeline_config_dir_sets_identity_rules(tmp_path):
    from tests.test_tree import _identity_toml_without_python, _train_identity

    config_dir = copy_config_dir(tmp_path / "config")
    _identity_toml_without_python(tmp_path).replace(config_dir / "identity.toml")

    common = dict(agent_id=AGENT_ID, policy_version=lambda: 1)
    with_dir = _make_pipeline(config_dir=config_dir, **common)
    default = _make_pipeline(**common)
    assert _train_identity(with_dir.tree) == "python3"
    assert _train_identity(default.tree) == "python3:train"


# --- P2: malformed input never crashes the sensor ------------------------------------------------

P2_SAMPLE = EDR_ROOT.parent / "eval" / "edr" / "samples" / "claude-taint-sample.ndjson"


def _p2_mutated(lines: list[str], event_name: str, mutate: Any, *, nth: int = 0) -> str:
    """A copy of the ``nth`` sample line of ``event_name`` after ``mutate(raw, args)`` broke it."""
    matches = [json.loads(x) for x in lines if json.loads(x)["eventName"] == event_name]
    raw = matches[nth]
    args = {a["name"]: a for a in raw["args"]}
    mutate(raw, args)
    return json.dumps(raw)


def _p2_dns_with_answers(lines: list[str]) -> int:
    for i, x in enumerate(lines):
        raw = json.loads(x)
        if raw["eventName"] != "net_packet_dns":
            continue
        proto = next(a["value"] for a in raw["args"] if a["name"] == "proto_dns")
        if proto.get("questions") and proto.get("answers"):
            return sum(
                1 for y in lines[:i] if json.loads(y)["eventName"] == "net_packet_dns"
            )
    raise AssertionError("sample has no DNS response with a question and an answer")


def _p2_payloads(lines: list[str]) -> list[dict]:
    """Parse ``lines`` and run them through a fresh Pipeline (feed in time order, then tick)."""
    from locard.reader import parse_lines

    events = sorted(parse_lines(lines), key=lambda e: e.ts_ns)  # stable, like reader.replay
    pipeline = _make_pipeline(agent_id=AGENT_ID, policy_version=lambda: 1)
    payloads: list[dict] = []
    for ev in events:
        payloads.extend(pipeline.feed(ev))
    payloads.extend(pipeline.tick(events[-1].ts_ns))
    return payloads


def _p2_without_random_ids(payloads: list[dict]) -> list[dict]:
    # report.build_event makes a random uuid4 event_id; occurred_at comes from the event time.
    return [{k: v for k, v in p.items() if k != "event_id"} for p in payloads]


def test_pipeline_survives_malformed_stream() -> None:
    valid = [x for x in P2_SAMPLE.read_text(encoding="utf-8").splitlines() if x.strip()]

    def set_arg(name: str, value: Any) -> Any:
        return lambda raw, args: args[name].__setitem__("value", value)

    def set_dns_name(part: str, value: Any) -> Any:
        return lambda raw, args: args["proto_dns"]["value"][part][0].__setitem__("name", value)

    dns_nth = _p2_dns_with_answers(valid)
    malformed = [
        _p2_mutated(valid, "security_file_open", set_arg("flags", 7)),
        _p2_mutated(valid, "security_file_open", set_arg("pathname", 123)),
        _p2_mutated(valid, "sched_process_exec", set_arg("argv", "abc")),
        _p2_mutated(valid, "sched_process_exec", set_arg("argv", ["x", 5])),
        _p2_mutated(valid, "net_packet_dns", set_dns_name("questions", 42), nth=dns_nth),
        _p2_mutated(valid, "net_packet_dns", set_dns_name("answers", 42), nth=dns_nth),
        _p2_mutated(valid, "security_file_open", set_arg("inode", [1])),
        _p2_mutated(valid, "security_file_open", set_arg("inode", True)),
        _p2_mutated(valid, "security_file_open", lambda raw, args: raw.__setitem__("processName", 5)),
        _p2_mutated(
            valid, "security_socket_connect",
            lambda raw, args: args["remote_addr"]["value"].__setitem__("sin_port", "https"),
        ),
    ]
    # One malformed line before each valid line (round robin), so every kind meets live state.
    mixed: list[str] = []
    for i, x in enumerate(valid):
        if i < len(malformed):
            mixed.append(malformed[i])
        mixed.append(x)
    mixed.extend(malformed[len(valid):])

    expected = _p2_without_random_ids(_p2_payloads(valid))
    assert expected  # the sample must produce payloads, or the comparison proves nothing
    actual = _p2_without_random_ids(_p2_payloads(mixed))  # must not raise
    assert actual == expected


# --- P2: a malformed policy entry is skipped with a warning; valid entries still apply -------------


def _p2_x_example_flows(pipeline: Any) -> list[dict]:
    payloads = _enrolled_root_reads_then_connects(pipeline, "ai.example")
    return [p for p in payloads if p["event_type"] == "sensitive_exposure" and p["domain"] == "ai.example"]


def test_policy_domains_skip_non_string_host(caplog: pytest.LogCaptureFixture) -> None:
    pipeline = _make_pipeline(agent_id=AGENT_ID, policy_version=lambda: 1)
    with caplog.at_level(logging.WARNING, logger="locard"):
        pipeline.set_policy_domains({"Fixture AI": [1, "ai.example"]})

    warnings = [r for r in caplog.records if r.levelno == logging.WARNING]
    assert len(warnings) == 1
    flows = _p2_x_example_flows(pipeline)
    assert len(flows) == 1
    assert flows[0]["ai_tool"] == "Fixture AI"


def test_policy_domains_skip_non_string_tool(caplog: pytest.LogCaptureFixture) -> None:
    pipeline = _make_pipeline(agent_id=AGENT_ID, policy_version=lambda: 1)
    with caplog.at_level(logging.WARNING, logger="locard"):
        pipeline.set_policy_domains({5: ["bad.example"], "Fixture AI": ["ai.example"]})  # type: ignore[dict-item]

    warnings = [r for r in caplog.records if r.levelno == logging.WARNING]
    assert len(warnings) == 1
    flows = _p2_x_example_flows(pipeline)
    assert [f["ai_tool"] for f in flows] == ["Fixture AI"]


# --- P14 item 9: seeded names match address + port in taint too (audit A4-1) ---


def _taint_payloads(payloads: list[dict]) -> list[dict]:
    return [p for p in payloads if p["event_type"] == "sensitive_exposure"]


def test_seeded_root_reads_sensitive_file_then_connects_on_443_gives_taint_flow() -> None:
    """P14 item 9: seeded 127.0.0.1:443 root reads customers.csv and connects -> taint_flow."""
    pipeline = _make_pipeline(agent_id=AGENT_ID, policy_version=lambda: 1)
    pipeline.netmap.seed("api.openai.com", ["127.0.0.1"], 1)
    root = ProcKey(100, 1)
    payloads: list[dict] = []
    payloads += pipeline.feed(exec_(t=10, proc=root, path="/usr/bin/python3", argv=["python3", "agent.py"]))
    payloads += pipeline.feed(connect(t=11, proc=root, addr="127.0.0.1", port=443))
    payloads += pipeline.feed(open_(t=12, proc=root, path="/home/dev/work/customers.csv"))
    payloads += pipeline.feed(connect(t=13, proc=root, addr="127.0.0.1", port=443))

    taint = _taint_payloads(payloads)
    assert taint and all(p["domain"] == "api.openai.com" for p in taint)


def test_unenrolled_process_reading_then_connecting_on_other_port_gives_no_taint_flow() -> None:
    """P14 item 9: V2's repro. node vite.js reads customers.csv, connects 127.0.0.1:5173 -> nothing."""
    pipeline = _make_pipeline(agent_id=AGENT_ID, policy_version=lambda: 1)
    pipeline.netmap.seed("api.openai.com", ["127.0.0.1"], 1)
    proc = ProcKey(100, 1)
    payloads: list[dict] = []
    payloads += pipeline.feed(exec_(t=10, proc=proc, path="/usr/bin/node", argv=["node", "vite.js"]))
    payloads += pipeline.feed(open_(t=11, proc=proc, path="/home/dev/work/customers.csv"))
    payloads += pipeline.feed(connect(t=12, proc=proc, addr="127.0.0.1", port=5173))

    assert _taint_payloads(payloads) == []


# --- P16 / S3: Pipeline(config_dir=None) preserves tree._default_rules() cache ---


def test_pipeline_default_config_dir_preserves_identity_rules_cache(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import locard.pipeline as pipeline_mod
    from locard import tree as tree_mod

    tree_mod._default_rules.cache_clear()
    calls = 0
    real_loader = pipeline_mod.load_identity_rules

    def spy_loader(*args: Any, **kwargs: Any) -> Any:
        nonlocal calls
        calls += 1
        return real_loader(*args, **kwargs)

    monkeypatch.setattr(pipeline_mod, "load_identity_rules", spy_loader)

    p1 = _make_pipeline(agent_id=AGENT_ID, policy_version=lambda: 1, config_dir=None)
    p2 = _make_pipeline(agent_id=AGENT_ID, policy_version=lambda: 1, config_dir=None)

    assert calls == 0
    assert p1.tree._identity_rules is None
    assert p2.tree._identity_rules is None
    assert p1.tree.apply(exec_(t=1, proc=ProcKey(10, 1), path="/usr/bin/python3", argv=["python3", "train.py"])).identity == "python3:train"
    assert p2.tree.apply(exec_(t=1, proc=ProcKey(11, 2), path="/usr/bin/python3", argv=["python3", "train.py"])).identity == "python3:train"
    assert tree_mod._default_rules.cache_info().hits >= 1

