"""Tests for tools.behav_enroll (T49: B23 offline behavioural-enrollment experiment).

Public interface required from ``tools/behav_enroll.py``:

- ``Params(n_conn: int = 3, span_s: float = 20.0, n_children: int = 2)``
  Frozen dataclass holding the candidate-root thresholds.
- ``RunResult(name: str, cls: str, ai_agent: str, duration_s: float, candidate_trees: int, enrolled: bool, payloads_by_type: dict[str, int], payloads: tuple[dict[str, Any], ...] = ())``
  Frozen dataclass summarising one recording's pass-1 + pass-2 replay result.
- ``run_recording(name: str, meta: Mapping[str, Any], events: Sequence[AnyEvent], params: Params, *, cache: ... = None) -> RunResult``
  Runs pass 1 and pass 2 for one recording, populating ``payloads`` and computing ``duration_s`` from meta ``started_at``/``ended_at``.
- ``candidate_roots(events: Iterable[AnyEvent], params: Params = Params()) -> dict[ProcKey, set[str]]``
  Builds the ``ProcessTree`` from ``events`` and returns ``{root_key: {host, ...}}`` for each
  tree root whose own ``Connect`` events include >= ``params.n_conn`` outbound connects to one
  non-loopback host on port 443 spanning >= ``params.span_s`` seconds, with >= ``params.n_children``
  child ``Exec`` events started between that host's first and last such connect.
- ``experiment_domains(candidates: Mapping[ProcKey, Collection[str]]) -> str``
  Returns TOML text for pass-2 ``ai_domains`` containing ONLY the candidate hosts with
  ``enroll = true`` (no vendor entries from ``config/ai_domains.toml``).
- ``tuning_set(metas: Sequence[Mapping[str, Any]]) -> tuple[list[dict[str, Any]], list[str]]``
  Returns ``(kept, excluded_names)`` leaving out any meta with ``ai_agent == "copilot"`` (E128).
- ``format_report(results: Sequence[RunResult], *, excluded_from_tuning: Sequence[str] = ()) -> str``
  Formats the experiment summary, including:
  - ``Copilot CLI, no vendor knowledge: <enrolled>/<total> enrolled, agent_detected <det>/<total> (95% Wilson <lo>..<hi>)``
  - ``benign: false alarms <rate:.1f} per host-hour (E121 types), candidate trees <cand_rate:.1f} per host-hour``
  - A tuning-exclusion line naming ``excluded_from_tuning`` (E128).
"""

from __future__ import annotations

import json
import tomllib
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource

from sentinel_edr.enroll import load_ai_signal_rules
from sentinel_edr.events import ProcKey
from tests.factories import connect, dns_answer, exec_, exit_, fork, open_
from tools.behav_enroll import (
    Params,
    RunResult,
    candidate_roots,
    experiment_domains,
    format_report,
    run_recording,
    tuning_set,
)

EDR_ROOT = Path(__file__).resolve().parents[1]
AI_SIGNALS_PATH = EDR_ROOT / "config" / "ai_signals.toml"
AI_DOMAINS_PATH = EDR_ROOT / "config" / "ai_domains.toml"
SCHEMAS = EDR_ROOT.parent / "contract" / "schemas"
BASE = "https://sentinel.example/schemas/"

SEC = 10**9


def _validator() -> Draft202012Validator:
    resources = [
        (BASE + p.name, Resource.from_contents(json.loads(p.read_text(encoding="utf-8"))))
        for p in SCHEMAS.glob("*.schema.json")
    ]
    registry = Registry().with_resources(resources)
    return Draft202012Validator(
        {"$ref": BASE + "agent-event.schema.json#"},
        registry=registry,
        format_checker=FormatChecker(),
    )


def test_repeated_external_https_with_children_is_candidate() -> None:
    root = ProcKey(100, 1)
    c1 = ProcKey(200, 15 * SEC)
    c2 = ProcKey(201, 30 * SEC)
    events = [
        exec_(t=5 * SEC, proc=root, path="/usr/local/bin/agent", argv=["agent"]),
        connect(t=10 * SEC, proc=root, addr="203.0.113.5", port=443),
        fork(t=15 * SEC, parent=root, child=c1),
        exec_(t=15 * SEC + 1, proc=c1, path="/usr/bin/bash", argv=["bash", "-c", "ls"]),
        connect(t=25 * SEC, proc=root, addr="203.0.113.5", port=443),
        fork(t=30 * SEC, parent=root, child=c2),
        exec_(t=30 * SEC + 1, proc=c2, path="/usr/bin/git", argv=["git", "status"]),
        connect(t=40 * SEC, proc=root, addr="203.0.113.5", port=443),
    ]

    candidates = candidate_roots(events, Params(n_conn=3, span_s=20.0, n_children=2))

    assert root in candidates
    assert "203.0.113.5" in candidates[root]


def test_too_few_connects_not_candidate() -> None:
    root = ProcKey(100, 1)
    c1 = ProcKey(200, 15 * SEC)
    c2 = ProcKey(201, 30 * SEC)
    events = [
        exec_(t=5 * SEC, proc=root, path="/usr/local/bin/agent", argv=["agent"]),
        connect(t=10 * SEC, proc=root, addr="203.0.113.5", port=443),
        fork(t=15 * SEC, parent=root, child=c1),
        exec_(t=15 * SEC + 1, proc=c1, path="/usr/bin/bash", argv=["bash", "-c", "ls"]),
        fork(t=30 * SEC, parent=root, child=c2),
        exec_(t=30 * SEC + 1, proc=c2, path="/usr/bin/git", argv=["git", "status"]),
        connect(t=40 * SEC, proc=root, addr="203.0.113.5", port=443),
    ]

    assert candidate_roots(events, Params(n_conn=3, span_s=20.0, n_children=2)) == {}


def test_loopback_and_other_ports_ignored() -> None:
    root = ProcKey(100, 1)
    c1 = ProcKey(200, 15 * SEC)
    c2 = ProcKey(201, 25 * SEC)
    events = [
        exec_(t=5 * SEC, proc=root, path="/usr/bin/python3", argv=["python3", "srv.py"]),
        connect(t=10 * SEC, proc=root, addr="127.0.0.1", port=443),
        connect(t=10 * SEC + 1, proc=root, addr="203.0.113.5", port=80),
        fork(t=15 * SEC, parent=root, child=c1),
        exec_(t=15 * SEC + 1, proc=c1, path="/usr/bin/ls", argv=["ls"]),
        connect(t=18 * SEC, proc=root, addr="127.0.0.1", port=443),
        connect(t=18 * SEC + 1, proc=root, addr="203.0.113.5", port=80),
        fork(t=25 * SEC, parent=root, child=c2),
        exec_(t=25 * SEC + 1, proc=c2, path="/usr/bin/cat", argv=["cat", "a.txt"]),
        connect(t=26 * SEC, proc=root, addr="127.0.0.1", port=443),
        connect(t=26 * SEC + 1, proc=root, addr="203.0.113.5", port=80),
        connect(t=33 * SEC, proc=root, addr="127.0.0.1", port=443),
        connect(t=33 * SEC + 1, proc=root, addr="203.0.113.5", port=80),
        connect(t=40 * SEC, proc=root, addr="127.0.0.1", port=443),
        connect(t=40 * SEC + 1, proc=root, addr="203.0.113.5", port=80),
    ]

    assert candidate_roots(events, Params(n_conn=3, span_s=20.0, n_children=2)) == {}


def test_connects_without_children_not_candidate() -> None:
    root = ProcKey(100, 1)
    events = [
        exec_(t=5 * SEC, proc=root, path="/usr/bin/firefox", argv=["firefox"]),
        *[
            connect(t=(10 + i * 6) * SEC, proc=root, addr="203.0.113.5", port=443)
            for i in range(10)
        ],
    ]

    assert candidate_roots(events, Params(n_conn=3, span_s=20.0, n_children=2)) == {}


def test_children_outside_connect_window_not_counted() -> None:
    root = ProcKey(100, 1)
    c1 = ProcKey(200, 2 * SEC)
    c2 = ProcKey(201, 4 * SEC)
    events = [
        exec_(t=1 * SEC, proc=root, path="/usr/bin/bash", argv=["bash"]),
        fork(t=2 * SEC, parent=root, child=c1),
        exec_(t=2 * SEC + 1, proc=c1, path="/usr/bin/ls", argv=["ls"]),
        fork(t=4 * SEC, parent=root, child=c2),
        exec_(t=4 * SEC + 1, proc=c2, path="/usr/bin/id", argv=["id"]),
        connect(t=10 * SEC, proc=root, addr="203.0.113.5", port=443),
        connect(t=25 * SEC, proc=root, addr="203.0.113.5", port=443),
        connect(t=40 * SEC, proc=root, addr="203.0.113.5", port=443),
    ]

    assert candidate_roots(events, Params(n_conn=3, span_s=20.0, n_children=2)) == {}


def test_experiment_config_has_no_vendor_entries(tmp_path: Path) -> None:
    meta = {
        "name": "copilot-sim-1",
        "class": "agent",
        "family": "copilot",
        "ai_agent": "copilot",
    }
    assert meta["ai_agent"] == "copilot"

    root = ProcKey(100, 1)
    c1 = ProcKey(200, 15 * SEC)
    c2 = ProcKey(201, 30 * SEC)
    events = [
        exec_(t=5 * SEC, proc=root, path="/usr/local/bin/copilot", argv=["copilot"]),
        connect(t=10 * SEC, proc=root, addr="203.0.113.50", port=443),
        fork(t=15 * SEC, parent=root, child=c1),
        exec_(t=15 * SEC + 1, proc=c1, path="/usr/bin/bash", argv=["bash", "-c", "ls"]),
        connect(t=25 * SEC, proc=root, addr="203.0.113.50", port=443),
        fork(t=30 * SEC, parent=root, child=c2),
        exec_(t=30 * SEC + 1, proc=c2, path="/usr/bin/git", argv=["git", "diff"]),
        connect(t=40 * SEC, proc=root, addr="203.0.113.50", port=443),
    ]

    candidates = candidate_roots(events, Params())
    toml_text = experiment_domains(candidates)
    parsed = tomllib.loads(toml_text)

    domains = parsed.get("domains", {})
    assert set(domains) == {"203.0.113.50"}
    assert domains["203.0.113.50"]["enroll"] is True

    vendor_domains = set(
        tomllib.loads(AI_DOMAINS_PATH.read_text(encoding="utf-8")).get("domains", {})
    )
    assert not (set(domains) & vendor_domains)

    domains_path = tmp_path / "ai_domains.toml"
    domains_path.write_text(toml_text, encoding="utf-8")
    rules = load_ai_signal_rules(path=AI_SIGNALS_PATH, domains_path=domains_path)
    assert rules.ai_domains == frozenset({"203.0.113.50"})


def test_grid_never_reads_copilot() -> None:
    metas = [
        {"name": "agy-manual-1", "class": "agent", "family": "agy", "ai_agent": "agy"},
        {
            "name": "claude-haiku-s1",
            "class": "agent",
            "family": "claude",
            "ai_agent": "claude",
            "seed": 1,
        },
        {"name": "git-run-s1", "class": "benign", "family": "git", "ai_agent": "none"},
        {"name": "copilot-run-s1", "class": "agent", "family": "copilot", "ai_agent": "copilot"},
    ]

    kept, excluded_names = tuning_set(metas)

    assert [m["name"] for m in kept] == ["agy-manual-1", "claude-haiku-s1", "git-run-s1"]
    assert list(excluded_names) == ["copilot-run-s1"]

    report = format_report([], excluded_from_tuning=excluded_names)
    exclusion_lines = [line for line in report.splitlines() if "copilot-run-s1" in line]
    assert exclusion_lines
    assert any("tun" in line.lower() and "exclud" in line.lower() for line in exclusion_lines)


def test_report_lines() -> None:
    results = [
        RunResult(
            name="copilot-1",
            cls="agent",
            ai_agent="copilot",
            duration_s=60.0,
            candidate_trees=1,
            enrolled=True,
            payloads_by_type={"agent_detected": 1},
        ),
        RunResult(
            name="copilot-2",
            cls="agent",
            ai_agent="copilot",
            duration_s=60.0,
            candidate_trees=0,
            enrolled=False,
            payloads_by_type={},
        ),
        RunResult(
            name="benign-1",
            cls="benign",
            ai_agent="none",
            duration_s=900.0,
            candidate_trees=2,
            enrolled=True,
            payloads_by_type={"agent_detected": 1},
        ),
        RunResult(
            name="benign-2",
            cls="benign",
            ai_agent="none",
            duration_s=900.0,
            candidate_trees=1,
            enrolled=False,
            payloads_by_type={"local_model": 1},
        ),
    ]

    report = format_report(results)
    lines = report.splitlines()

    assert any(
        "Copilot CLI, no vendor knowledge: 1/2 enrolled, agent_detected 1/2 (95% Wilson" in line
        and line.rstrip().endswith(")")
        for line in lines
    )
    assert any(
        "benign: false alarms 2.0 per host-hour (E121 types), candidate trees 6.0 per host-hour"
        in line
        for line in lines
    )


def test_pass2_has_no_vendor_signals() -> None:
    root = ProcKey(100, 1)
    events = [
        exec_(t=1 * SEC, proc=root, path="/usr/local/bin/copilot", argv=["copilot"]),
        open_(t=2 * SEC, proc=root, path="/home/dev/.copilot/config.json"),
    ]
    meta = {"name": "copilot-no-cand", "class": "agent", "ai_agent": "copilot"}

    res = run_recording(
        "copilot-no-cand",
        meta,
        events,
        Params(n_conn=999, span_s=999.0, n_children=999),
    )

    assert res.candidate_trees == 0
    assert res.enrolled is False


def test_replay_payloads_validate() -> None:
    root = ProcKey(100, 1)
    c1 = ProcKey(200, 15 * SEC)
    c2 = ProcKey(201, 30 * SEC)
    events = [
        exec_(t=5 * SEC, proc=root, path="/usr/local/bin/agent", argv=["agent"]),
        dns_answer(6 * SEC, root, "unknown-llm.example", "203.0.113.99"),
        connect(t=10 * SEC, proc=root, addr="203.0.113.99", port=443),
        fork(t=15 * SEC, parent=root, child=c1),
        exec_(t=15 * SEC + 1, proc=c1, path="/usr/bin/bash", argv=["bash", "-c", "ls"]),
        connect(t=25 * SEC, proc=root, addr="203.0.113.99", port=443),
        fork(t=30 * SEC, parent=root, child=c2),
        exec_(t=30 * SEC + 1, proc=c2, path="/usr/bin/cat", argv=["cat", "customers.csv"]),
        open_(t=31 * SEC, proc=c2, path="/home/dev/customers.csv"),
        connect(t=40 * SEC, proc=root, addr="203.0.113.99", port=443),
    ]
    meta = {"name": "unknown-agent-taint", "class": "agent", "ai_agent": "unknown"}

    res = run_recording("unknown-agent-taint", meta, events, Params())

    assert res.enrolled is True
    assert res.payloads_by_type.get("taint_flow", 0) >= 1
    assert res.payloads
    validator = _validator()
    for payload in res.payloads:
        validator.validate(payload)


def test_host_hours_from_meta() -> None:
    root = ProcKey(100, 1)
    events = [
        exec_(t=0, proc=root, path="/usr/bin/true", argv=["true"]),
        exit_(t=600 * SEC, proc=root),
    ]
    meta = {
        "name": "benign-1h",
        "class": "benign",
        "ai_agent": "none",
        "started_at": "2026-11-17T10:00:00Z",
        "ended_at": "2026-11-17T11:00:00Z",
    }

    res = run_recording("benign-1h", meta, events, Params())

    assert res.duration_s == 3600
