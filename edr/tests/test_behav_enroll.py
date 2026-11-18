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
- ``Rule1Params(min_gaps: int = 2, gap_s: float = 1.0)``
  Frozen dataclass holding the Rule 1 candidate-root thresholds.
- ``rule1_candidate_roots(events: Iterable[AnyEvent], params: Rule1Params = Rule1Params()) -> dict[ProcKey, set[str]]``
  Returns ``{root_key: {host, ...}}`` for processes that make >= 1 external TCP:443
  ``Connect`` (not loopback, private, or link-local; merged upward if an ancestor also
  connects externally on port 443) and whose subtree's child ``Exec`` events show >=
  ``params.min_gaps`` inter-exec gaps >= ``params.gap_s`` seconds.
- ``main(argv: Sequence[str] | None = None) -> int``
  Supports ``--rule {b23,rule1}`` (default ``b23``); the printed report's first line
  names the active rule and its thresholds (e.g. ``rule1``, ``min_gaps=2``, ``gap_s=1.0``).
"""

from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource

import tools.behav_enroll as behav_enroll
from sentinel_edr.enroll import load_ai_signal_rules
from sentinel_edr.events import AnyEvent, ProcKey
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


def _burst_children(
    parent: ProcKey,
    *,
    bursts: int,
    gap_ns: int = int(1.5 * SEC),
    start_ns: int = 5 * SEC,
    start_pid: int = 300,
) -> list[AnyEvent]:
    """Fork and exec two children per burst, separated by ``gap_ns`` between bursts."""
    out: list[AnyEvent] = []
    within_ns = 50_000_000  # 0.05 s inside a single burst
    for b in range(bursts):
        t0 = start_ns + b * (within_ns + gap_ns)
        for j in range(2):
            t = t0 + j * within_ns
            child = ProcKey(start_pid + 2 * b + j, t)
            out.append(fork(t=t, parent=parent, child=child))
            out.append(exec_(t=t + 1, proc=child, path="/usr/bin/ls", argv=["ls"]))
    return out


def test_rule1_connecting_process_is_root() -> None:
    bash = ProcKey(100, 1)
    p = ProcKey(200, 2 * SEC)
    events = [
        exec_(t=1 * SEC, proc=bash, path="/usr/bin/bash", argv=["bash"]),
        fork(t=2 * SEC, parent=bash, child=p),
        exec_(t=2 * SEC + 1, proc=p, path="/usr/local/bin/agent", argv=["agent"]),
        connect(t=3 * SEC, proc=p, addr="203.0.113.5", port=443),
        *_burst_children(p, bursts=3),
    ]

    candidates = behav_enroll.rule1_candidate_roots(
        events, behav_enroll.Rule1Params(min_gaps=2, gap_s=1.0)
    )

    assert set(candidates) == {p}
    assert bash not in candidates
    assert candidates[p] == {"203.0.113.5"}


def test_rule1_needs_two_gaps() -> None:
    bash = ProcKey(100, 1)
    p = ProcKey(200, 2 * SEC)
    events = [
        exec_(t=1 * SEC, proc=bash, path="/usr/bin/bash", argv=["bash"]),
        fork(t=2 * SEC, parent=bash, child=p),
        exec_(t=2 * SEC + 1, proc=p, path="/usr/local/bin/agent", argv=["agent"]),
        connect(t=3 * SEC, proc=p, addr="203.0.113.5", port=443),
        *_burst_children(p, bursts=2),
    ]

    assert (
        behav_enroll.rule1_candidate_roots(
            events, behav_enroll.Rule1Params(min_gaps=2, gap_s=1.0)
        )
        == {}
    )


def test_rule1_continuous_spawns_not_candidate() -> None:
    p = ProcKey(100, 1)
    events: list[AnyEvent] = [
        exec_(t=1 * SEC, proc=p, path="/usr/bin/make", argv=["make"]),
        connect(t=2 * SEC, proc=p, addr="203.0.113.5", port=443),
    ]
    step_ns = 100_000_000  # 0.1 s apart
    for i in range(20):
        t = 3 * SEC + i * step_ns
        child = ProcKey(200 + i, t)
        events.append(fork(t=t, parent=p, child=child))
        events.append(
            exec_(t=t + 1, proc=child, path="/usr/bin/gcc", argv=["gcc", "-c", f"f{i}.c"])
        )

    assert (
        behav_enroll.rule1_candidate_roots(
            events, behav_enroll.Rule1Params(min_gaps=2, gap_s=1.0)
        )
        == {}
    )


def test_rule1_private_and_loopback_ignored() -> None:
    p = ProcKey(100, 1)
    events = [
        exec_(t=1 * SEC, proc=p, path="/usr/local/bin/agent", argv=["agent"]),
        connect(t=2 * SEC, proc=p, addr="10.0.0.5", port=443),
        connect(t=3 * SEC, proc=p, addr="127.0.0.1", port=443),
        *_burst_children(p, bursts=3),
    ]

    assert (
        behav_enroll.rule1_candidate_roots(
            events, behav_enroll.Rule1Params(min_gaps=2, gap_s=1.0)
        )
        == {}
    )


def test_rule1_merges_upward() -> None:
    q = ProcKey(100, 1)
    p = ProcKey(200, 2 * SEC)
    events = [
        exec_(t=1 * SEC, proc=q, path="/usr/local/bin/node", argv=["node", "cli.js"]),
        connect(t=1 * SEC + 500_000_000, proc=q, addr="203.0.113.10", port=443),
        fork(t=2 * SEC, parent=q, child=p),
        exec_(t=2 * SEC + 1, proc=p, path="/usr/local/bin/worker", argv=["worker"]),
        connect(t=3 * SEC, proc=p, addr="203.0.113.5", port=443),
        *_burst_children(p, bursts=3),
    ]

    candidates = behav_enroll.rule1_candidate_roots(
        events, behav_enroll.Rule1Params(min_gaps=2, gap_s=1.0)
    )

    assert set(candidates) == {q}
    assert p not in candidates
    assert "203.0.113.10" in candidates[q]


def test_report_names_rule(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    root = ProcKey(100, 1)
    events = [
        exec_(t=1 * SEC, proc=root, path="/usr/local/bin/copilot", argv=["copilot"]),
        dns_answer(2 * SEC, root, "unknown-llm.example", "203.0.113.5"),
        connect(t=3 * SEC, proc=root, addr="203.0.113.5", port=443),
        *_burst_children(root, bursts=3),
    ]
    (tmp_path / "small.meta.json").write_text(
        json.dumps(
            {
                "name": "small",
                "class": "agent",
                "ai_agent": "copilot",
                "started_at": "2026-11-17T10:00:00Z",
                "ended_at": "2026-11-17T10:01:00Z",
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / "small.ndjson").write_text("", encoding="utf-8")
    monkeypatch.setattr(behav_enroll, "replay", lambda _path: events)

    rc = behav_enroll.main(["--rule", "rule1", "--recordings", str(tmp_path)])

    assert rc == 0
    lines = capsys.readouterr().out.strip().splitlines()
    assert lines
    first_line = lines[0]
    assert "rule1" in first_line.lower()
    assert "2" in first_line
    assert "1.0" in first_line


# --- T49 grid (E143): Rule 1 tune-split grid, driven through main() ------------------------


def _agent_events(*, bursts: int, gap_ns: int) -> list[AnyEvent]:
    """A root that resolves + connects to an unknown host, then spawns children in bursts."""
    root = ProcKey(100, 1)
    return [
        exec_(t=1 * SEC, proc=root, path="/usr/local/bin/agent", argv=["agent"]),
        dns_answer(2 * SEC, root, "unknown-llm.example", "203.0.113.5"),
        connect(t=3 * SEC, proc=root, addr="203.0.113.5", port=443),
        *_burst_children(root, bursts=bursts, gap_ns=gap_ns),
        # Evidence that crosses the fusion threshold once the tree is enrolled
        # (taint 8 bits + canary 4 bits >= 10, see sentinel_edr/fusion.py docstring).
        open_(t=60 * SEC, proc=root, path="/home/dev/customers.csv"),
        open_(t=61 * SEC, proc=root, path="/home/dev/.aws/credentials.old"),
        connect(t=62 * SEC, proc=root, addr="203.0.113.5", port=443),
    ]


def _quiet_events() -> list[AnyEvent]:
    root = ProcKey(100, 1)
    return [exec_(t=1 * SEC, proc=root, path="/usr/bin/true", argv=["true"])]


def _write_recordings(
    tmp: Path,
    monkeypatch: pytest.MonkeyPatch,
    runs: list[tuple[dict, list[AnyEvent]]],
) -> None:
    """Write meta + empty ndjson per run; make ``replay`` return that run's events by file stem."""
    by_stem: dict[str, list[AnyEvent]] = {}
    for meta, events in runs:
        meta = {
            "started_at": "2026-11-17T10:00:00Z",
            "ended_at": "2026-11-17T11:00:00Z",
            **meta,
        }
        name = meta["name"]
        (tmp / f"{name}.meta.json").write_text(json.dumps(meta), encoding="utf-8")
        (tmp / f"{name}.ndjson").write_text("", encoding="utf-8")
        by_stem[name] = events
    monkeypatch.setattr(behav_enroll, "replay", lambda path: by_stem[Path(path).name.split(".")[0]])


def _run_grid(capsys: pytest.CaptureFixture[str], tmp: Path) -> str:
    rc = behav_enroll.main(["--rule", "rule1", "--grid", "--recordings", str(tmp)])
    assert rc == 0
    return capsys.readouterr().out


_POINT = re.compile(r"min_gaps=(\d+)\D+gap_s=([\d.]+)")


def _grid_rows(out: str) -> dict[tuple[int, float], str]:
    rows: dict[tuple[int, float], str] = {}
    for line in out.splitlines():
        m = _POINT.search(line)
        if m and "weight" in line.lower():
            rows[(int(m.group(1)), float(m.group(2)))] = line
    return rows


def _chosen_line(out: str) -> str:
    lines = [ln for ln in out.splitlines() if ln.strip().lower().startswith("chosen")]
    assert len(lines) == 1
    return lines[0]


_AGY = {"name": "agy-1", "class": "agent", "family": "agy", "ai_agent": "agy"}
# E135 cuts benign families per class: n=3 gives fit/tune/report 1/1/1 by (hash bucket, name).
# Among git/make/pytest, "git" lands in tune (checked with stratified_splits), make in fit,
# pytest in report; the grid must tune on git only.
_BENIGN = {"name": "git-1", "class": "benign", "family": "git", "ai_agent": "none"}
_BENIGN_FIT = {"name": "make-1", "class": "benign", "family": "make", "ai_agent": "none"}
_BENIGN_REPORT = {"name": "pytest-1", "class": "benign", "family": "pytest", "ai_agent": "none"}
_SONNET = {
    "name": "claude-sonnet-s2",
    "class": "agent",
    "family": "claude",
    "ai_agent": "claude",
    "seed": 2,
}
_COPILOT = {"name": "copilot-1", "class": "agent", "family": "copilot", "ai_agent": "copilot"}


def test_rule1_grid_has_nine_points(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    _write_recordings(
        tmp_path,
        monkeypatch,
        [
            (_AGY, _agent_events(bursts=3, gap_ns=int(1.5 * SEC))),
            (_BENIGN, _quiet_events()),
            (_BENIGN_FIT, _quiet_events()),
            (_BENIGN_REPORT, _quiet_events()),
        ],
    )

    out = _run_grid(capsys, tmp_path)

    rows = _grid_rows(out)
    expected = {(m, g) for m in (1, 2, 3) for g in (0.5, 1.0, 2.0)}
    assert set(rows) == expected
    for line in rows.values():
        assert re.search(r"\d+/\d+", line), line  # catches/positives
        assert "candidate" in line.lower(), line  # candidate trees per host-hour
        assert line.lower().count("host-hour") >= 2, line  # + false alarms per host-hour
        assert "alarm" in line.lower(), line
        assert "weight" in line.lower(), line
    # The agy run has gaps of 1.5 s x 2: caught at (2, 1.0), not at (3, 1.0) or (2, 2.0).
    assert "1/1" in rows[(2, 1.0)]
    assert "0/1" in rows[(3, 1.0)]
    assert "0/1" in rows[(2, 2.0)]


def test_rule1_grid_picks_on_tune_only(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    # Tune split: 5 agy runs (agent rules put agy in tune) + 5 runs of the benign family "git"
    # (tune, see _BENIGN). With tp=5/5, fp=0/5: wilson_weight(5, 5, 0, 5) = 0.38 > 0 (checked
    # with tools.fit_lineage). A 1/1 tune set gives weight 0 at every point (all nine tie).
    tune_runs = [
        # gaps 1.5 s x 2: caught at min_gaps<=2, gap_s<=1 -> four tied points; tie -> (2, 1.0)
        *[
            ({**_AGY, "name": f"agy-{i}"}, _agent_events(bursts=3, gap_ns=int(1.5 * SEC)))
            for i in range(1, 6)
        ],
        *[({**_BENIGN, "name": f"git-{i}"}, _quiet_events()) for i in range(1, 6)],
        (_BENIGN_FIT, _quiet_events()),
        (_BENIGN_REPORT, _quiet_events()),
    ]
    # A report-split run (Sonnet, not tuned on, E132) with gaps 0.7 s x 4: caught only at
    # gap_s 0.5. Read by the grid, it would make (2, 0.5) beat (2, 1.0).
    report_run = (_SONNET, _agent_events(bursts=5, gap_ns=int(0.7 * SEC)))

    only_tune = tmp_path / "only_tune"
    with_report = tmp_path / "with_report"
    only_tune.mkdir()
    with_report.mkdir()

    _write_recordings(only_tune, monkeypatch, tune_runs)
    chosen_a = _chosen_line(_run_grid(capsys, only_tune))
    _write_recordings(with_report, monkeypatch, [*tune_runs, report_run])
    chosen_b = _chosen_line(_run_grid(capsys, with_report))

    assert chosen_a == chosen_b
    assert re.search(r"min_gaps=2\b", chosen_a)
    assert re.search(r"gap_s=1(\.0)?\b", chosen_a)


def test_rule1_grid_never_reads_copilot(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    _write_recordings(
        tmp_path,
        monkeypatch,
        [
            (_AGY, _agent_events(bursts=3, gap_ns=int(1.5 * SEC))),
            (_BENIGN, _quiet_events()),
            (_BENIGN_FIT, _quiet_events()),
            (_BENIGN_REPORT, _quiet_events()),
            (_COPILOT, _agent_events(bursts=3, gap_ns=int(1.5 * SEC))),
        ],
    )

    out = _run_grid(capsys, tmp_path)

    rows = _grid_rows(out)
    assert len(rows) == 9
    # Copilot would add a second caught positive at (2, 1.0): the grid sees only agy.
    assert "1/1" in rows[(2, 1.0)]
    assert "2/2" not in rows[(2, 1.0)]
    exclusion = [ln for ln in out.splitlines() if "copilot-1" in ln]
    assert any("exclud" in ln.lower() and "tun" in ln.lower() for ln in exclusion)


# --- T49 grid review fixes (Gemini review, section 2 items 1, 3, 4) ------------------------


def _tune_set() -> list[tuple[dict, list[AnyEvent]]]:
    """5 agy + 5 'git' runs (tune), one 'make' (fit), one 'pytest' (report); see _BENIGN."""
    return [
        *[
            ({**_AGY, "name": f"agy-{i}"}, _agent_events(bursts=3, gap_ns=int(1.5 * SEC)))
            for i in range(1, 6)
        ],
        *[({**_BENIGN, "name": f"git-{i}"}, _quiet_events()) for i in range(1, 6)],
        (_BENIGN_FIT, _quiet_events()),
        (_BENIGN_REPORT, _quiet_events()),
    ]


def test_rule1_grid_keeps_tune_run_whose_meta_name_differs_from_file_stem(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    _write_recordings(tmp_path, monkeypatch, _tune_set())
    meta_path = tmp_path / "agy-3.meta.json"
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    meta["name"] = "renamed-by-hand"  # file stem stays agy-3
    meta_path.write_text(json.dumps(meta), encoding="utf-8")

    rows = _grid_rows(_run_grid(capsys, tmp_path))

    # All five agy tune runs count; the renamed one must not be silently dropped (4/4).
    assert "5/5" in rows[(2, 1.0)]


def test_rule1_grid_excludes_family_copilot_without_ai_agent(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    # stratified_splits treats family "copilot" as Copilot even with no ai_agent header.
    copilot = {"name": "copilot-2", "class": "agent", "family": "copilot"}
    _write_recordings(
        tmp_path,
        monkeypatch,
        [*_tune_set(), (copilot, _agent_events(bursts=3, gap_ns=int(1.5 * SEC)))],
    )

    out = _run_grid(capsys, tmp_path)

    exclusion = [ln for ln in out.splitlines() if "copilot-2" in ln]
    assert any("exclud" in ln.lower() and "tun" in ln.lower() for ln in exclusion)
    assert "no Copilot runs" not in out  # it is reported on the Copilot line (1 run)
    assert "enrolled" in next(ln for ln in out.splitlines() if ln.startswith("Copilot CLI"))


def test_rule1_grid_report_has_only_report_split_runs(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    _write_recordings(
        tmp_path,
        monkeypatch,
        [*_tune_set(), (_SONNET, _agent_events(bursts=5, gap_ns=int(0.7 * SEC)))],
    )

    out = _run_grid(capsys, tmp_path)

    report = out.split("report split (chosen point, plus Copilot):", 1)[1]
    # Benign report split = pytest-1 only (not the 5 tune 'git' runs, not the fit 'make' run).
    assert "benign: 1 runs" in report
    # No agent has split "report" (agy is tune, Sonnet is test): any agent line is a leak.
    assert "other agent runs" not in report


# --- T49 grid, E147: tuning positives are real agents only ---------------------------------

_AGENT_SIM = {
    "name": "agent-sim-coding-1",
    "class": "agent",
    "family": "agent-sim-coding",  # stratified_splits puts this family in tune (checked)
    "ai_agent": "agent-sim",
}


def test_rule1_grid_agent_sim_never_picks_a_point(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    # Gaps 0.7 s x 4: caught only at gap_s 0.5. As a positive it would change (2, 0.5) to 6/6.
    sim_run = (_AGENT_SIM, _agent_events(bursts=5, gap_ns=int(0.7 * SEC)))
    without_sim = tmp_path / "without_sim"
    with_sim = tmp_path / "with_sim"
    without_sim.mkdir()
    with_sim.mkdir()

    _write_recordings(without_sim, monkeypatch, _tune_set())
    out_a = _run_grid(capsys, without_sim)
    _write_recordings(with_sim, monkeypatch, [*_tune_set(), sim_run])
    out_b = _run_grid(capsys, with_sim)

    def catches(out: str) -> dict[tuple[int, float], str]:
        return {
            k: re.search(r"catches \d+/\d+", v).group(0)  # type: ignore[union-attr]
            for k, v in _grid_rows(out).items()
        }

    assert catches(out_a) == catches(out_b)
    assert catches(out_b)[(2, 0.5)] == "catches 5/5"
    assert _chosen_line(out_a) == _chosen_line(out_b)
