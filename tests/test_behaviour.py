"""Tests for T64: behavioural enrollment (B25y rule) and WorkspaceJoint (B25v), off by default.

Card: docs/TASKS.md, section "T64" and "T64 round 2" (E157, E161). Rows approved by the maintainer.

Public interface assumed (see the test-writer report; nothing here imports a new module):

- ``<config_dir>/behaviour.toml``, read by ``Pipeline(config_dir=...)``. Keys used by the tests:
  ``enabled`` (bool, default false) and ``loop_context`` (list of strings, default ``[]``;
  ``["workspace"]`` switches WorkspaceJoint on). The other locked B25y parameters (8 distinct
  source-like read-only files outside dependency dirs, 3 child branches, 30 s window, prefix
  buffer 128 events / 256 roots / 30 s) are the DEFAULTS when ``enabled = true``.
- A behaviour-enrolled tree has ``pipeline.root_of(key) == root`` and an enrollment signal whose
  ``kind`` is ``"behaviour"`` (``pipeline.enrollment.signals(root)``).
- WorkspaceJoint adds 1.5 bits to the first agent-loop finding of a root; the evidence item keeps
  ``detector == "agent_loop"`` and its ``detail`` names the workspace context and says "unfitted".

Every negative test carries a positive control (a second process in the same pipeline that does
satisfy the rule and must enroll), so that no test passes before the feature exists.
"""

from __future__ import annotations

import json
import math
import re
from pathlib import Path
from typing import Any

import pytest

from locard.events import AnyEvent, ProcKey
from tests._support import EDR_ROOT, EVENT_VALIDATOR as VALIDATOR, copy_config_dir
from tests.factories import connect, dns_answer, exec_, fork, open_

AGENT_ID = "c4e8b1d2-7a3f-4e9b-8d1c-5f6a7b8c9d0e"
SEC = 10**9
MS = 10**6

BITS_PER_BURST = 2 * 3.0 / math.log(2)  # delta * S / ln 2 with S = 3 (z = 4, k = 1), about 8.66
JOINT = 1.5


# --- configuration and running -----------------------------------------------------------------


def _config(
    tmp_path: Path,
    name: str,
    *,
    behaviour: str | None = None,
    h: float | None = None,
    threshold: float | None = None,
) -> Path:
    """A copy of ``config/`` in tmp_path with the given behaviour.toml (absent when None)."""
    cfg = copy_config_dir(tmp_path / name)
    (cfg / "behaviour.toml").unlink(missing_ok=True)
    if behaviour is not None:
        (cfg / "behaviour.toml").write_text(behaviour, encoding="utf-8")
    if h is not None:
        path = cfg / "agent_loop.toml"
        text = path.read_text(encoding="utf-8")
        new = re.sub(r"(\[h\]\s*\nvalue = )[0-9.]+", rf"\g<1>{h}", text)
        assert new != text
        path.write_text(new, encoding="utf-8")
    if threshold is not None:
        path = cfg / "fusion.toml"
        text = path.read_text(encoding="utf-8")
        new = re.sub(r"(\[threshold_bits\]\s*\nvalue = )[0-9.]+", rf"\g<1>{threshold}", text)
        assert new != text
        path.write_text(new, encoding="utf-8")
    return cfg


def _pipeline(cfg: Path) -> Any:
    from locard.pipeline import Pipeline

    return Pipeline(agent_id=AGENT_ID, policy_version=lambda: 1, config_dir=cfg, detectors=None)


def _run(pipeline: Any, events: list[AnyEvent], tail_s: int = 40) -> list[dict]:
    """Feed events in time order, ticking every second like the live sensor, then tick on."""
    events = sorted(events, key=lambda e: e.ts_ns)  # stable: same-time events keep their order
    payloads: list[dict] = []
    next_tick = events[0].ts_ns + SEC
    for ev in events:
        while ev.ts_ns >= next_tick:
            payloads.extend(pipeline.tick(next_tick))
            next_tick += SEC
        payloads.extend(pipeline.feed(ev))
    end = events[-1].ts_ns + tail_s * SEC
    while next_tick <= end:
        payloads.extend(pipeline.tick(next_tick))
        next_tick += SEC
    return payloads


def _strip(payloads: list[dict]) -> list[dict]:
    """Payloads without the random event id, so two runs can be compared."""
    return [{k: v for k, v in p.items() if k != "event_id"} for p in payloads]


def _detected(payloads: list[dict]) -> list[dict]:
    return [p for p in payloads if p["event_type"] == "agent_detected"]


def _loop_bits(payload: dict) -> list[float]:
    return sorted((e["bits"] for e in payload["evidence"] if e["detector"] == "agent_loop"), reverse=True)


# --- event builders ------------------------------------------------------------------------------


def _t(seconds: float) -> int:
    return round(seconds * SEC)


def _root_exec(seconds: float, root: ProcKey, script: str = "agent") -> AnyEvent:
    return exec_(_t(seconds), root, "/usr/bin/python3", ["python3", f"/home/dev/work/{script}.py"])


def _reads(seconds: float, proc: ProcKey, n: int, *, gap: float = 0.1,
           base: str = "/home/dev/work/repo/src", suffix: str = ".py") -> list[AnyEvent]:
    return [open_(_t(seconds + gap * i), proc, f"{base}/m{i}{suffix}") for i in range(n)]


def _branches(seconds: float, parent: ProcKey, pid0: int, n: int, *, gap: float = 0.1,
              argv: list[str] | None = None) -> list[AnyEvent]:
    """n children: fork, then exec 1 ms later (an exec in each immediate child branch)."""
    events: list[AnyEvent] = []
    for i in range(n):
        t = _t(seconds + gap * i)
        child = ProcKey(pid0 + i, t)
        events.append(fork(t, parent, child))
        events.append(exec_(t + MS, child, "/usr/bin/git", argv or ["git", "status"]))
    return events


def _forks(seconds: float, parent: ProcKey, pid0: int, n: int, *, gap: float = 0.05) -> list[AnyEvent]:
    """n forks without exec: a burst of new processes that the agent-loop detector counts."""
    return [fork(_t(seconds + gap * i), parent, ProcKey(pid0 + i, _t(seconds + gap * i))) for i in range(n)]


def _qualifying(seconds: float, root: ProcKey, pid0: int, script: str = "ctl") -> list[AnyEvent]:
    """A process that satisfies the rule: 8 reads, then 3 branches, all inside 30 s."""
    return [
        _root_exec(seconds, root, script),
        *_reads(seconds + 0.5, root, 8, base=f"/home/dev/work/{script}/src"),
        *_branches(seconds + 2.0, root, pid0, 3),
    ]


ON = "enabled = true\n"
OFF = "enabled = false\n"


def _enrolled_by_behaviour(pipeline: Any, root: ProcKey) -> bool:
    return pipeline.root_of(root) == root and any(
        s.kind == "behaviour" for s in pipeline.enrollment.signals(root)
    )


# --- round 1: the workspace rule -----------------------------------------------------------------

P = ProcKey(100, 1 * SEC)
CTL = ProcKey(900, 1 * SEC)


def test_default_off_changes_nothing(tmp_path: Path) -> None:
    events = [*_qualifying(1.0, P, 1000, "agent"), *_forks(6.0, P, 2000, 6), *_forks(11.0, P, 2100, 6)]
    absent = _pipeline(_config(tmp_path, "absent", behaviour=None))
    off = _pipeline(_config(tmp_path, "off", behaviour=OFF))
    payloads_absent = _run(absent, list(events))
    payloads_off = _run(off, list(events))
    assert absent.root_of(P) is None and off.root_of(P) is None
    assert absent.enrollment.roots() == off.enrollment.roots() == []
    assert _strip(payloads_off) == _strip(payloads_absent)


def test_workspace_rule_enrolls(tmp_path: Path) -> None:
    pipeline = _pipeline(_config(tmp_path, "on", behaviour=ON))
    events = [_root_exec(1.0, P), *_reads(2.0, P, 8), *_branches(3.0, P, 1000, 3)]
    _run(pipeline, events, tail_s=1)
    assert _enrolled_by_behaviour(pipeline, P)


def test_seven_files_not_enough(tmp_path: Path) -> None:
    pipeline = _pipeline(_config(tmp_path, "on", behaviour=ON))
    events = [_root_exec(1.0, P), *_reads(2.0, P, 7), *_branches(3.0, P, 1000, 3),
              *_qualifying(1.0, CTL, 5000)]
    _run(pipeline, events, tail_s=1)
    assert _enrolled_by_behaviour(pipeline, CTL)  # control
    assert pipeline.root_of(P) is None


def test_two_branches_not_enough(tmp_path: Path) -> None:
    pipeline = _pipeline(_config(tmp_path, "on", behaviour=ON))
    events = [_root_exec(1.0, P), *_reads(2.0, P, 8), *_branches(3.0, P, 1000, 2),
              *_qualifying(1.0, CTL, 5000)]
    _run(pipeline, events, tail_s=1)
    assert _enrolled_by_behaviour(pipeline, CTL)  # control
    assert pipeline.root_of(P) is None


@pytest.mark.parametrize("directory", ["site-packages", "node_modules", ".venv"])
def test_dependency_dirs_excluded(tmp_path: Path, directory: str) -> None:
    pipeline = _pipeline(_config(tmp_path, "on", behaviour=ON))
    base = f"/home/dev/work/repo/lib/{directory}/pkg"
    suffix = ".js" if directory == "node_modules" else ".py"
    events = [_root_exec(1.0, P), *_reads(2.0, P, 8, base=base, suffix=suffix),
              *_branches(3.0, P, 1000, 3), *_qualifying(1.0, CTL, 5000)]
    _run(pipeline, events, tail_s=1)
    assert _enrolled_by_behaviour(pipeline, CTL)  # control
    assert pipeline.root_of(P) is None


def test_children_reads_do_not_count(tmp_path: Path) -> None:
    pipeline = _pipeline(_config(tmp_path, "on", behaviour=ON))
    branches = _branches(3.0, P, 1000, 3)
    child = ProcKey(1000, _t(3.0))  # the first branch child; it does the reading
    events = [_root_exec(1.0, P), *branches, *_reads(4.0, child, 8), *_qualifying(1.0, CTL, 5000)]
    _run(pipeline, events, tail_s=1)
    assert _enrolled_by_behaviour(pipeline, CTL)  # control
    assert pipeline.root_of(P) is None
    assert pipeline.root_of(child) is None


def test_window_30s(tmp_path: Path) -> None:
    pipeline = _pipeline(_config(tmp_path, "on", behaviour=ON))
    events = [_root_exec(1.0, P), *_reads(2.0, P, 8, gap=5.5),  # 8 files from t=2 s to t=40.5 s
              *_branches(41.0, P, 1000, 3), *_qualifying(1.0, CTL, 5000)]
    _run(pipeline, events, tail_s=1)
    assert _enrolled_by_behaviour(pipeline, CTL)  # control
    assert pipeline.root_of(P) is None


def test_exit_or_reexec_clears_candidate(tmp_path: Path) -> None:
    pipeline = _pipeline(_config(tmp_path, "on", behaviour=ON))
    events = [
        _root_exec(1.0, P),
        *_reads(1.1, P, 7),
        _root_exec(2.0, P),                      # re-exec: new image, counts start from 0
        *_reads(2.1, P, 8, base="/home/dev/work/repo/src")[7:],  # only the 8th distinct file
        *_branches(3.0, P, 1000, 3),
        *_qualifying(1.0, CTL, 5000),
    ]
    _run(pipeline, events, tail_s=1)
    assert _enrolled_by_behaviour(pipeline, CTL)  # control
    assert pipeline.root_of(P) is None


# --- round 1: prefix buffer --------------------------------------------------------------------


def _burst_scene(*, vendor: bool) -> list[AnyEvent]:
    """Burst A before enrollment (forks at 3.0 s), reads and branch execs, burst B at 9.0 s.

    By vendor signal the tree is enrolled at 1.2 s; by behaviour at 5.2 s (third branch exec).
    Windows of 5 s start between 1.0 s and 3.0 s whichever way, so burst A falls in the first
    window and burst B in the second: S = 3 then 6 > h = 4.
    """
    events: list[AnyEvent] = [_root_exec(1.0, P)]
    if vendor:
        events += [dns_answer(_t(1.1), P, "api.openai.com", "1.2.3.4"), connect(_t(1.2), P, "1.2.3.4")]
    events += _forks(3.0, P, 1000, 6)
    events += _reads(4.0, P, 8)
    for i, secs in enumerate((5.0, 5.1, 5.2)):  # exec three of the burst-A children
        events.append(exec_(_t(secs), ProcKey(1000 + i, _t(3.0 + 0.05 * i)), "/usr/bin/git", ["git", "status"]))
    events += _forks(9.0, P, 2000, 6)
    return events


def test_prefix_buffer_seeds_agent_loop(tmp_path: Path) -> None:
    reference = _pipeline(_config(tmp_path, "vendor", behaviour=None))
    live = _pipeline(_config(tmp_path, "behav", behaviour=ON))
    ref_payloads = _run(reference, _burst_scene(vendor=True))
    live_payloads = _run(live, _burst_scene(vendor=False))

    assert _enrolled_by_behaviour(live, P)
    assert len(_detected(ref_payloads)) == 1
    assert len(_detected(live_payloads)) == 1
    ref_items = [(e["detector"], round(e["bits"], 6)) for e in _detected(ref_payloads)[0]["evidence"]]
    live_items = [(e["detector"], round(e["bits"], 6)) for e in _detected(live_payloads)[0]["evidence"]]
    assert live_items == ref_items == [("agent_loop", round(2 * 6.0 / math.log(2), 6))]


def test_prefix_buffer_caps(tmp_path: Path) -> None:
    """300 candidate roots with 200 forks each: 256 roots and 128 events per root are kept.

    Roots 0..43 are the 44 least recently updated and must have been evicted. Each child exec of an
    enrolling root opens its own prefix entry (reference LRU), evicting the oldest retained root, so
    the kept roots are the two most recent ones (299, 298): the 9 child entries only reach roots 44..52. After the
    candidates' own forks, roots 299, 298 and 43 become enrolled (reads, then branch execs) and
    each forks a live burst of 5 at 19 s. A seeded root sees window 1 = its kept forks, window 2 =
    the burst, S = 3 then 6 > 4: alarm. An evicted root sees the burst alone: S = 3, no alarm.
    """
    pipeline = _pipeline(_config(tmp_path, "on", behaviour=ON))
    events: list[AnyEvent] = []
    children: dict[int, list[ProcKey]] = {}
    for i in range(300):
        root = ProcKey(10_000 + i, _t(10.0 + 0.01 * i))
        events.append(exec_(root.start_ns, root, "/usr/bin/python3", ["python3", f"/home/dev/work/a{i}.py"]))
        kids = []
        for j in range(200):
            t = root.start_ns + MS + j * 20_000
            kid = ProcKey(100_000 + i * 200 + j, t)
            kids.append(kid)
            events.append(fork(t, root, kid))
        children[i] = kids
    plan = {299: 14.0, 298: 15.5, 43: 16.5}
    for i, start in plan.items():
        root = ProcKey(10_000 + i, _t(10.0 + 0.01 * i))
        events += _reads(start, root, 8, base=f"/home/dev/work/r{i}/src")
        for n, kid in enumerate(children[i][:3]):
            events.append(exec_(_t(start + 1.0 + 0.1 * n), kid, "/usr/bin/git", ["git", "status"]))
        events += _forks(19.0, root, 900_000 + i * 10, 5)

    payloads = _run(pipeline, events)

    for i in plan:
        assert _enrolled_by_behaviour(pipeline, ProcKey(10_000 + i, _t(10.0 + 0.01 * i)))
    by_root = {i: [p for p in _detected(payloads) if f"python3:a{i}" in p["process_chain"]] for i in plan}
    assert len(by_root[299]) == 1 and len(by_root[298]) == 1   # kept
    assert by_root[43] == []                                  # evicted: least recently updated
    for i in (299, 298):
        item = next(e for e in by_root[i][0]["evidence"] if e["detector"] == "agent_loop")
        n = int(re.fullmatch(r"(\d+) commands in \d+ s", item["detail"]).group(1))
        assert 100 <= n - 5 <= 128                            # at most 128 events kept per root


# --- round 1: vendor enrollment and privacy ------------------------------------------------------


def test_vendor_enrollment_unchanged_when_on(tmp_path: Path) -> None:
    events = _burst_scene(vendor=True)
    off = _pipeline(_config(tmp_path, "off", behaviour=OFF))
    on = _pipeline(_config(tmp_path, "on", behaviour=ON))
    payloads_off = _run(off, list(events))
    payloads_on = _run(on, list(events))
    assert len(_detected(payloads_off)) == 1
    assert _strip(payloads_on) == _strip(payloads_off)


def test_no_paths_in_payloads(tmp_path: Path) -> None:
    pipeline = _pipeline(_config(tmp_path, "on", behaviour=ON))
    events = _burst_scene(vendor=False)
    events += _branches(6.0, P, 3000, 3, argv=["git", "SECRETARGV", "/home/dev/work/repo/secret.py"])
    payloads = _run(pipeline, events)

    assert _enrolled_by_behaviour(pipeline, P)
    assert _detected(payloads)
    for payload in payloads:
        VALIDATOR.validate(payload)
        text = json.dumps(payload)
        assert "SECRETARGV" not in text
        assert "/home/" not in text and "/usr/bin" not in text and "repo/src" not in text
        assert all("/" not in entry for entry in payload["process_chain"])
        assert all("/" not in e["detail"] for e in payload["evidence"])


# --- round 2: WorkspaceJoint ---------------------------------------------------------------------

JOINT_ON = 'enabled = true\nloop_context = ["workspace"]\n'
JOINT_OFF = "enabled = true\nloop_context = []\n"
H = 2.5  # lets a single window with S = 3 alarm: 8.66 bits, below the 10-bit fusion threshold


def _joint_scene(*, argv: list[str] | None = None) -> list[AnyEvent]:
    """Behaviour-enrolled root, one burst of 6 forks with an exec in each: one 8.66-bit finding."""
    return [_root_exec(1.0, P), *_reads(1.1, P, 8), *_branches(3.0, P, 1000, 6, gap=0.05, argv=argv)]


def test_loop_context_off_is_b25y(tmp_path: Path) -> None:
    absent = _pipeline(_config(tmp_path, "round1", behaviour=ON, h=H))
    off = _pipeline(_config(tmp_path, "off", behaviour=JOINT_OFF, h=H))
    payloads_round1 = _run(absent, _joint_scene())
    payloads_off = _run(off, _joint_scene())
    assert _enrolled_by_behaviour(absent, P) and _enrolled_by_behaviour(off, P)
    assert _detected(payloads_round1) == [] and _detected(payloads_off) == []
    assert _strip(payloads_off) == _strip(payloads_round1)


def test_workspace_joint_adds_bits_once(tmp_path: Path) -> None:
    pipeline = _pipeline(_config(tmp_path, "joint", behaviour=JOINT_ON, h=H))
    payloads = _run(pipeline, _joint_scene())
    detected = _detected(payloads)
    assert len(detected) == 1
    items = [e for e in detected[0]["evidence"] if e["detector"] == "agent_loop"]
    assert len(items) == 1
    assert items[0]["bits"] == pytest.approx(BITS_PER_BURST + JOINT, rel=1e-3)
    assert "workspace" in items[0]["detail"] and "unfitted" in items[0]["detail"]


def test_workspace_joint_needs_behaviour_enrollment(tmp_path: Path) -> None:
    """P is vendor-enrolled and never reads 8 files; Q (control) is enrolled by the rule."""
    pipeline = _pipeline(_config(tmp_path, "joint", behaviour=JOINT_ON, h=H))
    vendor = [_root_exec(1.0, P), dns_answer(_t(1.1), P, "api.openai.com", "1.2.3.4"),
              connect(_t(1.2), P, "1.2.3.4"), *_branches(3.0, P, 1000, 6, gap=0.05)]
    control = [_root_exec(1.0, CTL, "ctl"), *_reads(1.1, CTL, 8, base="/home/dev/work/ctl/src"),
               *_branches(3.0, CTL, 7000, 6, gap=0.05)]
    payloads = _run(pipeline, vendor + control)
    assert _enrolled_by_behaviour(pipeline, CTL)
    detected = _detected(payloads)
    assert len(detected) == 1
    assert "python3:ctl" in detected[0]["process_chain"]     # the control, not the vendor tree


def test_workspace_joint_one_bonus_per_image(tmp_path: Path) -> None:
    """Two 8.66-bit findings; threshold 18.5 so only the pair crosses (10.16 + 8.66 = 18.82)."""
    cfg = _config(tmp_path, "joint", behaviour=JOINT_ON, h=H, threshold=18.5)
    pipeline = _pipeline(cfg)
    events = [*_joint_scene(), *_forks(9.0, P, 2000, 6)]
    detected = _detected(_run(pipeline, events))
    assert len(detected) == 1
    bits = _loop_bits(detected[0])
    assert len(bits) == 2
    assert bits[0] == pytest.approx(BITS_PER_BURST + JOINT, abs=0.1)  # slightly decayed (half-life 600 s)
    assert bits[1] == pytest.approx(BITS_PER_BURST, abs=0.1)          # no second bonus


def test_workspace_joint_causal(tmp_path: Path) -> None:
    """Vendor-enrolled tree: first finding at ~6.1 s, the 8th read only at 7.7 s, second finding later.

    The first finding gets no bonus (no context yet); the second one does. A bonus on the first
    would cross 10 bits alone and send agent_detected with a single item.
    """
    pipeline = _pipeline(_config(tmp_path, "joint", behaviour=JOINT_ON, h=H))
    events = [
        _root_exec(1.0, P), dns_answer(_t(1.1), P, "api.openai.com", "1.2.3.4"), connect(_t(1.2), P, "1.2.3.4"),
        *_branches(3.0, P, 1000, 6, gap=0.05),   # burst A, with the three branches needed
        *_reads(7.0, P, 8),                      # the workspace qualification, after finding 1
        *_forks(9.0, P, 2000, 6),                # burst B
    ]
    detected = _detected(_run(pipeline, events))
    assert len(detected) == 1
    bits = _loop_bits(detected[0])
    assert len(bits) == 2
    assert bits[0] == pytest.approx(BITS_PER_BURST + JOINT, abs=0.1)
    assert bits[1] == pytest.approx(BITS_PER_BURST, abs=0.15)


def test_workspace_joint_payloads_private(tmp_path: Path) -> None:
    pipeline = _pipeline(_config(tmp_path, "joint", behaviour=JOINT_ON, h=H))
    argv = ["git", "SECRETARGV", "/home/dev/work/repo/secret.py"]
    payloads = _run(pipeline, _joint_scene(argv=argv))
    detected = _detected(payloads)
    assert len(detected) == 1
    for payload in payloads:
        VALIDATOR.validate(payload)
        text = json.dumps(payload)
        assert "SECRETARGV" not in text
        assert "/home/" not in text and "/usr/bin" not in text and "repo/src" not in text
        assert all("/" not in entry for entry in payload["process_chain"])
        assert all("/" not in e["detail"] for e in payload["evidence"])


# --- P16 / S2: folded workspace_signal and loop_context into behaviour.py ---


def test_behaviour_folded_workspace_and_loop_context_unchanged(tmp_path: Path) -> None:
    from locard.behaviour import LoopContext, WorkspaceEvidence, file_key

    ev = open_(t=1, proc=P, path="/home/dev/work/repo/src/app.py")
    assert file_key(ev, exclude_dependencies=True) is not None
    dep_ev = open_(t=2, proc=P, path="/home/dev/work/repo/node_modules/pkg/index.js")
    assert file_key(dep_ev, exclude_dependencies=True) is None

    evidence = WorkspaceEvidence()
    evidence.update(evidence.branches, ProcKey(1, 1), 10, 2)
    evidence.update(evidence.branches, ProcKey(2, 2), 20, 2)
    evidence.update(evidence.branches, ProcKey(3, 3), 30, 2)
    assert list(evidence.branches) == [ProcKey(2, 2), ProcKey(3, 3)]

    ctx = LoopContext()
    ctx.observe_workspace(P, 10)
    assert P in ctx._workspace

    pipeline = _pipeline(_config(tmp_path, "folded", behaviour=JOINT_ON, h=H))
    detected = _detected(_run(pipeline, _joint_scene()))
    assert len(detected) == 1
    assert _loop_bits(detected[0]) == [pytest.approx(BITS_PER_BURST + JOINT, rel=1e-3)]

