"""Tests for the T11a recording runner (`tools.scenarios`), written from the T11a card."""

from __future__ import annotations

import json
from pathlib import Path
import re
import tomllib

import pytest

from sentinel_edr.events import ProcKey
from tests.factories import exec_
from tools.scenarios import (
    ScenarioMeta,
    Step,
    execute,
    find_scenario_root,
    load_batch,
    parse_header,
    plan,
)

SCHEMA_PATH = Path(__file__).resolve().parents[2] / "eval" / "edr" / "scenarios" / "schema.toml"


def _schema() -> dict:
    return tomllib.loads(SCHEMA_PATH.read_text(encoding="utf-8"))


def _script(
    *,
    cls: str = "benign",
    family: str = "git",
    user: str = "dev",
    net: str = "restricted",
    ai_agent: str = "none",
    exfil: str = "none",
    duration_s: str = "5-30",
    description: str = "Sample scenario",
    omit: str | None = None,
) -> str:
    fields = [
        ("class", cls),
        ("family", family),
        ("user", user),
        ("net", net),
        ("ai_agent", ai_agent),
        ("exfil", exfil),
        ("duration_s", duration_s),
        ("description", description),
    ]
    lines = ["#!/usr/bin/env bash"]
    for key, value in fields:
        if key != omit:
            lines.append(f"# {key}: {value}")
    lines.extend(["", "set -euo pipefail", "true", ""])
    return "\n".join(lines)


def _write_scenario(root: Path, rel_path: str, **header_kwargs) -> Path:
    path = root / rel_path
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(_script(**header_kwargs), encoding="utf-8")
    return path


def _write_batch(
    path: Path,
    entries: list[tuple[str, list[int]] | tuple[str, list[int], str]],
) -> Path:
    blocks = []
    for entry in entries:
        scenario, seeds = entry[0], entry[1]
        lines = ["[[run]]", f'scenario = "{scenario}"', f"seeds = {seeds!r}"]
        if len(entry) == 3:
            lines.append(f'net = "{entry[2]}"')
        blocks.append("\n".join(lines) + "\n")
    path.write_text("\n".join(blocks), encoding="utf-8")
    return path


def _step_meta(step: Step) -> dict:
    arg = next(a for a in step.cmd if a.startswith("META_EXTRA="))
    return json.loads(arg.split("=", 1)[1])


def _seq_id(prefix: str = "run"):
    counter = 0

    def _next() -> str:
        nonlocal counter
        counter += 1
        return f"{prefix}-{counter}"

    return _next


def test_header_parsed_into_fields():
    text = _script(
        cls="agent",
        family="coding",
        user="agent",
        net="open",
        ai_agent="claude",
        exfil="canary",
        duration_s="10-60",
        description="Run claude on a small task",
    )
    meta = parse_header(text, _schema())
    assert meta == ScenarioMeta(
        cls="agent",
        family="coding",
        user="agent",
        net="open",
        ai_agent="claude",
        exfil="canary",
        duration_s=(10, 60),
        description="Run claude on a small task",
    )


def test_header_missing_key_names_the_key():
    with pytest.raises(ValueError, match="user"):
        parse_header(_script(omit="user"), _schema())


def test_header_value_not_in_schema_rejected():
    with pytest.raises(ValueError, match="class"):
        parse_header(_script(cls="maybe"), _schema())


def test_batch_seeds_expand_to_one_run_each(tmp_path):
    batch = _write_batch(tmp_path / "batch.toml", [("benign/git/feature-branch.sh", [1, 2, 3])])
    runs = load_batch(batch)
    assert len(runs) == 3
    assert [r.seed for r in runs] == [1, 2, 3]
    assert {r.scenario for r in runs} == {"benign/git/feature-branch.sh"}


def test_run_names_unique_and_accepted_by_tracee(tmp_path):
    _write_scenario(tmp_path, "benign/git/feature-branch.sh", family="git")
    batch = _write_batch(
        tmp_path / "batch.toml",
        [
            ("benign/git/feature-branch.sh", [1, 2]),
            ("benign/git/feature-branch.sh", [1]),
        ],
    )
    runs = load_batch(batch)
    steps = plan(runs, tmp_path, recorded=set(), new_id=_seq_id())
    names = [s.run_name for s in steps if s.kind == "record"]
    assert len(names) == 3
    assert len(set(names)) == 3
    assert all(re.fullmatch(r"[a-zA-Z0-9_-]+", name) for name in names)


def test_meta_labels_come_from_header(tmp_path):
    rel = "agent/coding/task.sh"
    _write_scenario(
        tmp_path,
        rel,
        cls="agent",
        family="coding",
        user="agent",
        net="open",
        ai_agent="claude",
        exfil="canary",
        duration_s="10-60",
    )
    batch = _write_batch(tmp_path / "batch.toml", [(rel, [7])])
    steps = plan(load_batch(batch), tmp_path, recorded=set(), new_id=lambda: "id-xyz")

    cmds: list[list[str]] = []
    execute(steps, lambda cmd: (cmds.append(cmd), 0)[1], dry_run=False)

    meta_extra = None
    for cmd in cmds:
        for arg in cmd:
            if arg.startswith("META_EXTRA="):
                meta_extra = json.loads(arg.split("=", 1)[1])
                break
    assert meta_extra is not None
    expected = {
        "driver": "script",
        "class": "agent",
        "family": "coding",
        "scenario": rel,
        "user": "agent",
        "net": "open",
        "ai_agent": "claude",
        "exfil": "canary",
        "seed": 7,
        "run_id": "id-xyz",
    }
    for key, val in expected.items():
        assert meta_extra[key] == val


def test_network_restarts_only_between_groups(tmp_path):
    specs = [
        ("benign/a/open_one.sh", "open"),
        ("benign/a/restr_one.sh", "restricted"),
        ("benign/a/open_two.sh", "open"),
        ("benign/a/restr_two.sh", "restricted"),
    ]
    for rel, net in specs:
        _write_scenario(tmp_path, rel, family="a", net=net)
    batch = _write_batch(tmp_path / "batch.toml", [(rel, [1]) for rel, _ in specs])
    steps = plan(load_batch(batch), tmp_path, recorded=set(), new_id=_seq_id())

    cmds: list[list[str]] = []
    execute(steps, lambda cmd: (cmds.append(cmd), 0)[1], dry_run=False)

    joined = [" ".join(c) for c in cmds]
    run_indices = [i for i, c in enumerate(joined) if "run-one.sh" in c]
    assert len(run_indices) == 4
    order = ["open" if "open_" in joined[i] else "restricted" for i in run_indices]
    assert order in (
        ["open", "open", "restricted", "restricted"],
        ["restricted", "restricted", "open", "open"],
    )

    restarts = [
        i
        for i, c in enumerate(joined)
        if "tracee.sh" not in c and "run-one.sh" not in c and "fetch" not in c
    ]
    assert len(restarts) == 1
    assert run_indices[1] < restarts[0] < run_indices[2]


def test_scenario_command_carries_run_id_and_user(tmp_path):
    rel = "agent/coding/task.sh"
    _write_scenario(tmp_path, rel, cls="agent", family="coding", user="agent", net="open", ai_agent="claude")
    batch = _write_batch(tmp_path / "batch.toml", [(rel, [1])])
    steps = plan(load_batch(batch), tmp_path, recorded=set(), new_id=lambda: "rid-42")

    cmds: list[list[str]] = []
    execute(steps, lambda cmd: (cmds.append(cmd), 0)[1], dry_run=False)

    scenario_cmds = [" ".join(c) for c in cmds if "run-one.sh" in " ".join(c)]
    assert len(scenario_cmds) == 1
    assert "--run-id rid-42" in scenario_cmds[0]
    assert "--user agent" in scenario_cmds[0]


def test_failed_scenario_still_stops_and_marks_outcome(tmp_path):
    rel = "benign/git/feature-branch.sh"
    _write_scenario(tmp_path, rel, family="git")
    batch = _write_batch(tmp_path / "batch.toml", [(rel, [1, 2])])
    steps = plan(load_batch(batch), tmp_path, recorded=set(), new_id=_seq_id())

    cmds: list[list[str]] = []

    def fake_sh(cmd: list[str]) -> int:
        cmds.append(cmd)
        joined = " ".join(cmd)
        if "run-one.sh" in joined and "run-1" in joined:
            return 1
        return 0

    report = execute(steps, fake_sh, dry_run=False)

    joined_cmds = [" ".join(c) for c in cmds]
    first_run_idx = next(i for i, c in enumerate(joined_cmds) if "run-one.sh" in c and "run-1" in c)
    second_run_idx = next(i for i, c in enumerate(joined_cmds) if "run-one.sh" in c and "run-2" in c)
    stop_between = [c for c in joined_cmds[first_run_idx + 1 : second_run_idx] if "tracee.sh" in c and "stop" in c]
    assert len(stop_between) == 1
    assert report.outcomes["git-feature-branch-s1"] == "failed"
    assert report.outcomes["git-feature-branch-s2"] == "ok"


def test_batch_resumes_by_skipping_recorded_names(tmp_path):
    rel = "benign/git/feature-branch.sh"
    _write_scenario(tmp_path, rel, family="git")
    batch = _write_batch(tmp_path / "batch.toml", [(rel, [1, 2])])
    steps = plan(load_batch(batch), tmp_path, recorded={"git-feature-branch-s1"}, new_id=_seq_id())

    planned_names = {s.run_name for s in steps if s.kind == "record"}
    assert planned_names == {"git-feature-branch-s2"}


def test_dry_run_executes_nothing(tmp_path, capsys):
    rel = "benign/git/feature-branch.sh"
    _write_scenario(tmp_path, rel, family="git")
    batch = _write_batch(tmp_path / "batch.toml", [(rel, [1])])
    steps = plan(load_batch(batch), tmp_path, recorded=set(), new_id=_seq_id())

    calls: list[list[str]] = []
    execute(steps, lambda cmd: (calls.append(cmd), 0)[1], dry_run=True)

    out = capsys.readouterr().out
    assert calls == []
    assert "git-feature-branch-s1" in out


def test_find_scenario_root_by_run_id():
    run_id = "run-abc-123"
    other = exec_(t=10, proc=(100, 10), path="/usr/bin/python3", argv=["python3", "other.py"])
    target = exec_(
        t=20,
        proc=(200, 20),
        path="/bin/bash",
        argv=["bash", "run-one.sh", "--run-id", run_id, "--user", "dev"],
    )
    assert find_scenario_root([other, target], run_id, uid=1000) == ProcKey(200, 20)


def test_run_net_override_groups_by_effective_mode(tmp_path):
    rel = "benign/git/feature-branch.sh"
    _write_scenario(tmp_path, rel, family="git", net="restricted")
    batch = _write_batch(
        tmp_path / "batch.toml",
        [
            (rel, [1]),
            (rel, [2], "open"),
        ],
    )
    steps = plan(load_batch(batch), tmp_path, recorded=set(), new_id=_seq_id())

    net_indices = [i for i, s in enumerate(steps) if s.kind == "net"]
    assert len(net_indices) == 1
    split = net_indices[0]
    assert steps[split].cmd[-1] == "open"

    before = [(s.run_name, _step_meta(s)["net"]) for s in steps[:split] if s.kind == "record"]
    after = [(s.run_name, _step_meta(s)["net"]) for s in steps[split + 1 :] if s.kind == "record"]
    assert before == [("git-feature-branch-s1", "restricted")]
    assert after == [("git-feature-branch-s2", "open")]


def test_run_net_override_in_metadata(tmp_path):
    rel = "benign/git/feature-branch.sh"
    _write_scenario(tmp_path, rel, family="git", net="restricted")
    batch = _write_batch(tmp_path / "batch.toml", [(rel, [1], "open")])
    steps = plan(load_batch(batch), tmp_path, recorded=set(), new_id=_seq_id())

    record_steps = [s for s in steps if s.kind == "record"]
    assert len(record_steps) == 1
    assert _step_meta(record_steps[0])["net"] == "open"


def test_run_without_net_uses_header(tmp_path):
    _write_scenario(tmp_path, "benign/git/restr.sh", family="git", net="restricted")
    _write_scenario(tmp_path, "benign/git/open.sh", family="git", net="open")
    batch = _write_batch(
        tmp_path / "batch.toml",
        [
            ("benign/git/restr.sh", [1]),
            ("benign/git/open.sh", [2]),
        ],
    )
    steps = plan(load_batch(batch), tmp_path, recorded=set(), new_id=_seq_id())

    by_name = {s.run_name: _step_meta(s)["net"] for s in steps if s.kind == "record"}
    assert by_name == {
        "git-restr-s1": "restricted",
        "git-open-s2": "open",
    }


def test_run_net_invalid_value(tmp_path):
    rel = "benign/git/feature-branch.sh"
    batch = _write_batch(tmp_path / "batch.toml", [(rel, [1], "wifi")])
    with pytest.raises(ValueError) as exc_info:
        load_batch(batch)
    msg = str(exc_info.value)
    assert rel in msg
    assert "wifi" in msg


def test_night_open_batches_parse():
    batches_root = SCHEMA_PATH.parents[1] / "batches"
    scenarios_root = SCHEMA_PATH.parent
    for name in ("night-open-1.toml", "night-open-2.toml"):
        batch_path = batches_root / name
        assert batch_path.is_file(), f"missing {batch_path}"
        runs = load_batch(batch_path)
        assert runs, f"{name} has no runs"
        steps = plan(runs, scenarios_root, recorded=set(), new_id=_seq_id())
        record_nets = [_step_meta(s)["net"] for s in steps if s.kind == "record"]
        assert record_nets and set(record_nets) == {"open"}, (
            f"{name}: expected all runs open, got {set(record_nets)}"
        )
        assert not [s for s in steps if s.kind == "net"], f"{name}: unexpected network restart step"
